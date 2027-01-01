package ui

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	listLocal  = "GET /api/v1/local-users"
	addLocal   = "POST /api/v1/local-users"
	janeLocal  = "GET /api/v1/local-users/usr_7"
	blockJane  = "PATCH /api/v1/users/usr_7"
	changeJane = "PATCH /api/v1/local-users/usr_7"
	janeAccess = "GET /api/v1/users/usr_7/access"
	janePath   = "/access/users/usr_7"
	signInWays = "GET /api/v1/sign-in-methods"
	noLocal    = onlyOthers
	janeCan    = `200 {"user":{"id":"usr_7","name":"Jane","source":"local"},"grants":[]}`
	oneCode    = "K7QF-2M9X-PL4T-W3HD-6RVB-NC5S-JYGA"
)

// loc is a local user who has set up the account. More fields of the API follow in rest.
func loc(id, name, username, rest string) string {
	return `{"id":"` + id + `","name":"` + name + `","source":"local","username":"` + username + `","email":null,"state":"ready","setup_code_expires_at":null,
		"blocked":false,"blocked_at":null,"blocked_by":null,"created_at":"2026-12-01T10:00:00Z","last_used_at":"2026-12-28T10:05:00Z"` + rest + `}`
}

const waiting = `,"last_used_at":null,"state":"not_set_up","setup_code_expires_at":"2026-12-31T13:40:00Z"`

// all people, last used first
const listUsers = findUsers + "?limit=50&source=people"

func TestShowUsers(t *testing.T) {
	const jade = `{"id":"u-3","name":"Jade <b>","source":"https://sso","email":"jade@example.org","blocked":false,"last_used_at":"2026-12-27T10:05:00Z","other_accounts":[{"id":"usr_7","name":"Jade","source":"local","username":"jade"},{"id":"usr_4","name":"Jo","source":"service"}],"more_accounts":true,"grants":[
		{"id":"g-3","role":"something_new","user":{"id":"u-3","name":"Jade"}},{"id":"g-2","role":"submitter","group":{"id":"grp_0","name":"local:everyone"}},
		{"id":"g-1","role":"releaser","group":{"id":"grp_1","name":"ops","display_name":"Operations"},"expires_at":"2026-12-31T23:00:00Z","uploads_from":{"groups":[{"name":"research"}],"users":[]}}]}`
	local := func(id, name, rest string) string {
		return `{"id":"` + id + `","name":"` + name + `","source":"local","username":"` + strings.ToLower(name) + `.l","email":"x@example.org","blocked":false,"last_used_at":null,"grants":[],"other_accounts":[]` + rest + `}`
	}
	shared := func(id, name string, n int) string {
		return strings.Replace(local(id, name, ""), `"other_accounts":[]`, `"other_accounts":[`+strings.Join([]string{`{"id":"1","name":"One"}`, `{"id":"2","name":"Two"}`, `{"id":"3","name":"Three"}`, `{"id":"4","name":"Four"}`}[:n], ",")+`]`, 1)
	}
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, signInWays: bothWays,
		listLocal: grants(loc("usr_8", "Bo", "bo", waiting), loc("usr_9", "Cy", "cy", `,"state":"not_set_up","setup_code_expires_at":"2026-12-28T11:59:00Z"`), loc("usr_6", "Al", "al", "")),
		listUsers: `200 {"items":[` + strings.Join([]string{jade, local("usr_8", "Bo", ""), local("usr_9", "Cy", ""), local("usr_6", "Al", `,"blocked":true`)}, ",") + `],"next_cursor":"n+1"}`,
		findUsers + "?cursor=n%2B1&limit=50&source=people":  grants(local("usr_5", "Di", ""), strings.Replace(local("usr_2", "Gro", ""), `"gro.l"`, `"jade\u202egro"`, 1), shared("usr_4", "Ed", 3), shared("usr_3", "Fy", 4)),
		findUsers + "?limit=50&q=ja&source=people":          `200 {"items":[` + jade + `],"next_cursor":"m"}`,
		findUsers + "?cursor=m&limit=50&q=ja&source=people": grants(jade),
		findUsers + "?limit=50&q=zz&source=people":          noGrants,
	}
	h, f, _ := newUI(t, answers)
	w := ask(h, "GET", "/access/users")
	has(t, "list", text(w), "Jade &lt;b&gt; jade@example.org Same email address as Jade (Local), Jo (Service account) and more Releaser Through Operations, uploads from research, until 31 Dec 2026",
		"Submitter Through Everyone something_new Active 27 Dec 2026", "Bo Local bo.l x@example.org None Not set up yet Never", "Cy Local cy.l x@example.org None Setup code expired Never", "Al Local al.l x@example.org None Blocked Never")
	has(t, "list", w.Body.String(), `href="/access/users/u-3"`, `href="/access/users/new"`, `aria-current="page">Users</a>`, `href="/access/users?cursor=n%2B1">More users`)
	hasNot(t, "list", text(w), "They cannot sign in", "First users")
	w = ask(h, "GET", "/access/users?cursor=n%2B1")
	has(t, "second page", w.Body.String(), ">Di<", `href="/access/users">First users`)
	hasNot(t, "second page", w.Body.String(), "More users", "Four", "\u202e")
	has(t, "second page", text(w), "jade[U&#43;202E]gro", "Ed Local ed.l x@example.org Same email address as One, Two, Three None", "Fy Local fy.l x@example.org Same email address as One, Two, Three and more None")

	f.got = nil
	w = ask(h, "GET", "/access/users?q=+ja+")
	has(t, "search", w.Body.String(), "Clear", `href="/access/users?cursor=m&amp;q=ja">More users`)
	if len(f.got) != 4 { // me, ways to sign in, the search, and the names of the roles: no local user is in it
		t.Errorf("search: %d requests", len(f.got))
	}
	has(t, "second page of a search", ask(h, "GET", "/access/users?q=ja&cursor=m").Body.String(), `href="/access/users?q=ja">First users`)
	has(t, "nothing", text(ask(h, "GET", "/access/users?q=zz")), "Nothing found")
	has(t, "too short", text(ask(h, "GET", "/access/users?q=z")), "Bo Local bo.l x@example.org")

	answers[signInWays] = noLocal
	h, _, _ = newUI(t, answers)
	w = ask(h, "GET", "/access/users")
	has(t, "turned off", text(w), "They cannot sign in")
	hasNot(t, "turned off", text(w), "Add a local user")
	hasNot(t, "turned off, without local users here", text(ask(h, "GET", "/access/users?q=ja")), "They cannot sign in")
	if w := ask(h, "GET", "/access/users/new"); w.Code != http.StatusNotFound {
		t.Errorf("form while turned off: %d", w.Code)
	}

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, signInWays: bothWays, listUsers: "403 " + refused})
	for _, path := range []string{"/access/users", "/access/users/new"} {
		if w := ask(h, "GET", path); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestCreateUser(t *testing.T) {
	created := "201 " + strings.TrimSuffix(loc("usr_7", "Jane", "jane", waiting), "}") + `,"setup_code":"` + oneCode + `"}`
	shown := "Setup code for Jane " + oneCode + " Pass it on with the username jane . Works once, until 31 Dec 2026, 14:40 CET. Not shown again. The user selects I have a setup code on the sign-in page"
	for name, tt := range map[string]struct {
		ways, form, answer, sent string
		status                   int
		says                     string
	}{
		"spaces":  {bothWays, "username=+jane+&name=Jane&email=", created, `{"name":"Jane","username":"jane"}`, 200, shown},
		"address": {bothWays, "username=jane&name=Jane&email=+j@example.org", created, `{"email":"j@example.org","name":"Jane","username":"jane"}`, 200, shown},
		"blocked at once": {onlyLocal, "username=jane&name=Jane&email=a@example.org", strings.Replace(created, `,"setup_code":`, `,"blocked":true,"blocked_at":"2026-12-04T10:00:00Z","blocked_for":{"id":"u-1","name":"Ada","source":"https://sso"},"setup_code":`, 1),
			`{"email":"a@example.org","name":"Jane","username":"jane"}`, 200, shown + " Blocked on 4 Dec 2026, same email address as Ada The code only works after you unblock this user"},
		"no provider":  {onlyLocal, "username=jane&name=Jane", created, `{"name":"Jane","username":"jane"}`, 200, shown},
		"empty":        {bothWays, "", "", "", 422, "Add a local user Name Enter a name Username Cannot be changed later Enter a username Email, optional An account with the same address is treated as the same person for own uploads. If that account is blocked, this user is blocked too."},
		"taken":        {bothWays, "username=jane&name=Jane", `409 {"code":"already_exists"}`, `{"name":"Jane","username":"jane"}`, 409, "This username is taken or was used before"},
		"bad username": {bothWays, "username=J&name=Jane", fmt.Sprintf(invalid, "username", "Use a-z."), `{"name":"Jane","username":"J"}`, 422, "Use a-z."},
		"bad email":    {bothWays, "username=jane&name=Jane&email=x", fmt.Sprintf(invalid, "email", "Not an address."), `{"email":"x","name":"Jane","username":"jane"}`, 422, "Not an address."},
		"no rights":    {bothWays, "username=jane&name=Jane", "403 " + refused, `{"name":"Jane","username":"jane"}`, 403, "No access"},
	} {
		h, f, log := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, listUsers: noGrants, signInWays: tt.ways, addLocal: tt.answer, janeAccess: janeCan,
		})
		w := send(h, "/access/users/new", values(t, tt.form))
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		if got := strings.TrimPrefix(f.changes(), addLocal); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, text(w), tt.says)
		if strings.Contains(log.String(), oneCode) || w.Code == http.StatusOK && w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: the code is kept: %v %s", name, w.Header(), log)
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listUsers: noGrants, signInWays: onlyLocal})
	page := ask(h, "GET", "/access/users/new").Body.String()
	has(t, "form without a provider", page, `<option value="">None yet</option><option value="submitter">`, `data-from="add"`)
	hasNot(t, "form without a provider", page, "self_release")

	// The code must come even if the role does not.
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: onlyLocal, addLocal: created, janeAccess: janeCan, "POST /api/v1/grants": "403 " + refused})
	has(t, "without the role", text(send(h, "/access/users/new", values(t, "username=jane&name=Jane&role=auditor"))), shown+" The role is not assigned")
}

func TestShowUser(t *testing.T) {
	more := "false"
	page := func(rest, ways, query string) (string, string) {
		t.Helper()
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: ways, listAccounts: noGrants, janeLocal: "200 " + loc("usr_7", "Jane\u202e", "jane", rest),
			janeAccess: `200 {"user":{"id":"usr_7","name":"Jane"},"email":"j@example.org","earlier_emails":["a\u202e@example.org","b@example.org"],"last_used_at":"2026-12-28T10:05:00Z","other_accounts":[{"id":"u-1","name":"Ada","source":"https://sso"}],"more_accounts":` + more + `,"groups":[{"name":"local:everyone"},{"id":"grp_1","name":"local:team","display_name":"Team"}],"grants":[` + g("g-1", "submitter", "local:everyone", "") + `,{"id":"g-2","role":"auditor","user":{"id":"usr_7","name":"Jane"}}]}`})
		w := ask(h, "GET", janePath+query)
		return text(w), w.Body.String()
	}
	says, body := page(`,"email":"j@example.org"`, bothWays, "")
	has(t, "user", says, "Jane[U&#43;202E] Local jane Assign Role Add to Group Edit New setup code Block Roles Roles Role From Last day Action Submitter Built-in Everyone No end Auditor Built-in Given to this user No end About Email j@example.org Earlier addresses a[U&#43;202E]@example.org b@example.org Same email address Ada These accounts cannot release each other's files Groups Team Last used 28 Dec 2026, 11:05 Show in Audit")
	has(t, "user", body, `href="/access/users/usr_7?revoke=g-2" aria-label="Revoke Auditor (built-in) from Jane"`, `href="/access/roles/auditor?entry=g-2#g-2">Auditor</a>`, `href="/access/new?user=usr_7"`, `href="/access/users/u-1"`, `href="/access/groups/grp_1">Team</a>`, `actor_id=usr_7`)
	hasNot(t, "a role through a group", body, "revoke=g-1")
	hasNot(t, "user", body, "<dialog", "notice")

	says, _ = page(waiting, bothWays, "?code")
	has(t, "waiting", says, "Not set up yet The setup code works until 31 Dec 2026, 14:40 CET", "The old code stops working")
	says, _ = page(`,"state":"not_set_up","setup_code_expires_at":"2026-12-20T13:40:00Z"`, bothWays, "")
	has(t, "expired", says, "The setup code expired on 20 Dec 2026, 14:40 CET")
	says, _ = page("", bothWays, "?code")
	has(t, "new code", says, "New setup code? The password and the authenticator app stop working at once, and all sessions end")
	says, _ = page("", bothWays, "?block")
	has(t, "block", says, "Block Jane[U&#43;202E] (jane) Local ? All sessions end at once Same email address This does not block Ada Block Back")
	more = "true"
	says, _ = page("", bothWays, "?block")
	has(t, "block one of many", says, "Same email address This does not block Ada and more Block Back", "Same email address Ada and more These accounts")
	_, body = page("", noLocal, "?code")
	hasNot(t, "turned off", body, "<dialog", "New setup code")
	has(t, "turned off", body, "?block")

	says, body = page(`,"blocked":true,"blocked_at":"2026-12-04T10:00:00Z","blocked_by":{"id":"u-1","name":"Ada","source":"https://sso"}`, bothWays, "?block&code")
	has(t, "blocked", says, "Blocked on 4 Dec 2026 by Ada", "Unblock")
	hasNot(t, "blocked", body, "<dialog", "New setup code", "Not set up yet", "/unblock")
	says, body = page(`,"blocked":true,"blocked_at":"2026-12-04T10:00:00Z","blocked_by":{"id":"u-1","name":"Ada","source":"https://sso"}`, bothWays, "?unblock")
	has(t, "unblock", says, "Unblock Jane[U&#43;202E] (jane) Local ? This user can sign in again and has the roles on this page Unblock Back")
	has(t, "unblock", body, `action="`+janePath+`/unblock"`)
	_, body = page("", bothWays, "?unblock")
	hasNot(t, "unblock, not blocked", body, "<dialog")
	says, _ = page(`,"blocked":true,"blocked_at":"2026-12-04T10:00:00Z"`, bothWays, "?unblock")
	has(t, "blocked on the host", says, "Blocked on 4 Dec 2026 by the Packstation CLI")
	hasNot(t, "blocked on the host", says, "Unblock")
	says, _ = page(`,"blocked":true,"blocked_at":"2026-12-04T10:00:00Z","blocked_for":{"id":"u-1","name":"Ada","source":"https://sso"}`, bothWays, "?unblock")
	has(t, "blocked by address", says, "Blocked on 4 Dec 2026, same email address as Ada", "The account stays unblocked, even if Ada is blocked again")
	hasNot(t, "blocked by address", says, "on the host", " by ")
}

// A role can be revoked on the page of its user, after a question. One that comes from a group cannot.
func TestRevokeOnUserPage(t *testing.T) {
	const own, asGroup = `{"id":"g-2","role":"admin","user":{"id":"usr_7","name":"Jane","source":"local"},"created_at":"2026-12-01T10:00:00Z"}`, `{"id":"g-1","role":"auditor","group":{"id":"grp_1","name":"ops"},"created_at":"2026-12-01T10:00:00Z"}`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: bothWays, janeLocal: "200 " + loc("usr_7", "Jane", "jane", ""), listGrants: grants(own, asGroup), "DELETE /api/v1/grants/g-2": "204",
		janeAccess: `200 {"user":{"id":"usr_7","name":"Jane","source":"local"},"grants":[` + own + `,` + asGroup + `]}`})
	page := ask(h, "GET", janePath+"?revoke=g-2").Body.String()
	has(t, "question", page, "Revoke this role?", "This is the last admin", `action="/access/grants/g-2/revoke"`, `name="user" value="usr_7"`, `href="`+janePath+`#g-2" data-close autofocus>Keep`)
	hasNot(t, "through a group", ask(h, "GET", janePath+"?revoke=g-1").Body.String(), "<dialog")
	if w := send(h, "/access/grants/g-2/revoke", values(t, "user=usr_7")); w.Header().Get("Location") != janePath {
		t.Errorf("goes to %q", w.Header().Get("Location"))
	}
	if w := send(h, "/access/grants/g-2/revoke", values(t, "user=//evil.example")); w.Header().Get("Location") != "/access/users/%2F%2Fevil.example" {
		t.Errorf("leaves the site: %q", w.Header().Get("Location"))
	}
}

func TestOwnAccount(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": `200 {"id":"usr_7","name":"Jane","source":"local","permissions":["access:manage"]}`, signInWays: bothWays, janeLocal: "200 " + loc("usr_7", "Jane", "jane", ""), janeAccess: janeCan, listAccounts: noGrants,
	})
	has(t, "block", text(ask(h, "GET", janePath+"?block")), "Block yourself? You are signed out, and only another admin can unblock you")
	has(t, "code", text(ask(h, "GET", janePath+"?code")), "Your password and authenticator app stop working, and you are signed out")
}

func TestChangeUser(t *testing.T) {
	const withEmail, blocks = `,"email":"j@example.org"`, "If that account is blocked, this user is blocked too."
	answers := map[string]string{"GET /api/v1/me": anAdmin, signInWays: noLocal, janeLocal: "200 " + loc("usr_7", "Jane", "jane", withEmail), changeJane: "200 " + loc("usr_7", "Jane", "jane", ""), janeAccess: strings.Replace(janeCan, `"grants"`, `"email":"j@example.org","grants"`, 1)}
	h, _, _ := newUI(t, answers)
	page := ask(h, "GET", janePath+"/edit").Body.String()
	has(t, "form", page, `<h2 id="question-h">Edit Jane</h2>`, `data-from="edit"`, `value="j@example.org"`, "is treated as the same person for own uploads.", ">Save</button>")
	hasNot(t, "form", page, `name="username"`, `name="role"`, blocks)
	answers[janeAccess] = strings.Replace(janeCan, `"grants"`, `"email":null,"earlier_emails":["a@example.org"],"grants"`, 1)
	hasNot(t, "had an address", ask(h, "GET", janePath+"/edit").Body.String(), blocks)
	answers[janeAccess] = janeCan
	has(t, "never had an address", ask(h, "GET", janePath+"/edit").Body.String(), blocks)
	for name, tt := range map[string]struct{ ways, user, form, sent string }{
		"all":           {bothWays, withEmail, "name=J&email=k@example.org", `{"email":"k@example.org","name":"J"}`},
		"nothing left":  {onlyLocal, withEmail, "name=J", `{"email":null,"name":"J"}`},
		"never had one": {onlyLocal, "", "name=J", `{"email":null,"name":"J"}`},
		"no name":       {bothWays, withEmail, "email=j@example.org", ""},
	} {
		answers[signInWays], answers[janeLocal] = tt.ways, "200 "+loc("usr_7", "Jane", "jane", tt.user)
		h, f, _ := newUI(t, answers)
		w := send(h, janePath+"/edit", values(t, tt.form))
		if got := strings.TrimPrefix(f.changes(), changeJane); got != tt.sent || tt.sent != "" && w.Header().Get("Location") != janePath {
			t.Errorf("%s: %d, sent %q", name, w.Code, got)
		}
	}

	answers[blockJane] = janeCan
	h, f, _ := newUI(t, answers)
	for _, action := range []string{"/block", "/unblock"} {
		if w := send(h, janePath+action, url.Values{}); w.Header().Get("Location") != janePath {
			t.Errorf("%s: %d %v", action, w.Code, w.Header())
		}
	}
	if got, want := f.changes(), blockJane+`{"blocked":true}`+"\n"+blockJane+`{"blocked":false}`; got != want {
		t.Errorf("got %s", got)
	}
}

// The code is only in this answer. A page that cannot be drawn must not take it away.
func TestSetupCode(t *testing.T) {
	const renew = "POST /api/v1/local-users/usr_7/setup-code"
	for name, broken := range map[string]string{"fine": "", "roles": janeAccess, "ways to sign in": signInWays} {
		answers := map[string]string{"GET /api/v1/me": anAdmin, signInWays: bothWays, janeAccess: janeCan, janeLocal: "200 " + loc("usr_7", "Jane", "jane", ""), renew: `201 {"setup_code":"` + oneCode + `","expires_at":"2026-12-31T13:40:00Z"}`}
		if broken != "" {
			answers[broken] = `500 {"code":"internal"}`
		}
		h, _, log := newUI(t, answers)
		w := send(h, janePath+"/code", nil)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, w.Body.String(), oneCode, "data-secret", "Not set up yet", "31 Dec 2026, 14:40")
		if strings.Contains(w.Body.String(), "Assign Role") != (broken == "") || strings.Contains(log.String(), oneCode) {
			t.Errorf("%s: %s %s", name, text(w), log)
		}
	}
}

func TestShowOtherUser(t *testing.T) {
	const its, path = "GET /api/v1/users/u-3/access", "/access/users/u-3"
	page := func(answer string, query ...string) string {
		t.Helper()
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, its: answer, listAccounts: noGrants})
		return text(ask(h, "GET", path+strings.Join(query, "")))
	}
	says := page(`200 {"user":{"id":"u-3","name":"Jade\u202e","source":"https://sso"},"blocked":false,"groups_as_of":"2026-12-28T09:05:00Z",
		"groups":[{"name":"research"},{"name":"local:everyone"},{"name":"finance","display_name":"Finance"}],
		"grants":[{"id":"g-1","role":"releaser","group":{"id":"grp_3","name":"finance","display_name":"Finance"},"expires_at":"2026-12-31T23:00:00Z","uploads_from":{"groups":[{"name":"research"}],"users":[{"id":"u-1","name":"Ada"}]}},` + g("g-2", "submitter", "local:everyone", "") + `]}`)
	has(t, "user", says, "Jade[U&#43;202E] Assign Role Add to Group Block Roles Roles Role From Last day Action Releaser Built-in Uploads from research and Ada Group Finance 31 Dec 2026 Submitter Built-in Everyone No end About Groups Finance research Single sign-on groups as of 28 Dec 2026, 10:05 CET")
	hasNot(t, "user", says, "Blocked", "Edit", "setup code", "Block Jade")

	const jade = `200 {"user":{"id":"u-3","name":"Jade","source":"https://sso"},"groups":[{"name":"local:everyone"}],"grants":[],"groups_as_of":null,"blocked":`
	has(t, "question", page(jade+`false}`, "?block"), "Block Jade? All sessions end at once Block Back")
	has(t, "own account", page(strings.Replace(jade, "u-3", "u-1", 1)+`false}`, "?block"), "Block yourself? You are signed out")
	const since = `true,"blocked_at":"2026-12-04T10:00:00Z"`
	says = page(jade+since+`}`, "?block")
	has(t, "blocked on the host", says, "Jade Assign Role Add to Group Blocked on 4 Dec 2026 by the Packstation CLI Roles None")
	hasNot(t, "blocked on the host", says, "Unblock", "Block Jade")
	has(t, "blocked", page(jade+since+`,"blocked_by":{"id":"usr_9","name":"Root","source":"local"}}`), "Jade Assign Role Add to Group Unblock Blocked on 4 Dec 2026 by Root Local Roles None")
	has(t, "unblock", page(jade+since+`,"blocked_by":{"id":"usr_9","name":"Root","source":"local"}}`, "?unblock"), "Unblock Jade? This user can sign in again Unblock Back")
	hasNot(t, "unblock, blocked on the host", page(jade+since+`}`, "?unblock"), "Unblock")

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, its: `200 {"user":{"id":"u-3","name":"ci","source":"service"},"groups":[],"grants":[]}`})
	if w := ask(h, "GET", path); w.Header().Get("Location") != "/access/accounts/u-3" {
		t.Errorf("service account: %d %v", w.Code, w.Header())
	}
	if w := ask(h, "GET", "/access/users/u-9"); w.Code != http.StatusNotFound {
		t.Errorf("unknown: %d", w.Code)
	}
}

// The tokens of a service account do not end with the person who looks after it.
func TestBlockSomebodyResponsible(t *testing.T) {
	const its, theirs, path = "GET /api/v1/users/u-3/access", "GET /api/v1/service-accounts?responsible_user=u-3&limit=200", "/access/users/u-3"
	const jade = `200 {"user":{"id":"u-3","name":"Jade","source":"https://sso"},"groups":[],"grants":[],"blocked":`
	const blocked = jade + `true,"blocked_at":"2026-12-04T10:00:00Z","blocked_by":{"id":"u-1","name":"Ada","source":"https://sso"}}`
	without := func(id, old, now string) string { return strings.Replace(acc(id, id, ""), old, now, 1) }
	unusable := []string{without("s-7", `"disabled":false`, `"disabled":true`), without("s-8", `"blocked":false`, `"blocked":true`), without("s-9", `"next_expiry":"2027-03-01T00:00:00Z"`, `"next_expiry":null`)}
	for name, c := range map[string]struct {
		accounts            []string
		question, afterward string
	}{
		"one":    {append([]string{acc("s-1", "build\u202e", "")}, unusable...), "Responsible for build[U&#43;202E] Its tokens keep working Block Back", "by Ada Responsible for build[U&#43;202E] . Its tokens keep working. Roles"},
		"two":    {[]string{acc("s-1", "build", ""), acc("s-2", "ci", "")}, "Responsible for build , ci Their tokens keep working Block Back", "by Ada Responsible for build , ci . Their tokens keep working. Roles"},
		"no use": {unusable, "All sessions end at once Block Back", "by Ada Roles"},
	} {
		answers := map[string]string{"GET /api/v1/me": anAdmin, its: jade + "false}", theirs: listOf(c.accounts...)}
		h, f, _ := newUI(t, answers)
		w := ask(h, "GET", path+"?block")
		has(t, name, text(w), c.question)
		if name != "no use" {
			has(t, name, w.Body.String(), `href="/access/accounts/s-1"`)
		}
		hasNot(t, name, text(ask(h, "GET", path)), "Responsible for")
		if n := len(f.got); !strings.Contains(f.got[n-1].URL.Path, "/access") && !strings.Contains(f.got[n-1].URL.Path, "/roles") {
			t.Errorf("%s: asked for %s without a question", name, f.got[n-1].URL)
		}
		answers[its] = blocked
		has(t, name, text(ask(h, "GET", path)), c.afterward)
	}

	// Without the list, nothing may look as if there were no accounts.
	answers := map[string]string{"GET /api/v1/me": anAdmin, theirs: "503 {}"}
	h, _, _ := newUI(t, answers)
	for query, access := range map[string]string{"?block": jade + "false}", "": blocked} {
		answers[its] = access
		if w := ask(h, "GET", path+query); w.Code != http.StatusServiceUnavailable {
			t.Errorf("no list, %q: status %d\n%s", query, w.Code, text(w))
		}
	}

	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, signInWays: bothWays, janeLocal: "200 " + loc("usr_7", "Jane", "jane", `,"blocked":true`),
		janeAccess: strings.Replace(janeCan, `"grants"`, `"blocked":true,"grants"`, 1), strings.Replace(theirs, "u-3", "usr_7", 1): listOf(acc("s-1", "build", ""))})
	has(t, "local user", text(ask(h, "GET", janePath)), "Responsible for build . Its tokens keep working.")
}

func TestGroupsOfADirectoryUser(t *testing.T) {
	const id = "S-1-5-21-1-2-3"
	f := &fake{t: t, answers: map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/users/u-3/access": `200 {"user":{"id":"u-3","name":"Rob","source":"` + id + `"},"groups":[{"id":"grp_1","name":"ldap:g","display_name":"Lab"}],"grants":[],"groups_as_of":"2026-12-28T09:05:00Z"}`}}
	h := Handler(f, Options{Zone: time.UTC, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return testNow }, DirectoryName: "Lab network", IsDirectory: func(source string) bool { return source == id }})
	has(t, "user", text(ask(h, "GET", "/access/users/u-3")), "Groups Lab Directory groups as of 28 Dec 2026, 09:05 UTC")
}

func TestFailedSignIns(t *testing.T) {
	const its, reset, path = "GET /api/v1/users/u-3/access", "DELETE /api/v1/users/u-3/failed-sign-ins", "/access/users/u-3"
	user := func(count int, until, signIn, blocked string) string {
		return fmt.Sprintf(`200 {"user":{"id":"u-3","name":"Rolf","source":"https://sso"},"groups":[],"grants":[],"blocked":%s,"failed_sign_ins":{"count":%d,"until":%q,"sign_in":%q}}`, blocked, count, until, signIn)
	}
	const today, tomorrow = "2026-12-28T14:40:00Z", "2026-12-28T23:20:00Z"
	from := grants(strings.Replace(lab("in_use", ""), "S-1-5-21-1", "https://sso", 1))
	page := func(answer, query string) string {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, its: answer, sources: from})
		return text(ask(h, "GET", path+query))
	}
	has(t, "impossible", page(user(3, today, "impossible", "false"), ""), "Block Too many failed sign-ins Sign-in is possible again on 28 Dec 2026, 15:40 CET Reset Roles")
	has(t, "until tomorrow", page(user(3, tomorrow, "impossible", "false"), ""), "Sign-in is possible again on 29 Dec 2026, 00:20 CET Reset")
	has(t, "known browser", page(user(2, today, "known_browser", "false"), ""), "2 failed sign-ins Until 28 Dec 2026, 15:40 CET, sign-in is only possible in a browser that this user has used before Reset")
	has(t, "one", page(user(1, today, "known_browser", "false"), ""), "1 failed sign-in Until")
	hasNot(t, "possible", page(user(1, today, "possible", "false"), "?reset"), "failed sign-in", "Reset")
	has(t, "done", page(user(0, today, "possible", "false"), "?done"), "Failed sign-ins reset Roles")
	hasNot(t, "failed again", page(user(3, today, "impossible", "false"), "?done"), "Failed sign-ins reset")
	hasNot(t, "blocked", page(user(3, today, "impossible", "true"), "?reset"), "failed sign-in", "Reset")
	has(t, "question", page(user(3, today, "impossible", "false"), "?reset"), "Reset the failed sign-ins of Rolf? Rolf can sign in again. After too many attempts from the same network, they may have to wait up to 15 minutes. More failed sign-ins can lock the account in the directory. Reset Back")

	from = strings.Replace(from, `"threshold":5`, `"threshold":0`, 1)
	has(t, "never locks", page(user(3, today, "impossible", "false"), "?reset"), "Rolf can sign in again. After too many attempts from the same network, they may have to wait up to 15 minutes. Reset Back")

	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, reset: `200 {}`})
	if w := send(h, path+"/reset", url.Values{}); w.Header().Get("Location") != path+"?done" || f.changes() != reset {
		t.Errorf("%d %v, sent %q", w.Code, w.Header(), f.changes())
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: grants(), its: user(3, today, "impossible", "false"), reset: `409 {"code":"sign_in_running","message":"x"}`})
	w := send(h, path+"/reset", url.Values{})
	has(t, "running", text(w), "in the directory. Not reset, this user is signing in right now. Try again. Reset Back")
	if w.Code != http.StatusConflict {
		t.Errorf("running: %d", w.Code)
	}
}
