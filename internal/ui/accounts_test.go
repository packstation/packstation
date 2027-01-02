package ui

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	listAccounts = "GET /api/v1/service-accounts"
	oneAccount   = "GET /api/v1/service-accounts/usr_1"
	listIssued   = "GET /api/v1/service-accounts/usr_1/tokens"
	itsAccess    = "GET /api/v1/users/usr_1/access"
	issueOne     = "POST /api/v1/service-accounts/usr_1/tokens"
	accountPath  = "/access/accounts/usr_1"
	noRoles      = `200 {"user":{"id":"usr_1","name":"ci","source":"service"},"grants":[]}`
)

// acc is a service account that somebody has used today. More fields of the API follow in rest.
func acc(id, name, rest string) string {
	return `{"id":"` + id + `","name":"` + name + `","source":"service","description":null,"responsible":{"groups":[{"id":"grp_2","name":"ops"}],"users":[{"id":"u-1","name":"Ada\u202e","source":"https://sso"}]},
		"disabled":false,"blocked":false,"created_at":"2026-01-01T10:00:00Z","last_used_at":"2026-12-28T10:05:00Z","next_expiry":"2027-03-01T00:00:00Z"` + rest + `}`
}

func tok(id, name, state, end, rest string) string {
	return `{"id":"` + id + `","name":"` + name + `","state":"` + state + `","destination":"central","networks":[],"created_at":"2026-11-01T10:00:00Z","expires_at":"` + end + `","last_used_at":null` + rest + `}`
}

func TestCondition(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	u := &ui{Options: Options{Zone: zone, Now: func() time.Time { return testNow }}} // 28 December, 13:00 in Berlin
	at := func(s string) *time.Time {
		t.Helper()
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return &v
	}
	far, today := at("2027-03-01T00:00:00Z"), at("2026-12-28T10:00:00Z")
	left := func(a account) account {
		if err := json.Unmarshal([]byte(`{"responsible":{"users":[{"id":"u-1","name":"Bo"},{"id":"u-2","name":"Ada","inactive":true}]}}`), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	for want, a := range map[string]account{
		"":                               {LastUsed: today, NextExpiry: far},
		"Blocked":                        left(account{Blocked: true, Disabled: true, NextExpiry: far}),
		"Turned off":                     left(account{Disabled: true, NextExpiry: far, Waiting: true}),
		"No token":                       left(account{LastUsed: today}),
		"Not confirmed":                  left(account{Waiting: true, NextExpiry: far}),
		"Responsible user can't sign in": left(account{LastUsed: today, NextExpiry: at("2026-12-28T23:00:00Z")}),
		"Token ends today":               {LastUsed: today, NextExpiry: at("2026-12-28T23:00:00Z")}, // midnight in Berlin
		"Token ends tomorrow":            {LastUsed: today, NextExpiry: at("2026-12-29T23:00:00Z")},
		"Token ends in 14 days":          {LastUsed: today, NextExpiry: at("2027-01-11T23:00:00Z")},
		"Not used for 90 days":           {LastUsed: at("2026-09-29T12:00:00Z"), NextExpiry: far},
		"Not used for 100 days":          {CreatedAt: *at("2026-09-19T12:00:00Z"), NextExpiry: far},
		"Not used for 1000 days":         {CreatedAt: *at("2024-04-02T12:00:00Z"), NextExpiry: at("2027-01-12T23:00:00Z")},
	} {
		got := ""
		if c := u.condition(a); c != nil {
			got = c.Text
		}
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestShowAccounts(t *testing.T) {
	const team = `"group":{"id":"grp_1","name":"local:team"}`
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin,
		listAccounts:     grants(acc("usr_1", "ci", `,"description":"Nightly <b>"`), acc("usr_2", "lab", `,"last_used_at":null`), acc("usr_3", "old", `,"disabled":true,"last_used_at":"2026-09-02T10:00:00Z"`)),
		listGrants: grants(`{"id":"g-1","role":"submitter",`+team+`}`, `{"id":"g-2","role":"auditor","user":{"id":"usr_1","name":"ci","source":"service"}}`,
			`{"id":"g-3","role":"admin","user":{"id":"usr_1","name":"ci"},"expires_at":"2026-12-01T00:00:00Z"}`, g("g-4", "submitter", "local:everyone", ""), g("g-5", "auditor", "ops", "")),
		"GET /api/v1/groups/grp_1/members": grants(`{"id":"mbr_1","user":{"id":"usr_1","name":"ci"},"group":null}`, `{"id":"mbr_2","user":null,"group":{"id":"grp_2","name":"ops"}}`),
	})
	w := ask(h, "GET", "/access/accounts")
	has(t, "list", text(w), "ci Nightly &lt;b&gt; ops and Ada[U&#43;202E] Submitter (built-in) and Auditor (built-in) 28 Dec 2026, 11:05", "lab Not used for 361 days ops and Ada[U&#43;202E] None Never", "old Turned off", "None 2 Sep 2026, 12:00")
	has(t, "list", w.Body.String(), `href="/access/accounts/usr_1"`, `<a href="/access/accounts" aria-current="page">Service accounts</a>`)

	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listAccounts: noGrants})
	has(t, "none", text(ask(h, "GET", "/access/accounts")), "No service accounts yet")
	if last := f.got[len(f.got)-1].URL.Path; last != "/api/v1/service-accounts" {
		t.Errorf("asked for %s without a need", last)
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, listAccounts: "403 " + refused})
	for _, path := range []string{"/access/accounts", "/access/accounts/new"} {
		if w := ask(h, "GET", path); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestCreateAccount(t *testing.T) {
	const create = "POST /api/v1/service-accounts"
	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"both":        {"name=+ci+&description=Nightly&responsible_chosen=" + opsEntry + "&responsible_chosen=" + adaEntry, "201 " + acc("usr_9", "ci", ""), `{"description":"Nightly","name":"ci","responsible":{"groups":["ops"],"users":["u-1"]}}`, 303, ""},
		"no tokens":   {"name=ci&revoke=yes&responsible_chosen=" + opsEntry, "201 " + acc("usr_9", "ci", ""), `{"name":"ci","responsible":{"groups":["ops"],"users":[]}}`, 303, ""},
		"by username": {"name=ci&responsible=ada", "201 " + acc("usr_9", "ci", ""), `{"name":"ci","responsible":{"groups":[],"users":["u-1"]}}`, 303, ""},
		"empty":       {"", "", "", 422, "Add a service account Name Cannot be changed later Enter a name Used for, optional Responsible"},
		"a service":   {"name=ci&responsible=robot", "", "", 422, "Not found: &#34;robot&#34;"},
		"taken":       {"name=ci&responsible_chosen=" + adaEntry, `409 {"code":"already_exists"}`, `{"name":"ci","responsible":{"groups":[],"users":["u-1"]}}`, 409, "This name is taken"},
		"bad name":    {"name=CI&responsible_chosen=" + adaEntry, fmt.Sprintf(invalid, "name", "Use a-z."), `{"name":"CI","responsible":{"groups":[],"users":["u-1"]}}`, 422, "Use a-z."},
		"who is gone": {"name=ci&responsible_chosen=" + adaEntry, fmt.Sprintf(invalid, "responsible.users[0]", "No such user."), `{"name":"ci","responsible":{"groups":[],"users":["u-1"]}}`, 422, "No such user."},
		"no rights":   {"name=ci&responsible_chosen=" + adaEntry, "403 " + refused, `{"name":"ci","responsible":{"groups":[],"users":["u-1"]}}`, 403, "No access"},
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, listAccounts: noGrants, create: tt.answer, listGroups: noGrants, findUsers + "?limit=200&q=ada&source=people": `200 {"items":[{"id":"u-1","name":"Ada L.","username":"ada"}]}`,
			findUsers + "?limit=200&q=robot&source=people": noGrants,
		})
		w := send(h, "/access/accounts/new", values(t, tt.form))
		if w.Code != tt.status || tt.status == 303 && w.Header().Get("Location") != "/access/accounts/usr_9" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if got := strings.TrimPrefix(f.changes(), create); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, text(w), tt.says)
	}
}

// The first role is a request of its own. If it fails, the account is there all the same, and the page says so.
func TestFirstRole(t *testing.T) {
	const create, give = "POST /api/v1/service-accounts", "POST /api/v1/grants"
	for name, tt := range map[string]struct{ role, answer, sent, page string }{
		"given":     {"submitter", "201 {}", `POST {"role":"submitter","user_id":"usr_1","expires_at":null}`, accountPath},
		"not given": {"submitter", "403 " + refused, `POST {"role":"submitter","user_id":"usr_1","expires_at":null}`, accountPath + "?no-role"},
		"none":      {"", "", "", accountPath},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listAccounts: noGrants, create: "201 " + acc("usr_1", "ci", ""), give: tt.answer, oneAccount: "200 " + acc("usr_1", "ci", ""), listIssued: noGrants, itsAccess: noRoles})
		w := send(h, "/access/accounts/new", values(t, "name=ci&role="+tt.role+"&responsible_chosen="+adaEntry))
		if _, sent, _ := strings.Cut(f.changes(), "\n"); sent != tt.sent || w.Header().Get("Location") != tt.page {
			t.Errorf("%s: sent %q, goes to %q", name, sent, w.Header().Get("Location"))
		}
		page := text(ask(h, "GET", tt.page))
		if strings.Contains(page, "The role is not assigned") != (name == "not given") {
			t.Errorf("%s: %s", name, page)
		}
	}
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listAccounts: noGrants})
	has(t, "unknown", text(send(h, "/access/accounts/new", values(t, "name=ci&role=self_release&responsible_chosen="+adaEntry))), "Choose a role")
	if f.changes() != "" {
		t.Errorf("unknown: sent %s", f.changes())
	}
}

func TestShowAccount(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", ""),
		listIssued: grants(tok("tok_1", "nightly", "active", "2027-01-03T23:00:00Z", `,"networks":["10.0.0.0/8","192.0.2.1/32"],"last_used_at":"2026-12-28T10:05:00Z"`), tok("tok_2", "spare", "active", "2027-03-28T22:00:00Z", ""),
			tok("tok_3", "ended", "expired", "2026-12-01T23:00:00Z", ""), tok("tok_4", "long gone", "expired", "2026-08-01T22:00:00Z", ""), tok("tok_5", "taken back", "revoked", "2027-01-03T23:00:00Z", "")),
		itsAccess: `200 {"user":{"id":"usr_1","name":"ci","source":"service"},"grants":[{"id":"g-2","role":"auditor","user":{"id":"usr_1","name":"ci"}},` + g("g-1", "submitter", "local:team", "") + `]}`,
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", accountPath)
	has(t, "account", text(w), "nightly Central Packstation 10.0.0.0/8, 192.0.2.1/32 3 Jan 2027 28 Dec 2026, 11:05 spare Central Packstation 28 Mar 2027 Never ended Central Packstation Expired, 1 Dec 2026 Never About", "ops and Ada[U&#43;202E]", "Submitter (built-in), through local:team Auditor (built-in)")
	has(t, "account", w.Body.String(), `<span class="state t-wait">`, `href="/access/roles/submitter?entry=g-1#g-1"`, `href="/access/new?user=usr_1"`, `href="/access/accounts/usr_1?revoke=tok_1"`)
	hasNot(t, "account", w.Body.String(), "long gone", "taken back", "revoke=tok_3", "<dialog", "Not used")
	has(t, "after Assign Role", text(ask(h, "GET", accountPath+"?given=g-2")), "Assigned: Auditor (built-in, no end)")
	has(t, "revoke", text(ask(h, "GET", accountPath+"?revoke=tok_1")), "Revoke token nightly? Last used 28 Dec 2026, 11:05")
	has(t, "revoke", text(ask(h, "GET", accountPath+"?revoke=tok_2")), "Revoke token spare? Never used")
	hasNot(t, "revoke an old one", ask(h, "GET", accountPath+"?revoke=tok_3").Body.String(), "<dialog")
	has(t, "off", ask(h, "GET", accountPath+"?off").Body.String(), `action="/access/accounts/usr_1/off"`)
	has(t, "new", ask(h, "GET", accountPath+"?new").Body.String(), `value="2027-03-28" min="2026-12-28" max="2027-12-27"`)

	answers[oneAccount] = "200 " + acc("usr_1", "ci", `,"disabled":true,"last_used_at":null`)
	h, _, _ = newUI(t, answers)
	page := ask(h, "GET", accountPath+"?new&off").Body.String()
	has(t, "turned off", page, "Turned off", `href="/access/accounts/usr_1?on"`)
	hasNot(t, "turned off", page, "<dialog", "New token", "Not used")
	page = ask(h, "GET", accountPath+"?on").Body.String()
	has(t, "turn on", page, "Turn on ci?", "<p>Its tokens work again</p>", `action="/access/accounts/usr_1/on"`)
	answers[oneAccount] = "200 " + acc("usr_1", "ci", `,"last_used_at":null`)
	h, _, _ = newUI(t, answers)
	has(t, "not used", text(ask(h, "GET", accountPath)), "Not used for 361 days")
	answers[oneAccount] = "200 " + acc("usr_1", "ci", `,"blocked":true`)
	answers[itsAccess] = `200 {"user":{"id":"usr_1","name":"ci","source":"service"},"grants":[],"blocked":true,"blocked_at":"2026-12-04T10:00:00Z","blocked_by":null}`
	h, _, _ = newUI(t, answers)
	page = ask(h, "GET", accountPath+"?unblock&on").Body.String()
	has(t, "blocked on the host", page, "Blocked on 4 Dec 2026 by the Packstation CLI", "Its tokens do not work")
	hasNot(t, "blocked on the host", page, "Unblock", "<dialog")
	answers[itsAccess] = strings.Replace(answers[itsAccess], `"blocked_by":null`, `"blocked_by":{"id":"u-1","name":"Ada","source":"https://sso"}`, 1)
	h, _, _ = newUI(t, answers)
	page = ask(h, "GET", accountPath).Body.String()
	has(t, "blocked", page, "Blocked on 4 Dec 2026 by Ada", `href="/access/accounts/usr_1?unblock"`)
	hasNot(t, "blocked", page, "<dialog")
	has(t, "unblock", ask(h, "GET", accountPath+"?unblock").Body.String(), "Unblock ci?", "<p>Its tokens work again</p>", `action="/access/users/usr_1/unblock"`)
	answers[oneAccount] = "200 " + acc("usr_1", "ci", `,"blocked":true,"disabled":true`)
	h, _, _ = newUI(t, answers)
	has(t, "unblock, turned off", text(ask(h, "GET", accountPath+"?unblock")), "Unblock ci? Its tokens still do not work, because the account is turned off")
	has(t, "turn on, blocked", text(ask(h, "GET", accountPath+"?on")), "Turn on ci? Its tokens still do not work, because the account is blocked")
}

// A responsible user who has left can still know a token.
func TestAccountOfSomebodyWhoLeft(t *testing.T) {
	const hint = "can't sign in any more, but may still have a token"
	ada := `"users":[{"id":"u-1","name":"Ada","source":"https://sso","inactive":true}`
	for name, c := range map[string]struct{ users, rest, want string }{
		"one of two":                   {ada + `,{"id":"u-2","name":"Bo","source":"https://sso"}]`, "", "Ada " + hint},
		"two":                          {ada + `,{"id":"u-2","name":"Bo\u202e","source":"https://sso","inactive":true}]`, "", "Ada and Bo[U+202E] " + hint},
		"no valid token":               {ada + "]", `,"next_expiry":null`, ""},
		"turned off":                   {ada + "]", `,"disabled":true`, ""},
		"blocked":                      {ada + "]", `,"blocked":true`, ""},
		"somebody else after a change": {`"users":[{"id":"u-2","name":"Bo","source":"https://sso"}]`, "", ""},
	} {
		account := acc("usr_1", "ci", `,"responsible":{"groups":[],`+c.users+`}`+c.rest)
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + account, listIssued: noGrants, itsAccess: `200 {"user":{"id":"usr_1","name":"ci","source":"service"},"grants":[]}`})
		page := html.UnescapeString(text(ask(h, "GET", accountPath)))
		if c.want == "" {
			hasNot(t, name, page, "sign in any more")
		} else {
			has(t, name, page, c.want)
		}
		// Who is responsible also has the mark when no token is left.
		h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listAccounts: grants(account), listGrants: noGrants})
		for where, page := range map[string]string{"page": page, "list": html.UnescapeString(text(ask(h, "GET", "/access/accounts")))} {
			switch {
			case name == "two":
				has(t, name+", "+where, page, "Ada and Bo[U+202E] Can't sign in: Ada and Bo[U+202E]")
			case strings.Contains(c.users, "inactive"):
				has(t, name+", "+where, page, " Can't sign in: Ada")
			default:
				hasNot(t, name+", "+where, page, "Can't sign in")
			}
		}
	}
}

func TestCreateToken(t *testing.T) {
	const value = "pks_0123456789"
	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"all":         {"name=+nightly+&until=2027-01-31&networks=10.0.0.0/8,+192.0.2.1", `201 {"name":"nightly","value":"` + value + `"}`, `{"expires_at":"2027-02-01T00:00:00+01:00","name":"nightly","networks":["10.0.0.0/8","192.0.2.1"]}`, 200, "Token nightly " + value + " Not shown again"},
		"everywhere":  {"name=a&until=2026-12-28", `201 {"name":"a","value":"` + value + `"}`, `{"expires_at":"2026-12-29T00:00:00+01:00","name":"a"}`, 200, value},
		"empty":       {"", "", "", 422, "Enter a name"},
		"no day":      {"name=a", "", "", 422, "Choose a day"},
		"not a day":   {"name=a&until=soon", "", "", 422, "Enter a day such as"},
		"past":        {"name=a&until=2026-12-27", "", "", 422, "This day has passed"},
		"too long":    {"name=a&until=2029-01-01", fmt.Sprintf(invalid, "expires_at", "At most 365 days."), `{"expires_at":"2029-01-02T00:00:00+01:00","name":"a"}`, 422, "At most 365 days."},
		"bad network": {"name=a&until=2026-12-28&networks=10.0.0.0/8+home", fmt.Sprintf(invalid, "networks[1]", "no"), `{"expires_at":"2026-12-29T00:00:00+01:00","name":"a","networks":["10.0.0.0/8","home"]}`, 422, "home is not an address or a network"},
		"too many":    {"name=a&until=2026-12-28", `409 {"code":"limit_reached","message":"It can have 20 tokens."}`, `{"expires_at":"2026-12-29T00:00:00+01:00","name":"a"}`, 409, "Not created It can have 20 tokens."},
		"no rights":   {"name=a&until=2026-12-28", "403 " + refused, `{"expires_at":"2026-12-29T00:00:00+01:00","name":"a"}`, 403, "No access"},
	} {
		h, f, log := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", ""), listIssued: noGrants, itsAccess: noRoles, issueOne: tt.answer})
		w := send(h, accountPath+"/tokens", values(t, tt.form))
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		if got := strings.TrimPrefix(f.changes(), issueOne); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, text(w), tt.says)
		if strings.Contains(tt.answer, value) {
			has(t, name, w.Body.String(), "data-secret")
			if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(log.String(), value) {
				t.Errorf("%s: the value is kept: %v %s", name, w.Header(), log)
			}
		}
	}
}

func TestChangeAccount(t *testing.T) {
	const patch, revoke = "PATCH /api/v1/service-accounts/usr_1", "DELETE /api/v1/service-accounts/usr_1/tokens/tok_1"
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, patch: "200 {}", revoke: "204"})
	for _, action := range []string{"/off", "/on", "/tokens/tok_1/revoke"} {
		if w := send(h, accountPath+action, nil); w.Header().Get("Location") != accountPath {
			t.Errorf("%s: %d %v", action, w.Code, w.Header())
		}
	}
	if got, want := f.changes(), patch+`{"disabled":true}`+"\n"+patch+`{"disabled":false}`+"\n"+revoke; got != want {
		t.Errorf("got %s", got)
	}
}

func TestGiveRoleToThisUser(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, itsAccess: noRoles})
	page := ask(h, "GET", "/access/new?user=usr_1").Body.String()
	has(t, "account", page, `value="user" checked`, `<li data-title="ci" data-full="ci (Service account)" data-service>`, `Service account</span>`)
	hasNot(t, "account", page, `value="releaser" checked`)
	if w := ask(h, "GET", "/access/new?user=usr_3"); w.Code != http.StatusNotFound {
		t.Errorf("unknown: %d", w.Code)
	}
}

func TestEditAccount(t *testing.T) {
	const patch = "PATCH /api/v1/service-accounts/usr_1"
	saved := "200 " + acc("usr_1", "ci", "")
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", `,"description":"Nightly"`), listIssued: noGrants, itsAccess: noRoles})
	page := ask(h, "GET", accountPath+"/edit").Body.String()
	has(t, "form", page, `<h2 id="question-h">Edit ci</h2>`, `data-from="edit"`, `action="/access/accounts/usr_1/edit"`, `value="Nightly"`, `<li data-title="ops" data-full="ops">`, `<li data-title="Ada[U&#43;202E]" data-full="Ada[U&#43;202E]">`, "They cannot release files that this account uploads.</span>", ">Save</button>")
	hasNot(t, "form", page, `name="name"`, `name="role"`)

	for name, tt := range map[string]struct {
		form, answer, sent string
		status             int
		says               string
	}{
		"both":          {"description=New&responsible_chosen=" + adaEntry, saved, `{"description":"New","responsible":{"groups":[],"users":["u-1"]}}`, 303, ""},
		"no text":       {"description=&responsible_chosen=" + opsEntry, saved, `{"description":null,"responsible":{"groups":["ops"],"users":[]}}`, 303, ""},
		"not renamed":   {"name=other&responsible_chosen=" + opsEntry, saved, `{"description":null,"responsible":{"groups":["ops"],"users":[]}}`, 303, ""},
		"nobody":        {"description=New", saved, "", 422, "Edit ci Used for, optional Responsible Users or groups. They cannot release files that this account uploads. Name a user or a group Revoke all tokens Jobs that use them stop Save Back"},
		"a user is out": {"responsible_chosen=" + adaEntry, fmt.Sprintf(invalid, "responsible.users[0]", "No such user."), `{"description":null,"responsible":{"groups":[],"users":["u-1"]}}`, 422, "No such user."},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", ""), listIssued: noGrants, itsAccess: noRoles, patch: tt.answer})
		w := send(h, accountPath+"/edit", values(t, tt.form))
		if w.Code != tt.status || tt.status == 303 && w.Header().Get("Location") != accountPath {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		if got := strings.TrimPrefix(f.changes(), patch); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, text(w), tt.says)
	}
}

// Whoever is taken out can still know a token.
func TestRevokeTokensInEdit(t *testing.T) {
	const patch, box = "PATCH /api/v1/service-accounts/usr_1", `<input type="checkbox" name="revoke" value="yes" autocomplete="off"`
	site := func(rest, answer string) (http.Handler, *fake) {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", rest), listIssued: noGrants, itsAccess: noRoles, patch: answer, listAccounts: "200 " + `{"items":[]}`})
		return h, f
	}
	h, _ := site("", "")
	page := ask(h, "GET", accountPath+"/edit").Body.String()
	has(t, "a valid token", page, box+"><span>Revoke all tokens</span>", html.EscapeString(`{"group":true,"id":"ops"`), html.EscapeString(`{"group":false,"id":"u-1"`))
	h, _ = site(`,"next_expiry":null`, "")
	hasNot(t, "no valid token", ask(h, "GET", accountPath+"/edit").Body.String(), "Revoke all tokens")
	hasNot(t, "a new account", ask(h, "GET", "/access/accounts/new").Body.String(), "Revoke all tokens")

	saved := "200 " + acc("usr_1", "ci", "")
	for name, tt := range map[string]struct {
		form, answer, sent, shows string
	}{
		"ticked":     {"revoke=yes&responsible_chosen=" + opsEntry, saved, `{"description":null,"responsible":{"groups":["ops"],"users":[]},"revoke_tokens":true}`, ""},
		"not ticked": {"responsible_chosen=" + opsEntry, saved, `{"description":null,"responsible":{"groups":["ops"],"users":[]}}`, ""},
		// What the form is compared with comes from the account and not from the request.
		"a mistake, ticked":       {"revoke=yes&was=[]", saved, "", box + " checked>"},
		"a mistake, not ticked":   {"description=New", saved, "", box + "><span>"},
		"the API refuses, ticked": {"revoke=yes&responsible_chosen=" + adaEntry, fmt.Sprintf(invalid, "responsible.users[0]", "No such user."), `{"description":null,"responsible":{"groups":[],"users":["u-1"]},"revoke_tokens":true}`, box + " checked>"},
	} {
		h, f := site("", tt.answer)
		page := send(h, accountPath+"/edit", values(t, tt.form)).Body.String()
		if got := strings.TrimPrefix(f.changes(), patch); got != tt.sent {
			t.Errorf("%s: sent %q", name, got)
		}
		has(t, name, page, tt.shows)
		if tt.shows != "" {
			has(t, name, page, html.EscapeString(`{"group":true,"id":"ops"`), html.EscapeString(`{"group":false,"id":"u-1"`))
		}
	}
}

// The value is only in this answer. A page that cannot be drawn must not take it away.
func TestTokenWithoutPage(t *testing.T) {
	const value = "pks_0123456789"
	for name, broken := range map[string]string{"tokens": listIssued, "roles": itsAccess} {
		answers := map[string]string{"GET /api/v1/me": anAdmin, oneAccount: "200 " + acc("usr_1", "ci", ""), listIssued: noGrants, itsAccess: noRoles, issueOne: `201 {"name":"nightly","value":"` + value + `"}`}
		answers[broken] = `500 {"code":"internal"}`
		h, _, log := newUI(t, answers)
		w := send(h, accountPath+"/tokens", values(t, "name=nightly&until=2027-01-31"))
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, w.Body.String(), value, `href="/access/accounts/usr_1" data-close`)
		hasNot(t, name, w.Body.String(), "None", "Turn off", "New token")
		if !strings.Contains(log.String(), "page after a new token") || strings.Contains(log.String(), value) {
			t.Errorf("%s: log: %s", name, log)
		}
	}
}

func TestConfirmAccount(t *testing.T) {
	const confirmOne = "POST /api/v1/service-accounts/usr_1/confirm"
	waits := "200 " + acc("usr_1", "ci", `,"waiting_for_confirmation":true`)
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, oneAccount: waits, listIssued: noGrants, itsAccess: noRoles,
		"GET /api/v1/service-accounts/usr_1/confirmation": `200 {"waiting":true,"version":"v-2","groups":[
			{"id":"grp_1","name":"local:team","display_name":"Team","kind":"packstation","members":{"users":2,"groups":[{"id":"grp_3","name":"devs","kind":"directory","seen":false}]}},
			{"id":"grp_2","name":"ops","kind":"directory","seen":true},{"id":"grp_4","name":"qa<b>","kind":"directory","seen":false}],"users":[{"id":"u-1","name":"Ada\u202e","source":"https://sso"}]}`,
		confirmOne: "200 " + acc("usr_1", "ci", ""),
	}
	h, f, _ := newUI(t, answers)
	w := ask(h, "GET", accountPath)
	has(t, "page", text(w), "Confirm who is responsible The identity provider was replaced", "Files uploaded before you confirm can only be released by someone with the permission Release own uploads", "Team 2 users devs Never seen in a sign-in ops qa&lt;b&gt; Never seen in a sign-in Ada[U&#43;202E] Confirm")
	has(t, "page", w.Body.String(), `action="/access/accounts/usr_1/confirm"`, `name="version" value="v-2"`, `href="/access/groups/grp_3"`, `href="/access/users/u-1"`)

	w = send(h, accountPath+"/confirm", values(t, "version=v-1"))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != accountPath {
		t.Errorf("confirmed: %d %s", w.Code, w.Header())
	}
	if got := f.bodies[len(f.bodies)-1]; got != `{"version":"v-1"}` { // what the admin has seen, not what is there now
		t.Errorf("sent %s", got)
	}

	answers[confirmOne] = `409 {"code":"responsible_outdated","message":"x"}`
	h, _, _ = newUI(t, answers)
	w = send(h, accountPath+"/confirm", values(t, "version=v-1"))
	has(t, "changed", text(w), "Not confirmed, this list has changed since you opened the page")
	has(t, "changed", w.Body.String(), `name="version" value="v-2"`, `role="alert"`)
	if w.Code != http.StatusConflict {
		t.Errorf("changed: %d", w.Code)
	}
	answers["GET /api/v1/service-accounts/usr_1/confirmation"] = `200 {"waiting":true,"reason":"provider_moved","version":"v-2","groups":[],"users":[]}`
	h, _, _ = newUI(t, answers)
	w = ask(h, "GET", accountPath)
	has(t, "another address", text(w), "The address of the identity provider was changed. This notice disappears when a user who signed in before the change signs in again", "Files uploaded before you confirm")
	hasNot(t, "another address", text(w), "was replaced")

	answers[oneAccount] = "200 " + acc("usr_1", "ci", "")
	h, _, _ = newUI(t, answers)
	hasNot(t, "another admin was faster", send(h, accountPath+"/confirm", values(t, "version=v-1")).Body.String(), "confirm")
}

func TestAccountsToConfirmComeFirst(t *testing.T) {
	const waits = `,"waiting_for_confirmation":true`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, listAccounts: grants(
		acc("usr_1", "newest", ""), acc("usr_2", "off", waits+`,"disabled":true`), acc("usr_3", "waits-1", waits), acc("usr_4", "old", ""), acc("usr_5", "waits-2", waits))})
	page := ask(h, "GET", "/access/accounts").Body.String()
	at := 0
	for _, id := range []string{"usr_3", "usr_5", "usr_1", "usr_2", "usr_4"} {
		i := strings.Index(page, `href="/access/accounts/`+id+`"`)
		if i < at {
			t.Errorf("%s is at %d, after %d", id, i, at)
		}
		at = i
	}
}
