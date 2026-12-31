package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const (
	findGroups = "GET /api/v1/groups"
	findUsers  = "GET /api/v1/users"
	give       = "POST /api/v1/grants"
	listGrants = "GET /api/v1/grants"
	opsEntry   = `{"group":true,"id":"ops","title":"Ops"}`
	adaEntry   = `{"group":false,"id":"u-1","title":"Ada"}`
)

func send(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// saveRole saves the draft of a role, and answers the question that comes first.
func saveRole(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	w := send(h, path, form)
	if seen := seenIn(w.Body.String()); seen != "" {
		form.Set("seen", seen)
		w = send(h, path, form)
	}
	return w
}

// seenIn is what the question on this page says, as its form sends it.
func seenIn(page string) string {
	_, seen, _ := strings.Cut(page, `name="seen" value="`)
	seen, _, _ = strings.Cut(seen, `"`)
	return seen
}

func values(t *testing.T, s string) url.Values {
	t.Helper()
	v, err := url.ParseQuery(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// changes lists what the page has asked the API to change.
func (f *fake) changes() string {
	var all []string
	for i, r := range f.got {
		if r.Method != http.MethodGet {
			all = append(all, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/api/v1/grants")+f.bodies[i])
		}
	}
	return strings.Join(all, "\n")
}

func TestGiveRole(t *testing.T) {
	const saved, none = `201 {"id":"g-9"}`, `"expires_at":null`
	for name, tt := range map[string]struct{ form, want string }{
		"group":                         {"kind=group&role=auditor&group_chosen=" + opsEntry, `POST {"role":"auditor","group":"ops",` + none + `}`},
		"user":                          {"kind=user&role=auditor&user_chosen=" + adaEntry + "&group_chosen=" + opsEntry, `POST {"role":"auditor","user_id":"u-1",` + none + `}`},
		"last day":                      {"kind=group&role=auditor&until=2026-12-31&group_chosen=" + opsEntry, `POST {"role":"auditor","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}`},
		"today":                         {"kind=group&role=auditor&until=2026-12-28&group_chosen=" + opsEntry, `POST {"role":"auditor","group":"ops","expires_at":"2026-12-29T00:00:00+01:00"}`},
		"limited":                       {"kind=group&role=releaser&limit=some&group_chosen=" + opsEntry + "&from_chosen=" + adaEntry + "&from_chosen=" + opsEntry, `POST {"role":"releaser","group":"ops",` + none + `,"uploads_from":{"groups":["ops"],"users":["u-1"]}}`},
		"limit of a role that has none": {"kind=group&role=admin&limit=some&group_chosen=" + opsEntry + "&from_chosen=" + adaEntry, `POST {"role":"admin","group":"ops",` + none + `}`},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, give: saved})
		w := send(h, "/access/new", values(t, tt.form))
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d\n%s", name, w.Code, text(w))
		}
		if got := f.changes(); got != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tt.want)
		}
	}
}

// Back leads to the page with the link to the form, also after a mistake. Only a role, user or group can be named.
func TestGiveRoleBack(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: noGrants,
		"GET /api/v1/users/usr_1/access": `200 {"user":{"id":"usr_1","name":"Uma"},"grants":[]}`,
		"GET /api/v1/users/usr_5/access": `200 {"user":{"id":"usr_5","name":"build-server","source":"service"},"grants":[]}`,
		"GET /api/v1/users/usr_9/access": `404 {"code":"not_found","message":"x"}`,
		"GET /api/v1/groups/grp_1":       `200 {"id":"grp_1","name":"ops","display_name":"Ops","kind":"external"}`,
	})
	for _, tt := range []struct{ query, of, address, name string }{
		{"?user=usr_1", "user:usr_1", "/access/users/usr_1", "Uma"},
		{"?user=usr_5", "user:usr_5", "/access/accounts/usr_5", "build-server"},
		{"?group=grp_1", "group:grp_1", "/access/groups/grp_1", "Ops"},
		{"?role=auditor", "auditor", "/access/roles/auditor", "Auditor"},
		{"", "", "/access", "Roles"},
	} {
		has := func(when, page string) {
			t.Helper()
			for _, want := range []string{`<a class="back" href="` + tt.address + `">`, "</svg>" + tt.name + "</a>", `<a class="btn" href="` + tt.address + `">Back</a>`} {
				if !strings.Contains(page, want) {
					t.Errorf("%q %s: no %s", tt.query, when, want)
				}
			}
			if tt.of != "" && !strings.Contains(page, `name="of" value="`+tt.of+`"`) {
				t.Errorf("%q %s: the form does not keep %q", tt.query, when, tt.of)
			}
		}
		has("opened", ask(h, "GET", "/access/new"+tt.query).Body.String())
		has("after a mistake", send(h, "/access/new", url.Values{"of": {tt.of}}).Body.String())
	}
	for _, of := range []string{"user:usr_9", "user:", "group:", "https://example.org", "user:https://example.org", "//example.org", "user://example.org", "javascript:alert(1)", "user:javascript:alert(1)", "group:../../policy", "self_release"} {
		if w := send(h, "/access/new", url.Values{"of": {of}}); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `<a class="btn" href="/access">Back</a>`) {
			t.Errorf("%q: %d, Back does not lead to Roles", of, w.Code)
		}
		if page := ask(h, "GET", "/access/new?of="+url.QueryEscape(of)+"&back="+url.QueryEscape(of)).Body.String(); !strings.Contains(page, `<a class="back" href="/access">`) {
			t.Errorf("%q in the address: Back does not lead to Roles", of)
		}
	}
}

func TestGiveRoleMistakes(t *testing.T) {
	const twins = `200 {"items":[{"id":"u-1","name":"Alex"},{"id":"u-2","name":"Alex","source":"local"}]}`
	for name, tt := range map[string]struct{ form, want string }{
		"nothing":        {"", "Not saved Choose a group Choose a role"},
		"no user":        {"kind=user&role=admin", "Choose a user"},
		"unknown role":   {"role=self_release&group_chosen=" + opsEntry, "Choose a role"},
		"no limit":       {"role=releaser&limit=some&group_chosen=" + opsEntry, "Name a group or a user"},
		"day is over":    {"role=admin&until=2026-12-27&group_chosen=" + opsEntry, "This day has passed"},
		"no day":         {"role=admin&until=soon&group_chosen=" + opsEntry, "Enter a day such as 2026-12-31"},
		"unknown group":  {"role=admin&group=Finanz", "There is no group &#34;Finanz&#34;"},
		"part of a name": {"role=admin&group=op", `Choose one from the list, or enter the full name: &#34;op&#34;`},
		"two people":     {"kind=user&role=admin&user=alex", `Choose one from the list: &#34;alex&#34;`},
		"not an entry":   {"role=admin&group_chosen=nonsense", "Choose a group"},
		"user as group":  {"role=admin&group_chosen=" + adaEntry, "Choose a group"},
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, listGrants: noGrants, findUsers: twins, findGroups: noGrants,
			findGroups + "?limit=200&q=op": `200 {"items":[{"name":"ops","seen":true}]}`,
		})
		w := send(h, "/access/new", values(t, tt.form))
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, text(w), tt.want)
		if f.changes() != "" {
			t.Errorf("%s: %s", name, f.changes())
		}
	}

	// What was entered is still there.
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants})
	page := send(h, "/access/new", values(t, `kind=user&role=releaser&limit=some&until=2026-12-01&user_chosen={"id":"u-1","title":"<Ada>","email":"a@example.org"}&from_chosen=`+opsEntry)).Body.String()
	has(t, "kept", page, `value="user" checked`, `value="releaser" checked`, `value="some" checked`, `value="2026-12-01"`, "&lt;Ada&gt;", "a@example.org",
		`name="from_chosen" value="{&#34;group&#34;:true,&#34;id&#34;:&#34;ops&#34;,&#34;title&#34;:&#34;Ops&#34;}"`)
}

// Without scripts, a username, an email address or the full name of a group is enough.
func TestGiveRoleByName(t *testing.T) {
	for form, want := range map[string]string{
		"group=ops":               `"group":"ops"`, // the name in tokens goes before a display name
		"group=research":          `"group":"0f-ee"`,
		"kind=user&user=ada":      `"user_id":"u-1"`,
		"kind=user&user=A@ex.org": `"user_id":"u-2"`,
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, listGrants: noGrants, give: `201 {"id":"g-9"}`,
			findGroups: `200 {"items":[{"name":"x","display_name":"ops","seen":true},{"name":"ops","seen":true},{"name":"0f-ee","display_name":"Research","seen":true}]}`,
			findUsers:  `200 {"items":[{"id":"u-1","name":"Ada L.","username":"ada"},{"id":"u-2","name":"Adam","email":"a@ex.org"}]}`,
		})
		if w := send(h, "/access/new", values(t, "role=auditor&"+form)); w.Code != http.StatusSeeOther || !strings.Contains(f.changes(), want) {
			t.Errorf("%s: %d %s", form, w.Code, f.changes())
		}
	}
}

func TestGiveRoleRefused(t *testing.T) {
	const conflict = `409 {"code":"already_exists","message":"exists"}`
	form := "role=releaser&group_chosen=" + opsEntry
	for name, tt := range map[string]struct {
		form, answer string
		status       int
		want         string
	}{
		"exists":        {form, conflict, 409, "Not saved Ops already has the role Releaser"},
		"group":         {form, `422 {"code":"invalid","message":"no","fields":[{"field":"group","message":"Reserved."}]}`, 422, "Not saved Reserved."},
		"limit":         {form + "&limit=some&from_chosen=" + adaEntry, `422 {"code":"invalid","message":"no","fields":[{"field":"uploads_from.users[0]","message":"No such user."}]}`, 422, "Not saved No such user."},
		"other field":   {form, `422 {"code":"invalid","message":"Something else.","fields":[{"field":"x","message":"y"}]}`, 422, "Not saved Something else."},
		"no rights":     {form, "403 " + refused, 403, "No access"},
		"session ended": {form, "401 " + noOne, 401, "your session has ended"},
		"broken":        {form, `500 {"code":"internal"}`, 500, "This did not work"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, give: tt.answer})
		w := send(h, "/access/new", values(t, tt.form))
		if w.Code != tt.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, text(w), tt.want)
	}
}

func TestFindMembers(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, findGroups: `200 {"items":[{"name":"ops","seen":true},{"name":"ldap:0f-ee","display_name":"Lab ops","seen":true},{"name":"local:ops","seen":true}]}`, findUsers: noGrants,
		"GET /api/v1/sign-in-methods": withDirectory,
	})
	page := ask(h, "GET", "/access/find?in=members&q=ops").Body.String()
	has(t, "members", page, `data-title="ops"`, "<small>From single sign-on</small>", `data-title="Lab ops"`, "<small>From Lab &lt;b&gt;</small>")
	hasNot(t, "members", page, "local:ops", "Use exactly", `class="typed"`)
}

// Before something is typed, users come as the API has them, those who were here last first. Many groups do not hide them.
func TestFindOffers(t *testing.T) {
	list := func(item string, n int, next string) string {
		var all []string
		for i := range n {
			all = append(all, fmt.Sprintf(item, i))
		}
		return `200 {"next_cursor":` + next + `,"items":[` + strings.Join(all, ",") + `]}`
	}
	const aGroup, aPerson = `{"name":"team-%02d","seen":true}`, `{"id":"u-%02[1]d","name":"Person %02[1]d","source":"https://sso"}`
	for name, tt := range map[string]struct {
		in, groups, users string
		shown             [2]int // groups, users
		more              bool
	}{
		"both":            {"people", list(aGroup, 50, `"c"`), list(aPerson, 50, `"c"`), [2]int{25, 25}, true},
		"many groups":     {"people", list(aGroup, 26, "null"), list(aPerson, 3, "null"), [2]int{25, 3}, true},
		"few":             {"people", list(aGroup, 25, "null"), list(aPerson, 25, "null"), [2]int{25, 25}, false},
		"users":           {"users", "", list(aPerson, 50, `"c"`), [2]int{0, 50}, true},
		"all users":       {"users", "", list(aPerson, 50, "null"), [2]int{0, 50}, false},
		"groups":          {"groups", list(aGroup, 50, `"c"`), "", [2]int{50, 0}, true},
		"members, groups": {"members", list(`{"name":"local:%02d","seen":true}`, 30, "null"), list(aPerson, 2, "null"), [2]int{0, 2}, false},
	} {
		groups, users := "?limit=50", "?limit=50"
		switch tt.in {
		case "people":
			users += "&source=people"
		case "members":
			groups, users = "?limit=200", "?limit=200"
		}
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, findGroups + groups: tt.groups, findUsers + users: tt.users})
		page := ask(h, "GET", "/access/find?in="+tt.in+"&q=").Body.String()
		if got := [2]int{strings.Count(page, `data-title="team-`), strings.Count(page, `data-title="Person `)}; got != tt.shown || strings.Contains(page, "data-more") != tt.more {
			t.Errorf("%s: %d groups and users, more: %v", name, got, !tt.more)
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, findGroups + "?limit=50": noGrants, findUsers + "?limit=50": `200 {"items":[{"id":"u-2","name":"Zoe"},{"id":"u-1","name":"Ada"}]}`})
	page := ask(h, "GET", "/access/find?in=all&q=").Body.String()
	if zoe := strings.Index(page, "Zoe"); zoe < 0 || zoe > strings.Index(page, "Ada") {
		t.Errorf("not in the order of the API: %s", page)
	}
}

func TestFind(t *testing.T) {
	h, f, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin,
		findGroups:       `200 {"items":[{"name":"local:everyone","seen":true},{"name":"ops-b","seen":false},{"name":"ops","seen":true},{"name":"0f-ee","display_name":"\u202eOps C","seen":true}]}`,
		findUsers:        `200 {"items":[{"id":"u-1","name":"Ops <b>","email":"o@example.org","source":"service"}]}`,
	})
	page := ask(h, "GET", "/access/find?in=groups&q=ops").Body.String()
	has(t, "groups", page, `data-title="ops" data-full="ops">`, "Never seen", "[U&#43;202E]Ops C", `<small class="value">0f-ee</small>`)
	hasNot(t, "groups", page, "everyone", "u-1", "<html", `class="typed"`)
	if strings.Index(page, `data-title="ops"`) > strings.Index(page, `data-title="ops-b"`) {
		t.Error("the full name does not come first")
	}
	page = ask(h, "GET", "/access/find?in=groups&q=op").Body.String()
	has(t, "typed", page, `<span class="typed">op</span>`)
	page = ask(h, "GET", "/access/find?in=all&q=ops").Body.String()
	has(t, "all", page, "<small>Group</small>", "Ops &lt;b&gt;", "Service account", "o@example.org", "data-service")
	hasNot(t, "all", page, `class="typed"`)

	asked := len(f.got)
	page = ask(h, "GET", "/access/find?in=groups&q=o").Body.String()
	has(t, "one character", page, `<span class="typed">o</span>`)
	for _, r := range f.got[asked:] {
		if r.URL.Path == "/api/v1/groups" {
			t.Error("asks the API for one character, which it refuses")
		}
	}
	h, f, _ = newUI(t, map[string]string{"GET /api/v1/me": aReleaser})
	ask(h, "GET", "/access/find?in=readers&q=")
	for _, r := range f.got {
		if r.URL.Path == "/api/v1/groups" || r.URL.Path == "/api/v1/users" {
			t.Error("asks for everybody without the right to see them")
		}
	}
	// Who only reads the audit may not see the grants.
	h, f, _ = newUI(t, map[string]string{"GET /api/v1/me": `200 {"id":"u-3","name":"Ida","permissions":["audit:read"]}`, "GET /api/v1/events": noGrants, listGrants: "403 " + refused, findGroups: "403 " + refused, findUsers + "?limit=200&q=ops": `200 {"items":[{"id":"u-1","name":"Ops","source":"https://sso"}]}`})
	has(t, "audit", ask(h, "GET", "/audit").Body.String(), `data-suggests="actors"`)
	if w := ask(h, "GET", "/access/find?in=actors&q=ops"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `data-title="Ops"`) {
		t.Errorf("in the audit: %d %s", w.Code, w.Body)
	}
	for _, r := range f.got {
		if r.URL.Path == "/api/v1/grants" || r.URL.Path == "/api/v1/groups" {
			t.Errorf("in the audit: asks for %s", r.URL.Path)
		}
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser})
	if w := ask(h, "GET", "/access/new"); w.Code != http.StatusForbidden {
		t.Errorf("form without rights: %d", w.Code)
	}
}
