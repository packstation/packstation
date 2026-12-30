package ui

import (
	"context"
	"fmt"
	"html"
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
	ownOps, autoOps := grants(g("g-7", "self_release", "ops", "")), grants(g("g-7", "automatic_release", "ops", ""))
	for name, tt := range map[string]struct {
		form, grants string
		want         string
	}{
		"group":                         {"kind=group&role=auditor&group_chosen=" + opsEntry, "", `POST {"role":"auditor","group":"ops",` + none + `}`},
		"user":                          {"kind=user&role=auditor&user_chosen=" + adaEntry + "&group_chosen=" + opsEntry, "", `POST {"role":"auditor","user_id":"u-1",` + none + `}`},
		"last day":                      {"kind=group&role=auditor&until=2026-12-31&group_chosen=" + opsEntry, "", `POST {"role":"auditor","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}`},
		"today":                         {"kind=group&role=auditor&until=2026-12-28&group_chosen=" + opsEntry, "", `POST {"role":"auditor","group":"ops","expires_at":"2026-12-29T00:00:00+01:00"}`},
		"limited":                       {"kind=group&role=releaser&limit=some&group_chosen=" + opsEntry + "&from_chosen=" + adaEntry + "&from_chosen=" + opsEntry, "", `POST {"role":"releaser","group":"ops",` + none + `,"uploads_from":{"groups":["ops"],"users":["u-1"]}}`},
		"limit of a role that has none": {"kind=group&role=admin&limit=some&group_chosen=" + opsEntry + "&from_chosen=" + adaEntry, "", `POST {"role":"admin","group":"ops",` + none + `}`},
		"own uploads": {"kind=group&role=releaser&limit=some&own=releaser&until=2026-12-31&group_chosen=" + opsEntry + "&from_chosen=" + adaEntry, "",
			`POST {"role":"releaser","group":"ops","expires_at":"2027-01-01T00:00:00+01:00","uploads_from":{"groups":[],"users":["u-1"]}}` + "\n" + `POST {"role":"self_release","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}`},
		"own uploads of a role that cannot release": {"kind=group&role=auditor&own=releaser&group_chosen=" + opsEntry, "", `POST {"role":"auditor","group":"ops",` + none + `}`},
		"own uploads of a service account":          {`kind=user&role=releaser&own=releaser&user_chosen={"id":"u-5","title":"CI","source":"service"}`, "", `POST {"role":"releaser","user_id":"u-5",` + none + `}`},
		// The API deletes a leftover with the new role, so the right is sent again, also if it was there before.
		"has own uploads already": {"kind=group&role=admin&own=admin&until=2026-12-31&group_chosen=" + opsEntry, ownOps,
			`POST {"role":"admin","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}` + "\n" + `POST {"role":"self_release","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}`},
		"automatic releases": {"kind=group&role=security_officer&auto=security_officer&until=2026-12-31&group_chosen=" + opsEntry, "",
			`POST {"role":"security_officer","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}` + "\n" + `POST {"role":"automatic_release","group":"ops","expires_at":"2027-01-01T00:00:00+01:00"}`},
		"automatic releases of another role":      {"kind=group&role=admin&auto=security_officer&auto=admin&group_chosen=" + opsEntry, "", `POST {"role":"admin","group":"ops",` + none + `}`},
		"automatic releases of a service account": {`kind=user&role=security_officer&auto=security_officer&user_chosen={"id":"u-5","title":"CI","source":"service"}`, "", `POST {"role":"security_officer","user_id":"u-5",` + none + `}`},
		"has automatic releases already": {"kind=group&role=security_officer&auto=security_officer&group_chosen=" + opsEntry, autoOps,
			`POST {"role":"security_officer","group":"ops",` + none + `}` + "\n" + `POST {"role":"automatic_release","group":"ops",` + none + `}`},
		"automatic releases taken out":          {`kind=group&role=security_officer&group_chosen={"group":true,"id":"ops","title":"Ops","auto":"g-7"}`, autoOps, `POST {"role":"security_officer","group":"ops",` + none + `}` + "\nDELETE /g-7"},
		"automatic releases never seen":         {"kind=group&role=security_officer&group_chosen=" + opsEntry, autoOps, `POST {"role":"security_officer","group":"ops",` + none + `}`},
		"a releaser keeps automatic releases":   {`kind=group&role=releaser&group_chosen={"group":true,"id":"ops","title":"Ops","auto":"g-7"}`, autoOps, `POST {"role":"releaser","group":"ops",` + none + `}`},
		"tick taken out":                        {`kind=group&role=admin&group_chosen={"group":true,"id":"ops","title":"Ops","own":"g-7"}`, ownOps, `POST {"role":"admin","group":"ops",` + none + `}` + "\nDELETE /g-7"},
		"tick never seen":                       {"kind=group&role=admin&group_chosen=" + opsEntry, ownOps, `POST {"role":"admin","group":"ops",` + none + `}`},
		"another role leaves own uploads alone": {`kind=group&role=auditor&group_chosen={"group":true,"id":"ops","title":"Ops","own":"g-7"}`, ownOps, `POST {"role":"auditor","group":"ops",` + none + `}`},
		"a grant that is not theirs":            {`kind=group&role=admin&group_chosen={"group":true,"id":"ops","title":"Ops","own":"g-1"}`, ownOps, `POST {"role":"admin","group":"ops",` + none + `}`},
	} {
		if tt.grants == "" {
			tt.grants = noGrants
		}
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: tt.grants, give: saved, "DELETE /api/v1/grants/g-7": "204"})
		w := send(h, "/access/new", values(t, tt.form))
		if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/access/roles/"+values(t, tt.form).Get("role")+"?given=g-") {
			t.Errorf("%s: %d %v\n%s", name, w.Code, w.Header(), text(w))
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
		"two people":     {"kind=user&role=admin&user=alex", `Choose one from the list, or enter the full name: &#34;alex&#34;`},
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

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	page := send(h, "/access/new", values(t, "role=security_officer&auto=security_officer")).Body.String()
	has(t, "kept", page, `name="auto" value="security_officer" checked`)

	// What was entered is still there.
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	page = send(h, "/access/new", values(t, `kind=user&role=releaser&own=releaser&limit=some&until=2026-12-01&user_chosen={"id":"u-1","title":"<Ada>","email":"a@example.org"}&from_chosen=`+opsEntry)).Body.String()
	has(t, "kept", page, `value="user" checked`, `value="releaser" checked`, `name="own" value="releaser" checked`, `value="some" checked`, `value="2026-12-01"`, "&lt;Ada&gt;", "a@example.org",
		`name="from_chosen" value="{&#34;group&#34;:true,&#34;id&#34;:&#34;ops&#34;,&#34;title&#34;:&#34;Ops&#34;}"`)
}

// Without scripts, a full name is enough.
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
			findUsers:  `200 {"items":[{"id":"u-1","name":"Ada"},{"id":"u-2","name":"Adam","email":"a@ex.org"}]}`,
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

	// The role exists and only own uploads are new, as after an attempt that got half way.
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, give: conflict})
	if w := send(h, "/access/new", values(t, form+"&own=releaser")); w.Code != http.StatusSeeOther || !strings.Contains(f.changes(), "self_release") {
		t.Errorf("second attempt: %d %s", w.Code, f.changes())
	}
	h, _, _ = newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "self_release", "ops", "")), give: `201 {"id":"g-9"}`,
		"DELETE /api/v1/grants/g-7": `503 {"code":"unavailable","message":"The database does not answer."}`,
	})
	w := send(h, "/access/new", values(t, `role=releaser&group_chosen={"group":true,"id":"ops","title":"Ops","own":"g-7"}`))
	has(t, "half way", text(w), "The role is saved, but the change for Own uploads is not", "Retry Back")
	h, f, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "self_release", "ops", "")), give: `201 {"id":"g-9"}`})
	f.each = map[string]string{give + `{"role":"self_release","group":"ops","expires_at":null}`: `503 {"code":"unavailable","message":"The database does not answer."}`}
	w = send(h, "/access/new", values(t, `role=releaser&own=releaser&group_chosen={"group":true,"id":"ops","title":"Ops","own":"g-7"}`))
	has(t, "half way, and the API has deleted a leftover", text(w), "The role is saved, but the change for Own uploads is not", "Retry Back")
	h, _, _ = newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "automatic_release", "ops", "")), give: `201 {"id":"g-9"}`,
		"DELETE /api/v1/grants/g-7": `503 {"code":"unavailable","message":"The database does not answer."}`,
	})
	w = send(h, "/access/new", values(t, `role=security_officer&group_chosen={"group":true,"id":"ops","title":"Ops","auto":"g-7"}`))
	has(t, "half way with automatic releases", text(w), "The role is saved, but the change for Automatic releases is not")
}

// A last day in the form does not change a right that exists, so its own end is shown.
func TestFindSaysWhenOwnUploadsEnd(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "self_release", "ops", `,"expires_at":"2026-12-30T23:00:00Z"`)),
		findGroups: `200 {"items":[{"name":"ops","seen":true},{"name":"local:ops","seen":true}]}`, findUsers: noGrants,
	})
	has(t, "end", ask(h, "GET", "/access/find?in=groups&q=ops").Body.String(), `data-own="until 30 Dec 2026"`)
	auto, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "automatic_release", "ops", `,"expires_at":"2026-12-30T23:00:00Z"`)),
		findGroups: `200 {"items":[{"name":"ops","seen":true}]}`, findUsers: noGrants,
	})
	found := ask(auto, "GET", "/access/find?in=groups&q=ops").Body.String()
	has(t, "automatic releases", found, `data-auto="until 30 Dec 2026"`)
	hasNot(t, "automatic releases", found, "data-own")
	page := ask(h, "GET", "/access/find?in=members&q=ops").Body.String()
	has(t, "members", page, `data-title="ops"`, "Directory group")
	hasNot(t, "members", page, "local:ops", "Use exactly", `class="typed"`)
}

// The form ticks an extra right that somebody has, except a leftover, which the API deletes with the role. So the box shows what is
// true after saving, and without a tick, the page deletes nothing. It says first that a leftover goes.
func TestTickOfAnExtraRight(t *testing.T) {
	const releaser, officer, own, auto = "releaser", "security_officer", "self_release", "automatic_release"
	const before, after = `,"expires_at":"2026-11-20T00:00:00Z"`, `,"expires_at":"2026-12-20T00:00:00Z"` // the right was created in between
	ops := func(id, role, rest string) string { return g(id, role, "ops", rest) }
	ada := func(id, role, rest string) string { return aUserGrant(id, role, "u-1", "Ada", rest) }
	for name, tt := range map[string]struct {
		of, role string
		grants   []string
		ticked   bool
	}{
		"in use":                                {"group", releaser, []string{ops("g-1", releaser, ""), ops("g-7", own, "")}, true},
		"in use as an admin":                    {"group", releaser, []string{ops("g-1", releaser, after), ops("g-2", "admin", ""), ops("g-7", own, "")}, true},
		"the role has expired":                  {"group", releaser, []string{ops("g-1", releaser, after), ops("g-7", own, "")}, false},
		"it was an admin":                       {"group", releaser, []string{ops("g-1", "admin", after), ops("g-7", own, "")}, false},
		"the role had expired before":           {"group", releaser, []string{ops("g-1", releaser, before), ops("g-7", own, "")}, true},
		"it had expired before, and again":      {"group", releaser, []string{ops("g-1", releaser, before), ops("g-2", releaser, after), ops("g-3", releaser, before), ops("g-7", own, "")}, false},
		"the right came first":                  {"group", releaser, []string{ops("g-7", own, "")}, true},
		"the role of another group has expired": {"group", releaser, []string{g("g-1", releaser, "ops-b", after), ada("g-2", releaser, after), ops("g-7", own, "")}, true},
		"another role has expired":              {"group", releaser, []string{ops("g-1", officer, after), ops("g-7", own, "")}, true},
		"the right has expired":                 {"group", releaser, []string{ops("g-1", releaser, ""), ops("g-7", own, after)}, false},
		"a role through a group":                {"user", releaser, []string{ops("g-1", releaser, ""), ada("g-7", own, "")}, true},
		"through a group, their own expired":    {"user", releaser, []string{ops("g-1", releaser, ""), ada("g-2", releaser, after), ada("g-7", own, "")}, false},
		"through a group, their own before":     {"user", releaser, []string{ops("g-1", releaser, ""), ada("g-2", releaser, before), ada("g-7", own, "")}, true},
		"automatic releases, in use":            {"group", officer, []string{ops("g-1", officer, ""), ops("g-7", auto, "")}, true},
		"automatic releases, expired":           {"group", officer, []string{ops("g-1", officer, after), ops("g-7", auto, "")}, false},
		"automatic releases, expired, an admin": {"group", officer, []string{ops("g-1", officer, after), ops("g-2", "admin", ""), ops("g-7", auto, "")}, false},
		"automatic releases came first":         {"group", officer, []string{ops("g-7", auto, "")}, true},
	} {
		h, f, _ := newUI(t, map[string]string{
			"GET /api/v1/me": anAdmin, "GET /api/v1/groups/ops": `200 {"id":"grp_1","name":"ops"}`, "GET /api/v1/users/u-1/access": `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[]}`,
			listGrants: grants(tt.grants...), give: `201 {"id":"g-9"}`,
		})
		id, holder, field := "ops", `"group":"ops"`, "own"
		if tt.of == "user" {
			id, holder = "u-1", `"user_id":"u-1"`
		}
		if tt.role == officer {
			field = "auto"
		}
		page := ask(h, "GET", "/access/new?"+tt.of+"="+id+"&role="+tt.role).Body.String()
		_, box, found := strings.Cut(page, `name="`+field+`" value="`+tt.role+`"`)
		box, _, _ = strings.Cut(box, ">")
		_, mark, _ := strings.Cut(page, `<li data-title=`)
		mark, _, _ = strings.Cut(mark, ">")
		if ticked, marked := strings.Contains(box, "checked"), strings.Contains(mark, "data-"+field+"="); !found || mark == "" || ticked != tt.ticked || marked != tt.ticked {
			t.Errorf("%s: ticked %v, marked %v", name, ticked, marked)
		}
		_, chosen, _ := strings.Cut(page, `name="`+tt.of+`_chosen" value="`)
		chosen, _, _ = strings.Cut(chosen, `"`)
		form := url.Values{"kind": {tt.of}, "role": {tt.role}, tt.of + "_chosen": {html.UnescapeString(chosen)}}
		w := send(h, "/access/new", form)
		if told := w.Code == http.StatusConflict; told != (!tt.ticked && name != "the right has expired") {
			t.Errorf("%s: told %v", name, told)
		} else if told {
			if has(t, name, text(w), "Not saved yet ", " Revoked from "); f.changes() != "" {
				t.Errorf("%s: %s", name, f.changes())
			}
			has(t, name, w.Body.String(), `name="ends" value="g-7"`)
			form.Set("ends", "g-7")
			send(h, "/access/new", form)
		}
		want := `POST {"role":"` + tt.role + `",` + holder + `,"expires_at":null}`
		if tt.ticked { // the tick was taken out
			want += "\nDELETE /g-7"
		}
		if got := f.changes(); got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, want)
		}
	}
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
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-7", "self_release", "ops", "")),
		findGroups: `200 {"items":[{"name":"local:everyone","seen":true},{"name":"ops-b","seen":false},{"name":"ops","seen":true},{"name":"0f-ee","display_name":"\u202eOps C","seen":true}]}`,
		findUsers:  `200 {"items":[{"id":"u-1","name":"Ops <b>","email":"o@example.org","source":"service"}]}`,
	})
	page := ask(h, "GET", "/access/find?in=groups&q=ops").Body.String()
	has(t, "groups", page, `data-title="ops" data-own="no end">`, "Never seen", "[U&#43;202E]Ops C", `<small class="value">0f-ee</small>`)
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
