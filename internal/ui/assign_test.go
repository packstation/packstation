package ui

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	aDesk   = `{"id":"rol_2","name":"Desk","description":"","custom":true,"permissions":["submissions:read","submissions:release","policy:manage","audit:read"],"version":7}`
	broken  = `503 {"code":"unavailable","message":"The database does not answer."}`
	there   = `409 {"code":"already_exists","message":"exists"}`
	toAda   = "kind=user&user_chosen=" + adaEntry
	itsUser = "GET /api/v1/users/u-1/access"
)

// each answers one request for a grant to Ada.
func eachRole(role, answer string) (string, string) {
	return give + `{"role":"` + role + `","user_id":"u-1","expires_at":null}`, answer
}

func assignUI(t *testing.T, held string) (http.Handler, *fake) {
	h, f, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole, aDesk), listGrants: held, give: `201 {"id":"g-9"}`,
		itsUser: `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[]}`, findUsers: noGrants, findGroups: noGrants,
	})
	f.each = map[string]string{}
	for role, id := range map[string]string{"submitter": "g-1", "releaser": "g-2", "auditor": "g-3"} {
		at, answer := eachRole(role, `201 `+aUserGrant(id, role, "u-1", "Ada", ""))
		f.each[at] = answer
	}
	return h, f
}

func assigned(t *testing.T, h http.Handler, form string) *httptest.ResponseRecorder {
	t.Helper()
	return send(h, "/access/new", values(t, toAda+"&"+form))
}

// One mistake, and none of the roles is saved.
func TestSeveralRolesAreCheckedFirst(t *testing.T) {
	for name, tt := range map[string]struct{ form, want string }{
		"no role":              {"", "Choose a role"},
		"one was deleted":      {"role=auditor&role=rol_9&version.rol_9=1", "Not saved One of these roles was deleted"},
		"one has changed":      {"role=auditor&role=rol_1&version.rol_1=2&role=submitter", "Not saved Night shift has changed. It now allows: See all files, Reject files."},
		"two have changed":     {"role=rol_1&version.rol_1=2&role=rol_2&version.rol_2=1", "Desk has changed. It now allows: See all files, Release files, Change the policy, Read the audit events. Night shift has changed. It now allows: See all files, Reject files."},
		"deleted and changed":  {"role=rol_9&role=rol_1&version.rol_1=2", "Night shift has changed. It now allows: See all files, Reject files. One of these roles was deleted"},
		"no version":           {"role=auditor&role=rol_1", "Night shift has changed"},
		"one is not on offer":  {"role=auditor&role=self_release", "Not saved Choose a role"},
		"one is unknown":       {"role=auditor&role=root", "Not saved Choose a role"},
		"an empty one":         {"role=auditor&role=", "Not saved Choose a role"},
		"the day is over":      {"role=auditor&role=submitter&until=2026-12-27", "This day has passed"},
		"nobody for the limit": {"role=auditor&role=releaser&limit=some", "Name a group or a user"},
	} {
		h, f := assignUI(t, noGrants)
		w := assigned(t, h, tt.form)
		if has(t, name, text(w), tt.want); w.Code < 400 || f.changes() != "" {
			t.Errorf("%s: %d %s", name, w.Code, f.changes())
		}
	}
	// Everyone can get only one of them.
	h, f := assignUI(t, noGrants)
	w := send(h, "/access/new", values(t, `role=submitter&role=auditor&group_chosen={"group":true,"id":"local:everyone","title":"Everyone"}`))
	if has(t, "everyone", text(w), "Not saved Everyone cannot get the role Auditor"); w.Code != http.StatusUnprocessableEntity || f.changes() != "" {
		t.Errorf("everyone: %d %s", w.Code, f.changes())
	}
	// Somebody without the right sends the form by hand.
	h, f = assignUI(t, "403 "+refused)
	if w := assigned(t, h, "role=auditor&role=submitter"); w.Code != http.StatusForbidden || f.changes() != "" {
		t.Errorf("no right: %d %s", w.Code, f.changes())
	}

	// All ticks stay after a mistake.
	h, _ = assignUI(t, noGrants)
	page := assigned(t, h, "role=auditor&role=releaser&until=2026-12-27").Body.String()
	has(t, "kept", page, `value="auditor" checked`, `value="releaser" checked`)
	hasNot(t, "kept", page, `value="submitter" checked`)
}

func TestSeveralRoles(t *testing.T) {
	const none, day = `"expires_at":null}`, `"expires_at":"2027-01-01T00:00:00+01:00"`
	const who = `","user_id":"u-1",`
	for name, tt := range map[string]struct{ form, want string }{
		"two":                   {"role=auditor&role=submitter", `POST {"role":"submitter` + who + none + "\n" + `POST {"role":"auditor` + who + none},
		"twice":                 {"role=auditor&role=auditor", `POST {"role":"auditor` + who + none},
		"all have the last day": {"role=auditor&role=releaser&until=2026-12-31", `POST {"role":"releaser` + who + day + "}\n" + `POST {"role":"auditor` + who + day + "}"},
		"only some can be limited": {"role=submitter&role=auditor&role=rol_1&version.rol_1=3&role=releaser&limit=some&from_chosen=" + opsEntry,
			`POST {"role":"releaser` + who + `"expires_at":null,"uploads_from":{"groups":["ops"],"users":[]}}` + "\n" +
				`POST {"role":"rol_1","role_version":3,"user_id":"u-1","expires_at":null,"uploads_from":{"groups":["ops"],"users":[]}}` + "\n" +
				`POST {"role":"submitter` + who + none + "\n" + `POST {"role":"auditor` + who + none},
	} {
		h, f := assignUI(t, noGrants)
		if w := assigned(t, h, tt.form); w.Code != http.StatusSeeOther || f.changes() != tt.want {
			t.Errorf("%s: %d\ngot  %s\nwant %s", name, w.Code, f.changes(), tt.want)
		}
	}
}

// saved are the fields that say on the next try what is there already.
var savedBefore = regexp.MustCompile(`name="saved" value="([^"]*)"`)

// The second of three requests fails. The page says what is saved, and the next try sends only the rest.
func TestSeveralRolesHalfWay(t *testing.T) {
	const three = "role=submitter&role=releaser&role=auditor"
	h, f := assignUI(t, noGrants)
	at, worked := eachRole("releaser", "201 "+aUserGrant("g-2", "releaser", "u-1", "Ada", ""))
	f.each[at] = broken
	w := assigned(t, h, three)
	says := text(w)
	has(t, "half way", says, "Only a part is saved Saved Submitter (built-in, no end) Not saved Releaser (built-in) and Auditor (built-in) The database does not answer.", "Retry Back")
	if strings.HasPrefix(says, "Not saved") || strings.Count(says, "Not saved") != 1 || w.Code != http.StatusServiceUnavailable {
		t.Errorf("half way: %d %s", w.Code, says)
	}
	page := w.Body.String()
	has(t, "half way", page, `value="submitter" checked`, `value="releaser" checked`, `value="auditor" checked`)
	saved := ""
	for _, id := range savedBefore.FindAllStringSubmatch(page, -1) {
		saved += "&saved=" + html.UnescapeString(id[1])
	}
	if saved != "&saved=g-1" {
		t.Fatalf("saved before: %q", saved)
	}

	// A mistake on the next try does not say that nothing is saved.
	f.answers[listGrants], f.got, f.bodies = grants(aUserGrant("g-1", "submitter", "u-1", "Ada", "")), nil, nil
	says = text(assigned(t, h, three+saved+"&until=2026-12-01"))
	has(t, "a mistake on the next try", says, "Only a part is saved Saved Submitter (built-in, no end) This day has passed")
	if hasNot(t, "a mistake on the next try", says, "Not saved"); f.changes() != "" {
		t.Error(f.changes())
	}

	f.each[at] = worked
	w = assigned(t, h, three+saved)
	const who = `","user_id":"u-1","expires_at":null}`
	if got, want := f.changes(), `POST {"role":"releaser`+who+"\n"+`POST {"role":"auditor`+who; got != want {
		t.Errorf("next try:\ngot  %s\nwant %s", got, want)
	}
	if to := w.Header().Get("Location"); to != "/access/users/u-1?given=g-1&given=g-2&given=g-3" {
		t.Errorf("next try: %d, to %q", w.Code, to)
	}

	// What was saved for somebody else, or is gone, does not count.
	for name, held := range map[string]string{"gone": noGrants, "of somebody else": grants(aUserGrant("g-1", "submitter", "u-2", "Uma", ""))} {
		f.answers[listGrants], f.got, f.bodies = held, nil, nil
		if assigned(t, h, "role=submitter"+saved); !strings.Contains(f.changes(), `"submitter"`) {
			t.Errorf("%s: %q", name, f.changes())
		}
	}

	// A role was deleted or changed, or the session has ended, after the first one was saved.
	for name, tt := range map[string]struct{ answer, want string }{
		"changed": {`409 {"code":"role_outdated","message":"m"}`, "Only a part is saved Saved Submitter (built-in, no end) Not saved Night shift Night shift has changed. It now allows: See all files, Reject files."},
		"refused": {`422 {"code":"invalid","message":"no","fields":[{"field":"user_id","message":"No such user."}]}`, "Only a part is saved Saved Submitter (built-in, no end) Not saved Night shift No such user."},
		"ended":   {"401 " + noOne, "Only a part is saved Saved Submitter (built-in, no end) Not saved Night shift sign in"},
		"broken":  {`500 {"code":"internal"}`, "Only a part is saved Saved Submitter (built-in, no end) Not saved Night shift This did not work"},
	} {
		h, f = assignUI(t, noGrants)
		f.answers[give] = tt.answer
		has(t, name, text(assigned(t, h, "role=submitter&role=rol_1&version.rol_1=3")), tt.want)
	}

	// If the first one fails, nothing is saved, and the page says so.
	h, f = assignUI(t, noGrants)
	at, _ = eachRole("submitter", "")
	f.each[at] = `422 {"code":"invalid","message":"no","fields":[{"field":"user_id","message":"No such user."}]}`
	w = assigned(t, h, three)
	if has(t, "the first", text(w), "Not saved No such user."); strings.Count(f.changes(), "POST") != 1 {
		t.Error(f.changes())
	}
	hasNot(t, "the first", text(w), "Only a part")
}

// A role that is saved keeps its limit and last day, whatever the form says on the next try. The page tells both.
func TestSeveralRolesWithAnotherLimit(t *testing.T) {
	const limited = `,"uploads_from":{"groups":[{"name":"ops"}],"users":[]},"expires_at":"2026-12-30T23:00:00Z"`
	releaser := aUserGrant("g-2", "releaser", "u-1", "Ada", limited)
	h, f := assignUI(t, noGrants)
	const roles = "role=releaser&role=auditor&limit=some"
	f.each[give+`{"role":"releaser","user_id":"u-1","expires_at":"2026-12-31T00:00:00+01:00","uploads_from":{"groups":["ops"],"users":[]}}`] = "201 " + releaser
	f.answers[give] = broken
	has(t, "a part", text(assigned(t, h, roles+"&until=2026-12-30&from_chosen="+opsEntry)), "Only a part is saved Saved Releaser (built-in, until 30 Dec 2026, uploads from ops) Not saved Auditor (built-in)")

	f.answers[listGrants], f.answers[give] = grants(releaser), "201 "+aUserGrant("g-3", "auditor", "u-1", "Ada", "")
	for name, tt := range map[string]struct{ form, want string }{
		"the same":         {roles + "&until=2026-12-30&from_chosen=" + opsEntry, "given=g-2&given=g-3"},
		"another limit":    {roles + "&until=2026-12-30&from_chosen=" + adaEntry, "given=g-3&had=g-2"},
		"no limit":         {"role=releaser&role=auditor&until=2026-12-30", "given=g-3&had=g-2"},
		"another last day": {roles + "&until=2026-12-31&from_chosen=" + opsEntry, "given=g-3&had=g-2"},
		"no last day":      {roles + "&from_chosen=" + opsEntry, "given=g-3&had=g-2"},
	} {
		f.got, f.bodies = nil, nil
		w := assigned(t, h, tt.form+"&saved=g-2")
		if to := w.Header().Get("Location"); to != "/access/users/u-1?"+tt.want || strings.Contains(f.changes(), `"releaser"`) {
			t.Errorf("%s: to %q, %s", name, to, f.changes())
		}
	}
	f.answers[itsUser] = `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[` + releaser + `,` + aUserGrant("g-3", "auditor", "u-1", "Ada", "") + `]}`
	has(t, "user", text(ask(h, "GET", "/access/users/u-1?given=g-3&had=g-2")), "Assigned: Auditor (built-in, no end) Already there, not changed: Releaser (built-in, until 30 Dec 2026, uploads from ops)")

	// One that was there before the form is told in the same way.
	h, f = assignUI(t, grants(aUserGrant("g-3", "auditor", "u-1", "Ada", "")))
	at, _ := eachRole("auditor", "")
	f.each[at] = there
	at, _ = eachRole("security_officer", "")
	f.each[at] = broken
	has(t, "there", text(assigned(t, h, "role=submitter&role=auditor&role=security_officer")), "Saved Submitter (built-in, no end) Already there Auditor (built-in, no end) Not saved Security officer (built-in)")
}

func TestSeveralRolesSomeThere(t *testing.T) {
	const until = `,"expires_at":"2026-12-30T23:00:00Z"`
	held := grants(aUserGrant("g-1", "submitter", "u-1", "Ada", until), aUserGrant("g-3", "auditor", "u-1", "Ada", ""))
	h, f := assignUI(t, held)
	for _, role := range []string{"submitter", "auditor"} {
		at, answer := eachRole(role, there)
		f.each[at] = answer
	}
	if to := assigned(t, h, "role=submitter&role=releaser").Header().Get("Location"); to != "/access/users/u-1?given=g-2&had=g-1" {
		t.Errorf("one is new: to %q", to)
	}
	// Nothing is new.
	w := assigned(t, h, "role=submitter&role=auditor")
	if has(t, "nothing new", text(w), "Not saved Ada already has the roles Submitter (built-in) and Auditor (built-in)"); w.Code != http.StatusConflict {
		t.Errorf("nothing new: %d", w.Code)
	}
	has(t, "nothing new, one", text(assigned(t, h, "role=auditor")), "Not saved Ada already has the role Auditor (built-in)")
	// The page of the user names both.
	f.answers[itsUser] = `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[` + strings.Join([]string{
		aUserGrant("g-3", "auditor", "u-1", "Ada", ""), aUserGrant("g-2", "releaser", "u-1", "Ada", ""), aUserGrant("g-1", "submitter", "u-1", "Ada", until), aUserGrant("g-8", "rol_1", "u-1", "Ada", ""),
	}, ",") + `]}`
	has(t, "user", text(ask(h, "GET", "/access/users/u-1?given=g-2&given=g-3&given=g-8&had=g-1")), "Assigned: Releaser (built-in, no end), Auditor (built-in, no end) and Night shift (no end) Already there, not changed: Submitter (built-in, until 30 Dec 2026)")
	has(t, "had, without an end", text(ask(h, "GET", "/access/users/u-1?given=g-2&had=g-3")), "Assigned: Releaser (built-in, no end) Already there, not changed: Auditor (built-in, no end)")
	hasNot(t, "unknown", text(ask(h, "GET", "/access/users/u-1?given=g-77&had=<b>")), "Assigned:", "Already there")
	hasNot(t, "later", text(ask(h, "GET", "/access/users/u-1")), "Assigned:")
}

// After saving, the page of the user or group comes, unless the form was opened on the page of the only role in it.
func TestWhereSeveralRolesLead(t *testing.T) {
	const aGroup = `{"id":"g-9","role":"auditor","group":{"id":"grp_1","name":"ops"},"created_at":"2026-12-01T10:00:00Z"}`
	const service = `kind=user&user_chosen={"id":"u-5","title":"CI","source":"service"}`
	for name, tt := range map[string]struct{ form, answer, want string }{
		"from the role":                     {toAda + "&of=auditor&role=auditor", "", "/access/roles/auditor?given=g-9"},
		"from the role, with another":       {toAda + "&of=auditor&role=auditor&role=submitter", "", "/access/users/u-1?given=g-9&given=g-9"},
		"from the role, but another":        {toAda + "&of=auditor&role=submitter", "", "/access/users/u-1?given=g-9"},
		"from the user":                     {toAda + "&of=user:u-1&role=auditor", "", "/access/users/u-1?given=g-9"},
		"from Roles":                        {toAda + "&role=auditor", "", "/access/users/u-1?given=g-9"},
		"a service account":                 {service + "&role=auditor&role=submitter", "", "/access/accounts/u-5?given=g-9&given=g-9"},
		"a group":                           {"group_chosen=" + opsEntry + "&role=auditor", "201 " + aGroup, "/access/groups/grp_1?given=g-9"},
		"a group without a page of its own": {"group_chosen=" + opsEntry + "&role=auditor", "", "/access/roles/auditor?given=g-9"},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, give: `201 {"id":"g-9"}`})
		if tt.answer != "" {
			f.answers[give] = tt.answer
		}
		if w := send(h, "/access/new", values(t, tt.form)); w.Header().Get("Location") != tt.want {
			t.Errorf("%s: %d to %q", name, w.Code, w.Header().Get("Location"))
		}
	}

	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, listGrants: grants(g("g-9", "auditor", "ops", ""), g("g-8", "submitter", "ops", ""), g("g-7", "releaser", "other", "")),
		"GET /api/v1/groups/grp_1": `200 {"id":"grp_1","name":"ops","display_name":"Ops","seen":true}`, findUsers: noGrants,
	})
	page := text(ask(h, "GET", "/access/groups/grp_1?given=g-9&given=g-8&given=g-7"))
	has(t, "group", page, "Assigned: Auditor (built-in, no end) and Submitter (built-in, no end)")
}

// Without scripts, the form still says which role is not limited, and that the last day counts for all.
func TestSeveralRolesOnThePage(t *testing.T) {
	h, _ := assignUI(t, noGrants)
	page := ask(h, "GET", "/access/new?role=rol_2")
	has(t, "page", page.Body.String(), `<input type="checkbox" name="role" value="rol_2" checked`)
	has(t, "page", text(page), "Auditor Built-in Reads the audit trail Not limited", "Desk See all files, Release files, Change the policy, Read the audit events Service accounts can't release files Not limited: Change the policy, Read the audit events",
		"Last day for all chosen roles , optional", "Night shift Rejects files See all files, Reject files Uploads from")
}
