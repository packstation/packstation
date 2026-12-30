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
	for role, id := range map[string]string{"submitter": "g-1", "releaser": "g-2", "auditor": "g-3", "self_release": "g-4", "automatic_release": "g-5"} {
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
	page := assigned(t, h, "role=auditor&role=releaser&own=yes&until=2026-12-27").Body.String()
	has(t, "kept", page, `value="auditor" checked`, `value="releaser" checked`, `name="own" value="yes" checked`)
	hasNot(t, "kept", page, `value="submitter" checked`)
}

func TestSeveralRoles(t *testing.T) {
	const none, day = `"expires_at":null}`, `"expires_at":"2027-01-01T00:00:00+01:00"`
	const who = `","user_id":"u-1",`
	for name, tt := range map[string]struct{ form, want string }{
		"two":   {"role=auditor&role=submitter", `POST {"role":"submitter` + who + none + "\n" + `POST {"role":"auditor` + who + none},
		"twice": {"role=auditor&role=auditor", `POST {"role":"auditor` + who + none},
		"all have the last day": {"role=auditor&role=releaser&own=yes&until=2026-12-31", `POST {"role":"releaser` + who + day + "}\n" + `POST {"role":"auditor` + who + day + "}\n" +
			`POST {"role":"self_release` + who + day + "}"},
		"only some can be limited": {"role=submitter&role=auditor&role=rol_1&version.rol_1=3&role=releaser&limit=some&from_chosen=" + opsEntry,
			`POST {"role":"releaser` + who + `"expires_at":null,"uploads_from":{"groups":["ops"],"users":[]}}` + "\n" +
				`POST {"role":"rol_1","role_version":3,"user_id":"u-1","expires_at":null,"uploads_from":{"groups":["ops"],"users":[]}}` + "\n" +
				`POST {"role":"submitter` + who + none + "\n" + `POST {"role":"auditor` + who + none},
		"both extra rights once": {"role=releaser&role=security_officer&role=admin&own=yes&auto=yes", `POST {"role":"releaser` + who + none + "\n" + `POST {"role":"security_officer` + who + none + "\n" +
			`POST {"role":"admin` + who + none + "\n" + `POST {"role":"self_release` + who + none + "\n" + `POST {"role":"automatic_release` + who + none},
		"an extra right of none of them": {"role=auditor&role=submitter&own=yes&auto=yes", `POST {"role":"submitter` + who + none + "\n" + `POST {"role":"auditor` + who + none},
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
	const three = "role=submitter&role=releaser&role=auditor&own=yes"
	h, f := assignUI(t, noGrants)
	at, worked := eachRole("releaser", "201 "+aUserGrant("g-2", "releaser", "u-1", "Ada", ""))
	f.each[at] = broken
	w := assigned(t, h, three)
	says := text(w)
	has(t, "half way", says, "Only a part is saved Saved Submitter (no end) Not saved Releaser, Auditor and Own uploads The database does not answer.", "Retry Back")
	if strings.HasPrefix(says, "Not saved") || strings.Count(says, "Not saved") != 1 || w.Code != http.StatusServiceUnavailable {
		t.Errorf("half way: %d %s", w.Code, says)
	}
	page := w.Body.String()
	has(t, "half way", page, `value="submitter" checked`, `value="releaser" checked`, `value="auditor" checked`, `name="own" value="yes" checked`)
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
	has(t, "a mistake on the next try", says, "Only a part is saved Saved Submitter (no end) This day has passed")
	if hasNot(t, "a mistake on the next try", says, "Not saved"); f.changes() != "" {
		t.Error(f.changes())
	}

	f.each[at] = worked
	w = assigned(t, h, three+saved)
	const who = `","user_id":"u-1","expires_at":null}`
	if got, want := f.changes(), `POST {"role":"releaser`+who+"\n"+`POST {"role":"auditor`+who+"\n"+`POST {"role":"self_release`+who; got != want {
		t.Errorf("next try:\ngot  %s\nwant %s", got, want)
	}
	if to := w.Header().Get("Location"); to != "/access/users/u-1?given=g-1&given=g-2&given=g-3&given=g-4" {
		t.Errorf("next try: %d, to %q", w.Code, to)
	}

	// What was saved for somebody else, or is gone, does not count.
	for name, held := range map[string]string{"gone": noGrants, "of somebody else": grants(aUserGrant("g-1", "submitter", "u-2", "Uma", ""))} {
		f.answers[listGrants], f.got, f.bodies = held, nil, nil
		if assigned(t, h, "role=submitter"+saved); !strings.Contains(f.changes(), `"submitter"`) {
			t.Errorf("%s: %q", name, f.changes())
		}
	}

	// The extra right fails after the roles.
	h, f = assignUI(t, noGrants)
	at, _ = eachRole("self_release", "")
	f.each[at] = broken
	has(t, "extra right", text(assigned(t, h, three)), "Only a part is saved Saved Submitter (no end), Releaser (no end) and Auditor (no end) Not saved Own uploads The database does not answer.")

	// A role was deleted or changed, or the session has ended, after the first one was saved.
	for name, tt := range map[string]struct{ answer, want string }{
		"changed": {`409 {"code":"role_outdated","message":"m"}`, "Only a part is saved Saved Submitter (no end) Not saved Night shift (Custom) Night shift has changed. It now allows: See all files, Reject files."},
		"refused": {`422 {"code":"invalid","message":"no","fields":[{"field":"user_id","message":"No such user."}]}`, "Only a part is saved Saved Submitter (no end) Not saved Night shift (Custom) No such user."},
		"ended":   {"401 " + noOne, "Only a part is saved Saved Submitter (no end) Not saved Night shift (Custom) sign in"},
		"broken":  {`500 {"code":"internal"}`, "Only a part is saved Saved Submitter (no end) Not saved Night shift (Custom) This did not work"},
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
	has(t, "a part", text(assigned(t, h, roles+"&until=2026-12-30&from_chosen="+opsEntry)), "Only a part is saved Saved Releaser (until 30 Dec 2026, uploads from ops) Not saved Auditor")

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
	has(t, "user", text(ask(h, "GET", "/access/users/u-1?given=g-3&had=g-2")), "Assigned: Auditor (no end) Already there, not changed: Releaser (until 30 Dec 2026, uploads from ops)")

	// One that was there before the form is told in the same way.
	h, f = assignUI(t, grants(aUserGrant("g-3", "auditor", "u-1", "Ada", "")))
	at, _ := eachRole("auditor", "")
	f.each[at] = there
	at, _ = eachRole("security_officer", "")
	f.each[at] = broken
	has(t, "there", text(assigned(t, h, "role=submitter&role=auditor&role=security_officer")), "Saved Submitter (no end) Already there Auditor (no end) Not saved Security officer")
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
	if has(t, "nothing new", text(w), "Not saved Ada already has the roles Submitter and Auditor"); w.Code != http.StatusConflict {
		t.Errorf("nothing new: %d", w.Code)
	}
	has(t, "nothing new, one", text(assigned(t, h, "role=auditor")), "Not saved Ada already has the role Auditor")
	// Only the extra right is new.
	at, answer := eachRole("releaser", there)
	f.each[at], f.answers[listGrants] = answer, grants(aUserGrant("g-2", "releaser", "u-1", "Ada", ""))
	if to := assigned(t, h, "role=releaser&own=yes").Header().Get("Location"); to != "/access/users/u-1?given=g-4&had=g-2" {
		t.Errorf("only the extra right: to %q", to)
	}

	// The page of the user names both.
	f.answers[itsUser] = `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[` + strings.Join([]string{
		aUserGrant("g-3", "auditor", "u-1", "Ada", ""), aUserGrant("g-2", "releaser", "u-1", "Ada", ""), aUserGrant("g-1", "submitter", "u-1", "Ada", until), aUserGrant("g-8", "rol_1", "u-1", "Ada", ""),
	}, ",") + `]}`
	has(t, "user", text(ask(h, "GET", "/access/users/u-1?given=g-2&given=g-3&given=g-8&had=g-1")), "Assigned: Releaser (no end), Auditor (no end) and Night shift (Custom, no end) Already there, not changed: Submitter (until 30 Dec 2026)")
	has(t, "had, without an end", text(ask(h, "GET", "/access/users/u-1?given=g-2&had=g-3")), "Assigned: Releaser (no end) Already there, not changed: Auditor (no end)")
	hasNot(t, "unknown", text(ask(h, "GET", "/access/users/u-1?given=g-77&had=<b>")), "Assigned:", "Already there")
	hasNot(t, "later", text(ask(h, "GET", "/access/users/u-1")), "Assigned:")
}

// The tick of an extra right says what happens to it, on every way to the form. After saving, the page says it again.
func TestExtraRightsAreTold(t *testing.T) {
	const until = `,"expires_at":"2026-12-30T23:00:00Z"`
	h, f := assignUI(t, grants(aUserGrant("g-4", "self_release", "u-1", "Ada", until)))
	f.answers["DELETE /api/v1/grants/g-4"] = "204"
	page := ask(h, "GET", "/access/new?user=u-1")
	has(t, "opened from the user", text(page), "Not limited: for every role that can release files Already assigned, until 30 Dec 2026 Will be revoked Automatic releases")
	has(t, "opened from the user", page.Body.String(), `data-given="own">`, `data-given="auto" hidden>`)
	const ada = `kind=user&user_chosen={"group":false,"id":"u-1","title":"Ada","own":"g-4","own_end":"until 30 Dec 2026"}`
	has(t, "after a mistake", send(h, "/access/new", values(t, ada+"&role=releaser&until=2026-12-01")).Body.String(), `data-given="own">`)

	// It is revoked, even if the form was opened on the page of the only role in it.
	for _, of := range []string{"", "&of=releaser"} {
		if to := send(h, "/access/new", values(t, ada+"&role=releaser"+of)).Header().Get("Location"); to != "/access/users/u-1?given=g-2&gone=self_release" {
			t.Errorf("revoked%s: to %q", of, to)
		}
	}
	has(t, "revoked", text(ask(h, "GET", "/access/users/u-1?given=g-2&gone=self_release&gone=admin&gone=<b>")), "Revoked: Own uploads")
	// "Assigned" on the page of the role would be wrong if only the extra right is new.
	hh, ff := assignUI(t, grants(aUserGrant("g-2", "releaser", "u-1", "Ada", "")))
	at, _ := eachRole("releaser", "")
	ff.each[at] = there
	if to := assigned(t, hh, "of=releaser&role=releaser&own=yes").Header().Get("Location"); to != "/access/users/u-1?given=g-4&had=g-2" {
		t.Errorf("from the role, which was there: to %q", to)
	}
	// It stays, with its own last day.
	at, _ = eachRole("self_release", "")
	f.each[at] = there
	if to := send(h, "/access/new", values(t, ada+"&role=releaser&own=yes")).Header().Get("Location"); to != "/access/users/u-1?given=g-2&had=g-4" {
		t.Errorf("stays: to %q", to)
	}
	at, _ = eachRole("releaser", "")
	f.each[at], f.answers[listGrants] = there, grants(aUserGrant("g-2", "releaser", "u-1", "Ada", ""), aUserGrant("g-4", "self_release", "u-1", "Ada", until))
	if to := send(h, "/access/new", values(t, ada+"&role=releaser&role=auditor&own=yes")).Header().Get("Location"); to != "/access/users/u-1?given=g-3&had=g-2&had=g-4" {
		t.Errorf("stays, with a new role: to %q", to)
	}
	at, _ = eachRole("security_officer", "")
	f.each[at] = there
	if to := send(h, "/access/new", values(t, ada+"&role=releaser&role=security_officer&own=yes&auto=yes")).Header().Get("Location"); to != "/access/users/u-1?given=g-5&had=g-2&had=g-4" {
		t.Errorf("stays, and nothing was sent for it: to %q", to)
	}
	f.answers[itsUser] = `200 {"user":{"id":"u-1","name":"Ada","source":"https://sso"},"grants":[` + aUserGrant("g-4", "self_release", "u-1", "Ada", until) + `]}`
	has(t, "stays", text(ask(h, "GET", "/access/users/u-1?had=g-4")), "Already there, not changed: Own uploads (until 30 Dec 2026)")
	hasNot(t, "not true", text(ask(h, "GET", "/access/users/u-1?gone=self_release")), "Revoked: ")

	// What the API revokes with a role is told as well.
	h, _ = assignUI(t, grants(aUserGrant("g-1", "releaser", "u-1", "Ada", `,"expires_at":"2026-12-20T00:00:00Z"`), aUserGrant("g-4", "self_release", "u-1", "Ada", "")))
	if to := assigned(t, h, "role=releaser&ends=g-4").Header().Get("Location"); to != "/access/users/u-1?given=g-2&gone=self_release" {
		t.Errorf("left over: to %q", to)
	}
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
	has(t, "group", page, "Assigned: Auditor (no end) and Submitter (no end)")
}

// The API deletes an extra right that is left from another role, and the order of the new roles decides whether that happens.
func TestSeveralRolesEndAnExtraRight(t *testing.T) {
	first, second := aRole("rol_4", "Alone", "submissions:release", "submissions:release-own"), aRole("rol_5", "Both", "submissions:release")
	const all = "&role=rol_4&version.rol_4=1&role=rol_5&version.rol_5=1"
	h, f, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(first, second), give: `201 {"id":"g-9"}`,
		listGrants: grants(aUserGrant("g-7", "self_release", "u-1", "Ada", "")), // it came first, so it is not left over
	})
	try := func(form string) string {
		f.got, f.bodies = nil, nil
		return text(send(h, "/access/new", values(t, toAda+form)))
	}
	// Alone does not keep the right, but it shows that there was a use for it. So Both ends it.
	if has(t, "both", try(all), "Not saved yet Own uploads Revoked from Ada"); f.changes() != "" {
		t.Error(f.changes())
	}
	if hasNot(t, "told", try(all+"&ends=g-7"), "Not saved yet"); strings.Count(f.changes(), "POST") != 2 {
		t.Error(f.changes())
	}
	if try(all + "&own=yes"); !strings.HasSuffix(f.changes(), `POST {"role":"self_release","user_id":"u-1","expires_at":null}`) { // it is given again
		t.Error(f.changes())
	}
	// Who takes the tick out knows it.
	const ticked = `kind=user&user_chosen={"group":false,"id":"u-1","title":"Ada","own":"g-7"}`
	f.answers["DELETE /api/v1/grants/g-7"], f.got, f.bodies = `404 {"code":"not_found","message":"m"}`, nil, nil
	if w := send(h, "/access/new", values(t, ticked+all)); w.Code != http.StatusSeeOther {
		t.Errorf("the tick was taken out: %d %s", w.Code, text(w))
	}
	hasNot(t, "only one", try("&role=rol_4&version.rol_4=1"), "Not saved yet")
	hasNot(t, "one that keeps it comes first", try(all+"&role=releaser"), "Not saved yet")
}

// Without scripts, the form still says which role is not limited, and that the last day counts for all.
func TestSeveralRolesOnThePage(t *testing.T) {
	h, _ := assignUI(t, noGrants)
	page := ask(h, "GET", "/access/new?role=rol_2")
	has(t, "page", page.Body.String(), `<input type="checkbox" name="role" value="rol_2" checked`, `name="own" value="yes" data-unlimited="Own uploads: for every role that can release files"`, `name="auto" value="yes" data-unlimited="Automatic releases"`)
	has(t, "page", text(page), "Auditor Reads the audit trail Not limited", "Desk See all files, Release files, Change the policy, Read the audit events Service accounts can't release files Not limited: Change the policy, Read the audit events",
		"Own uploads Releases own uploads without a second review Not limited: for every role that can release files Already assigned, Will be revoked Automatic releases",
		"Last day for all chosen roles , optional", "Night shift Rejects files See all files, Reject files")
	hasNot(t, "the warning is below the name", page.Body.String(), `</svg>Own uploads`, `</svg>Automatic releases`)
	has(t, "nobody is chosen", page.Body.String(), `data-given="own" hidden>`, `data-given="auto" hidden>`)
	if n := strings.Count(page.Body.String(), `name="own"`); n != 1 {
		t.Errorf("%d ticks for own uploads", n)
	}
}
