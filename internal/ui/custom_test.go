package ui

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	nightRole = `{"id":"rol_1","name":"Night shift","description":"Rejects files","custom":true,"permissions":["submissions:read","submissions:reject"],"version":3,"updated_by":{"id":"u-9","name":"Jane Miller","source":"local"}}`
	nightEdit = "/access/roles/rol_1/edit"
)

// night is the draft of the role without a change.
func night(more ...string) url.Values {
	v := url.Values{"draft": {"yes"}, "name": {"Night shift"}, "what": {"Rejects files"}, "version": {"3"}, "can": {"submissions:read", "submissions:reject"}}
	for pair := range slices.Chunk(more, 2) {
		if v[pair[0]] = strings.Split(pair[1], ","); pair[0] == "can" && pair[1] == "" {
			v.Del("can") // a browser sends nothing for boxes without a tick
		}
	}
	return v
}

func asked(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	_, q, ok := strings.Cut(w.Body.String(), "<dialog open")
	if !ok {
		t.Errorf("no question in\n%s", text(w))
	}
	return strings.Join(strings.Fields(tags.ReplaceAllString("<dialog"+q, " ")), " ")
}

func TestAddRole(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anAdmin, listGrants: noGrants, "GET /api/v1/roles": roles(nightRole), "POST /api/v1/roles": "201 " + nightRole}
	h, api, _ := newUI(t, answers)
	const at = "/access/roles/new"

	empty := ask(h, "GET", at)
	has(t, "form", text(empty), "Add a role Name Description, optional Start from No permissions Submitter (built-in) Releaser (built-in) Auditor (built-in) Security officer (built-in) Admin (built-in) Night shift Submissions Upload files",
		"Release own uploads No second review", "Only the role Admin can manage users, groups, service accounts and roles Add role Back")
	_, main, _ := strings.Cut(empty.Body.String(), "<main")
	hasNot(t, "form", main, " checked", `value="access:manage"`)
	copied := ask(h, "GET", at+"?from=releaser").Body.String()
	has(t, "copy", copied, `<option value="releaser" data-can="submissions:read submissions:release `, ` selected>Releaser`, `value="submissions:release" data-needs="submissions:read releases:read" checked`,
		"Needed for: Release files, Reject files, Scan again, See all releases")
	hasNot(t, "copy", copied, `value="submissions:create" data-needs="submissions:read-own" checked`)

	for name, tt := range map[string]struct{ form, want string }{
		"what it needs comes with it":   {"name=Desk&can=submissions:release-own", `{"name":"Desk","description":"","permissions":["submissions:release-own","submissions:release","submissions:read","releases:read"]}`},
		"without scripts, a copy":       {"name=Desk&what=x&from=auditor", `{"name":"Desk","description":"x","permissions":["audit:read"]}`},
		"the ticks count, not the copy": {"name=Desk&from=auditor&can=submissions:create", `{"name":"Desk","description":"","permissions":["submissions:create","submissions:read-own"]}`},
		"never access":                  {"name=Desk&from=admin&can=access:manage&can=audit:read", `{"name":"Desk","description":"","permissions":["audit:read"]}`},
	} {
		api.got, api.bodies = nil, nil
		w := send(h, at, values(t, tt.form))
		if w.Header().Get("Location") != "/access/roles/rol_1?added=yes" || api.changes() != "POST /api/v1/roles"+tt.want {
			t.Errorf("%s: %s, %s", name, w.Header().Get("Location"), api.changes())
		}
	}
	has(t, "added", text(ask(h, "GET", "/access/roles/rol_1?added=yes")), "Role added")

	api.got, api.bodies = nil, nil
	w := send(h, at, values(t, "name=night+SHIFT"))
	has(t, "mistakes", text(w), "Not saved There is a role with this name Choose at least one permission")
	has(t, "mistakes", text(send(h, at, values(t, "name=+&can=audit:read"))), "Not saved Enter a name")
	if w.Code != 422 || api.changes() != "" {
		t.Errorf("mistakes: %d, %s", w.Code, api.changes())
	}
	for answer, want := range map[string]string{
		`422 {"code":"invalid","message":"no","fields":[{"field":"name","message":"This name is reserved."},{"field":"description","message":"Too long."}]}`: "Not saved This name is reserved. Too long. Name",
		`409 {"code":"limit_reached","message":"There can be 100 custom roles."}`:                                                                            "Not saved There can be 100 custom roles.",
	} {
		answers["POST /api/v1/roles"] = answer
		w := send(h, at, values(t, "name=Desk&can=audit:read"))
		has(t, answer, text(w), want)
		has(t, answer, w.Body.String(), `value="Desk"`, `value="audit:read" data-needs="" checked`, " data-unsaved")
	}
}

func TestEditCustomRole(t *testing.T) {
	limited := g("g-1", "rol_1", "ops", `,"created_by":{"id":"u-9","name":"Jane Miller","source":"local"},"uploads_from":{"groups":[{"name":"lab"}],"users":[]}`)
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole),
		listGrants:                grants(limited, g("g-2", "rol_1", "desk", "")),
		"PUT /api/v1/roles/rol_1": "200 " + nightRole, "DELETE /api/v1/grants/g-2": "204 ",
	}
	h, api, _ := newUI(t, answers)

	page := ask(h, "GET", nightEdit).Body.String()
	has(t, "form", page, `value="Night shift"`, `value="Rejects files"`, `name="version" value="3"`, `value="submissions:reject" data-needs="submissions:read" checked`, `name="ask" value="yes"`)
	hasNot(t, "form", page, "data-unsaved", `id="from"`)
	has(t, "draft", ask(h, "GET", nightEdit+"?"+night("name", "Late").Encode()).Body.String(), "data-unsaved", `value="Late"`)
	if to := ask(h, "GET", nightEdit+"?"+night("ask", "yes").Encode()).Header().Get("Location"); to != "/access/roles/rol_1" {
		t.Errorf("no change: %s", to)
	}

	in := night("name", "Late shift", "what", "", "can", "submissions:read,submissions:release-own,audit:read,submissions:create,components:manage", "revoke", "g-2", "ask", "yes")
	w := ask(h, "GET", nightEdit+"?"+in.Encode())
	has(t, "question", asked(t, w), "Save Night shift? 1 group has this role. The change applies immediately Not limited: Manage workers, Read the audit events 1 assignment of this role is only for certain uploads",
		"New name Late shift New description None Permissions added Upload files See own uploads Release files Release own uploads No second review See all releases Manage workers With a worker, somebody can read every file that waits for a scan, and report it as clean Read the audit events",
		"Permissions removed Reject files Revoked from desk Save Back")
	has(t, "way back", w.Body.String(), "can=audit%3Aread", "name=Late&#43;shift", `<input type="hidden" name="can" value="submissions:release">`)
	hasNot(t, "nobody is limited", asked(t, ask(h, "GET", nightEdit+"?"+night("can", "submissions:read,submissions:reject,audit:read", "revoke", "g-1", "ask", "yes").Encode())), "Not limited")

	has(t, "mistakes", text(ask(h, "GET", nightEdit+"?"+night("name", "Releaser", "can", "", "ask", "yes").Encode())), "Not saved There is a role with this name Choose at least one permission")

	save := func(in url.Values) *httptest.ResponseRecorder {
		api.got, api.bodies = nil, nil
		return saveRole(h, nightEdit, in)
	}
	w = save(night("name", "Late shift", "can", "submissions:read,submissions:reject,submissions:retry", "revoke", "g-2"))
	if to := w.Header().Get("Location"); to != "/access/roles/rol_1?saved=3" {
		t.Errorf("saved: %s", to)
	}
	if got := api.changes(); got != "DELETE /g-2\nPUT /api/v1/roles/rol_1"+`{"name":"Late shift","description":"Rejects files","permissions":["submissions:read","submissions:reject","submissions:retry"]}` {
		t.Errorf("saved: %s", got)
	}
	if last := api.got[len(api.got)-1]; last.URL.RawQuery != "replaces=3" {
		t.Errorf("version: %s", last.URL)
	}
	if save(night("revoke", "g-2")); api.changes() != "DELETE /g-2" {
		t.Errorf("only the list: %s", api.changes())
	}
	w = save(night("name", "", "revoke", "g-2"))
	if has(t, "nothing is revoked after a mistake", text(w), "Not saved Enter a name"); api.changes() != "" || w.Code != 422 {
		t.Errorf("mistake: %d %s", w.Code, api.changes())
	}
	has(t, "still marked", w.Body.String(), `name="revoke" value="g-2" aria-label="Revoke Night shift from desk" checked`)

	// Somebody else has changed the role.
	w = save(night("version", "2", "name", "Late shift", "revoke", "g-2"))
	if has(t, "outdated", text(w), "Not saved, Night shift was changed by Jane Miller (Local) You can compare the versions before you save"); api.changes() != "" || w.Code != 409 {
		t.Errorf("outdated: %d %s", w.Code, api.changes())
	}
	has(t, "outdated", w.Body.String(), `value="Late shift"`, `name="version" value="3"`)
	has(t, "outdated question", text(ask(h, "GET", nightEdit+"?"+night("version", "2", "name", "Late", "ask", "yes").Encode())), "Not saved, Night shift was changed by Jane Miller")

	// What the API says, after the list was saved.
	for answer, want := range map[string]string{
		`409 {"code":"grant_in_the_way","message":"m","reason":"limit","grant":` + limited + `}`:              "Nothing was saved ops has this role only for uploads from lab. Keep at least one permission for files, or change that assignment first.",
		`409 {"code":"grant_in_the_way","message":"m","reason":"everyone"}`:                                   "Nothing was saved Everyone has this role. It can only contain: Upload files, See own uploads, Withdraw own uploads.",
		`422 {"code":"invalid","message":"m","fields":[{"field":"name","message":"This name is reserved."}]}`: "Not saved This name is reserved.",
		`500 {"code":"internal","message":"m"}`:                                                               "Nothing was saved Try again",
	} {
		answers["PUT /api/v1/roles/rol_1"] = answer
		w := save(night("name", "Late shift"))
		has(t, answer, text(w), want)
		has(t, answer, w.Body.String(), `value="Late shift"`)
		has(t, "partly, "+answer, text(save(night("name", "Late shift", "revoke", "g-2"))), "Only 1 change saved")
	}
	answers["PUT /api/v1/roles/rol_1"] = `404 {"code":"not_found","message":"m"}`
	if to := save(night("name", "Late shift")).Header().Get("Location"); to != toDeleted {
		t.Errorf("deleted: %s", to)
	}
	answers["GET /api/v1/roles"] = roles()
	answers[listGrants] = noGrants
	for name, w := range map[string]*httptest.ResponseRecorder{"save": save(night()), "question": ask(h, "GET", nightEdit+"?"+night("ask", "yes").Encode())} {
		if to := w.Header().Get("Location"); to != toDeleted {
			t.Errorf("deleted before, %s: %s", name, to)
		}
	}
	has(t, "deleted", text(ask(h, "GET", toDeleted)), "Not saved, this role was deleted")
}

// Nobody has the role, so Save asks nobody, except after a change of somebody else.
// Save does only what the question has said.
func TestSaveAsksAgain(t *testing.T) {
	desk, lab := g("g-2", "rol_1", "desk", ""), g("g-3", "rol_1", "lab", "")
	answers := map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole), listGrants: grants(desk), "PUT /api/v1/roles/rol_1": "200 " + nightRole, "DELETE /api/v1/grants/g-2": "204 "}
	h, api, _ := newUI(t, answers)
	draft := func(more ...string) url.Values {
		return night(append([]string{"can", "submissions:read,submissions:reject,submissions:retry"}, more...)...)
	}
	shown := func(in url.Values) string {
		in.Set("ask", "yes")
		return seenIn(ask(h, "GET", nightEdit+"?"+in.Encode()).Body.String())
	}
	try := func(name string, in url.Values, seen string, saves bool) string {
		t.Helper()
		api.got, api.bodies = nil, nil
		in.Set("seen", seen)
		w := send(h, nightEdit, in)
		if saves != (w.Code == http.StatusSeeOther) || saves != (api.changes() != "") {
			t.Errorf("%s: %d %s", name, w.Code, api.changes())
		}
		if saves {
			return ""
		}
		q := asked(t, w)
		has(t, name, w.Body.String(), `<dialog open id="question" aria-labelledby="question-h" data-from="save" data-renews>`, "<strong>Not saved, ")
		if again := send(h, nightEdit, url.Values{"seen": {seenIn(w.Body.String())}, "name": in["name"], "what": in["what"], "version": in["version"], "can": in["can"], "revoke": in["revoke"]}); again.Code != http.StatusSeeOther {
			t.Errorf("%s: the second answer does not save: %d", name, again.Code)
		}
		return q
	}
	seen := shown(draft())
	try("as shown", draft(), seen, true)
	has(t, "nothing was shown", try("nothing was shown", draft(), "", false), "Not saved, this has changed in the meantime", "1 group has this role", "Permissions added Scan again")
	try("another permission than shown", night("can", "submissions:read,submissions:reject,audit:read"), seen, false)
	try("another name than shown", draft("name", "Late"), seen, false)
	try("something else is revoked", draft("revoke", "g-2"), seen, false)

	answers[listGrants] = grants(desk, lab)
	has(t, "somebody got the role", try("somebody got the role", draft(), seen, false), "Not saved, the role was assigned or revoked in the meantime", "2 groups have this role")
	many := []string{desk}
	for i := range 6000 {
		many = append(many, g("g-9"+strconv.Itoa(i), "rol_1", "group "+strconv.Itoa(i), ""))
	}
	answers[listGrants] = grants(many...)
	if seen := shown(draft()); len(seen) > 200 {
		t.Errorf("the form grows with the number of people: %d", len(seen))
	}
	answers[listGrants] = grants(desk)

	// Nobody had the role when the form was opened, so there was no question.
	answers["GET /api/v1/roles"], answers[listGrants] = roles(nightRole), noGrants
	try("nobody has it", draft(), "", true)
	has(t, "nobody has it", ask(h, "GET", nightEdit).Body.String(), `data-stays="`+nightEdit+`"`) // a mistake stays on the page
}

// Whatever the question says, Save asks again if it was not in the one that this person has seen.
func TestSaveAsksAboutEverything(t *testing.T) {
	const (
		notMe      = `200 {"id":"u-1","name":"Ada","groups":[{"name":"lab"}],"permissions":["access:manage"]}`
		admin, sub = "/access/roles/admin/edit", "/access/roles/submitter/edit"
	)
	desk, ops := g("g-2", "rol_1", "desk", ""), g("g-3", "admin", "ops", "")
	eve := aUserGrant("g-4", "admin", "u-4", "Eve", "")
	for name, tt := range map[string]struct {
		path        string
		shown, sent url.Values
		before, now []string // the grants
		meBefore    string
		want        string
	}{
		"another name":           {path: nightEdit, shown: night("name", "Late"), sent: night("name", "Later"), before: []string{desk}, want: "New name Later"},
		"another description":    {path: nightEdit, shown: night("what", "a"), sent: night("what", "b"), before: []string{desk}, want: "New description b"},
		"another one is removed": {path: nightEdit, shown: night("name", "Late"), sent: night("name", "Late", "can", "submissions:read"), before: []string{desk}, want: "Permissions removed Reject files"},
		"one group, twice":       {path: nightEdit, shown: night("name", "Late"), sent: night("name", "Later"), before: []string{desk, g("g-8", "rol_1", "desk", `,"uploads_from":{"groups":[{"name":"lab"}],"users":[]}`)}, want: "1 group has this role"},
		"a limit since then":     {path: nightEdit, shown: night("can", "submissions:read,submissions:reject,audit:read"), sent: night("can", "submissions:read,submissions:reject,audit:read"), before: []string{desk}, now: []string{g("g-2", "rol_1", "desk", `,"uploads_from":{"groups":[{"name":"lab"}],"users":[]}`)}, want: "Not limited: Read the audit events 1 assignment of this role is only for certain uploads"},
		"another one is revoked": {path: admin, shown: values(t, "revoke=g-3"), sent: values(t, "revoke=g-3&revoke=g-4"), before: []string{ops, eve, g("g-9", "admin", "b", ""), aUserGrant("g-0", "admin", "u-5", "Bob", "")}, want: "Revoked from ops Eve"},
		"the last admin by now":  {path: admin, shown: values(t, "revoke=g-3"), sent: values(t, "revoke=g-3"), before: []string{ops, eve}, now: []string{ops}, want: "Nobody is an admin after this"},
		"I am in the group now":  {path: admin, shown: values(t, "revoke=g-3"), sent: values(t, "revoke=g-3"), before: []string{g("g-3", "admin", "research/admins", ""), eve}, meBefore: notMe, want: "You lose the role Admin"},
		"everyone gets it":       {path: sub, shown: values(t, "revoke=g-1"), sent: values(t, "revoke=g-1&everyone=yes"), before: []string{g("g-1", "submitter", "ops", "")}, want: "Assigned to Everyone"},
	} {
		answers := map[string]string{"GET /api/v1/me": cmp.Or(tt.meBefore, anAdmin), "GET /api/v1/roles": roles(nightRole), sources: everyoneIn, listGrants: grants(tt.before...)}
		h, api, _ := newUI(t, answers)
		shown := url.Values{"draft": {"yes"}, "ask": {"yes"}}
		for key, v := range tt.shown {
			shown[key] = v
		}
		seen := seenIn(ask(h, "GET", tt.path+"?"+shown.Encode()).Body.String())
		if seen == "" {
			t.Errorf("%s: no question before", name)
		}
		answers["GET /api/v1/me"] = anAdmin
		if tt.now != nil {
			answers[listGrants] = grants(tt.now...)
		}
		tt.sent.Set("seen", seen)
		w := send(h, tt.path, tt.sent)
		if w.Code != http.StatusConflict || api.changes() != "" {
			t.Errorf("%s: %d %s", name, w.Code, api.changes())
		}
		has(t, name, asked(t, w), "Not saved, ", tt.want)
	}
}

// Somebody else has changed the role while the form was open. What this person has not touched is as the other one saved it.
func TestMergeRole(t *testing.T) {
	const reject = "submissions:read,submissions:reject"
	was := func(name, what, can string) url.Values {
		return url.Values{"was.name": {name}, "was.what": {what}, "was.can": strings.Split(can, ",")}
	}
	opened := was("Night shift", "Rejects files", reject)
	for name, tt := range map[string]struct {
		was                   url.Values
		mine                  []string
		now                   string // the role as the other one saved it
		name, what, can, says string
		question              string
	}{
		"different fields": {opened, []string{"can", reject + ",audit:read"}, `"name":"Late","description":"Other","permissions":["submissions:read","submissions:reject","submissions:retry"]`,
			"Late", "Other", reject + ",submissions:retry,audit:read", "Your changes are kept New name: Late New description: Other Added: Scan again Name", "immediately Permissions added Read the audit events Save"},
		"they took one out": {opened, []string{"name", "Mine"}, `"name":"Night shift","description":"Rejects files","permissions":["submissions:read"]`,
			"Mine", "Rejects files", "submissions:read", "Your changes are kept Removed: Reject files Name", "New name Mine Save"},
		"both wrote a name": {opened, []string{"name", "Mine", "what", "My text"}, `"name":"Late","description":"","permissions":["submissions:read","submissions:reject"]`,
			"Mine", "My text", reject, "Your changes are kept Name Saved in the meantime: Late Description, optional Saved in the meantime: None", "New name Mine New description My text Save"},
		"both wrote the same": {opened, []string{"name", "Late", "can", reject + ",audit:read"}, `"name":"Late","description":"Rejects files","permissions":["submissions:read","submissions:reject"]`,
			"Late", "Rejects files", reject + ",audit:read", "", "immediately Permissions added Read the audit events Save"},
		// These values come from the browser. Whatever they are, the question says all that Save changes.
		"no values": {nil, []string{"can", reject + ",audit:read"}, `"name":"Late","description":"Other","permissions":["submissions:read","submissions:reject","submissions:retry"]`,
			"Night shift", "Rejects files", reject + ",audit:read", "You can compare the versions before you save", "New name Night shift New description Rejects files Permissions added Read the audit events Permissions removed Scan again Save"},
		"wrong values": {was("Wrong", "Wrong", "audit:read,policy:manage"), []string{"can", reject + ",audit:read"}, `"name":"Late","description":"Other","permissions":["submissions:read","policy:manage"]`,
			"Night shift", "Rejects files", reject, "", "New name Night shift New description Rejects files Permissions added Reject files Permissions removed Change the policy Save"},
		"wrong values, as typed": {was("Mine", "", "audit:read"), []string{"name", "Mine", "can", "submissions:read,audit:read"}, `"name":"Late","description":"Other","permissions":["submissions:read","submissions:reject"]`,
			"Late", "Rejects files", "submissions:read,submissions:reject", "", "New description Rejects files Save"},
		// See all releases is taken out, and the other one has added something that needs See all releases.
		"it comes back": {was("Night shift", "Rejects files", "submissions:read,releases:read"), []string{"can", "submissions:read,audit:read"}, `"name":"Night shift","description":"Rejects files","permissions":["submissions:read","submissions:release","releases:read"]`,
			"Night shift", "Rejects files", "submissions:read,submissions:release,releases:read,audit:read", "Your other changes are kept Added: Release files Not removed: See all releases. Needed for: Release files Name", "immediately Permissions added Read the audit events Save"},
		// The other one has taken it out, but Release files needs it.
		"it stays": {was("Night shift", "Rejects files", "submissions:read,releases:read"), []string{"can", "submissions:read,submissions:release,releases:read"}, `"name":"Late","description":"Rejects files","permissions":["submissions:read"]`,
			"Late", "Rejects files", "submissions:read,submissions:release,releases:read", "Your changes are kept New name: Late Not removed: See all releases. Needed for: Release files Name", "immediately Permissions added Release files See all releases Save"},
		"unknown permissions": {was("Night shift", "Rejects files", "access:manage,x"), []string{"can", reject + ",access:manage"}, `"name":"Night shift","description":"Rejects files","permissions":["submissions:read"]`,
			"Night shift", "Rejects files", reject, "", "immediately Permissions added Reject files Save"},
	} {
		answers := map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(g("g-2", "rol_1", "desk", "")), "PUT /api/v1/roles/rol_1": "200 " + nightRole,
			"GET /api/v1/roles": roles(`{"id":"rol_1","custom":true,"version":4,"updated_by":{"id":"u-9","name":"Jane","source":"local"},` + tt.now + `}`)}
		h, api, _ := newUI(t, answers)
		in := night(tt.mine...)
		for key, v := range tt.was {
			in[key] = v
		}
		for _, w := range []*httptest.ResponseRecorder{send(h, nightEdit, in), ask(h, "GET", nightEdit+"?ask=yes&"+in.Encode())} {
			page := w.Body.String()
			has(t, name, text(w), "Not saved, ", "was changed by Jane (Local) "+tt.says)
			has(t, name, page, `name="name" type="text" autocomplete="off" maxlength="60" value="`+tt.name+`"`, `maxlength="200" value="`+tt.what+`"`, `name="version" value="4"`)
			var can []string
			for _, box := range strings.Split(page, `name="can" value="`)[1:] {
				if id, rest, _ := strings.Cut(box, `"`); strings.Contains(rest[:strings.Index(rest, ">")], " checked") {
					can = append(can, id)
				}
			}
			if strings.Join(can, ",") != tt.can {
				t.Errorf("%s: ticked %v, want %s", name, can, tt.can)
			}
		}
		if name == "both wrote a name" {
			has(t, name, send(h, nightEdit, in).Body.String(), `value="Mine" aria-describedby="name-now">`, `id="name-now">Saved in the meantime: Late`, `value="My text" aria-describedby="what-now">`, `id="what-now">Saved in the meantime: None`)
		}
		if api.changes() != "" {
			t.Errorf("%s: %s", name, api.changes())
		}
		// The next Save asks with the values of the form, and does what it has said.
		next := url.Values{"name": {tt.name}, "what": {tt.what}, "version": {"4"}, "can": strings.Split(tt.can, ","), "was.name": {"x"}, "was.can": {"y"}, "draft": {"yes"}, "ask": {"yes"}}
		w := ask(h, "GET", nightEdit+"?"+next.Encode())
		has(t, name, asked(t, w), tt.question)
		next.Set("seen", seenIn(w.Body.String()))
		if to := send(h, nightEdit, next).Header().Get("Location"); !strings.Contains(to, "saved=") {
			t.Errorf("%s: %s", name, to)
		}
	}
}

func TestNothingLeftToSave(t *testing.T) {
	now := `{"id":"rol_1","name":"Night shift","description":"Rejects files","custom":true,"version":4,"permissions":["submissions:read","releases:read","submissions:release"]}`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(now), listGrants: grants(g("g-2", "rol_1", "desk", ""))})
	for name, tt := range map[string]struct{ was, can, says string }{
		"both have changed the same": {"submissions:read,releases:read", "submissions:read,releases:read,submissions:release", "Nothing left to save Added: Release files Name"},
		"it comes back":              {"submissions:read,releases:read", "submissions:read", "Nothing left to save Added: Release files Not removed: See all releases. Needed for: Release files Name"},
	} {
		in := night("can", tt.can, "was.name", "Night shift", "was.what", "Rejects files", "was.can", tt.was, "ask", "yes")
		has(t, name, text(ask(h, "GET", nightEdit+"?"+in.Encode())), "Night shift has changed "+tt.says)
		in.Set("revoke", "g-2")
		hasNot(t, name, text(ask(h, "GET", nightEdit+"?"+in.Encode())), "Nothing left to save")
	}
}

// Back in the browser after Save shows the draft again. It is no change of somebody else.
func TestBackAfterSave(t *testing.T) {
	role := func(by, can string) string {
		return roles(`{"id":"rol_1","name":"Night shift","description":"Rejects files","custom":true,"version":4,"updated_by":{"id":"` + by + `","name":"Ada Example","source":"local"},"permissions":["` + strings.ReplaceAll(can, ",", `","`) + `"]}`)
	}
	const was, saved = "submissions:read,submissions:reject", "submissions:read,submissions:reject,audit:read"
	draft := night("can", saved, "was.name", "Night shift", "was.what", "Rejects files", "was.can", was)
	answers := map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": role("u-1", saved), listGrants: grants(g("g-2", "rol_1", "desk", ""))}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", nightEdit+"?"+draft.Encode())
	has(t, "own", w.Body.String(), `name="version" value="4"`, `name="was.can" value="audit:read"`)
	hasNot(t, "own", w.Body.String(), "Not saved", "data-unsaved")
	if to := ask(h, "GET", nightEdit+"?ask=yes&"+draft.Encode()).Header().Get("Location"); to != "/access/roles/rol_1" {
		t.Errorf("own, with the question: %q", to)
	}
	answers["GET /api/v1/roles"] = role("u-9", saved)
	has(t, "somebody else", text(ask(h, "GET", nightEdit+"?"+draft.Encode())), "Not saved, Night shift was changed by Ada Example (Local) Nothing left to save")
	// In another tab, this person has added something that needs what this draft takes out.
	answers["GET /api/v1/roles"] = role("u-1", "submissions:read,submissions:release,releases:read")
	tab := night("can", "submissions:read", "was.name", "Night shift", "was.what", "Rejects files", "was.can", "submissions:read,releases:read")
	has(t, "another tab", text(ask(h, "GET", nightEdit+"?"+tab.Encode())), "Nothing left to save Added: Release files Not removed: See all releases")
}

func TestEditRoleOfNobody(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole), listGrants: noGrants})
	has(t, "nobody", ask(h, "GET", nightEdit).Body.String(), `id="save" type="submit" formmethod="post"`)
	has(t, "outdated", ask(h, "GET", nightEdit+"?"+night("version", "2").Encode()).Body.String(), `id="save" type="submit" name="ask"`)
}

// Release files ticks what it needs. Without it, that stays in the role, and the question says so.
func TestStillAllowed(t *testing.T) {
	releases := aRole("rol_1", "Night shift", "submissions:read", "submissions:release", "submissions:reject", "releases:read")
	answers := map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(releases), listGrants: grants(g("g-1", "rol_1", "ops", ""),
		aUserGrant("g-2", "rol_1", "u-1", "Uma", ""), strings.Replace(aUserGrant("g-3", "rol_1", "u-2", "Build", ""), `"https://sso"`, `"service"`, 1))}
	h, _, _ := newUI(t, answers)
	for can, want := range map[string]string{
		"submissions:read,submissions:reject,releases:read":  "Permissions removed Release files Still allowed See all releases Save",              // See all files is for Reject files
		"submissions:read,releases:read":                     "Permissions removed Release files Reject files Still allowed See all releases Save", // it needs See all files
		"submissions:read":                                   "Permissions removed Release files Reject files See all releases Still allowed See all files Save",
		"submissions:read,submissions:reject":                "Permissions removed Release files See all releases Save",
		"submissions:read,submissions:release,releases:read": "Permissions removed Reject files Save",
	} {
		has(t, can, asked(t, ask(h, "GET", nightEdit+"?"+night("version", "1", "can", can, "ask", "yes").Encode())), "1 group, 1 user and 1 service account have this role", want)
	}
	const services = "Service accounts can't"
	hasNot(t, "nothing new for the service account", text(ask(h, "GET", nightEdit+"?"+night("version", "1", "can", "submissions:read", "ask", "yes").Encode())), services)
	answers["GET /api/v1/roles"] = roles(aRole("rol_1", "Night shift", "submissions:read"))
	const more = "submissions:read,submissions:release,releases:read"
	has(t, "a service account cannot do it", asked(t, ask(h, "GET", nightEdit+"?"+night("version", "1", "can", more, "ask", "yes").Encode())), services+" release files")
	answers[listGrants] = grants(g("g-1", "rol_1", "ops", ""))
	hasNot(t, "no service account", asked(t, ask(h, "GET", nightEdit+"?"+night("version", "1", "can", more, "ask", "yes").Encode())), services)
}

// A role from before a permission needed another one: the form ticks that one too, and the question says that it is new.
func TestEditRoleWithoutWhatItNeeds(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(aRole("rol_1", "Night shift", "releases:read", "releases:revoke")), listGrants: grants(g("g-1", "rol_1", "ops", ""))}
	h, _, _ := newUI(t, answers)
	hasNot(t, "role", text(ask(h, "GET", "/access/roles/rol_1")), "See all files")
	w := ask(h, "GET", nightEdit)
	has(t, "form", w.Body.String(), `value="submissions:read" data-needs="" checked`)
	has(t, "question", asked(t, ask(h, "GET", nightEdit+"?"+night("version", "1", "can", "releases:read,releases:revoke", "ask", "yes").Encode())), "Permissions added See all files")
}

func TestDeleteRole(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole), listGrants: noGrants, "DELETE /api/v1/roles/rol_1": "204 "}
	h, _, _ := newUI(t, answers)
	const at = "/access/roles/rol_1"
	has(t, "question", asked(t, ask(h, "GET", at+"?delete")), "Delete Night shift? This cannot be undone Delete Keep")
	hasNot(t, "default", ask(h, "GET", "/access/roles/auditor?delete").Body.String(), "<dialog open")
	for _, answer := range []string{"204 ", `404 {"code":"not_found","message":"m"}`} {
		answers["DELETE /api/v1/roles/rol_1"] = answer
		if to := send(h, at+"/delete", nil).Header().Get("Location"); to != "/access?done=yes" {
			t.Errorf("%s: %s", answer, to)
		}
	}
	has(t, "deleted", text(ask(h, "GET", "/access?done=yes")), "Role deleted")
	answers["DELETE /api/v1/roles/rol_1"], answers[listGrants] = `409 {"code":"role_assigned","message":"m"}`, grants(g("g-1", "rol_1", "ops", ""))
	w := send(h, at+"/delete", nil)
	if has(t, "assigned", asked(t, w), "This role is assigned It can be deleted when nobody has it Back"); w.Code != http.StatusConflict {
		t.Errorf("assigned: %d", w.Code)
	}
	page := text(ask(h, "GET", at))
	has(t, "assigned", page, "Can be deleted when nobody has it. Revoke it in Edit")
	has(t, "to the list", ask(h, "GET", at).Body.String(), `href="/access/roles/rol_1/edit#who">Revoke it in Edit`)
	hasNot(t, "assigned", page, "Delete")

}

func TestAssignCustomRole(t *testing.T) {
	const (
		both    = `{"id":"rol_2","name":"Desk","description":"","custom":true,"permissions":["submissions:read","submissions:release","policy:manage","audit:read"],"version":7}`
		opsGets = "kind=group&group_chosen=" + opsEntry
	)
	answers := map[string]string{
		"GET /api/v1/me": anAdmin, "GET /api/v1/roles": roles(nightRole, both), listGrants: noGrants,
		"POST /api/v1/grants": `201 {"id":"g-9"}`, signInWays: bothWays, listLocal: noGrants, listUsers: noGrants,
	}
	h, api, _ := newUI(t, answers)
	page := ask(h, "GET", "/access/new?role=rol_2")
	has(t, "page", text(page), "Admin Built-in Everything, including releasing files, except own uploads Service accounts can't release files Not limited Desk See all files, Release files, Change the policy, Read the audit events Service accounts can't release files",
		"Night shift Rejects files See all files, Reject files Uploads from",
		"plus the policy and the forms Service accounts can't release files Not limited: Change the policy, Change the Parcel Form and the Approval Form")
	has(t, "page", page.Body.String(), `value="rol_2" checked data-limitable data-unlimited="Desk: Change the policy, Read the audit events"`, `name="version.rol_2" value="7"`,
		`value="releaser" data-limitable>`, `value="admin" data-unlimited="Admin (built-in)">`, `value="security_officer" data-limitable data-unlimited="Security officer (built-in): Change the policy, Change the Parcel Form and the Approval Form">`, `value="auditor" data-unlimited="Auditor (built-in)">`, `value="rol_1" data-limitable>`)

	give := func(form string) *httptest.ResponseRecorder {
		api.got, api.bodies = nil, nil
		return send(h, "/access/new", values(t, opsGets+form))
	}
	for name, tt := range map[string]struct{ form, want string }{
		"with a limit":   {"&role=rol_1&version.rol_1=3&limit=some&from_chosen=" + adaEntry, `POST {"role":"rol_1","role_version":3,"group":"ops","expires_at":null,"uploads_from":{"groups":[],"users":["u-1"]}}`},
		"a default role": {"&role=auditor&version.rol_1=3", `POST {"role":"auditor","group":"ops","expires_at":null}`},
	} {
		if w := give(tt.form); w.Code != http.StatusSeeOther || api.changes() != tt.want {
			t.Errorf("%s: %d %s", name, w.Code, api.changes())
		}
	}

	// Nobody gives more than they have seen.
	for _, version := range []string{"", "&version.rol_1=2"} {
		w := give("&role=rol_1" + version)
		has(t, "changed", text(w), "Not saved Night shift has changed. It now allows: See all files, Reject files.")
		if has(t, "changed", w.Body.String(), `value="rol_1" checked`, `name="version.rol_1" value="3"`); w.Code != http.StatusConflict || api.changes() != "" {
			t.Errorf("changed: %d %s", w.Code, api.changes())
		}
	}
	answers["POST /api/v1/grants"] = `409 {"code":"role_outdated","message":"m"}`
	has(t, "changed in this moment", text(give("&role=rol_1&version.rol_1=3")), "Not saved Night shift has changed. It now allows")

	// The role was deleted while the form was open.
	has(t, "deleted", text(give("&role=rol_9&version.rol_9=1")), "Not saved This role was deleted")
	has(t, "nothing chosen", text(give("")), "Not saved Choose a role")

	// A role is only there already with the same limit, in any order.
	answers["GET /api/v1/roles"] = roles(nightRole, both, aRole("rol_4", "Weekend", "submissions:read", "submissions:release"))
	answers["POST /api/v1/grants"] = `409 {"code":"already_exists","message":"m"}`
	api.each = map[string]string{`POST /api/v1/grants{"role":"auditor","user_id":"u-1","expires_at":null}`: `201 {"id":"g-9"}`}
	const some = `{"groups":[{"name":"lab"},{"name":"hall"}],"users":[{"id":"u-2","name":"Uma","source":"local"}]}`
	const lab, hall, uma = "&from_chosen=" + `{"group":true,"id":"lab","title":"lab"}`, "&from_chosen=" + `{"group":true,"id":"hall","title":"hall"}`, "&from_chosen=" + `{"group":false,"id":"u-2","title":"Uma"}`
	for name, tt := range map[string]struct {
		grant, form string
		there       bool
	}{
		"the same":             {"", "", true},
		"it has expired":       {`,"expires_at":"2026-12-20T00:00:00Z"`, "", false},
		"the same limit":       {`,"uploads_from":` + some, "&limit=some" + uma + hall + lab, true},
		"a group twice":        {`,"uploads_from":` + some, "&limit=some" + lab + hall + lab + uma, true},
		"one group less":       {`,"uploads_from":` + some, "&limit=some" + lab + uma, false},
		"without the user":     {`,"uploads_from":` + some, "&limit=some" + lab + hall, false},
		"no limit any more":    {`,"uploads_from":` + some, "", false},
		"a limit for the same": {"", "&unlimited=g-1&limit=some" + lab, false},
	} {
		answers[listGrants] = grants(aUserGrant("g-1", "rol_4", "u-1", "Ada", tt.grant))
		w := send(h, "/access/new", values(t, "kind=user&user_chosen="+adaEntry+"&version.rol_4=1&role=auditor&role=rol_4"+tt.form))
		if to := w.Header().Get("Location"); w.Code != http.StatusSeeOther || strings.Contains(to, "had=g-1") != tt.there {
			t.Errorf("%s: %d to %q", name, w.Code, to)
		}
	}

	// The same for the first role of a new user.
	has(t, "user", ask(h, "GET", "/access/users/new").Body.String(), `<option value="rol_1">Night shift</option>`, `name="version.rol_1" value="3"`)
	api.got, api.bodies = nil, nil
	w := send(h, "/access/users/new", values(t, "name=Uma&username=uma&role=rol_1&version.rol_1=2"))
	if has(t, "user", text(w), "Night shift has changed. It now allows: See all files, Reject files."); api.changes() != "" {
		t.Errorf("user: %s", api.changes())
	}
}
