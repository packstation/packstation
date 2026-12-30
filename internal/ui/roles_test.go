package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	sources      = "GET /api/v1/sign-in-sources"
	everyoneIn   = `200 {"items":[{"kind":"provider","name":"Example","source":"https://sso","settings":{"everyone":null}},{"kind":"local","name":null,"source":"local","settings":null}]}`
	partnersOut  = `200 {"items":[{"kind":"provider","name":"Example","source":"https://sso","settings":{"everyone":true}},{"kind":"provider","name":"Partners","source":"https://b","settings":{"everyone":false}},{"kind":"directory","name":null,"source":null,"settings":{"everyone":false}}]}`
	everyoneCan  = `{"id":"g-e","role":"submitter","group":{"name":"local:everyone"},"created_at":"2026-12-01T10:00:00Z"}`
	giveEveryone = `{"role":"submitter","group":"local:everyone","expires_at":null}`
)

func aUserGrant(id, role, user, name, rest string) string {
	return `{"id":"` + id + `","role":"` + role + `","user":{"id":"` + user + `","name":"` + name + `","source":"https://sso"},"created_at":"2026-12-01T10:00:00Z"` + rest + `}`
}

func TestLongRole(t *testing.T) {
	items := []string{g("g-g", "releaser", "zz", ""), g("g-a", "admin", "ops", "")}
	for i := range 60 {
		items = append(items, aUserGrant(fmt.Sprint("u-", i), "releaser", fmt.Sprint("usr_", i), fmt.Sprintf("User %02d", i), ""))
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(items...)})
	overview := text(ask(h, "GET", "/access"))
	has(t, "overview", overview, "rejects and revokes zz No end", "User 08 No end", "Show all 61")
	hasNot(t, "overview", overview, "User 09")

	page := ask(h, "GET", "/access/roles/releaser")
	has(t, "role", text(page), "Edit Assign Role Create a copy Permissions", "Revoke releases Assigned to 1 group and 60 users Name Search", "User 48", "More entries")
	hasNot(t, "role", text(page), "User 49", "First entries")
	_, main, _ := strings.Cut(page.Body.String(), "<main")
	hasNot(t, "role", main, "Revoke Releaser", `method="post"`)
	has(t, "second page", text(ask(h, "GET", "/access/roles/releaser?page=2")), "User 49", "User 59", "First entries")
	found := text(ask(h, "GET", "/access/roles/releaser?q=ser+3"))
	has(t, "search", found, "User 30", "User 39")
	hasNot(t, "search", found, "User 29", "zz")
	has(t, "nothing", text(ask(h, "GET", "/access/roles/releaser?q=nobody")), "Nothing found")
	if w := ask(h, "GET", "/access/roles/none"); w.Code != http.StatusNotFound {
		t.Errorf("no such role: %d", w.Code)
	}

	// What is marked stays marked on another page of the list, in a search, and after the question.
	edit := ask(h, "GET", "/access/roles/releaser/edit?draft=yes&at=1&revoke=u-3&revoke=gone&page=2").Body.String()
	has(t, "marked on the first page", edit, `<input type="hidden" name="revoke" value="u-3">`, `data-unsaved`, `name="page" value="1">First entries`)
	hasNot(t, "marked on the first page", edit, `"gone"`)
	has(t, "somebody was faster", edit, "1 entry was already revoked", "Also marked: User 03")
	edit = ask(h, "GET", "/access/roles/releaser/edit?draft=yes&at=1&revoke=u-3&revoke=u-55&page=2&q=").Body.String()
	has(t, "marked on both", edit, `<input type="hidden" name="revoke" value="u-3">`, `value="u-55" aria-label="Revoke Releaser from User 55" checked>`)
	edit = ask(h, "GET", "/access/roles/releaser/edit?draft=yes&at=2&revoke=u-3&revoke=u-55&ask=yes").Body.String()
	has(t, "question", edit, `href="/access/roles/releaser/edit?draft=yes&amp;page=2&amp;revoke=u-3&amp;revoke=u-55"`, `name="page" value="1">First entries`)
	has(t, "question", edit, "data-unsaved") // after Back in the question, the browser asks before the draft is lost
	has(t, "question after somebody was faster", text(ask(h, "GET", "/access/roles/releaser/edit?draft=yes&revoke=u-3&revoke=gone&ask=yes")), "immediately 1 entry was already revoked Revoked from User 03 Save")
	for query, want := range map[string]string{"": "", "&revoke=gone&revoke=lost": "?gone=2"} {
		if w := ask(h, "GET", "/access/roles/releaser/edit?draft=yes&at=1&ask=yes"+query); w.Header().Get("Location") != "/access/roles/releaser"+want {
			t.Errorf("nothing to change%s: %d %v", query, w.Code, w.Header())
		}
	}
	cleared := ask(h, "GET", "/access/roles/releaser/edit?draft=yes&at=1&q=ser+3&revoke=u-55&clear=yes").Body.String()
	has(t, "cleared", cleared, `name="q" type="search"`, `value="" autofocus>`, `name="revoke" value="u-55">`, "User 00")
	has(t, "edit what was found", ask(h, "GET", "/access/roles/releaser?q=ser+3").Body.String(), `href="/access/roles/releaser/edit?q=ser&#43;3"`)

	// A new entry can be anywhere in the list.
	added := ask(h, "GET", "/access/roles/releaser?given=u-55")
	has(t, "added", text(added), "Assigned to User 55", "User 55 No end", "First entries")
	hasNot(t, "added", text(added), "User 48", "Own uploads")
	has(t, "added", added.Body.String(), `Assigned to <a href="#u-55">User 55</a>`, `<tr id="u-55" class="new">`, `<tr id="u-54">`)
	linked := ask(h, "GET", "/access/roles/releaser?entry=u-55")
	has(t, "linked", text(linked), "User 55 No end")
	hasNot(t, "linked", linked.Body.String(), "Assigned to <a", `class="new"`)

	// After a search, the next name can be typed at once. Another page of the list and the way back from the question start at the top.
	for query, focus := range map[string]bool{"at=1&q=ser+3": true, "at=1&q=ser+3&clear=yes": true, "at=1&q=ser&page=2": false, "q=ser+3": false} {
		edit := ask(h, "GET", "/access/roles/releaser/edit?draft=yes&revoke=u-3&"+query).Body.String()
		if _, field, _ := strings.Cut(edit, `id="q"`); strings.Contains(field[:strings.Index(field, ">")], "autofocus") != focus {
			t.Errorf("%s: focus in the search is not %v", query, focus)
		}
	}
	all := "draft=yes&at=1&q=User+59"
	for i := range 14 {
		all += fmt.Sprint("&revoke=u-", i)
	}
	has(t, "many marked", text(ask(h, "GET", "/access/roles/releaser/edit?"+all)), "Also marked: User 00, User 01,", "User 09 and 4 more")
}

func TestRolePage(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": anAdmin, sources: partnersOut, listGrants: grants(
		aUserGrant("g-1", "submitter", "usr_1", "Eve", `,"blocked":true`), aUserGrant("g-2", "self_release", "usr_2", "Ada", ""))}
	h, _, _ := newUI(t, answers)
	has(t, "off", text(ask(h, "GET", "/access/roles/submitter")), "Submitter Default Uploads files and sees their own Edit Assign Role Create a copy Permissions Submissions Upload files See own uploads Withdraw own uploads Assigned to Who has the role Submitter Who Last day Assigned by Everyone Off Eve Blocked No end")
	edit := ask(h, "GET", "/access/roles/submitter/edit")
	has(t, "edit", text(edit), "Edit Submitter Everyone can upload files Except users from Partners Assigned to")
	has(t, "turn on", text(ask(h, "GET", "/access/roles/submitter/edit?draft=yes&everyone=yes&ask=yes")), "Save Submitter? The change applies immediately Assigned to Everyone Except users from Partners Save")
	_, main, _ := strings.Cut(edit.Body.String(), "<main")
	hasNot(t, "edit", main, " checked", "data-unsaved", "<dialog")
	own := text(ask(h, "GET", "/access/roles/self_release"))
	has(t, "own uploads", own, "Own uploads Releases own uploads without a second review Edit Permissions Submissions Release own uploads No second review Assigned to")
	hasNot(t, "own uploads", own, "Assign Role")
	hasNot(t, "nobody", text(ask(h, "GET", "/access/roles/auditor")), "Edit")
	has(t, "assign", ask(h, "GET", "/access/new?role=auditor").Body.String(), `value="auditor" checked`, `href="/access/roles/auditor">Back`, `name="of" value="auditor"`)
	has(t, "assign, with a mistake", send(h, "/access/new", values(t, "of=auditor&kind=user")).Body.String(), `href="/access/roles/auditor">Back`)
	has(t, "assign, from nowhere", send(h, "/access/new", values(t, "of=https://example.org&kind=user")).Body.String(), `href="/access">Back`)
	has(t, "saved", text(ask(h, "GET", "/access/roles/submitter?saved=2&gone=1")), "2 changes saved 1 entry was already revoked")

	answers[listGrants], answers[sources] = grants(everyoneCan), everyoneIn
	h, _, _ = newUI(t, answers)
	edit = ask(h, "GET", "/access/roles/submitter/edit")
	has(t, "on", edit.Body.String(), `name="everyone" value="yes" checked>`)
	hasNot(t, "on", text(edit), "Except")
	has(t, "turn off", text(ask(h, "GET", "/access/roles/submitter/edit?draft=yes&ask=yes")), "Save Submitter? The change applies immediately", "Revoked from Everyone")
	has(t, "keep it on", ask(h, "GET", "/access/roles/submitter/edit?draft=yes&everyone=yes&ask=yes").Header().Get("Location"), "/access/roles/submitter")
}

// Only what somebody else has revoked is called already revoked.
func TestWhoWasFaster(t *testing.T) {
	const path = "/access/roles/submitter"
	eve, bob := aUserGrant("g-1", "submitter", "usr_1", "Eve", ""), aUserGrant("g-2", "submitter", "usr_2", "Bob", "")
	answers := map[string]string{"GET /api/v1/me": anAdmin, sources: everyoneIn, listGrants: grants(everyoneCan, eve, bob)}
	h, f, _ := newUI(t, answers)
	const revoke = "&revoke=g-e&revoke=g-1&revoke=g-2"
	again := text(send(h, path+"/edit", values(t, revoke)))
	has(t, "asks again", again, "Not saved, this has changed in the meantime", "Revoked from Everyone")
	hasNot(t, "asks again", again, "already revoked")

	// Eve is revoked by this Save, then it fails.
	answers["DELETE /api/v1/grants/g-1"], answers["DELETE /api/v1/grants/g-2"] = "204", `503 {"code":"unavailable","message":"x"}`
	f.after = func(r *http.Request) {
		if r.Method == http.MethodDelete {
			answers[listGrants] = grants(everyoneCan, bob)
		}
	}
	form := values(t, revoke)
	form.Set("seen", seenIn(ask(h, "GET", path+"/edit?draft=yes&ask=yes"+revoke).Body.String()))
	failed := text(send(h, path+"/edit", form))
	has(t, "fails", failed, "Only 1 change saved Try again", "Bob")
	hasNot(t, "fails", failed, "already revoked")

	// Now somebody else has revoked Eve a moment before.
	answers[listGrants], answers["DELETE /api/v1/grants/g-1"] = grants(everyoneCan, eve, bob), `404 {"code":"not_found","message":"x"}`
	has(t, "was faster", text(send(h, path+"/edit", form)), "Nothing was saved Try again", "1 entry was already revoked")
}

func TestSaveRole(t *testing.T) {
	const at, fails = "/access/roles/submitter", `503 {"code":"unavailable","message":"x"}`
	mine := `{"id":"g-m","role":"submitter","group":{"name":"research/admins"},"created_at":"2026-12-01T10:00:00Z"}`
	list := grants(mine, aUserGrant("g-1", "submitter", "usr_1", "Eve", ""), aUserGrant("g-2", "submitter", "usr_2", "Bob", ""), g("g-3", "auditor", "ops", ""))
	for name, tt := range map[string]struct {
		form, first, second, give string
		sent                      []string
		to, says                  string
	}{
		"own right last, then everyone": {"revoke=g-m&revoke=g-1&revoke=g-2&everyone=yes", "204", "204", `201 {"id":"g-9"}`, []string{"DELETE /g-1", "DELETE /g-2", "DELETE /g-m", "POST " + giveEveryone}, at + "?saved=4", ""},
		"everyone has it by now":        {"everyone=yes", "", "", `409 {"code":"already_exists"}`, []string{"POST " + giveEveryone}, at, ""},
		"gone during the request":       {"revoke=g-1&revoke=g-2", `404 {"code":"not_found"}`, "204", "", []string{"DELETE /g-1", "DELETE /g-2"}, at + "?gone=1&saved=1", ""},
		"gone before":                   {"revoke=g-7&revoke=g-2", "", "204", "", []string{"DELETE /g-2"}, at + "?gone=1&saved=1", ""},
		"of another role":               {"revoke=g-3", "", "", "", nil, at + "?gone=1", ""},
		"fails at once":                 {"revoke=g-1&revoke=g-2", fails, "204", "", []string{"DELETE /g-1"}, "", "Nothing was saved Try again"},
		"fails in the middle":           {"revoke=g-1&revoke=g-2&everyone=yes", "204", fails, "", []string{"DELETE /g-1", "DELETE /g-2"}, "", "Only 1 change saved Try again"},
		"fails at the end":              {"revoke=g-1&everyone=yes", "204", "", `422 {"code":"invalid","message":"<b>Not</b> possible"}`, []string{"DELETE /g-1", "POST " + giveEveryone}, "", "Only 1 change saved &lt;b&gt;Not&lt;/b&gt; possible"},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, sources: everyoneIn, listGrants: list,
			"DELETE /api/v1/grants/g-m": "204", "DELETE /api/v1/grants/g-1": tt.first, "DELETE /api/v1/grants/g-2": tt.second, "POST /api/v1/grants": tt.give})
		w := saveRole(h, at+"/edit", values(t, tt.form))
		if got := f.changes(); got != strings.Join(tt.sent, "\n") {
			t.Errorf("%s: sent\n%s", name, got)
		}
		if w.Header().Get("Location") != tt.to || tt.to == "" && w.Code < 400 {
			t.Errorf("%s: %d, to %q", name, w.Code, w.Header().Get("Location"))
		}
		has(t, name, text(w), tt.says)
		if name == "fails in the middle" { // what is left stays marked
			has(t, name, w.Body.String(), `name="everyone" value="yes" checked>`, `value="g-2" aria-label="Revoke Submitter from Bob" checked>`, "data-unsaved")
		}
	}

	last := g("g-1", "admin", "research/admins", "")
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(last), "DELETE /api/v1/grants/g-1": "204"})
	if w := saveRole(h, "/access/roles/admin/edit", values(t, "revoke=g-1")); w.Header().Get("Location") != "/" {
		t.Errorf("no admin anymore: %d %v", w.Code, w.Header())
	}
	has(t, "somebody was faster", text(ask(h, "GET", "/access/roles/admin?gone=1")), "1 entry was already revoked")
}

func TestExtraRightIsNamed(t *testing.T) {
	had := aUserGrant("g-1", "releaser", "usr_1", "Eve", "")
	answers := map[string]string{"GET /api/v1/me": anAdmin, "POST /api/v1/grants": `409 {"code":"already_exists"}`, listGrants: grants(had)}
	h, _, _ := newUI(t, answers)
	in := values(t, `kind=user&role=releaser&own=releaser&user_chosen={"id":"usr_1","title":"Eve"}`)
	answers["POST /api/v1/grants"] = `409 {"code":"already_exists"}`
	if to := send(h, "/access/new", in).Header().Get("Location"); to != "/access/roles/releaser?given=g-1" {
		t.Errorf("to %q", to)
	}
	answers[listGrants] = grants(had, aUserGrant("g-2", "self_release", "usr_1", "Eve", ""))
	h, _, _ = newUI(t, answers)
	has(t, "page", text(ask(h, "GET", "/access/roles/releaser?given=g-1")), "Assigned to Eve Own uploads too")

	answers[listGrants] = grants(everyoneCan)
	answers[sources] = everyoneIn
	h, _, _ = newUI(t, answers)
	has(t, "everyone", ask(h, "GET", "/access/roles/submitter?given=g-e").Body.String(), `Assigned to <a href="#g-e">Everyone</a>`, `<tr id="g-e">`)
}
