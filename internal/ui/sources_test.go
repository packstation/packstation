package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// Two people can have the same name, so the pages say where each one signs in.
func TestSourceOfUsers(t *testing.T) {
	const berlin, noName, gone = "https://sso", "https://b", "https://gone"
	jane := func(id, source string) string {
		return `{"id":"` + id + `","name":"Jane","source":"` + source + `"}`
	}
	people := grants(jane("u-1", berlin), jane("u-2", noName), jane("u-3", gone), jane("u-4", "local"), jane("u-5", "service"))
	two, one := map[string]string{berlin: "Berlin <b>", noName: ""}, map[string]string{berlin: "Berlin"}
	answers := map[string]string{"GET /api/v1/me": anAdmin, findUsers: people, findGroups: noGrants, listGrants: grants(
		`{"id":"g-1","role":"releaser","user":` + jane("u-1", berlin) + `,"created_at":"2026-12-01T10:00:00Z","created_by":` + jane("u-3", gone) + `,"uploads_from":{"groups":[],"users":[` + jane("u-2", noName) + `]}}`)}

	h, _, _ := newUIFor(t, two, answers)
	const mark = ` <span class="tag">`
	const bMark, goneMark = mark + "https://<span>b</span></span>", mark + "https://<span>gone</span></span>"
	page := ask(h, "GET", "/access/find?in=all&q=jane").Body.String()
	has(t, "several", page, "Jane"+mark+"Berlin &lt;b&gt;</span>", "Jane"+bMark, "Jane"+goneMark, "Jane"+mark+"Local</span>", "Jane"+mark+"Service account</span>",
		`data-title="Jane" data-full="Jane (Berlin &lt;b&gt;)"`)
	w := ask(h, "GET", "/access/roles/releaser/edit")
	has(t, "roles", text(w), "Jane Berlin &lt;b&gt; Uploads from Jane (https://b)", "Jane https:// gone 1 Dec 2026")
	has(t, "roles", w.Body.String(), `aria-label="Revoke Releaser (built-in) from Jane (Berlin &lt;b&gt;), uploads from Jane (https://b)"`)
	answers["GET /api/v1/users/u-9/access"], answers["GET /api/v1/local-users/u-9"] = `200 {"user":`+jane("u-9", berlin)+`,"grants":[]}`, `404 {"code":"not_found","message":"x"}`
	answers[listAccounts] = noGrants
	has(t, "user", ask(h, "GET", "/access/users/u-9?block").Body.String(), "<h1>Jane"+mark+"Berlin &lt;b&gt;</span></h1>", "Block Jane"+mark+"Berlin &lt;b&gt;</span>?")

	h, _, _ = newUIFor(t, one, answers)
	page = ask(h, "GET", "/access/find?in=all&q=jane").Body.String()
	has(t, "one", page, `data-title="Jane" data-full="Jane">`, "Jane"+bMark, "Jane"+goneMark, "Jane"+mark+"Local</span>")
	hasNot(t, "one", page, "Berlin", `(`+berlin, mark+berlin)
}

// A line can end after the scheme and after a dot. The text stays the same.
func TestBreaksOfSource(t *testing.T) {
	for source, want := range map[string]string{
		"https://sso.example.org": "https://<span>sso.</span><span>example.</span><span>org</span>",
		"https://sso.<b>.org":     "https://<span>sso.</span><span>&lt;b&gt;.</span><span>org</span>",
		"Local office":            "Local office", "Partner Inc.": "Partner Inc.", "a..b": "a.<span>.</span><span>b</span>",
	} {
		h, _, _ := newUIFor(t, map[string]string{"https://sso": source, "https://b": "B"}, map[string]string{"GET /api/v1/me": anAdmin, findGroups: noGrants, listGrants: noGrants,
			findUsers: grants(`{"id":"u-1","name":"Jane","source":"https://sso"}`)})
		has(t, source, ask(h, "GET", "/access/find?in=all&q=jane").Body.String(), `Jane <span class="tag">`+want+"</span>")
	}
}

// The browser sends back who was chosen. The mark comes from the configuration again.
func TestSourceOfChosenUser(t *testing.T) {
	answers := releaseAnswers()
	answers[releaseIt] = `422 {"code":"policy_denied","message":"x","fields":[{"field":"audience.users[1]","message":"x"}]}`
	h, f, _ := newUIFor(t, map[string]string{"https://sso": "Berlin", "https://b": "Partner"}, answers)
	in := aRelease(nil)
	in["audience_chosen"] = []string{`{"id":"u-1","title":"Jane","source":"https://sso"}`, `{"id":"u-2","title":"Jane","source":"https://b","Mark":"Local","mark":"Local"}`}
	w := send(h, "/files/sub_1/release", in)
	has(t, "chosen", w.Body.String(), `data-title="Jane" data-full="Jane (Berlin)"`, `data-title="Jane" data-full="Jane (Partner)"`, `&#34;source&#34;:&#34;https://b&#34;`)
	hasNot(t, "chosen", w.Body.String(), "Local")
	has(t, "refused", text(w), "the policy blocks Jane (Partner)")
	if got := sent(t, f, releaseIt)["audience"]; !strings.Contains(fmt.Sprint(got), "u-2") {
		t.Errorf("sent %v", got)
	}
}

func TestSourceOfPeopleOfAFile(t *testing.T) {
	sam := `"user":{"id":"u-8","name":"Sam","source":"https://b"}`
	rejected := strings.Replace(step("PENDING_RELEASE", "REJECTED", "2026-12-28T11:00:00Z", "person", ""), `"by"`, sam+`,"by"`, 1)
	h, _, log := newUIFor(t, map[string]string{"https://sso": "Berlin", "https://b": "Partner"}, map[string]string{
		"GET /api/v1/me": aReleaser, itsScans: noGrants, sameContent: noGrants, itsHistory: grants(rejected, needsApproval, received, started),
		oneFile: "200 " + sub("sub_1", "REJECTED", "a.bin", ""),
	})
	got := text(ask(h, http.MethodGet, "/files/sub_1"))
	has(t, "file", got, "Uploaded by Ada Berlin", "by Sam (Partner)")
	if log.Len() > 0 {
		t.Error(log)
	}
}

func TestSourceInLabelsAndLists(t *testing.T) {
	const jane = `{"id":"u-9","name":"Jane","source":"https://b"}`
	answers := releaseAnswers()
	answers[oneFile] = strings.Replace(answers[oneFile], `"name":"Ada","source":"https://sso"`, `"name":"Jane","source":"https://b"`, 1)
	h, _, _ := newUIFor(t, map[string]string{"https://sso": "Berlin", "https://b": "Partner"}, answers)
	has(t, "uploader", ask(h, "GET", "/files/sub_1?release").Body.String(), `data-full="Jane (Partner)" data-uploader>`, `<div>Jane <span class="tag">Partner</span><small>Uploader</small>`)

	answers["GET /api/v1/me"], answers[counts] = aRevoker, `200 {"counts":{},"paused_releases":1}`
	answers[listPaused] = grants(rel("paused", `,"confirmable":true,"released_by":`+jane))
	has(t, "paused", text(ask(h, "GET", "/queue/paused")), "Ada Berlin Jane Partner 28 Dec 2026")

	answers["GET /api/v1/me"] = anAdmin
	answers["GET /api/v1/groups/grp_1"], answers["GET /api/v1/groups/grp_1/members"] = "200 "+teamGroup+`,"used_by":[]}`, grants(`{"id":"mbr_1","user":`+jane+`,"group":null}`)
	answers[listGrants] = noGrants
	has(t, "member", text(ask(h, "GET", "/access/groups/grp_1?remove=mbr_1")), "Remove Jane (Partner)?")

	answers[events] = grants(ev("e-1", "2026-12-27T08:00:00Z", "user.block", "ok", `,"details":{"user_id":"u-9"},"about":`+jane))
	has(t, "audit", text(ask(h, "GET", "/audit")), "User blocked Jane (Partner)")
}
