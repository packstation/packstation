package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	listPaused = "GET /api/v1/releases?limit=50&status=paused"
	allOfThem  = "GET /api/v1/submissions/counts?max=1&state=RECEIVING"
	confirmIt  = "POST /api/v1/releases/rel_1/confirm"
)

func TestPausedReleases(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": aRevoker, counts: `200 {"counts":{"PENDING_RELEASE":3},"paused_releases":1}`, allOfThem: `200 {"counts":{},"paused_releases":2}`, toRelease: noGrants,
		listPaused: `200 {"items":[` + rel("paused", forOps+`2,"confirmable":true,"released_by":{"id":"usr_9","name":"Rob"}`) + "," + rel("paused", `,"confirmable":true,"released_by":null`) + `],"next_cursor":"n+1"}`,
	}
	h, _, _ := newUI(t, answers)
	has(t, "another tab", ask(h, "GET", "/queue").Body.String(), `<a href="/queue/paused">Paused <span class="value">2</span></a>`)

	w := ask(h, "GET", "/queue/paused")
	has(t, "paused", text(w), "They could have been revoked since the backup", "a.bin 48.2 MB Ada You 28 Dec 2026, 12:00 Ada (uploader) and Operations 29 Dec 2026, 12:00 CET", "Policy 28 Dec 2026, 12:00")
	has(t, "paused", w.Body.String(), `<a href="/queue/paused" aria-current="page">Paused <span class="value">2</span></a>`, `href="/files/sub_1"`, `href="/queue/paused?cursor=n%2B1">Older files`)
	hasNot(t, "paused", w.Body.String(), `role="search"`, "not-you")

	answers[counts], answers[allOfThem], answers[listPaused] = `200 {"counts":{},"paused_releases":0}`, `200 {"counts":{},"paused_releases":0}`, noGrants
	hasNot(t, "without paused releases", ask(h, "GET", "/queue").Body.String(), "/queue/paused")
	page := text(ask(h, "GET", "/queue/paused"))
	has(t, "after the last one", page, "Nothing is paused")
	hasNot(t, "after the last one", page, "They could have been revoked")
}

// Confirm All also counts what only somebody else can confirm, so the list has these releases and says why they stay.
func TestPausedByOthers(t *testing.T) {
	const other = "Another releaser has to confirm it"
	list := func(rest string) string { return listOf(rel("paused", `,"released_by":null,"confirmable":`+rest)) }
	toMe := "false" + strings.Replace(forOps+"1", `"users":[]`, `"users":[{"id":"usr_9","name":"Rob"}]`, 1)
	mine := strings.Replace(aRevoker, `"id":"usr_9"`, `"id":"usr_1"`, 1)
	for name, c := range map[string]struct{ me, list, want string }{
		"confirmable":       {aRevoker, list("true"), ""},
		"own upload":        {mine, list("false"), notMine},
		"own, with a right": {strings.Replace(mine, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), list("true"), ""},
		"to this person":    {aRevoker, list(toMe), notToMe},
		"another account":   {aRevoker, list("false"), other},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, listPaused: c.list, allOfThem: `200 {"counts":{},"paused_releases":1}`})
		page := ask(h, "GET", "/queue/paused").Body.String()
		has(t, name, page, "a.bin")
		if c.want == "" {
			hasNot(t, name, page, "not-you")
		} else {
			has(t, name, page, `<small class="not-you">`+c.want+"</small>")
		}
	}
}

func TestConfirmAll(t *testing.T) {
	const page, confirm, last = "/queue/paused", "POST /api/v1/releases/confirm", "GET /api/v1/restore"
	admin := strings.Replace(aRevoker, `"submissions:release"`, `"submissions:release","releases:confirm-all"`, 1)
	some := `200 {"items":[` + rel("paused", `,"released_by":null`) + `]}`
	answers := map[string]string{
		"GET /api/v1/me": aRevoker, counts: `200 {"counts":{},"paused_releases":4}`, allOfThem: `200 {"counts":{},"paused_releases":4}`, listPaused: some, last: `200 {"restoring":false,"restored_at":"` + restoredAt + `"}`,
		confirm: `200 {"confirmed":4,"missing":0,"own":0}`,
	}
	h, f, _ := newUI(t, answers)
	for name, me := range map[string]string{"a releaser": aRevoker, "in restore mode": strings.Replace(admin, `"permissions"`, `"restoring":true,"permissions"`, 1)} {
		answers["GET /api/v1/me"] = me
		for _, path := range []string{page, page + "?confirm=" + restoredAt} {
			w := ask(h, "GET", path)
			has(t, name, text(w), "They could have been revoked since the backup")
			hasNot(t, name, w.Body.String(), "Confirm All", "<dialog")
		}
	}

	answers["GET /api/v1/me"] = admin
	f.got = nil
	w := ask(h, "GET", page)
	question := page + "?confirm=" + strings.ReplaceAll(restoredAt, ":", "%3a")
	has(t, "list", w.Body.String(), `id="all" href="`+question+`">Confirm All</a>`)
	hasNot(t, "list", w.Body.String(), "<dialog")
	var order []string
	for _, r := range f.got {
		order = append(order, r.URL.Path)
	}
	if got := strings.Join(order, " "); !strings.HasSuffix(got, "/restore /api/v1/releases") {
		t.Errorf("the time of the restore must be older than the list: %s", got)
	}

	// The question is about the list that the person has seen, also if there was another restore since.
	answers[last] = `200 {"restoring":false,"restored_at":"2026-12-28T11:59:00Z"}`
	w = ask(h, "GET", question)
	has(t, "question", text(w), "Confirm 4 releases? They could have been revoked since the backup Reason Confirm All Confirming Back")
	has(t, "question", w.Body.String(), `name="restored_at" value="`+restoredAt+`"`, `data-close autofocus`)
	answers[allOfThem] = `200 {"counts":{},"paused_releases":1}`
	has(t, "one", text(ask(h, "GET", question)), "Confirm 1 release?")

	for name, c := range map[string]struct {
		reason, answer string
		status         int
		want, not      []string
	}{
		"no reason":      {" ", "", 422, []string{"Enter a reason", "Confirm 1 release?"}, nil},
		"reason refused": {"x", `422 {"code":"invalid","fields":[{"field":"reason","message":"Too long"}]}`, 422, []string{"Too long", "Confirm 1 release?"}, nil},
		"restored again": {"x", `409 {"code":"state_conflict","message":"x"}`, 409, []string{"Not confirmed, Packstation was restored again", "Policy 28 Dec 2026"}, []string{"Confirm 1 release?"}},
		"stopped":        {"Compared", `503 {"code":"unavailable","message":"x"}`, 503, []string{"Confirm 1 release? Not finished, try again", "Compared"}, nil},
		"restore mode":   {"x", `503 {"code":"restore_mode","message":"x"}`, 503, []string{"Paused in restore mode"}, []string{"Not finished"}},
		"all":            {"x", `200 {"confirmed":1240,"missing":0,"own":0}`, 200, []string{"1240 confirmed"}, []string{" left", "Confirm All", "They could"}},
		"some left":      {"x", `200 {"confirmed":3,"missing":1,"own":2}`, 200, []string{"3 confirmed 1 left because its file is missing in the storage 2 left because they are your own uploads or addressed to you, so another releaser has to confirm them"}, []string{"Confirm All"}},
		"files lost":     {"x", `200 {"confirmed":0,"missing":2,"own":0}`, 200, []string{"0 confirmed 2 left because their files are missing in the storage"}, []string{"yours"}},
	} {
		answers[confirm] = c.answer
		w := send(h, page, url.Values{"restored_at": {restoredAt}, "reason": {c.reason}})
		if w.Code != c.status {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, text(w), c.want...)
		hasNot(t, name, text(w), c.not...)
	}
	f.got, f.bodies = nil, nil
	answers[confirm], answers[listPaused] = `200 {"confirmed":0,"missing":0,"own":1}`, noGrants
	left := text(send(h, page, url.Values{"restored_at": {restoredAt}, "reason": {"x"}}))
	has(t, "own upload left", left, "1 left because it is your own upload or addressed to you, so another releaser has to confirm it")
	hasNot(t, "own upload left", left, "Nothing is paused", "own uploads")
	delete(answers, last) // nobody asks for it any more, so it cannot hide that this worked
	f.got, f.bodies = nil, nil
	answers[confirm] = `200 {"confirmed":1,"missing":0,"own":0}`
	has(t, "nothing left", text(send(h, page, url.Values{"restored_at": {restoredAt}, "reason": {" Compared "}})), "1 confirmed", "Nothing is paused")
	if got := sent(t, f, confirm); got["reason"] != "Compared" || got["restored_at"] != restoredAt {
		t.Errorf("sent %v", got)
	}
	hasNot(t, "nothing to confirm", ask(h, "GET", question).Body.String(), "Confirm All", "<dialog")
}

func TestPausedRelease(t *testing.T) {
	const why, others, own, wait = "It could have been revoked since the backup", "Someone else has to confirm the release of your file", "Reason to confirm your own upload", "A releaser has to confirm it before it can be downloaded again"
	const away = "away"
	mine := strings.Replace(aRevoker, `"id":"usr_9"`, `"id":"usr_1"`, 1)
	for name, c := range map[string]struct {
		me, confirmable string
		want, not       []string
	}{
		"to confirm":            {aRevoker, "true", []string{"Paused after a restore", why, "Confirm Release", "Revoke"}, []string{own, others, wait, "Download "}},
		"own upload":            {mine, "true", []string{why, own, "Confirm Release", "Revoke"}, []string{others, wait}},
		"own, by someone else":  {mine, "false", []string{others, "Revoke"}, []string{own, "Confirm Release", wait}},
		"old provider":          {aRevoker + away, "false", []string{"Only someone with the permission Release own uploads can confirm this release", "Revoke"}, []string{others, own, "Confirm Release", wait}},
		"old provider, allowed": {aRevoker + away, "true", []string{why, "Reason", "Confirm Release", "Revoke"}, []string{others, own, wait}},
		"the uploader":          {aSubmitter, "false", []string{"Paused after a restore", wait}, []string{why, others, "Confirm Release", "Revoke"}},
	} {
		me, old := strings.CutSuffix(c.me, away)
		answers := pausedAnswers(me, c.confirmable)
		if old {
			answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + `,"own_upload":true,"own_upload_reason":"source_not_in_use"}`
		}
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1?confirm"))
		has(t, name, page, c.want...)
		hasNot(t, name, page, append(c.not, "Still available")...)
	}
}

// Confirm Release gives access back, so the page asks first. Without scripts, the question is a page of its own.
func TestConfirmReleaseAsks(t *testing.T) {
	h, f, _ := newUI(t, pausedAnswers(aRevoker, "true"))
	page := ask(h, "GET", "/files/sub_1").Body.String()
	has(t, "page", page, `<a data-asks class="btn btn-primary" id="confirm" href="/files/sub_1?confirm">Confirm Release</a>`)
	hasNot(t, "page", page, "<dialog", `action="/files/sub_1/confirm"`)

	w := ask(h, "GET", "/files/sub_1?confirm")
	has(t, "question", w.Body.String(), `<dialog open id="question" aria-labelledby="question-h" data-from="confirm"><form class="stack" method="post" action="/files/sub_1/confirm"`,
		`<input type="hidden" name="release" value="rel_1">`, `<a class="btn" href="/files/sub_1" data-close autofocus>Back</a>`)
	has(t, "question", text(w), "Confirm this release? ", "It could have been revoked since the backup")
	hasNot(t, "question", w.Body.String(), "<textarea")
	if got := f.changes(); got != "" {
		t.Errorf("one click has changed something: %s", got)
	}
	if to := ask(h, "GET", "/files/sub_1/confirm").Header().Get("Location"); to != "/files/sub_1?confirm" {
		t.Errorf("back to a question with a mistake leads to %q", to)
	}

	for name, me := range map[string]string{"may not confirm it": strings.Replace(aRevoker, `"id":"usr_9"`, `"id":"usr_1"`, 1), "the uploader": aSubmitter} {
		h, _, _ := newUI(t, pausedAnswers(me, "false"))
		hasNot(t, name, ask(h, "GET", "/files/sub_1?confirm").Body.String(), "<dialog", `action="/files/sub_1/confirm"`)
	}
}

func TestConfirmRelease(t *testing.T) {
	const path = "/files/sub_1/confirm"
	answers := pausedAnswers(aRevoker, "true")
	h, f, _ := newUI(t, answers)
	has(t, "form", ask(h, "GET", "/files/sub_1?confirm").Body.String(), `<input type="hidden" name="release" value="rel_1">`, `href="/queue/paused">`)

	w := send(h, path, url.Values{"release": {"rel_1"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/queue/paused" {
		t.Errorf("confirm: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if got := sent(t, f, confirmIt); got == nil || len(got) != 0 {
		t.Errorf("sent %v", got)
	}

	for name, c := range map[string]struct {
		reason []string
		answer string
		status int
		want   string
		again  bool // the button is still there
	}{
		"no reason":       {[]string{" "}, "200 {}", 422, "Enter a reason", true},
		"reason needed":   {nil, `422 {"code":"invalid","fields":[{"field":"reason","code":"required","message":"Enter a reason"}]}`, 422, "Reason to confirm your own upload", true},
		"too late":        {nil, `409 {"code":"state_conflict","message":"x"}`, 409, "Not confirmed, the release is not paused any more", true},
		"file missing":    {nil, `409 {"code":"file_missing","message":"x"}`, 409, "Not confirmed, the file is missing in the storage", false},
		"to themselves":   {nil, `422 {"code":"release_to_self","message":"x"}`, 422, "Not confirmed, another releaser has to do this", true},
		"own by accident": {nil, `403 {"code":"own_upload","message":"x"}`, 403, "Not confirmed, this is treated as your own upload", true},
	} {
		answers[confirmIt] = c.answer
		in := url.Values{"release": {"rel_1"}}
		if c.reason != nil {
			in["reason"] = c.reason
		}
		w := send(h, path, in)
		if w.Code != c.status || strings.Contains(text(w), "Confirm Release") != c.again {
			t.Errorf("%s: %d %s", name, w.Code, text(w))
		}
		has(t, name, text(w), c.want, "Revoke")
		if asks := strings.Contains(w.Body.String(), "<dialog"); asks != strings.Contains(c.want, "eason") { // a mistake stands in the question, anything else on the page
			t.Errorf("%s: asks again: %t", name, asks)
		}
	}

	answers[confirmIt] = "200 {}"
	send(h, path, url.Values{"release": {"rel_1"}, "reason": {" Checked again "}})
	if got := sent(t, f, confirmIt)["reason"]; got != "Checked again" {
		t.Errorf("the reason is %v", got)
	}
	send(h, path, url.Values{"release": {"rel_1/../../grants"}})
	if got := f.got[len(f.got)-1].URL.EscapedPath(); got != "/api/v1/releases/rel_1%2F..%2F..%2Fgrants/confirm" {
		t.Errorf("asked for %s", got)
	}
}

func TestDownloadPaused(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, myDownloads: noGrants, itsContent: `409 {"code":"release_paused","message":"x"}`, oneRelease: "200 " + rel("paused", "")})
	w := ask(h, "GET", "/downloads/rel_1")
	has(t, "paused", text(w), "a.bin is paused. A releaser has to confirm it.")
	if w.Code != http.StatusConflict {
		t.Errorf("status %d", w.Code)
	}
}

func pausedAnswers(me, confirmable string) map[string]string {
	answers := revokeAnswers("1")
	answers["GET /api/v1/me"], answers[confirmIt] = me, "200 {}"
	answers[oneRelease] = "200 " + strings.Replace(rel("paused", forOps+`1,"confirmable":`+confirmable), `"downloadable":true`, `"downloadable":false`, 1)
	return answers
}
