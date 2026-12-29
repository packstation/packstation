package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	listPaused = "GET /api/v1/releases?limit=50&releasable=true&status=paused"
	confirmIt  = "POST /api/v1/releases/rel_1/confirm"
)

func TestPausedReleases(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": aRevoker, counts: `200 {"counts":{"PENDING_RELEASE":3},"paused_releases":2}`, toRelease: noGrants,
		listPaused: `200 {"items":[` + rel("paused", forOps+`2,"released_by":{"id":"usr_9","name":"Rob"}`) + "," + rel("paused", `,"released_by":null`) + `],"next_cursor":"n+1"}`,
	}
	h, _, _ := newUI(t, answers)
	has(t, "another tab", ask(h, "GET", "/queue").Body.String(), `<a href="/queue/paused">Paused <span class="value">2</span></a>`)

	w := ask(h, "GET", "/queue/paused")
	has(t, "paused", text(w), "They could have been revoked since the backup", "a.bin 48.2 MB Ada You 28 Dec 2026, 12:00 Ada (uploader) and Operations 29 Dec 2026, 12:00 CET", "Policy 28 Dec 2026, 12:00")
	has(t, "paused", w.Body.String(), `<a href="/queue/paused" aria-current="page">Paused <span class="value">2</span></a>`, `href="/files/sub_1"`, `href="/queue/paused?cursor=n%2B1">Older files`)
	hasNot(t, "paused", w.Body.String(), `role="search"`)

	answers[counts], answers[listPaused] = `200 {"counts":{},"paused_releases":0}`, noGrants
	hasNot(t, "without paused releases", ask(h, "GET", "/queue").Body.String(), "/queue/paused")
	page := text(ask(h, "GET", "/queue/paused"))
	has(t, "after the last one", page, "Nothing is paused")
	hasNot(t, "after the last one", page, "They could have been revoked")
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
		"old provider":          {aRevoker + away, "false", []string{"Only someone with the role Own uploads can confirm this release", "Revoke"}, []string{others, own, "Confirm Release", wait}},
		"old provider, allowed": {aRevoker + away, "true", []string{why, "Reason", "Confirm Release", "Revoke"}, []string{others, own, wait}},
		"the uploader":          {aSubmitter, "false", []string{"Paused after a restore", wait}, []string{why, others, "Confirm Release", "Revoke"}},
	} {
		me, old := strings.CutSuffix(c.me, away)
		answers := pausedAnswers(me, c.confirmable)
		if old {
			answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + `,"own_upload":true,"own_upload_reason":"source_not_in_use"}`
		}
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1"))
		has(t, name, page, c.want...)
		hasNot(t, name, page, append(c.not, "Still available")...)
	}
}

func TestConfirmRelease(t *testing.T) {
	const path = "/files/sub_1/confirm"
	answers := pausedAnswers(aRevoker, "true")
	h, f, _ := newUI(t, answers)
	has(t, "form", ask(h, "GET", "/files/sub_1").Body.String(), `<input type="hidden" name="release" value="rel_1">`, `href="/queue/paused">`)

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
		"own by accident": {nil, `403 {"code":"own_upload","message":"x"}`, 403, "Not confirmed, this counts as your own upload", true},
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
