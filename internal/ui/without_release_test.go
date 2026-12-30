package ui

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	seenCounts  = "GET /api/v1/submissions/counts?max=1000&state=PENDING_RELEASE&state=INSPECTION_FAILED&state=RELEASE_FAILED"
	seenWaiting = "GET /api/v1/submissions?limit=50&order=oldest&state=PENDING_RELEASE"
	seenRetries = "GET /api/v1/submissions?limit=50&state=INSPECTION_FAILED&state=RELEASE_FAILED"
	seenFiles   = "GET /api/v1/submissions?limit=50"
	fromFinance = `"uploads_from":{"groups":[{"id":"grp_2","name":"finance","display_name":null}],"users":[]}`
	fromLab     = `"uploads_from":{"groups":[{"id":"grp_3","name":"lab","display_name":null}],"users":[]}`
	ofFinance   = `,"uploader_groups":[{"name":"finance"}]`
	ofLab       = `,"uploader_groups":[{"name":"lab"}]`
)

// somebody has only these permissions, with these limits.
func somebody(permissions, limits string) string {
	return `200 {"id":"usr_9","name":"Nia","source":"https://sso","permissions":["` + strings.ReplaceAll(permissions, " ", `","`) + `"],"limits":[` + limits + `]}`
}

// A custom role can have the other rights for files without the one to release them.
func TestShipmentsWithoutRelease(t *testing.T) {
	for name, c := range map[string]struct {
		may           string
		reject, again bool
	}{
		"read":             {may: "submissions:read"},
		"reject":           {may: "submissions:read submissions:reject", reject: true},
		"retry":            {may: "submissions:read submissions:retry", again: true},
		"reject and retry": {may: "submissions:read submissions:reject submissions:retry", reject: true, again: true},
	} {
		answers := map[string]string{
			"GET /api/v1/me": somebody(c.may, ""), seenCounts: `200 {"counts":{"PENDING_RELEASE":3,"INSPECTION_FAILED":1,"RELEASE_FAILED":4},"paused_releases":2}`,
			seenWaiting: listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", "")),
			seenRetries: listOf(sub("sub_2", "INSPECTION_FAILED", "b.bin", ""), sub("sub_3", "RELEASE_FAILED", "c.bin", "")),
			seenFiles:   listOf(sub("sub_4", "REJECTED", "d.bin", "")),
			itsHistory:  grants(received, started), itsScans: noGrants, sameContent: noGrants,
		}
		h, _, _ := newUI(t, answers)
		if w := ask(h, "GET", "/"); w.Header().Get("Location") != "/queue" {
			t.Errorf("%s: home is %q", name, w.Header().Get("Location"))
		}
		page := ask(h, "GET", "/queue")
		has(t, name, text(page), "Waiting for release 3", "Needs a retry 5", "All files", "a.bin")
		hasNot(t, name, text(page), "Paused", "Uploads from", "Someone")
		has(t, name, page.Body.String(), `<a href="/queue" aria-current="page">Shipments</a>`)
		hasNot(t, name, page.Body.String(), "data-suggests") // the API has no names for them

		page = ask(h, "GET", "/queue/retry")
		has(t, name, text(page), "b.bin", "c.bin")
		hasNot(t, name, text(page), "Someone")
		if n, want := strings.Count(page.Body.String(), `/retry"><input`), map[bool]int{true: 2}[c.again]; n != want {
			t.Errorf("%s: %d buttons in the list, not %d", name, n, want)
		}
		has(t, name, text(ask(h, "GET", "/queue/all")), "d.bin")
		if w := ask(h, "GET", "/queue/paused"); w.Code != http.StatusForbidden {
			t.Errorf("%s: paused releases: %d", name, w.Code)
		}

		for _, state := range []string{"PENDING_RELEASE", "INSPECTION_FAILED"} {
			answers[oneFile] = "200 " + sub("sub_1", state, "a.bin", "")
			w := ask(h, "GET", "/files/sub_1")
			has(t, name, w.Body.String(), `class="back" href="/queue"`)
			page := w.Body.String()
			for what, want := range map[string]bool{`/files/sub_1/reject`: c.reject, `action="/files/sub_1/retry"`: c.again && state == "INSPECTION_FAILED", `/files/sub_1/release`: false, `?release`: false, "Someone else": false, "A releaser": false} {
				if got := strings.Contains(page, what) || what == "/files/sub_1/reject" && strings.Contains(page, "?reject"); got != want {
					t.Errorf("%s, %s: %s is %t", name, state, what, got)
				}
			}
		}

		answers[seenWaiting], answers[seenCounts] = noGrants, `200 {"counts":{}}`
		has(t, name, text(ask(h, "GET", "/queue")), "Nothing is waiting")
	}
}

// Each right can have a limit of its own. The lists have what the API gives, and each file the buttons for it.
func TestShipmentsWithLimitsWithoutRelease(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": somebody("submissions:read submissions:reject submissions:retry", `{"permissions":["submissions:read","submissions:reject"],`+fromFinance+`},{"permissions":["submissions:read","submissions:retry"],`+fromLab+`}`),
		seenCounts:       someCount, seenRetries: listOf(sub("sub_1", "INSPECTION_FAILED", "a.bin", ofFinance), sub("sub_2", "INSPECTION_FAILED", "b.bin", ofLab)),
		"GET /api/v1/submissions?filename=zz&limit=50": noGrants,
		oneFile: "200 " + sub("sub_1", "INSPECTION_FAILED", "a.bin", ofFinance), itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants,
	})
	w := ask(h, "GET", "/queue/retry")
	has(t, "list", text(w), "Uploads from finance and lab Waiting", "Ada finance Someone else has to scan it again", "Ada lab Scan again")
	has(t, "list", w.Body.String(), `action="/files/sub_2/retry"`)
	hasNot(t, "list", w.Body.String(), `action="/files/sub_1/retry"`)
	has(t, "nothing found", text(ask(h, "GET", "/queue/all?file=zz")), "No file that you can see matches")
	page := ask(h, "GET", "/files/sub_1").Body.String()
	has(t, "file", page, "Reject")
	hasNot(t, "file", page, `action="/files/sub_1/retry"`)
}

// Somebody can release the files of one group, and reject those of all. The list has all of them, and Paused only what they can confirm.
func TestShipmentsWithMoreThanReleases(t *testing.T) {
	const confirmable = "GET /api/v1/submissions/counts?max=1&releasable=true&state=RECEIVING"
	answers := map[string]string{
		"GET /api/v1/me": somebody("submissions:read submissions:release submissions:reject submissions:retry releases:read", `{"permissions":["submissions:release"],`+fromFinance+`}`),
		seenCounts:       `200 {"counts":{"PENDING_RELEASE":2},"paused_releases":5}`, confirmable: `200 {"counts":{},"paused_releases":1}`,
		seenWaiting: listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", ofFinance+`,"own_upload":false`), sub("sub_2", "PENDING_RELEASE", "b.bin", ofLab)),
	}
	h, _, _ := newUI(t, answers)
	page := text(ask(h, "GET", "/queue"))
	has(t, "list", page, "Waiting for release 2", "Paused 1", "Ada finance Uploader", "Ada lab Someone else has to release it")
	hasNot(t, "list", page, "Uploads from")
	answers[confirmable] = `200 {"counts":{},"paused_releases":0}`
	hasNot(t, "nothing to confirm", text(ask(h, "GET", "/queue")), "Paused")

	for _, more := range []string{"submissions:reject", "submissions:retry"} { // one of them is enough
		h, _, _ := newUI(t, map[string]string{
			"GET /api/v1/me": somebody("submissions:read submissions:release "+more, `{"permissions":["submissions:release"],`+fromFinance+`}`),
			seenCounts:       someCount, seenWaiting: listOf(sub("sub_2", "PENDING_RELEASE", "b.bin", ofLab)),
		})
		has(t, "with "+more, text(ask(h, "GET", "/queue")), "b.bin")
	}

	// With the same limit for all of them, the list is that of a releaser.
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aLimited, counts: someCount, toRelease: noGrants})
	ask(h, "GET", "/queue")
	if !slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.Method+" "+r.URL.RequestURI() == toRelease }) {
		t.Error("a limited releaser gets another list")
	}
}

func TestRevokeWithoutRelease(t *testing.T) {
	released := sub("sub_1", "RELEASED", "a.bin", itsRelease)
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": somebody("submissions:read releases:read releases:revoke", ""), seenCounts: someCount, seenFiles: listOf(released),
		oneFile: "200 " + released, itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants, oneRelease: "200 " + rel("active", ""), itsReleases: grants(rel("active", "")),
	})
	has(t, "list", ask(h, "GET", "/queue/all").Body.String(), `href="/files/sub_1"`, "Released")
	page := ask(h, "GET", "/files/sub_1").Body.String()
	has(t, "file", page, "?revoke", "Revoke")
	hasNot(t, "file", page, "Release again", "Reject")
}
