package ui

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	aReleaser = `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read-own","submissions:read","submissions:retry","submissions:release","submissions:reject"],"uploads_from":null}`
	aLimited  = `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read-own","submissions:read","submissions:retry","submissions:release","submissions:reject"],"uploads_from":{"groups":[{"id":"grp_2","name":"finance","display_name":null}],"users":[{"id":"usr_7","name":"Bo"}]}}`
	counts    = "GET /api/v1/submissions/counts?releasable=true"
	someCount = `200 {"counts":{"PENDING_RELEASE":3,"INSPECTION_FAILED":1,"RELEASE_FAILED":4,"RELEASED":70}}`
	toRelease = "GET /api/v1/submissions?limit=50&order=oldest&releasable=true&state=PENDING_RELEASE"
	retries   = "GET /api/v1/submissions?limit=50&releasable=true&state=INSPECTION_FAILED&state=RELEASE_FAILED"
	allFiles  = "GET /api/v1/submissions?limit=50&releasable=true"
)

func listOf(subs ...string) string {
	return `200 {"items":[` + strings.Join(subs, ",") + `],"next_cursor":null}`
}

func TestQueue(t *testing.T) {
	many := `,"uploader_groups":[{"name":"local:everyone"},{"name":"finance"},{"name":"b"},{"name":"c"},{"name":"d"},{"name":"e"}]`
	answers := map[string]string{
		"GET /api/v1/me": aReleaser,
		counts:           someCount,
		toRelease: `200 {"items":[` + sub("sub_1", "PENDING_RELEASE", "in\u202evoice<b>.exe", many) + "," +
			sub("sub_2", "PENDING_RELEASE", "b.bin", `,"requested_audience":null,"uploader_groups":[{"name":"local:everyone"}]`) + "," +
			sub("sub_6", "PENDING_RELEASE", "c.bin", `,"requested_audience":{"uploader":false,"users":[],"groups":[{"name":"research","display_name":"Research"},{"name":"local:everyone"}]}`) + `],"next_cursor":"n+1"}`,
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/queue")
	has(t, "waiting", text(w), "Waiting for release 3", "Needs a retry 5", "in[U&#43;202E]voice&lt;b&gt;.exe Misleading name , 48.2 MB", "Ada finance, b, c and 2 more", "Uploader, Research and Bo", "b.bin 48.2 MB Ada Not named", "c.bin 48.2 MB Ada Everyone and Research")
	has(t, "waiting", w.Body.String(), `<a href="/queue" aria-current="page">Shipments</a>`, `href="/files/sub_1"`, `href="/queue?cursor=n%2B1">Newer files`)
	hasNot(t, "waiting", w.Body.String(), "Uploads from", `id="state"`, "Oldest files", "Administration")

	if w := ask(h, "GET", "/"); w.Header().Get("Location") != "/queue" {
		t.Errorf("home: %d to %q", w.Code, w.Header().Get("Location"))
	}

	answers["GET /api/v1/submissions?cursor=n%2B1&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE"] = noGrants
	has(t, "next page", ask(h, "GET", "/queue?cursor=n%2B1").Body.String(), `href="/queue">Oldest files`)

	answers[retries] = listOf(sub("sub_3", "INSPECTION_FAILED", "c.bin", `,"state_reason":"A scanner <did> not answer"`))
	has(t, "retry", text(ask(h, "GET", "/queue/retry")), "c.bin 48.2 MB Scan incomplete A scanner &lt;did&gt; not answer Ada")

	answers[allFiles] = listOf(sub("sub_4", "RELEASED", "d.bin", ""), sub("sub_5", "RECEIVING", "e.bin", `,"object":null`))
	w = ask(h, "GET", "/queue/all")
	has(t, "all", text(w), "State Requested for Uploaded by Uploaded", "d.bin 48.2 MB Released Uploader, Research and Bo Ada 28 Dec 2026, 10:00", "e.bin Uploading Uploader")
	has(t, "all", w.Body.String(), `<option value="RELEASE_FAILED">Release failed</option>`)

	for path, want := range map[string]string{"/queue": "Nothing to release", "/queue/retry": "Nothing to retry", "/queue/all": "No files yet"} {
		answers[toRelease], answers[retries], answers[allFiles] = noGrants, noGrants, noGrants
		answers[counts] = `200 {"counts":{}}`
		page := text(ask(h, "GET", path))
		has(t, path, page, want, "Waiting for release 0")
		hasNot(t, path, page, "Search all files", "Clear")
	}
}

// The API decides what a limited releaser sees. The page has to ask for that list, and says only whose files they are.
func TestQueueWithLimit(t *testing.T) {
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aLimited, counts: `200 {"counts":{"PENDING_RELEASE":1}}`, "GET /api/v1/submissions": noGrants})
	has(t, "limited", text(ask(h, "GET", "/queue")), "Uploads from finance and Bo", "Waiting for release 1")
	ask(h, "GET", "/queue/retry")
	ask(h, "GET", "/queue/all?state=RELEASED&file=a")
	for _, r := range f.got {
		if strings.HasPrefix(r.URL.Path, "/api/v1/submissions") && r.URL.Query().Get("releasable") != "true" {
			t.Errorf("asked for %s", r.URL)
		}
	}
	if w := ask(h, "GET", "/files/sub_1"); w.Code != http.StatusNotFound {
		t.Errorf("a file outside of the limit: %d", w.Code)
	}
}

func TestQueueNeedsTheRole(t *testing.T) {
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter})
	for _, path := range []string{"/queue", "/queue/retry", "/queue/all"} {
		w := ask(h, "GET", path)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
		hasNot(t, path, w.Body.String(), `href="/queue"`)
	}
	for _, r := range f.got {
		if r.URL.Path != "/api/v1/me" {
			t.Errorf("asked for %s", r.URL)
		}
	}
}

func TestQueueSearch(t *testing.T) {
	research, leads := `{"id":"grp_1","name":"research","display_name":"Research"}`, `{"id":"grp_2","name":"research-leads","display_name":"Research leads"}`
	found := func(filter string) string {
		return "GET /api/v1/submissions?" + filter
	}
	spaced := strings.ToUpper(aDigest[:4]) + " " + aDigest[4:]
	for name, c := range map[string]struct {
		path, asked string
		groups      string
		want, not   []string
	}{
		"filename":                 {path: "/queue?file=+a%26b+", asked: "filename=a%26b&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin", `value="a&amp;b"`, `href="/queue">Clear`}},
		"digest":                   {path: "/queue?file=" + strings.ReplaceAll(spaced, " ", "+"), asked: "digest=" + aDigest + "&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin"}},
		"state":                    {path: "/queue/all?state=REVOKED", asked: "limit=50&releasable=true&state=REVOKED", want: []string{"b.bin", `<option value="REVOKED" selected>`, `open data-used><summary>More filters (1)`}},
		"state in a tab":           {path: "/queue?state=REVOKED", asked: "limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin"}, not: []string{"Clear"}},
		"exact group":              {path: "/queue?group=research", groups: grants(leads, research), asked: "limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader_group=research", want: []string{"b.bin"}},
		"name before display name": {path: "/queue?group=ops", groups: grants(`{"name":"g-7","display_name":"ops"}`, `{"name":"ops","display_name":"Operations"}`), asked: "limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader_group=ops", want: []string{"b.bin"}},
		"one group":                {path: "/queue?group=lead", groups: grants(leads), asked: "limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader_group=research-leads", want: []string{"b.bin"}},
		"unknown group":            {path: "/queue?group=other", groups: grants(), asked: "limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader_group=other", want: []string{"b.bin"}},
		"several groups":           {path: "/queue/all?file=a&group=rese&state=REVOKED", groups: grants(leads, research), want: []string{"Several groups match", `href="/queue/all?file=a&amp;group=research&amp;state=REVOKED">Research</a>`, `group=research-leads&amp;`}, not: []string{"matches</h2>", "<table"}},
		"nothing in a tab":         {path: "/queue/retry?file=zz", want: []string{"No file that you can release matches", `href="/queue/all?file=zz">Search all files`, `<details class="more fold" open><summary>More filters</summary>`}},
		"nothing everywhere":       {path: "/queue/all?file=zz", want: []string{"No file that you can release matches"}, not: []string{"Search all files"}},
	} {
		answers := map[string]string{"GET /api/v1/me": aReleaser, counts: someCount, "GET /api/v1/submissions": noGrants, "GET /api/v1/groups": c.groups}
		if c.asked != "" {
			answers[found(c.asked)] = listOf(sub("sub_2", "PENDING_RELEASE", "b.bin", ""))
		}
		h, _, _ := newUI(t, answers)
		w := ask(h, "GET", c.path)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", name, w.Code)
		}
		has(t, name, w.Body.String(), c.want...)
		hasNot(t, name, w.Body.String(), c.not...)
	}
}

// Only for somebody who can release every file is a search without a result complete.
func TestNoFileMatches(t *testing.T) {
	own := func(who string) string {
		return strings.Replace(who, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1)
	}
	for name, c := range map[string]struct{ me, want string }{
		"every file":      {own(aReleaser), "No file matches"},
		"not the own":     {aReleaser, "No file that you can release matches"},
		"of some, as own": {own(aLimited), "No file that you can release matches"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, counts: someCount, "GET /api/v1/submissions": noGrants})
		has(t, name, text(ask(h, "GET", "/queue/all?file=zz")), c.want)
	}
}

func TestShowFileOfOthers(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": aReleaser,
		oneFile:          "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", `,"uploader":{"id":"usr_1","name":"Ada","source":"https://sso","email":"ada@example.org"},"uploader_groups":[{"name":"finance"}]`),
		itsScans:         noGrants,
		sameContent:      noGrants,
		itsHistory:       `200 {"items":[` + received + "," + started + `],"next_cursor":null}`,
	})
	w := ask(h, "GET", "/files/sub_1")
	has(t, "file", text(w), "By Ada, finance", "Shipments a.bin")
	has(t, "file", w.Body.String(), `class="back" href="/queue"`, `<a href="/queue" aria-current="page">`, `href="mailto:ada@example.org"`)
	hasNot(t, "file", w.Body.String(), "Withdraw", `<a href="/files" aria-current="page">`)
}

func TestLasted(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Minute: "1 min", 0: "1 min", 59 * time.Minute: "59 min", 3 * time.Hour: "3 h", 201 * time.Minute: "3 h 21 min",
		24*time.Hour + 5*time.Minute: "1 d", 100 * time.Hour: "4 d 4 h",
	} {
		if got := lasted(d); got != want {
			t.Errorf("lasted(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestCancelledSoon(t *testing.T) {
	at := func(id, state, when string) string { return sub(id, state, id+".zip", `,"cancelled_after":`+when) }
	answers := map[string]string{
		"GET /api/v1/me": aReleaser, counts: someCount,
		toRelease: listOf(at("sub_1", "PENDING_RELEASE", `"2026-12-31T16:00:00Z"`), at("sub_2", "PENDING_RELEASE", `"2027-01-04T12:00:00Z"`), at("sub_3", "PENDING_RELEASE", "null"), at("sub_4", "PENDING_RELEASE", `"2026-12-28T11:59:30Z"`)),
		retries:   listOf(at("sub_5", "INSPECTION_FAILED", `"2026-12-28T14:30:00Z"`)),
	}
	h, _, _ := newUI(t, answers)
	page := text(ask(h, "GET", "/queue"))
	has(t, "waiting", page, "3 h Cancelled in 3 d sub_2.zip", "3 h Cancelled in 1 min")
	if n := strings.Count(page, "Cancelled in"); n != 2 {
		t.Errorf("%d files are cancelled soon, not 2: %s", n, page)
	}
	has(t, "retry", text(ask(h, "GET", "/queue/retry")), "Scan incomplete Cancelled in 2 h Ada")
}
