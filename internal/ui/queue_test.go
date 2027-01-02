package ui

import (
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	aReleaser = `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read-own","submissions:read","submissions:retry","submissions:release","submissions:reject"],"limits":[]}`
	aLimited  = `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read-own","submissions:read","submissions:retry","submissions:release","submissions:reject"],"limits":[{"permissions":["submissions:read","submissions:retry","submissions:release","submissions:reject"],"uploads_from":{"groups":[{"id":"grp_2","name":"finance","display_name":null}],"users":[{"id":"usr_7","name":"Bo"}]}}]}`
	counts    = "GET /api/v1/submissions/counts?include_own=true&max=1000&releasable=true&state=PENDING_RELEASE&state=INSPECTION_FAILED&state=RELEASE_FAILED"
	someCount = `200 {"counts":{"PENDING_RELEASE":3,"INSPECTION_FAILED":1,"RELEASE_FAILED":4}}`
	toRelease = "GET /api/v1/submissions?include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE"
	retries   = "GET /api/v1/submissions?include_own=true&limit=50&releasable=true&state=INSPECTION_FAILED&state=RELEASE_FAILED"
	allFiles  = "GET /api/v1/submissions?include_own=true&limit=50&releasable=true"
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
			sub("sub_2", "PENDING_RELEASE", "b.bin", `,"own_upload":false,"requested_audience":null,"uploader_groups":[{"name":"local:everyone"}]`) + "," +
			sub("sub_6", "PENDING_RELEASE", "c.bin", `,"own_upload":false,"requested_audience":{"uploader":false,"users":[],"groups":[{"name":"research","display_name":"Research"},{"name":"local:everyone"}]}`) + `],"next_cursor":"n+1"}`,
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/queue")
	has(t, "waiting", text(w), "Waiting for release 3", "Needs a retry 5", "in[U&#43;202E]voice&lt;b&gt;.exe Misleading name , 48.2 MB", "Ada finance, b, c and 2 more", "Uploader, Research and Bo", "b.bin 48.2 MB Ada Not named", "c.bin 48.2 MB Ada Everyone and Research")
	has(t, "waiting", w.Body.String(), `<a href="/queue" aria-current="page">Shipments</a>`, `href="/files/sub_1"`, `href="/queue?cursor=n%2B1">Newer files`)
	hasNot(t, "waiting", w.Body.String(), "Uploads from", `id="state"`, "Oldest files", "Administration")

	if w := ask(h, "GET", "/"); w.Header().Get("Location") != "/queue" {
		t.Errorf("home: %d to %q", w.Code, w.Header().Get("Location"))
	}

	answers["GET /api/v1/submissions?cursor=n%2B1&include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE"] = noGrants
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
	has(t, "limited", text(ask(h, "GET", "/queue")), "Uploads from finance and Bo, and your own", "Waiting for release 1")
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
	found := func(filter string) string {
		return "GET /api/v1/submissions?" + filter
	}
	spaced := strings.ToUpper(aDigest[:4]) + " " + aDigest[4:]
	for name, c := range map[string]struct {
		path, asked string
		want, not   []string
	}{
		"filename":            {path: "/queue?file=+a%26b+", asked: "filename=a%26b&include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin", `value="a&amp;b"`, `href="/queue">Clear`}},
		"digest":              {path: "/queue?file=" + strings.ReplaceAll(spaced, " ", "+"), asked: "digest=" + aDigest + "&include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin"}},
		"state":               {path: "/queue/all?state=REVOKED", asked: "include_own=true&limit=50&releasable=true&state=REVOKED", want: []string{"b.bin", `<option value="REVOKED" selected>`, `open data-used><summary>More filters (1)`}},
		"state in a tab":      {path: "/queue?state=REVOKED", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin"}, not: []string{"Clear"}},
		"uploader":            {path: "/queue?by=+Ada+", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploaded_by=Ada", want: []string{"b.bin", `value="Ada"`, `open data-used><summary>More filters (1)`}},
		"chosen":              {path: "/queue?by=Ada&by_id=usr_1&by_name=Ada", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader=usr_1", want: []string{"b.bin", `data-suggests="readers"`, `name="by_id" value="usr_1"`, `name="by_name" value="Ada"`, "More filters (1)"}},
		"chosen, then typed":  {path: "/queue?by=Bo&by_id=usr_1&by_name=Ada", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploaded_by=Bo", want: []string{"b.bin"}, not: []string{"usr_1"}},
		"chosen, in a tab":    {path: "/queue/retry?by=Ada&by_id=usr_1&by_name=Ada", want: []string{"No file matches", `href="/queue/all?by=Ada&amp;by_id=usr_1&amp;by_name=Ada" data-in-place>Search all files`}},
		"own files":           {path: "/queue?by=You", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE&uploader=usr_9", want: []string{"b.bin", `value="You"`}},
		"uploader everywhere": {path: "/queue/all?by=ops&file=a&state=REVOKED", asked: "filename=a&include_own=true&limit=50&releasable=true&state=REVOKED&uploaded_by=ops", want: []string{"b.bin", "More filters (2)"}},
		"one letter":          {path: "/queue?by=%C3%A4", asked: "include_own=true&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin"}, not: []string{"Clear"}},
		"nobody in a tab":     {path: "/queue/retry?by=zz", want: []string{"No file matches", `href="/queue/all?by=zz" data-in-place>Search all files`}},
		"nothing in a tab":    {path: "/queue/retry?file=zz", want: []string{"No file matches", `href="/queue/all?file=zz" data-in-place>Search all files`, `<details class="more fold" open><summary>More filters</summary>`}},
		"tabs keep it":        {path: "/queue/all?by=Ada&by_id=usr_1&by_name=Ada&file=zz&state=REVOKED", want: []string{`href="/queue?by=Ada&amp;by_id=usr_1&amp;by_name=Ada&amp;file=zz"`, `href="/queue/retry?by=Ada&amp;by_id=usr_1&amp;by_name=Ada&amp;file=zz"`}, not: []string{`href="/queue/retry"`}},
		"only mine":           {path: "/queue?file=a&releasable=true", asked: "filename=a&limit=50&order=oldest&releasable=true&state=PENDING_RELEASE", want: []string{"b.bin", `name="releasable" value="true" autocomplete="off" checked>`, `href="/queue">Clear`, `href="/queue/retry?file=a"`}},
		"none of mine":        {path: "/queue?releasable=true", want: []string{"<h2>Nothing that you can release is waiting</h2>"}, not: []string{"Search all files", "Clear"}},
		"none of mine, name":  {path: "/queue?file=zz&releasable=true", want: []string{"No file that you can release matches", `href="/queue/all?file=zz" data-in-place>Search all files`}},
		"only mine, off":      {path: "/queue", want: []string{`value="true" autocomplete="off"><span>Only files that you can release`, "<h2>Nothing to release</h2>"}, not: []string{"Clear"}},
		"only mine, all":      {path: "/queue/all?releasable=true", asked: "include_own=true&limit=50&releasable=true", want: []string{"b.bin"}, not: []string{"Only files that you can release", "Clear"}},
		"nothing everywhere":  {path: "/queue/all?file=zz", want: []string{"No file matches"}, not: []string{"Search all files"}},
	} {
		answers := map[string]string{"GET /api/v1/me": aReleaser, counts: someCount, "GET /api/v1/submissions": noGrants}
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

	// The next files are also only those that this person can release. Who releases nothing has no check box.
	const mine = "GET /api/v1/submissions?limit=50&order=oldest&releasable=true&state=PENDING_RELEASE"
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aReleaser, counts: someCount, mine: strings.Replace(listOf(sub("sub_2", "PENDING_RELEASE", "b.bin", "")), "null}", `"n"}`, 1)})
	has(t, "next files", ask(h, "GET", "/queue?releasable=true").Body.String(), `href="/queue?cursor=n&amp;releasable=true">Newer files`, "Waiting for release <span class=\"value\">3<")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": `200 {"id":"usr_9","name":"Rob","source":"https://sso","permissions":["submissions:read"]}`, "GET /api/v1/submissions": noGrants})
	hasNot(t, "reads only", ask(h, "GET", "/queue?releasable=true").Body.String(), "can release")

	// During a restore, the API refuses the search for users. The field still takes a text.
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(aReleaser, `"limits"`, `"restoring":true,"limits"`, 1), counts: someCount, "GET /api/v1/submissions": noGrants})
	page := ask(h, "GET", "/queue").Body.String()
	has(t, "paused", page, `name="by"`)
	hasNot(t, "paused", page, "data-suggests")
}

// Own uploads are in the list too, with the reason if this person cannot release them.
func TestQueueShowsOwnUploads(t *testing.T) {
	trusted := strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1)
	mine := strings.Replace(aReleaser, `"usr_9"`, `"usr_1"`, 1)
	partly := func(group string) string { // an own upload needs both rights, and the one for own uploads has a limit
		return strings.Replace(strings.Replace(trusted, `"usr_9"`, `"usr_1"`, 1), `"limits":[]`, `"limits":[{"permissions":["submissions:release-own"],"uploads_from":{"groups":[{"id":"grp_2","name":"`+group+`","display_name":null}],"users":[]}}]`, 1)
	}
	for name, c := range map[string]struct{ me, state, rest, want string }{
		"mine, in the limit":  {partly("finance"), "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"account","uploader_groups":[{"name":"finance"}]`, "You Uploader"},
		"mine, outside of it": {partly("lab"), "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"account","uploader_groups":[{"name":"finance"}]`, "You Someone else has to release it"},
		"of others":           {aReleaser, "PENDING_RELEASE", `,"own_upload":false`, "Ada Uploader, Research and Bo"},
		"mine":                {mine, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"account"`, "You Someone else has to release it Uploader"},
		"mine, allowed":       {strings.Replace(trusted, `"usr_9"`, `"usr_1"`, 1), "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"account"`, "You Uploader"},
		"mine, failed":        {mine, "INSPECTION_FAILED", `,"own_upload":true,"own_upload_reason":"account"`, "You Scan again"},
		"failed, no button":   {strings.Replace(mine, `"submissions:retry",`, "", 1), "INSPECTION_FAILED", `,"own_upload":true,"own_upload_reason":"account"`, "You Someone else has to scan it again"},
		"no copy, no button":  {strings.Replace(mine, `"submissions:retry",`, "", 1), "RELEASE_FAILED", `,"own_upload":true,"own_upload_reason":"account"`, "You Someone else has to retry it"},
		"of a service":        {aReleaser, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"account"`, "Ada Someone else has to release it"},
		"same address":        {aReleaser, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"same_address"`, "Ada Someone else has to release it, same email address as yours"},
		"no address":          {aReleaser, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"no_address"`, "Ada Someone else has to release it, an email address is missing"},
		"old provider":        {aReleaser, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"source_not_in_use"`, "Ada Someone with the permission Release own uploads has to release it"},
		"service, unclear":    {aReleaser, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"service_account_not_confirmed"`, "Ada Someone with the permission Release own uploads has to release it"},
		"address, allowed":    {trusted, "PENDING_RELEASE", `,"own_upload":true,"own_upload_reason":"same_address"`, "Ada Uploader"},
	} {
		path, list := "/queue", toRelease
		if c.state != "PENDING_RELEASE" {
			path, list = "/queue/retry", retries
		}
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, counts: someCount, list: listOf(sub("sub_1", c.state, "a.bin", c.rest))})
		page := text(ask(h, "GET", path))
		has(t, name, page, c.want)
		if !strings.HasPrefix(c.want, "You") {
			hasNot(t, name, page, " You ")
		}
	}
}

func TestPermissionInItalics(t *testing.T) {
	away := `,"own_upload":true,"own_upload_reason":"source_not_in_use","evaluation":{"id":"evl_1"}`
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": aReleaser, counts: someCount, toRelease: listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", away)), oneFile: "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", away),
		itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants,
	})
	has(t, "list", ask(h, "GET", "/queue").Body.String(), "Someone with the permission <em>Release own uploads</em> has to release it")
	has(t, "file", ask(h, "GET", "/files/sub_1").Body.String(), "Only someone with the permission <em>Release own uploads</em> can release this file")
	if got := parts("Not released, the policy blocks <b>"); got != (sentence{Before: "Not released, the policy blocks <b>"}) {
		t.Errorf("another sentence: %+v", got)
	}
}

// Only for somebody who can release files of every group is a search without a result complete.
func TestNoFileMatches(t *testing.T) {
	own := func(who string) string {
		return strings.Replace(who, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1)
	}
	for name, c := range map[string]struct{ me, want string }{
		"every file":      {own(aReleaser), "No file matches"},
		"not the own":     {aReleaser, "No file matches"},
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
	has(t, "file", text(w), "Uploaded by Ada, finance", "Shipments a.bin")
	has(t, "file", w.Body.String(), `class="back" href="/queue"`, `<a href="/queue" aria-current="page">`, `href="mailto:ada@example.org"`)
	hasNot(t, "file", w.Body.String(), "Withdraw", `<a href="/files" aria-current="page">`)
	has(t, "opened in Received", ask(h, "GET", "/files/sub_1?received").Body.String(), `class="back" href="/downloads"`, `<a href="/parcels" aria-current="page">`)
}

// Some characters end the address in such a link, or begin the next one.
func TestMailLink(t *testing.T) {
	for address, want := range map[string]string{
		"ada+files@example.org":                       "ada+files@example.org",
		"ada@example.org?bcc=eve@example.net&body=x":  "ada@example.org%3Fbcc%3Deve@example.net%26body%3Dx",
		"ada@example.org,eve@example.net;bo@ex.org":   "ada@example.org%2Ceve@example.net%3Bbo@ex.org",
		"ada%3Fbcc=eve@example.net@example.org#a b/c": "ada%253Fbcc%3Deve@example.net@example.org%23a%20b%2Fc",
	} {
		h, _, _ := newUI(t, map[string]string{
			"GET /api/v1/me": aReleaser, itsScans: noGrants, sameContent: noGrants, itsHistory: noGrants,
			oneFile: "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", `,"uploader":{"id":"usr_1","name":"Ada","source":"https://sso","email":"`+address+`"}`),
		})
		has(t, address, strings.ReplaceAll(ask(h, "GET", "/files/sub_1").Body.String(), "&#43;", "+"), `href="mailto:`+want+`"`)
	}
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
		allFiles:  listOf(at("sub_6", "INSPECTING", `"2026-12-30T13:00:00Z"`), at("sub_7", "QUARANTINED", `"2026-12-28T17:30:00Z"`), at("sub_8", "QUARANTINED", `"2027-01-20T12:00:00Z"`), at("sub_9", "INSPECTING", "null")),
	}
	h, _, _ := newUI(t, answers)
	page := text(ask(h, "GET", "/queue"))
	has(t, "waiting", page, "3 h Cancelled in 3 d sub_2.zip", "3 h Cancelled in 1 min")
	if n := strings.Count(page, "Cancelled in"); n != 2 {
		t.Errorf("%d files are cancelled soon, not 2: %s", n, page)
	}
	has(t, "retry", text(ask(h, "GET", "/queue/retry")), "Scan incomplete Cancelled in 2 h Ada")
	page = text(ask(h, "GET", "/queue/all"))
	has(t, "all", page, "Scanning Cancelled in 2 d ", "Waiting for scan Cancelled in 5 h ")
	if n := strings.Count(page, "Cancelled in"); n != 2 {
		t.Errorf("all: %d files are cancelled soon, not 2: %s", n, page)
	}
}

// The numbers take longest when most files wait. The page must still show those.
func TestQueueWithoutNumbers(t *testing.T) {
	defer func(d time.Duration) { numbersWait = d }(numbersWait)
	numbersWait = 10 * time.Millisecond
	one := map[string]string{
		"GET /api/v1/me": strings.Replace(aReleaser, `"submissions:reject"`, `"submissions:reject","releases:read","releases:confirm-all"`, 1),
		toRelease:        listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", "")), retries: listOf(sub("sub_2", "RELEASE_FAILED", "b.bin", "")), allFiles: listOf(sub("sub_3", "RELEASED", "c.bin", "")),
		listPaused: grants(rel("paused", `,"released_by":null`)), "GET /api/v1/restore": `200 {"restored_at":"2026-12-27T10:00:00Z"}`,
	}
	for what, answer := range map[string]string{"error": `500 {"code":"internal","message":"no","correlation_id":"req-1"}`, "time limit": `503 {"code":"unavailable","message":"no","correlation_id":"req-1"}`, "slow": ""} {
		_, api, _ := newUI(t, one)
		h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method+" "+r.URL.RequestURI() == counts && answer == "" {
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("the page waits for the numbers")
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			api.ServeHTTP(w, r)
		}), Options{Zone: time.UTC, Now: func() time.Time { return testNow }})
		one[counts] = answer
		for path, file := range map[string]string{"/queue": "a.bin", "/queue/retry": "b.bin", "/queue/all": "c.bin", "/queue/paused": "a.bin"} {
			w := ask(h, "GET", path)
			if has(t, what+path, text(w), "Waiting for release Needs a retry Paused All files", file); w.Code != http.StatusOK {
				t.Errorf("%s, %s: %d", what, path, w.Code)
			}
		}
		// Who confirms them all should know how many, also if that takes longer.
		const question, exact = "/queue/paused?confirm=2026-12-27T10:00:00Z", allOfThem
		one[exact] = `200 {"counts":{"RECEIVING":0},"more":[],"paused_releases":12}`
		has(t, what, text(ask(h, "GET", question)), "Confirm 12 releases?")
		delete(one, exact)
		has(t, what, text(ask(h, "GET", question)), "Confirm all releases?")
	}

	for answer, want := range map[string]string{
		`{"counts":{"PENDING_RELEASE":1000,"INSPECTION_FAILED":2,"RELEASE_FAILED":1},"more":["PENDING_RELEASE"]}`:          "Waiting for release 1000&#43; Needs a retry 3 All files",
		`{"counts":{"PENDING_RELEASE":1000,"INSPECTION_FAILED":2,"RELEASE_FAILED":1000},"more":["RELEASE_FAILED"]}`:        "Waiting for release 1000 Needs a retry 1000&#43; All files",
		`{"counts":{"PENDING_RELEASE":5,"INSPECTION_FAILED":1000,"RELEASE_FAILED":0},"more":["INSPECTION_FAILED"]}`:        "Waiting for release 5 Needs a retry 1000&#43; All files",
		`{"counts":{"PENDING_RELEASE":0,"INSPECTION_FAILED":700,"RELEASE_FAILED":700},"more":[],"paused_releases":123450}`: "Waiting for release 0 Needs a retry 1000&#43; Paused 123456 All files",
	} {
		one[counts], one[allOfThem] = "200 "+answer, `200 {"counts":{},"paused_releases":123456}`
		h, _, _ := newUI(t, one)
		has(t, "numbers", text(ask(h, "GET", "/queue")), want)
	}

	one[counts], one["GET /api/v1/me"] = `401 `+noOne, `401 `+noOne
	h, _, _ := newUI(t, one)
	if w := ask(h, "GET", "/queue"); w.Code == http.StatusOK {
		t.Errorf("not signed in: %d", w.Code)
	}
}

// Files wait where people look for them, so who can help reads there why. Nobody else learns about the workers.
func TestShipmentsWithoutWorker(t *testing.T) {
	who := func(more string) string {
		return strings.Replace(aRevoker, `"submissions:reject"`, `"submissions:reject"`+more, 1)
	}
	files := map[string]string{
		toRelease: listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", "")), retries: listOf(sub("sub_2", "RELEASE_FAILED", "b.bin", "")), allFiles: listOf(sub("sub_3", "RELEASED", "c.bin", "")),
		listPaused: grants(rel("paused", `,"released_by":null`)),
	}
	const box = `<strong>No worker scans with clamav or yara</strong><p>Files wait until one does. <a href="/workers">Workers</a></p>`
	for name, c := range map[string]struct {
		me, numbers string
		warns       bool
	}{
		"no scanner":      {who(`,"components:manage"`), `200 {"counts":{},"paused_releases":1,"scanners_not_ready":["clamav","yara"]}`, true},
		"all ready":       {who(`,"components:manage"`), `200 {"counts":{},"paused_releases":1,"scanners_not_ready":[]}`, false},
		"older server":    {who(`,"components:manage"`), `200 {"counts":{},"paused_releases":1}`, false},
		"no numbers":      {who(`,"components:manage"`), `500 {"code":"internal","message":"no","correlation_id":"req-1"}`, false},
		"only a releaser": {who(""), `200 {"counts":{},"paused_releases":1,"scanners_not_ready":["clamav","yara"]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			answers := maps.Clone(files)
			answers["GET /api/v1/me"], answers[counts] = c.me, c.numbers
			h, _, _ := newUI(t, answers)
			for path, file := range map[string]string{"/queue": "a.bin", "/queue/retry": "b.bin", "/queue/all": "c.bin", "/queue/paused": "a.bin"} {
				page := ask(h, "GET", path).Body.String()
				has(t, path, page, file)
				if !c.warns {
					hasNot(t, path, page, "No worker", "until one does")
				} else if has(t, path, page, box); strings.Index(page, box) > strings.Index(page, "<table") {
					t.Errorf("%s: the warning is below the list", path)
				}
			}
		})
	}
}
