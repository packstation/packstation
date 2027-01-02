package ui

import (
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	myDownloads = "GET /api/v1/releases?current=true&limit=50&received=true"
	oneRelease  = "GET /api/v1/releases/rel_1"
	itsContent  = "GET /api/v1/releases/rel_1/content"
	itsReleases = "GET /api/v1/releases?submission_id=sub_1&limit=200"
	revokeIt    = "POST /api/v1/releases/rel_1/revoke"
	forOps      = `,"audience":{"uploader":true,"users":[],"groups":[{"id":"grp_2","name":"ops","display_name":"Operations"}]},"reason":"Checked by hand","download_count":`
	onCentral   = `,"destination":"central"`
)

var (
	itsRelease = nothing17 + `,"release_id":"rel_1"`
	aRevoker   = strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","releases:read","releases:revoke"`, 1)
	hasStarted = byUser(step("PENDING_RELEASE", "RELEASING", second, "person", "Checked by hand"), "usr_5", "Sam")
	isReleased = step("RELEASING", "RELEASED", second, "system", "")
)

// rel is a release of a file of Ada. rest wins over the fields before it.
func rel(status, rest string) string {
	return `{"id":"rel_1","submission_id":"sub_1","status":"` + status + `","downloadable":true,"filename":"a.bin","digest":{"algorithm":"sha256","value":"` + aDigest + `"},"bytes":48210932,"uploader":{"id":"usr_1","name":"Ada","source":"https://sso"},"released_at":"2026-12-28T11:00:00Z","expires_at":"2026-12-29T11:00:00Z"` + onCentral + rest + `}`
}

func TestDownloads(t *testing.T) {
	const nothing = "You are not in any group. If that is wrong, ask an administrator."
	for name, c := range map[string]struct {
		me, releases string
		want, not    []string
	}{
		"of others":   {aUser, grants(rel("active", "")), []string{"a.bin 48.2 MB SHA-256 9f86...0a08 9f86 d081", "Ada 28 Dec 2026, 12:00 9f86...0a08 9f86 d081", "29 Dec 2026, 12:00 CET Download : a.bin"}, []string{"Nothing released", "Older"}},
		"own":         {strings.Replace(aUser, "u-2", "usr_1", 1), grants(rel("active", `,"expires_at":"2026-12-31T23:00:00Z","filename":"b\u202egpj.exe"`)), []string{"b[U&#43;202E]gpj.exe 48.2 MB", "You 28 Dec", "31 Dec 2026 Download"}, nil},
		"more":        {aUser, `200 {"items":[` + rel("active", "") + `],"next_cursor":"c2"}`, []string{"Older files"}, []string{"Newest files"}},
		"none":        {anAdmin, noGrants, []string{"Nothing released to you"}, []string{nothing}},
		"no groups":   {anAuditor, noGrants, []string{"Nothing released to you " + nothing}, nil},
		"not added":   {strings.Replace(anAuditor, `"name"`, `"other_groups":2,"name"`, 1), noGrants, []string{"Nothing released to you"}, []string{nothing}},
		"local user":  {strings.Replace(anAuditor, `"name"`, `"source":"local","name"`, 1), noGrants, []string{"Nothing released to you"}, []string{nothing}},
		"restoring":   {restoringAdmin, grants(rel("active", "")), []string{"a.bin 48.2 MB"}, []string{"Download : a.bin"}},
		"wrong place": {aUser, "400 {}", []string{"This page"}, []string{"Nothing released"}},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, myDownloads: c.releases})
		page := text(ask(h, "GET", "/downloads"))
		has(t, name, page, c.want...)
		hasNot(t, name, page, c.not...)
	}

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser, "GET /api/v1/releases?current=true&cursor=c2&limit=50&received=true": grants(rel("active", ""))})
	has(t, "next page", ask(h, "GET", "/downloads?cursor=c2").Body.String(), `href="/downloads/rel_1?cursor=c2"`, `href="/downloads">Newest files`, `id="sha-rel_1"`, `data-copies="sha-rel_1"`, `id="sha-row-rel_1"`, `data-copies="sha-row-rel_1"`)
}

func TestDownload(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aUser, myDownloads: noGrants, oneRelease: "200 " + rel("revoked", "")}
	h, f, _ := newUI(t, answers)
	if ask(h, "GET", "/downloads/..%2Fx"); f.got[len(f.got)-1].URL.EscapedPath() != "/api/v1/releases/..%2Fx/content" {
		t.Errorf("an ID leads to %s", f.got[len(f.got)-1].URL)
	}
	for answer, want := range map[string]struct {
		status int
		text   string
	}{
		"410 ": {410, "a.bin is no longer available Nothing released to you"},
		"403 ": {403, "a.bin was not released to you"},
		"404 ": {404, "There is nothing here"},
		"500 ": {500, "This page could not be loaded"},
		"503 ": {503, "Not downloaded, try again later Nothing released to you"},
		`429 {"code":"limit_reached","limit":{"name":"running_downloads","max":100,"used":100}}`: {429, "Not downloaded, 100 of your downloads are running Nothing released to you"},
		"404 " + strings.Repeat("x", 2*maxRefusal):                                               {404, "There is nothing here"},
	} {
		answers[itsContent] = answer
		w := ask(h, "GET", "/downloads/rel_1")
		if w.Code != want.status {
			t.Errorf("%s: status %d", answer, w.Code)
		}
		has(t, answer, text(w), want.text)
		if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Content-Security-Policy") != contentPolicy {
			t.Errorf("%s: header %v", answer, w.Header())
		}
	}
}

// A refused download draws the list that it was started from, with the reason at its row.
func TestDownloadKeepsPlace(t *testing.T) {
	const (
		here = "GET /api/v1/releases?cursor=c2&filename=a&limit=50&received=true"
		none = "GET /api/v1/releases?filename=none&limit=50&received=true"
	)
	row := grants(rel("active", ""))
	for path, c := range map[string]struct {
		list, answer string
		want         []string
		not          string
	}{
		"/downloads/rel_1":                    {myDownloads, row, []string{"data-refused>", `aria-describedby="refused"`, `href="/downloads/rel_1" autofocus`}, `<div class="notice`},
		"/downloads/rel_1?q=a&cursor=c2&else": {here, row, []string{"data-refused>", `value="a"`, `href="/downloads/rel_1?cursor=c2&amp;q=a" autofocus`}, "else"},
		"/downloads/rel_1?q=none":             {none, noGrants, []string{`<div class="notice`, `value="none"`}, "data-refused"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser, oneRelease: "200 " + rel("active", ""), itsContent: "503 ", c.list: c.answer})
		w := ask(h, "GET", path)
		_, main, _ := strings.Cut(w.Body.String(), "<main")
		if w.Code != http.StatusServiceUnavailable || strings.Count(main, "Not downloaded, try again later") != 1 {
			t.Errorf("%s: status %d, or the reason is not there once", path, w.Code)
		}
		has(t, path, main, c.want...)
		hasNot(t, path, main, c.not)
	}
}

// My Parcels opens the own uploads, also if something was received. Who cannot upload gets the received files.
func TestParcels(t *testing.T) {
	for name, c := range map[string]struct{ me, releases, want string }{
		"received":        {aSubmitter, grants(rel("active", "")), "/files"},
		"nothing yet":     {aSubmitter, noGrants, "/files"},
		"API fails":       {aSubmitter, "503 {}", "/files"},
		"while restoring": {restoringAdmin, grants(rel("active", "")), "/files"},
		"cannot upload":   {anAuditor, grants(rel("active", "")), "/downloads"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, "GET /api/v1/releases": c.releases})
		if w := ask(h, "GET", "/parcels"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != c.want {
			t.Errorf("%s: %d to %q", name, w.Code, w.Header().Get("Location"))
		}
		if c.releases == "503 {}" {
			continue
		}
		if page := ask(h, "GET", "/downloads").Body.String(); c.me == aSubmitter {
			has(t, name, page, `<a href="/parcels" aria-current="page">My Parcels</a>`, `<a href="/files">Sent</a><a href="/downloads" aria-current="page">Received</a>`, `href="/files/new"`)
		} else if c.me == anAuditor {
			hasNot(t, name, page, "Sent", `href="/files`)
		}
	}
}

// content is an API with one release. Every address below /api/v1/releases/ is its file.
func content(send http.HandlerFunc) http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.TrimPrefix(aUser, "200 "))
	})
	api.HandleFunc("GET /api/v1/releases", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"items":[]}`) })
	api.HandleFunc("GET /api/v1/releases/{id}/content", send)
	return Handler(api, Options{Zone: time.UTC, Log: slog.New(slog.DiscardHandler)})
}

// The browser gets what the API sends, also for a part of the file or one it already has.
func TestDownloadPassesOn(t *testing.T) {
	h := content(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="a.bin"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", `"v1"`)
		if r.PathValue("id") == "empty" {
			w.Header().Set("Content-Length", "0")
			_ = http.NewResponseController(w).Flush()
			return
		}
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader("0123456789"))
	})
	s := httptest.NewServer(h)
	defer s.Close()
	for name, c := range map[string]struct {
		method, id string
		header     []string
		status     int
		body       string
	}{
		"whole":            {"GET", "rel_1", nil, 200, "0123456789"},
		"part":             {"GET", "rel_1", []string{"Range", "bytes=2-4"}, 206, "234"},
		"rest of the same": {"GET", "rel_1", []string{"Range", "bytes=7-", "If-Range", `"v1"`}, 206, "789"},
		"rest of another":  {"GET", "rel_1", []string{"Range", "bytes=7-", "If-Range", `"v0"`}, 200, "0123456789"},
		"already there":    {"GET", "rel_1", []string{"If-None-Match", `"v1"`}, 304, ""},
		"behind the end":   {"GET", "rel_1", []string{"Range", "bytes=20-"}, 416, "invalid range: failed to overlap\n"},
		"only the header":  {"HEAD", "rel_1", nil, 200, ""},
		"empty":            {"GET", "empty", nil, 200, ""},
	} {
		get := func(path string) (int, http.Header, string) {
			t.Helper()
			r, err := http.NewRequestWithContext(t.Context(), c.method, s.URL+path, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			for pair := range slices.Chunk(c.header, 2) {
				r.Header.Set(pair[0], pair[1])
			}
			res, err := s.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close() //nolint:errcheck // it was only read
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			res.Header.Del("Date")
			return res.StatusCode, res.Header, string(body)
		}
		status, header, body := get("/downloads/" + c.id)
		_, want, _ := get("/api/v1/releases/" + c.id + "/content")
		if status != c.status || body != c.body {
			t.Errorf("%s: %d %q", name, status, body)
		}
		if !maps.EqualFunc(header, want, slices.Equal) || header.Get("Content-Disposition") == "" {
			t.Errorf("%s: the header is\n%v, not that of the API\n%v", name, header, want)
		}
	}
}

// counter is a browser that keeps nothing.
type counter struct {
	header http.Header
	bytes  int
}

func (c *counter) Header() http.Header         { return c.header }
func (c *counter) WriteHeader(int)             {}
func (c *counter) Write(b []byte) (int, error) { c.bytes += len(b); return len(b), nil }

func TestDownloadKeepsNothing(t *testing.T) {
	part := make([]byte, 32<<10)
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		h := content(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			for range 8 << 10 { // 256 MB
				_, _ = w.Write(part)
			}
		})
		to := &counter{header: http.Header{}}
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/downloads/rel_1", http.NoBody)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		h.ServeHTTP(to, r)
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; (to.bytes == 256<<20) != (status == http.StatusOK) || used > 1<<20 {
			t.Errorf("%d: %d bytes sent, %d bytes of memory used", status, to.bytes, used)
		}
	}
}

// A download that ends early gives its place back, and never looks complete.
func TestDownloadEndsEarly(t *testing.T) {
	const size = 1 << 30 // more than the connection takes without a reader
	for name, stop := range map[string]func(*http.Response){
		"the browser leaves":        func(res *http.Response) { _ = res.Body.Close() },
		"the browser stops reading": func(*http.Response) {},
	} {
		t.Run(name, func(t *testing.T) {
			place := make(chan error, 1)
			s := httptest.NewServer(content(func(w http.ResponseWriter, _ *http.Request) {
				var err error
				defer func() { place <- err }()
				w.Header().Set("Content-Length", strconv.Itoa(size))
				part := make([]byte, 32<<10)
				for range size / len(part) {
					if err = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
						return
					}
					if _, err := w.Write(part); err != nil {
						panic(http.ErrAbortHandler)
					}
				}
				err = errors.New("everything was sent")
			}))
			defer s.Close()
			r, err := http.NewRequestWithContext(t.Context(), "GET", s.URL+"/downloads/rel_1", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			res, err := s.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close() //nolint:errcheck // it was only read
			stop(res)
			select {
			case err := <-place:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the download still has its place")
			}
			if _, err := io.Copy(io.Discard, res.Body); err == nil {
				t.Error("the download looks complete")
			}
		})
	}
}

// The API ends the connection if the stored file is damaged. A page can say so as long as nothing was sent.
func TestDamagedDownload(t *testing.T) {
	h := content(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "10")
		if r.PathValue("id") == "large" {
			_, _ = io.WriteString(w, "01234")
		}
		panic(http.ErrAbortHandler)
	})
	w := ask(h, "GET", "/downloads/small")
	has(t, "nothing sent", text(w), "Not downloaded, the stored file cannot be read. Tell an administrator.")
	if w.Code != http.StatusInternalServerError || w.Header().Get("Content-Length") != "" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("nothing sent: %d %v", w.Code, w.Header())
	}
	defer func() {
		why := recover()
		if err, _ := why.(error); !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("a part was sent: %v", why)
		}
	}()
	ask(h, "GET", "/downloads/large")
	t.Error("a part was sent, and the connection goes on")
}

// Who released a file cannot always download it through a group of their own. The page says so, and only if that is the reason.
func TestWhyReleaserCannotDownload(t *testing.T) {
	const why, refused, byRob = "You released it yourself, so you can't download it through your group", `,"downloadable":false`, `,"released_by":{"id":"usr_9","name":"Rob"}`
	inOps := strings.Replace(aRevoker, `"permissions"`, `"groups":[{"id":"grp_2","name":"ops"}],"permissions"`, 1)
	for name, c := range map[string]struct {
		me, release string
		says        bool
	}{
		"their group":            {inOps, rel("active", forOps+"0"+refused+byRob), true},
		"everyone":               {aRevoker, rel("active", strings.Replace(forOps, `"name":"ops"`, `"name":"local:everyone"`, 1)+"0"+refused+byRob), true},
		"the policy allows it":   {inOps, rel("active", forOps+"0"+byRob), false},
		"somebody else released": {inOps, rel("active", forOps+"0"+refused+`,"released_by":{"id":"usr_5","name":"Sam"}`), false},
		"by policy":              {inOps, rel("active", forOps+"0"+refused), false},
		"another group":          {aRevoker, rel("active", forOps+"0"+refused+byRob), false},
		"another place":          {inOps, rel("active", forOps+"0"+refused+byRob+`,"destination":"lab"`), false},
		"paused":                 {inOps, rel("paused", forOps+"0"+refused+byRob), false},
		"expired":                {inOps, rel("expired", forOps+"0"+refused+byRob), false},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneFile: "200 " + sub("sub_1", "RELEASED", "a.bin", itsRelease), itsHistory: grants(isReleased, hasStarted, needsApproval, scanned, received, started), itsScans: grants(isClean), sameContent: noGrants, oneRelease: "200 " + c.release, itsReleases: grants(c.release)})
		if c.says {
			has(t, name, text(ask(h, "GET", "/files/sub_1")), why+" Revoke")
		} else {
			hasNot(t, name, text(ask(h, "GET", "/files/sub_1")), why)
		}
	}
}

func TestReleasedFile(t *testing.T) {
	revoked := byUser(step("RELEASED", "REVOKED", "2026-12-28T11:30:00Z", "person", "Wrong version"), "usr_9", "Rob")
	for name, c := range map[string]struct {
		me, state, release, last string
		want, not                []string
	}{
		"released": {aRevoker, "RELEASED", "200 " + rel("active", forOps+"6"), "",
			[]string{`Released by Sam 28 Dec 2026, 12:00 "Checked by hand" For Ada (uploader) and Operations Until 29 Dec 2026, 12:00 CET Downloads 6 Central Packstation Since 28 Dec 2026, 12:00 Download Revoke`}, []string{"Requested", "Copying"}},
		"answers": {aRevoker, "RELEASED", "200 " + rel("active", forOps+`6,"compliance":{"form_version":"approval-2","answers":[{"field_id":"a","label":"Ticket <b>","type":"text","value":"T-1"},{"field_id":"b","label":"Checked","type":"yes_no","value":true},{"field_id":"c","label":"Note","type":"text","value":null}]}`), "",
			[]string{"12:00 CET Ticket &lt;b&gt; T-1 Checked Yes Note No answer Downloads 6"}, nil},
		"restoring": {strings.Replace(aRevoker, `"permissions"`, `"restoring":true,"permissions"`, 1), "RELEASED", "200 " + rel("active", forOps+"6"), "",
			[]string{"Downloads 6 Central Packstation Since 28 Dec 2026, 12:00"}, []string{"12:00 Download"}},
		"to others": {aRevoker, "RELEASED", "200 " + rel("active", forOps+`0,"downloadable":false`), "",
			[]string{"Downloads 0 Central Packstation Since 28 Dec 2026, 12:00 Revoke"}, []string{"Download Revoke"}},
		"another place": {aRevoker, "RELEASED", "200 " + rel("active", `,"destination":"lab"`), "",
			[]string{"lab Since 28 Dec 2026, 12:00"}, []string{"Central Packstation"}},
		"revoked": {aRevoker, "REVOKED", "200 " + rel("revoked", forOps+`1,"downloadable":false`), revoked,
			[]string{`Revoked by you 28 Dec 2026, 12:30 "Wrong version" For Ada (uploader) and Operations Downloads 1`}, []string{"Revoke ", "Download Revoke", "Until", "Central Packstation"}},
		"expired": {aRevoker, "EXPIRED", "200 " + rel("expired", forOps+`1,"downloadable":false,"expires_at":"2026-12-28T11:30:00Z"`), step("RELEASED", "EXPIRED", "2026-12-28T11:30:00Z", "system", ""),
			[]string{"Expired 28 Dec 2026, 12:30 For Ada (uploader) and Operations Until 28 Dec 2026, 12:30 CET Downloads 1"}, []string{"Central Packstation"}},
		"the uploader": {aSubmitter, "RELEASED", "200 " + rel("active", ""), "",
			[]string{"Released by a person 28 Dec 2026, 12:00 For You, Operations and 2 other people Until 29 Dec 2026, 12:00 CET Central Packstation Since 28 Dec 2026, 12:00 Download"}, []string{"Reason", "Downloads", "Revoke"}},
		"revoked, for the uploader": {aSubmitter, "REVOKED", "200 " + rel("revoked", `,"downloadable":false`), revoked,
			[]string{"For You, Operations and 2 other people"}, []string{"Until", "Central Packstation"}},
		"not for the uploader": {aSubmitter, "RELEASED", `404 {"code":"not_found","message":"x"}`, "",
			[]string{"Not released to you For You, Operations"}, []string{"Download", "Until"}},
		"revoked, not for the uploader": {aSubmitter, "REVOKED", `404 {"code":"not_found","message":"x"}`, revoked,
			[]string{"For You, Operations and 2 other people"}, []string{"Not released to you"}},
	} {
		t.Run(name, func(t *testing.T) {
			history := grants(isReleased, hasStarted, needsApproval, scanned, received, started)
			if c.last != "" {
				history = grants(c.last, isReleased, hasStarted, needsApproval, scanned, received, started)
			}
			to := ""
			if c.me == aSubmitter { // the API does not name people to the uploader
				to = `,"released_to":{"uploader":true,"groups":[{"id":"grp_2","name":"ops","display_name":"Operations"}],"other_people":2}`
				history = strings.ReplaceAll(regexp.MustCompile(`,"user":\{[^}]*\}`).ReplaceAllString(history, ""), `"Checked by hand"`, "null")
			}
			h, _, log := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneFile: "200 " + sub("sub_1", c.state, "a.bin", itsRelease+to), itsHistory: history, itsScans: grants(isClean), sameContent: noGrants, oneRelease: c.release, itsReleases: grants(rel("active", ""))})
			_, page, _ := strings.Cut(text(ask(h, "GET", "/files/sub_1")), "SHA-256")
			has(t, "page", page, c.want...)
			hasNot(t, "page", page, c.not...)
			if log.Len() > 0 {
				t.Error(log)
			}
		})
	}
}

func TestRevokeRelease(t *testing.T) {
	for count, want := range map[string]string{"0": "", "1": ". Downloaded once. This copy is not deleted.", "6": ". Downloaded 6 times. These copies are not deleted.", "null": ". Downloaded copies are not deleted."} {
		h, _, _ := newUI(t, revokeAnswers(count))
		has(t, "question", text(ask(h, "GET", "/files/sub_1?revoke")), "Revoke this release? a.bin It can never be released again"+want+" Reason Visible to the uploader and the recipients Revoke Keep")
	}

	answers := revokeAnswers("1")
	h, f, _ := newUI(t, answers)
	has(t, "question", ask(h, "GET", "/files/sub_1?revoke").Body.String(), `name="release" value="rel_1"`)
	w := send(h, "/files/sub_1/revoke", url.Values{"release": {"rel_1"}, "reason": {" "}})
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, revokeIt) != nil {
		t.Errorf("without a reason: %d", w.Code)
	}
	has(t, "without a reason", text(w), "Revoke this release?", "Enter a reason")

	w = send(h, "/files/sub_1/revoke", url.Values{"release": {"rel_1"}, "reason": {" Wrong version "}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/files/sub_1" || sent(t, f, revokeIt)["reason"] != "Wrong version" {
		t.Errorf("revoke: %d, sent %v", w.Code, sent(t, f, revokeIt))
	}

	answers[revokeIt] = `409 {"code":"state_conflict","message":"x"}`
	w = send(h, "/files/sub_1/revoke", url.Values{"release": {"rel_1"}, "reason": {"x"}})
	if w.Code != http.StatusConflict {
		t.Errorf("too late: %d", w.Code)
	}
	has(t, "too late", text(w), "Not revoked, the release has already ended")

	delete(f.answers, revokeIt)
	for name, in := range map[string]url.Values{"released again meanwhile": {"release": {"rel_0"}, "reason": {"x"}}, "without the release": {"reason": {"x"}}} {
		has(t, name, text(send(h, "/files/sub_1/revoke", in)), "Not revoked, the release has already ended", "Released")
	}

	answers[oneFile] = "200 " + sub("sub_1", "REVOKED", "a.bin", itsRelease)
	has(t, "revoked meanwhile", text(send(h, "/files/sub_1/revoke", url.Values{"release": {"rel_1"}, "reason": {"x"}})), "Not revoked, the release has already ended")

	answers = revokeAnswers("1")
	answers["GET /api/v1/me"] = aReleaser
	h, _, _ = newUI(t, answers)
	hasNot(t, "without the permission", ask(h, "GET", "/files/sub_1?revoke").Body.String(), "Revoke")
}

func revokeAnswers(count string) map[string]string {
	return map[string]string{"GET /api/v1/me": aRevoker, oneFile: "200 " + sub("sub_1", "RELEASED", "a.bin", itsRelease), itsHistory: grants(isReleased, hasStarted, needsApproval, scanned, received, started), itsScans: grants(isClean), sameContent: noGrants,
		oneRelease: "200 " + rel("active", forOps+count), itsReleases: grants(rel("active", forOps+count)), revokeIt: "200 " + rel("revoked", forOps+count)}
}

func TestReceived(t *testing.T) {
	const revoked = `,"revoked_at":"2026-12-22T14:31:00Z","revocation_reason":"Use b\u202e.bin instead"`
	const sums = "SHA-256 9f86 d081 884c 7d65 9a2f eaa0 c55a d015 a3bf 4f1b 2b0b 822c d15d 6c15 b0f0 0a08"
	for name, c := range map[string]struct {
		me, release string
		want, not   []string
	}{
		"available": {aUser, rel("active", ""), []string{"My Parcels a.bin State Released Uploaded by Ada Size 48.2 MB Times Europe/Berlin Released 28 Dec 2026, 12:00 Until 29 Dec 2026, 12:00 CET " + sums + " Download Compare the SHA-256"}, []string{"Reason", "Expired", "Revoked", "File date", "From the uploader"}},
		"file date": {aUser, rel("active", `,"file_modified_at":"2026-12-20T13:30:00Z"`), []string{"Until 29 Dec 2026, 12:00 CET File date 20 Dec 2026, 14:30 From the uploader's computer " + sums}, nil},
		"revoked":   {aUser, rel("revoked", revoked), []string{"State Revoked Uploaded by Ada Size 48.2 MB Times Europe/Berlin Revoked 22 Dec 2026, 15:31 Reason Use b[U&#43;202E].bin instead Released 28 Dec 2026, 12:00 " + sums}, []string{"Until", "Download", "Expired"}},
		"expired":   {aUser, rel("expired", ""), []string{"State Expired Uploaded by Ada Size 48.2 MB Times Europe/Berlin Expired 29 Dec 2026, 12:00 Released 28 Dec 2026, 12:00 " + sums}, []string{"Until", "Download", "Reason"}},
		"paused":    {aUser, rel("paused", ""), []string{"State Paused after a restore", "A releaser has to confirm it"}, []string{"Download Compare"}},
		"restoring": {restoringAdmin, rel("active", ""), []string{"State Released"}, []string{"Download Compare"}},
		"elsewhere": {aUser, strings.Replace(rel("active", ""), `"downloadable":true`, `"downloadable":false`, 1), []string{"State Released"}, []string{"Download Compare"}},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneRelease: "200 " + c.release})
		w := ask(h, "GET", "/received/rel_1")
		has(t, name, text(w), c.want...)
		has(t, name, w.Body.String(), `<a href="/parcels" aria-current="page">`)
		hasNot(t, name, text(w), c.not...)
	}

	// The uploader and those who can view all files get the page with everything.
	const oneSubmission = "GET /api/v1/submissions/sub_1"
	uploader := strings.Replace(aSubmitter, "u-2", "usr_1", 1)
	for name, c := range map[string]struct{ me, file, want string }{
		"the uploader":             {uploader, "200 " + sub("sub_1", "RELEASED", "a.bin", ""), "/files/sub_1?received"},
		"a releaser":               {aReleaser, "200 " + sub("sub_1", "RELEASED", "a.bin", ""), "/files/sub_1?received"},
		"a releaser for others":    {aReleaser, "404 {\"code\":\"not_found\"}", ""},
		"the API does not respond": {aReleaser, "503 {}", ""},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneRelease: "200 " + rel("active", ""), oneSubmission: c.file})
		if w := ask(h, "GET", "/received/rel_1"); w.Header().Get("Location") != c.want || c.want == "" && (w.Code == 200) != strings.HasPrefix(c.file, "404") {
			t.Errorf("%s: %d to %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser})
	if w := ask(h, "GET", "/received/rel_1"); w.Code != http.StatusNotFound {
		t.Errorf("released to others: %d", w.Code)
	}
}

// Whoever downloads a file that was not clean reads that before, in the list and on its page. A file that has ended says it only there.
func TestScanWarning(t *testing.T) {
	for warning, want := range map[string]string{`"suspicious"`: "Suspicious", `"unknown"`: "Not fully scanned", `"unsupported"`: "Unsupported format", `"something_new"`: "Not fully scanned", "null": ""} {
		for _, status := range []string{"active", "paused", "expired"} {
			r := rel(status, `,"scan_warning":`+warning)
			h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser, myDownloads: grants(r), oneRelease: "200 " + r})
			list, page := text(ask(h, "GET", "/downloads")), text(ask(h, "GET", "/received/rel_1"))
			if want != "" && status == "active" { // also for those who jump from button to button
				has(t, warning, list, "Download : a.bin, "+want)
				has(t, warning, page, "Download : "+want)
			}
			for _, words := range []string{"Suspicious", "Not fully scanned", "Unsupported format"} {
				if strings.Contains(list, "48.2 MB "+words) != (words == want && status != "expired") || strings.Contains(page, "Scan "+words) != (words == want) {
					t.Errorf("%s, %s: %q", warning, status, words)
				}
			}
		}
	}
}

// Files that have ended stay in the list, without what is only useful for a download.
func TestEndedInReceived(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aUser, myDownloads: grants(
		rel("active", ""), rel("revoked", `,"id":"rel_2","filename":"b.bin","revoked_at":"2026-12-28T14:31:00Z"`), rel("expired", `,"id":"rel_3","filename":"c.bin","expires_at":"2026-12-27T23:00:00Z"`), rel("paused", `,"id":"rel_4","filename":"d.bin"`))})
	w := ask(h, "GET", "/downloads")
	has(t, "list", text(w), "b.bin 48.2 MB Ada 28 Dec 2026, 12:00 Revoked 28 Dec 2026 c.bin 48.2 MB Ada 28 Dec 2026, 12:00 27 Dec 2026 Expired d.bin", "Paused after a restore")
	has(t, "list", w.Body.String(), `<a class="row-link" href="/received/rel_1">`, `<a class="row-link" href="/received/rel_2">`)
	hasNot(t, "list", w.Body.String(), "/downloads/rel_2", "/downloads/rel_3", "/downloads/rel_4", "sha-rel_2")
}
