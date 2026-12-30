package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
)

// fake answers like the API: a status and a body for each request, 404 for all others.
type fake struct {
	t       *testing.T
	answers map[string]string   // "GET /path": "200 {json}"
	cookies map[string][]string // that come with an answer
	each    map[string]string   // "POST /path{json}": more exact than answers
	got     []*http.Request
	bodies  []string
	after   func(*http.Request) // each answer
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.after != nil {
		defer f.after(r)
	}
	body, _ := io.ReadAll(r.Body)
	f.got, f.bodies = append(f.got, r), append(f.bodies, string(body))
	a, ok := f.answers[r.Method+" "+r.URL.RequestURI()]
	if !ok {
		a, ok = f.answers[r.Method+" "+r.URL.Path]
	}
	if one, exact := f.each[r.Method+" "+r.URL.Path+string(body)]; exact {
		a, ok = one, true
	}
	if !ok && r.URL.Path == "/api/v1/sign-in-methods" {
		a, ok = onlyOthers, true
	}
	if !ok && r.URL.Path == "/api/v1/roles" {
		a, ok = roles(), true
	}
	if q := r.URL.Query(); !ok && q.Get("current") == "false" && q.Get("limit") == "1" {
		a, ok = noGrants, true // My Parcels asks for older files
	}
	if !ok {
		a = `404 {"code":"not_found","message":"no such address","correlation_id":"req-1"}`
	}
	status, body2, _ := strings.Cut(a, " ")
	w.Header().Set("Content-Type", "application/json")
	for _, c := range f.cookies[r.Method+" "+r.URL.Path] {
		w.Header().Add("Set-Cookie", c)
	}
	if status == "429" {
		w.Header().Set("Retry-After", "95")
	}
	w.WriteHeader(map[string]int{"200": 200, "201": 201, "202": 202, "204": 204, "303": 303, "400": 400, "401": 401, "403": 403, "404": 404, "409": 409, "410": 410, "422": 422, "429": 429, "500": 500, "503": 503}[status])
	_, _ = io.WriteString(w, body2)
}

const (
	anAdmin   = `200 {"id":"u-1","name":"Ada Example","groups":[{"name":"local:everyone"},{"name":"research/admins","display_name":"Research admins"}],"permissions":["access:manage","audit:read"]}`
	anAuditor = `200 {"id":"u-3","name":"Ines","groups":[],"permissions":["audit:read"]}`
	aUser     = `200 {"id":"u-2","name":"Uma","groups":[{"name":"local:everyone"}],"permissions":["submissions:create"]}`
	noGrants  = `200 {"items":[],"next_cursor":null}`
	refused   = `{"code":"forbidden","message":"no","correlation_id":"req-1"}`
	noOne     = `{"code":"unauthenticated","message":"sign in","correlation_id":"req-1"}`
)

// roles are the default ones, in the order of the API, and those in more.
func roles(more ...string) string {
	all := []string{
		aRole("submitter", "Submitter", "submissions:create", "submissions:read-own", "submissions:cancel-own"),
		aRole("releaser", "Releaser", "submissions:read", "submissions:release", "submissions:reject", "submissions:retry", "releases:read", "releases:revoke"),
		aRole("auditor", "Auditor", "audit:read"),
		aRole("security_officer", "Security officer", "policy:manage", "forms:manage"),
		aRole("admin", "Admin", "submissions:read", "submissions:release", "access:manage", "policy:manage", "policy:automatic-release"),
		aRole("self_release", "Own uploads", "submissions:release-own"),
		aRole("automatic_release", "Automatic releases", "policy:automatic-release"),
	}
	return `200 {"items":[` + strings.Join(append(all, more...), ",") + `],"permissions":[` + strings.Join(offered, ",") + `]}`
}

// offered are the permissions in the answer of the API.
var offered = func() (all []string) {
	for _, p := range access.Permissions() {
		one, _ := json.Marshal(p)
		all = append(all, string(one))
	}
	return all
}()

func aRole(id, name string, permissions ...string) string {
	list, _ := json.Marshal(permissions)
	return `{"id":"` + id + `","name":"` + name + `","custom":` + strconv.FormatBool(strings.HasPrefix(id, "rol_")) + `,"version":1,"permissions":` + string(list) + `}`
}

func grants(items ...string) string {
	return `200 {"items":[` + strings.Join(items, ",") + `],"next_cursor":null}`
}

// g is a grant to a group. More fields of the API follow in rest.
func g(id, role, group, rest string) string {
	return `{"id":"` + id + `","role":"` + role + `","group":{"name":"` + group + `"},"created_at":"2026-12-01T10:00:00Z"` + rest + `}`
}

var testNow = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func newUI(t *testing.T, answers map[string]string) (http.Handler, *fake, *bytes.Buffer) {
	t.Helper()
	return newUIFor(t, map[string]string{"https://sso": "Example"}, answers)
}

func newUIFor(t *testing.T, providers, answers map[string]string) (http.Handler, *fake, *bytes.Buffer) {
	t.Helper()
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	f := &fake{t: t, answers: answers}
	return Handler(f, Options{Zone: zone, MaxBytes: 2_000_000_000, KeepFinished: 7 * 24 * time.Hour, Workers: true, Providers: providers, Log: slog.New(slog.NewTextHandler(log, nil)), Now: func() time.Time { return testNow }}), f, log
}

func ask(h http.Handler, method, path string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, http.NoBody)
	r.Header.Set("Accept", "text/html,*/*")
	for pair := range slices.Chunk(headers, 2) {
		r.Header.Set(pair[0], pair[1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The names of permissions in the API are left out too. TestNamesOfPermissions looks at them.
var tags = regexp.MustCompile(`(?s)<svg.*?</svg>|<code class="value api">.*?</code>|<[^>]*>`)

// text is what a person reads on the page.
func text(w *httptest.ResponseRecorder) string {
	_, body, _ := strings.Cut(w.Body.String(), "<main")
	return strings.Join(strings.Fields(tags.ReplaceAllString("<main"+body, " ")), " ")
}

func has(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(got, s) {
			t.Errorf("%s: %q is missing in\n%s", what, s, got)
		}
	}
}

func hasNot(t *testing.T, what, got string, not ...string) {
	t.Helper()
	for _, s := range not {
		if strings.Contains(got, s) {
			t.Errorf("%s: %q should not be in\n%s", what, s, got)
		}
	}
}

func TestFrame(t *testing.T) {
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/grants": noGrants})
	w := ask(h, "GET", "/access", "Cookie", "a=b", "X-Forwarded-For", "192.0.2.1", "Sec-Fetch-Site", "same-origin")
	if w.Code != http.StatusOK {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	for name, want := range map[string]string{
		"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
		"Referrer-Policy": "same-origin", "Content-Security-Policy": contentPolicy,
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	page := w.Body.String()
	has(t, "frame", page, `<title>Roles, Packstation</title>`, "Ada Example", "Groups: Research admins", `<a href="/access" aria-current="page">Roles</a>`)
	hasNot(t, "frame", page, "<style", "style=", "onclick", "javascript:", "http://", "https://", "Everyone</strong>")
	for _, script := range regexp.MustCompile(`(?s)<script.*?</script>`).FindAllString(page, -1) {
		if !strings.Contains(script, "></script>") {
			t.Errorf("the policy blocks this script: %s", script)
		}
	}
	for _, r := range f.got {
		if r.Header.Get("Cookie") != "a=b" || r.Header.Get("X-Forwarded-For") != "192.0.2.1" || r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.RemoteAddr == "" {
			t.Errorf("%s: the API does not see who asks: %v", r.URL, r.Header)
		}
	}
	for _, address := range regexp.MustCompile(`/assets/[^"]+`).FindAllString(page, -1) {
		if a := ask(h, "GET", address); a.Code != http.StatusOK || !strings.Contains(a.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s: %d %v", address, a.Code, a.Header())
		}
	}
}

// Every file that a style sheet or page names exists, and nothing comes from another host.
func TestAssets(t *testing.T) {
	h, _, _ := newUI(t, nil)
	files, err := fs.Sub(assetFiles, "assets")
	if err != nil {
		t.Fatal(err)
	}
	css, err := fs.ReadFile(files, "app.css")
	if err != nil {
		t.Fatal(err)
	}
	base := "/assets/" + fingerprint(files) + "/"
	urls := regexp.MustCompile(`url\(['"]?([^'")]+)`).FindAllSubmatch(css, -1)
	if len(urls) == 0 {
		t.Error("no fonts in the style sheet")
	}
	for _, u := range urls {
		if w := ask(h, "GET", base+string(u[1])); w.Code != http.StatusOK {
			t.Errorf("%s: %d", u[1], w.Code)
		}
	}
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--[\w-]+):`).FindAllSubmatch(css, -1) {
		declared[string(m[1])] = true
	}
	for _, m := range regexp.MustCompile(`var\((--[\w-]+)`).FindAllSubmatch(css, -1) {
		if !declared[string(m[1])] {
			t.Errorf("%s has no value", m[1])
		}
	}
	for _, path := range []string{base, base + "fonts/", base + "../ui.go", "/assets/old/app.css"} {
		if w := ask(h, "GET", path); w.Code == http.StatusOK {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestHome(t *testing.T) {
	for who, want := range map[string]string{anAdmin: "/access/users", anAuditor: "/audit", aSubmitter: "/parcels", aReleaser: "/queue", aUser: "/parcels"} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": who})
		if w := ask(h, "GET", "/"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("%s: %d to %q", who, w.Code, w.Header().Get("Location"))
		}
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor, "GET /api/v1/events": noGrants})
	page := ask(h, "GET", "/audit").Body.String()
	has(t, "auditor", page, `<a href="/audit" aria-current="page">Audit</a>`)
	hasNot(t, "auditor", page, "Administration")
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": aUser, myDownloads: noGrants})
	hasNot(t, "user", ask(h, "GET", "/downloads").Body.String(), "Administration", "/access")
}

// The menu of the administration has the pages that somebody may open, and marks the one that they look at.
func TestAdministration(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/grants": noGrants, "GET /api/v1/service-accounts": noGrants, "GET /api/v1/events": noGrants})
	for path, want := range map[string]string{
		"/access":              `<a href="/access" aria-current="page">Roles</a>`,
		"/access/new":          `<a href="/access" aria-current="page">Roles</a>`,
		"/access/accounts":     `<a href="/access/accounts" aria-current="page">Service accounts</a>`,
		"/access/accounts/new": `<a href="/access/accounts" aria-current="page">Service accounts</a>`,
		"/audit":               `<summary>System / Audit`,
	} {
		page := ask(h, "GET", path).Body.String()
		has(t, path, page, want, "User Management", `<a href="/access/users">Users</a>`, `<a href="/access/users" aria-current="true">Administration</a>`)
		hasNot(t, path, page, "Workers", "Rules")                    // this admin may not manage them
		if n := strings.Count(page, `aria-current="page"`); n != 2 { // the menu is there twice, for large and small screens
			t.Errorf("%s: %d pages are marked", path, n)
		}
	}
}

func TestAccess(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{
		"GET /api/v1/me": anAdmin,
		"GET /api/v1/grants?limit=200": `200 {"next_cursor":"c&2","items":[` + strings.Join([]string{
			g("g-1", "admin", "ops", `,"expires_at":"2026-12-31T23:00:00Z","created_by":{"id":"u-1","name":"Ada Example","source":"https://sso"}`),
			`{"id":"g-2","role":"releaser","group":{"id":"grp_2","name":"late"},"created_at":"2026-12-01T10:00:00Z","expires_at":"2026-12-01T09:30:00Z"}`,
			`{"id":"g-3","role":"releaser","user":{"id":"u-9","name":"\u202e<script>alert(1)</script>","source":"local"},"created_at":"2026-12-01T10:00:00Z","uploads_from":{"groups":[{"name":"b"},{"name":"a","display_name":"Team A"}],"users":[{"id":"u-5","name":"Uma","source":"https://sso"}]}}`,
		}, ",") + `]}`,
		"GET /api/v1/grants?cursor=c%262&limit=200": grants(
			`{"id":"g-4","role":"auditor","group":{"name":"0f-ee","display_name":"Auditors"},"created_at":"2026-12-01T23:30:00Z"}`,
			g("g-5", "new_role", "ops", "")),
	})
	w := ask(h, "GET", "/access")
	got := text(w)
	has(t, "page", got,
		"Admin Default Everything, including releasing files, except own uploads 1 group",
		"Releaser Default Sees files, releases, rejects and revokes 1 user", // the entry of the group has expired
		"Submitter Default Uploads files and sees their own Nobody",
		"Security officer Default Changes the policy and the forms Nobody",
		"new_role 1 group")
	hasNot(t, "page", got, "Releases own uploads", "Automatic releases", "late", "Expired")
	hasNot(t, "page", w.Body.String(), "<script>alert", "<dialog")
	_, main, _ := strings.Cut(w.Body.String(), "<main")
	hasNot(t, "page", main, "Revoke", `method="post"`, "<button")
	has(t, "page", main, `<a class="row-link" href="/access/roles/releaser">`)

	for role, want := range map[string][]string{ // what the list leaves out
		"admin":    {"ops 31 Dec 2026 Ada Example 1 Dec 2026"},
		"releaser": {"late Expired, 1 Dec 2026, 10:30 CET Packstation CLI", "[U&#43;202E]&lt;script&gt;alert(1)&lt;/script&gt; Local Uploads from b, Team A and Uma No end"},
		"auditor":  {"Auditors 0f-ee No end Packstation CLI 2 Dec 2026"}, "submitter": {"Everyone Off"},
	} {
		has(t, role, text(ask(h, "GET", "/access/roles/"+role)), want...)
	}
	has(t, "releaser", ask(h, "GET", "/access/roles/releaser").Body.String(), `<a class="name" href="/access/groups/grp_2">late</a>`, `<a class="name" href="/access/users/u-9">`)
}

func TestAssignedTo(t *testing.T) {
	all := []string{everyoneCan, g("g-1", "submitter", "ops", ""), g("g-2", "submitter", "ops", `,"expires_at":"2027-02-01T00:00:00Z"`), aUserGrant("g-3", "submitter", "u-3", "Sam", `,"expires_at":"2026-12-01T00:00:00Z"`),
		aUserGrant("g-4", "submitter", "u-4", "Uma", ""), aUserGrant("g-5", "self_release", "u-4", "Uma", "")}
	for want, some := range map[string][]string{"Everyone": all[:1], "Everyone, 1 group and 1 user": all[:5], "1 group": all[1:4], "Nobody": all[3:4]} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(some...)})
		has(t, want, text(ask(h, "GET", "/access")), "Uploads files and sees their own "+want+" Auditor")
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, listGrants: grants(all...)})
	has(t, "extra right", text(ask(h, "GET", "/access")), "Own uploads Releases own uploads without a second review 1 user Admin")
	// The warning is below the name, as for a role with a dangerous permission.
	hasNot(t, "extra right", ask(h, "GET", "/access").Body.String(), `</svg><a class="row-link"`)
}

func TestRoleQuestion(t *testing.T) {
	me, mine := "research/admins", `,"expires_at":null`
	over := `,"expires_at":"2026-12-01T00:00:00Z"`
	const last, lose, own, auto = "Nobody is an admin after this", "You lose ", "Own uploads is revoked too", "Automatic releases is revoked too"
	for name, tt := range map[string]struct {
		grants []string
		want   []string
	}{
		"last admin":                         {[]string{g("x", "admin", me, mine)}, []string{last}},
		"other admin has expired":            {[]string{g("x", "admin", "ops", ""), g("y", "admin", "b", over)}, []string{last}},
		"other admin is a service account":   {[]string{g("x", "admin", "ops", ""), `{"id":"y","role":"admin","user":{"id":"u-9","name":"CI","source":"service"},"created_at":"2026-12-01T10:00:00Z"}`}, []string{last}},
		"other admin is a user":              {[]string{g("x", "admin", "ops", ""), `{"id":"y","role":"admin","user":{"id":"u-9","name":"Eve","source":"local"},"created_at":"2026-12-01T10:00:00Z"}`}, nil},
		"my role":                            {[]string{g("x", "admin", me, mine), g("y", "admin", "ops", "")}, []string{lose}},
		"my role, but I have it twice":       {[]string{g("x", "auditor", me, mine), g("y", "auditor", "local:everyone", "")}, nil},
		"somebody else's role":               {[]string{g("x", "releaser", "ops", ""), g("y", "admin", me, "")}, nil},
		"own uploads":                        {[]string{g("x", "releaser", "ops", ""), g("y", "self_release", "ops", "")}, []string{own}},
		"own uploads of another group":       {[]string{g("x", "releaser", "ops", ""), g("y", "self_release", "b", "")}, nil},
		"own uploads, is admin as well":      {[]string{g("x", "releaser", "ops", ""), g("y", "self_release", "ops", ""), g("z", "admin", "ops", "")}, nil},
		"own uploads, was admin as well":     {[]string{g("x", "releaser", "ops", ""), g("y", "self_release", "ops", ""), g("z", "admin", "ops", over)}, []string{own}},
		"own uploads that have expired":      {[]string{g("x", "releaser", "ops", ""), g("y", "self_release", "ops", over)}, nil},
		"automatic releases":                 {[]string{g("x", "security_officer", "ops", ""), g("y", "automatic_release", "ops", "")}, []string{auto}},
		"automatic releases, also an admin":  {[]string{g("x", "security_officer", "ops", ""), g("y", "automatic_release", "ops", ""), g("z", "admin", "ops", "")}, []string{auto}},
		"automatic releases, officer twice":  {[]string{g("x", "security_officer", "ops", ""), g("y", "automatic_release", "ops", ""), g("z", "security_officer", "ops", "")}, nil},
		"a releaser and automatic releases":  {[]string{g("x", "releaser", "ops", ""), g("y", "automatic_release", "ops", "")}, nil},
		"own uploads, left from this role":   {[]string{g("x", "releaser", "ops", `,"expires_at":"2026-12-10T00:00:00Z"`), g("y", "self_release", "ops", "")}, []string{own}},
		"own uploads themselves":             {[]string{g("x", "self_release", "ops", ""), g("y", "releaser", "ops", "")}, nil},
		"expired role has no effect anymore": {[]string{g("x", "admin", me, over), g("y", "self_release", me, "")}, nil},
		"other admin is blocked":             {[]string{g("x", "admin", "ops", ""), `{"id":"y","role":"admin","user":{"id":"u-9","name":"Eve","source":"local"},"blocked":true,"created_at":"2026-12-01T10:00:00Z"}`}, []string{last}},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, "GET /api/v1/grants": grants(tt.grants...)})
		role := regexp.MustCompile(`"id":"x","role":"(\w+)"`).FindStringSubmatch(tt.grants[0])[1]
		_, page, ok := strings.Cut(ask(h, "GET", "/access/roles/"+role+"/edit?draft=yes&revoke=x&ask=yes").Body.String(), "<dialog open")
		if !ok {
			t.Errorf("%s: no question", name)
			continue
		}
		has(t, name, page, append(tt.want, `action="/access/roles/`+role+`/edit"`, `name="revoke" value="x"`, `href="/access/roles/`+role+`/edit?draft=yes&amp;revoke=x"`)...)
		for _, s := range []string{last, lose, own, auto} {
			if strings.Contains(page, s) && !strings.Contains(strings.Join(tt.want, "|"), s) {
				t.Errorf("%s: says %q", name, s)
			}
		}
	}
}

func TestChanges(t *testing.T) {
	const revoke, remove = "/access/grants/g-1/revoke", "DELETE /api/v1/grants/g-1"
	for name, tt := range map[string]struct {
		path, api, answer string
		status            int
		want              string
	}{
		"revoke":                {revoke, remove, "204", 303, ""},
		"revoked meanwhile":     {revoke, remove, `404 {"code":"not_found"}`, 303, ""},
		"revoke without rights": {revoke, remove, "403 " + refused, 403, "No access"},
		"revoke fails":          {revoke, remove, `500 {"code":"internal","correlation_id":"req-1"}`, 500, "This did not work Request req-1 Back"},
		"session ended":         {revoke, remove, "401 " + noOne, 401, "Not saved, your session has ended"},
	} {
		h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, tt.api: tt.answer})
		w := ask(h, "POST", tt.path, "Origin", "https://p", "Sec-Fetch-Site", "same-origin")
		if w.Code != tt.status || (tt.status == 303 && w.Header().Get("Location") != "/access") {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		has(t, name, text(w), tt.want)
		last := len(f.got) - 1
		if f.got[last].Header.Get("Origin") != "https://p" || f.got[last].Header.Get("Sec-Fetch-Site") != "same-origin" {
			t.Errorf("%s: the API cannot see where the request comes from", name)
		}
	}
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	for _, path := range []string{revoke, "/sign-out"} {
		if ask(h, "GET", path); f.got[len(f.got)-1].Method != http.MethodGet {
			t.Errorf("GET %s changes something", path)
		}
	}
	if ask(h, "POST", "/access/grants/..%2Fusers%2Fu-1/revoke"); f.got[len(f.got)-1].URL.EscapedPath() != "/api/v1/grants/..%2Fusers%2Fu-1" {
		t.Errorf("an ID leads to %s", f.got[len(f.got)-1].URL)
	}
}

func TestFailures(t *testing.T) {
	session := []string{"Cookie", sessionCookie + "=x"}
	for name, tt := range map[string]struct {
		path    string
		headers []string
		answers map[string]string
		status  int
		want    string
	}{
		"session ended":          {"/access?revoke=x", session, map[string]string{"GET /api/v1/me": "401 " + noOne}, 401, "Sign in again Your session has ended Sign in"},
		"no rights":              {"/access", session, map[string]string{"GET /api/v1/me": aUser, "GET /api/v1/grants": "403 " + refused}, 403, "No access"},
		"blocked":                {"/access", session, map[string]string{"GET /api/v1/me": "403 " + refused}, 403, "No access"},
		"database down":          {"/access", session, map[string]string{"GET /api/v1/me": `503 {"code":"unavailable","correlation_id":"req-1"}`}, 503, "This page could not be loaded Something Packstation needs is not available Request req-1 Retry"},
		"too many at once":       {"/access", session, map[string]string{"GET /api/v1/me": `429 {"code":"limit_reached","limit":{"name":"running_requests","max":10,"used":10},"correlation_id":"req-1"}`}, 429, "Too many requests at the same time Retry"},
		"mistake in the API":     {"/access", session, map[string]string{"GET /api/v1/me": "500 oops"}, 500, "This page could not be loaded Retry"},
		"unreadable answer":      {"/access", session, map[string]string{"GET /api/v1/me": "200 oops"}, 500, "This page could not be loaded"},
		"no such page":           {"/nothing", nil, nil, 404, "There is nothing here"},
		"sign-in refused":        {"/sign-in/callback?code=x", nil, map[string]string{"GET /sign-in/callback": `400 {"code":"sign_in_failed","correlation_id":"req-1"}`}, 400, "You are not signed in Packstation could not accept the answer from single sign-on Request req-1 Retry"},
		"sign-in blocked":        {"/sign-in/callback?code=x", nil, map[string]string{"GET /sign-in/callback": "403 " + refused}, 403, "Your account is blocked Ask an administrator"},
		"provider down":          {"/sign-in", nil, map[string]string{"GET /sign-in": `503 {"code":"unavailable","correlation_id":"req-1"}`}, 503, "Sign-in is not available Packstation can&#39;t reach single sign-on"},
		"provider not in use":    {"/sign-in", nil, map[string]string{"GET /sign-in": `404 {"code":"not_found","correlation_id":"req-1"}`, "GET /api/v1/sign-in-methods": noProvider + `"directories":[],"local":false}`}, 404, "Sign-in is not available Contact an administrator. The server log shows the reason. Retry"},
		"answer of the provider": {"/sign-in/callback?code=x", nil, map[string]string{"GET /sign-in/callback": `503 {"code":"unavailable","correlation_id":"req-1"}`, "GET /api/v1/sign-in-methods": bothWays}, 503, "Sign-in is not available Packstation could not complete it. If this happens again, ask an administrator. Request req-1 Retry"},
	} {
		h, _, _ := newUI(t, tt.answers)
		w := ask(h, "GET", tt.path, tt.headers...)
		if w.Code != tt.status || w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
		has(t, name, text(w), tt.want)
	}

	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": "429 {}"})
	if w := ask(h, "GET", "/access"); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "95" {
		t.Errorf("too many requests: %d %v", w.Code, w.Header())
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": anAdmin})
	if w := ask(h, "GET", "/nothing"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Ada Example") {
		t.Errorf("no menu on the page of an unknown address: %d %s", w.Code, w.Body)
	}
	h, _, _ = newUI(t, map[string]string{"GET /api/v1/me": "401 " + noOne})
	if w := ask(h, "GET", "/access?revoke=x"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/sign-in?return_to=%2Faccess%3Frevoke%3Dx" {
		t.Errorf("not signed in: %d %v", w.Code, w.Header())
	}
	if w := ask(h, "GET", "/access?x="+strings.Repeat("y", maxReturn)); w.Header().Get("Location") != "/sign-in?return_to=%2F" {
		t.Errorf("long address: %v", w.Header())
	}
	w := ask(h, "POST", "http://p/access/roles/submitter/edit", append(session, "Referer", "http://p/access?a=b")...)
	has(t, "form", w.Body.String(), `href="/sign-in?return_to=%2Faccess%3Fa%3Db"`)
	busy, _, _ := newUI(t, map[string]string{"GET /api/v1/me": `429 {"code":"limit_reached","limit":{"name":"running_requests","max":10,"used":10}}`})
	w = ask(busy, "POST", "http://p/access/roles/submitter/edit", append(session, "Referer", "http://p/access?a=b")...)
	has(t, "change with too many at once", text(w), "Not saved, too many requests at the same time Back")
	for _, from := range []string{"http://evil/access", "http://p//evil/x", `http://p/?\evil`, "http://p", "://"} {
		w = ask(h, "POST", "http://p/access/roles/submitter/edit", append(session, "Referer", from)...)
		has(t, "form on "+from, w.Body.String(), `href="/sign-in?return_to=%2F"`)
	}
}

func TestProgramsGetTheAnswerOfTheAPI(t *testing.T) {
	h, _, _ := newUI(t, map[string]string{"GET /sign-in": "303 {}"})
	for _, tt := range [][2]string{{"/api/v1/nothing", "text/html"}, {"/nothing", "application/json"}, {"/healthz", "text/html"}, {"/readyz", "text/html"}} {
		w := ask(h, "GET", tt[0], "Accept", tt[1])
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["code"] != "not_found" {
			t.Errorf("%s: %s", tt, w.Body)
		}
	}
	if w := ask(h, "GET", "/sign-in"); w.Code != http.StatusSeeOther {
		t.Errorf("sign-in: %d", w.Code)
	}
}

func TestSignOut(t *testing.T) {
	const path = "DELETE /api/v1/session"
	h, _, _ := newUI(t, map[string]string{path: `200 {"provider_sign_out_url":"https://sso/logout?a=b&c=d"}`})
	w := ask(h, "POST", "/sign-out")
	has(t, "sign out", w.Body.String(), "Single sign-on may still be active", `href="https://sso/logout?a=b&amp;c=d"`)
	h, _, _ = newUI(t, map[string]string{path: `200 {"provider_sign_out_url":null}`})
	hasNot(t, "provider without sign-out", text(ask(h, "POST", "/sign-out")), "ingle sign-on")
	h, _, _ = newUI(t, map[string]string{path: "401 " + noOne})
	has(t, "session had ended", text(ask(h, "POST", "/sign-out")), "Signed out")
	h, _, _ = newUI(t, map[string]string{path: `503 {"code":"unavailable"}`})
	if w := ask(h, "POST", "/sign-out"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("database down: %d %s", w.Code, text(w))
	}
}
