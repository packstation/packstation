package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/session"
)

const (
	publicURL = "https://packstation.example"
	twoHours  = 2 * time.Hour
)

// site is an instance with sign-in for browsers, and a clock that a test can move.
type site struct {
	http.Handler
	db       *pgxpool.Pool
	provider *authtest.Provider
	sessions *session.Sessions
	options  Options
	now      time.Time
	log      *bytes.Buffer
}

func newSite(t *testing.T) *site {
	t.Helper()
	return siteOf(t, authtest.New(t))
}

func siteOf(t *testing.T, p *authtest.Provider) *site {
	t.Helper()
	s := &site{db: dbtest.New(t), provider: p, now: time.Now(), log: &bytes.Buffer{}}
	if _, err := access.Init(t.Context(), s.db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(s.log, nil))
	tokens := auth.New(auth.Config{Issuer: s.provider.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: log})
	b := tokens.Browser(authtest.ClientID, authtest.Secret, authtest.Redirect, []string{"openid"})
	s.sessions = &session.Sessions{
		Store: session.Database{Pool: s.db}, Idle: twoHours, Max: 12 * time.Hour, Refreshers: map[string]session.Refresher{s.provider.URL: b}, Log: log,
		Now: func() time.Time { return s.now },
	}
	s.options = Options{DB: s.db, Submissions: files(s.db), Tokens: tokens, Browsers: &Browsers{PublicURL: publicURL, Providers: []Provider{{Browser: b}}, Sessions: s.sessions}, Log: log}
	s.Handler = checkContract(t, Handler(s.options))
	return s
}

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}

// jar holds the cookies of one browser.
type jar map[string]string

func (j jar) call(t *testing.T, s *site, method, path string, headers ...string) answer {
	t.Helper()
	return j.send(t, s, method, path, "", headers...)
}

func (j jar) send(t *testing.T, s *site, method, path, body string, headers ...string) answer {
	t.Helper()
	for name, value := range j {
		headers = append(headers, "Cookie", name+"="+value)
	}
	a := call(t, s, "", method, path, body, headers...)
	for _, c := range a.Result().Cookies() { //nolint:bodyclose // a recorder has nothing to close
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("cookie: %s", c)
		}
		if c.MaxAge < 0 {
			delete(j, c.Name)
		} else {
			j[c.Name] = c.Value
		}
	}
	return a
}

// start opens the sign-in and returns the address where the provider sends the browser afterwards.
func (j jar) start(t *testing.T, s *site, path string) string {
	t.Helper()
	a := j.call(t, s, "GET", path)
	expect(t, path, a, http.StatusSeeOther, "")
	code, state := s.provider.SignIn(t, a.Header().Get("Location"))
	return callbackPath + "?" + url.Values{"code": {code}, "state": {state}, "session_state": {"x"}, "iss": {s.provider.URL}}.Encode()
}

func signedInBrowser(t *testing.T, s *site) jar {
	t.Helper()
	j := jar{}
	expect(t, "callback", j.call(t, s, "GET", j.start(t, s, "/sign-in")), http.StatusSeeOther, "")
	return j
}

func (s *site) count(t *testing.T) (n int) {
	t.Helper()
	if err := s.db.QueryRow(t.Context(), "SELECT count(*) FROM sessions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBrowserSignInAndOut(t *testing.T) {
	s := newSite(t)
	s.provider.Access["groups"] = []string{"admins"}
	j := jar{}
	back := j.call(t, s, "GET", j.start(t, s, "/sign-in?return_to="+url.QueryEscape("/downloads?q=a b&x=1#top")))
	if got, want := back.Header().Get("Location"), publicURL+"/downloads?q=a b&x=1#top"; back.Code != http.StatusSeeOther || got != want {
		t.Fatalf("got %d %s, want %s", back.Code, got, want)
	}
	if len(j) != 1 || len(j[sessionCookie]) < 26 {
		t.Fatalf("cookies: %v", j)
	}
	me := j.call(t, s, "GET", "/api/v1/me")
	if me.Code != http.StatusOK || me.body["name"] != "Ada" || !strings.Contains(me.Body.String(), "access:manage") {
		t.Errorf("me: %s", me.Body)
	}
	read := j.call(t, s, "GET", "/api/v1/session")
	var got struct {
		Created time.Time `json:"created_at"`
		Idle    time.Time `json:"idle_until"`
		Ends    time.Time `json:"ends_at"`
	}
	if err := json.Unmarshal(read.Body.Bytes(), &got); err != nil || got.Idle.Sub(got.Created) != twoHours || got.Ends.Sub(got.Created) != 12*time.Hour {
		t.Errorf("session: %s, %v", read.Body, err)
	}
	old := jar{sessionCookie: j[sessionCookie]}

	out := j.call(t, s, "DELETE", "/api/v1/session", "Sec-Fetch-Site", "same-origin")
	if out.Code != http.StatusOK || out.body["provider_sign_out_url"] != s.provider.URL+"/logout?client_id=ui" || len(j) != 0 {
		t.Errorf("sign-out: %s, cookies %v", out.Body, j)
	}
	expect(t, "old cookie", old.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
	expect(t, "sign out twice", old.call(t, s, "DELETE", "/api/v1/session", "Sec-Fetch-Site", "same-origin"), http.StatusUnauthorized, "unauthenticated")

	var events string
	if err := s.db.QueryRow(t.Context(), `
		SELECT string_agg(concat_ws(' ', action, result, actor_name, actor_source, client_id, source_ip), ', ' ORDER BY seq)
		FROM audit_events WHERE action LIKE 'session.%'`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("session.create ok Ada %[1]s ui 192.0.2.1, session.end ok Ada %[1]s ui 192.0.2.1", s.provider.URL); events != want {
		t.Errorf("events: %s, want %s", events, want)
	}
}

func TestReturnTo(t *testing.T) {
	s := newSite(t)
	for _, to := range []string{
		"", "downloads", "https://evil.example", "//evil.example", "///evil.example", `/\evil.example`, `\\evil.example`, "javascript:alert(1)", "https:/downloads",
		"/a\nb", "/" + strings.Repeat("a", 1024), "/" + strings.Repeat("ä", 350), "/%zz", "/%2F\u0085/evil.example", "/%2F/evil.example\u0085",
	} {
		expect(t, to, jar{}.call(t, s, "GET", "/sign-in?return_to="+url.QueryEscape(to)), http.StatusBadRequest, "bad_request")
	}
	expect(t, "misspelled", jar{}.call(t, s, "GET", "/sign-in?returnto=/a"), http.StatusBadRequest, "bad_request")
	for _, to := range []string{"/", "/downloads", "/a//b/../c", "/@evil.example", "/" + strings.Repeat("a", 1000)} {
		j := jar{}
		a := j.call(t, s, "GET", j.start(t, s, "/sign-in?return_to="+url.QueryEscape(to)))
		u, err := url.Parse(a.Header().Get("Location"))
		if err != nil || u.Scheme+"://"+u.Host != publicURL || u.EscapedPath() != to {
			t.Errorf("%s: went to %s", to, u)
		}
	}
	// The browser could have changed its own cookie, or a mistake here could have written it.
	j := jar{}
	at := j.start(t, s, "/sign-in")
	for name, value := range j {
		j[name] = value[:strings.LastIndex(value, ".")] + ".Ly9ldmls" // //evil
	}
	expect(t, "changed cookie", j.call(t, s, "GET", at), http.StatusBadRequest, "sign_in_failed")
}

func TestCallbackRefused(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(s *site, j jar, q url.Values)
		log    string
	}{
		"another browser":  {func(_ *site, j jar, _ url.Values) { clear(j) }, "no sign-in was started"},
		"another state":    {func(_ *site, _ jar, q url.Values) { q.Set("state", q.Get("state")[:8]+"x") }, "no sign-in was started"},
		"no state":         {func(_ *site, _ jar, q url.Values) { q.Del("state") }, "no sign-in was started"},
		"another provider": {func(_ *site, _ jar, q url.Values) { q.Set("iss", "https://evil") }, "another identity provider"},
		"no code":          {func(_ *site, _ jar, q url.Values) { q.Del("code") }, "no code"},
		"wrong code":       {func(_ *site, _ jar, q url.Values) { q.Set("code", "x") }, "invalid_grant"},
		"access denied": {func(_ *site, _ jar, q url.Values) {
			q.Set("error", "access_denied")
			q.Set("error_description", "geheim")
		}, "geheim"},
		"another person":      {func(s *site, _ jar, _ url.Values) { s.provider.ID["sub"] = "eve" }, "same user ID"},
		"token for another":   {func(s *site, _ jar, _ url.Values) { s.provider.Access["aud"] = "other" }, "not for one of apiAudiences"},
		"refused with a text": {func(s *site, _ jar, _ url.Values) { s.provider.Refuse = "geheim" }, "geheim"},
	} {
		t.Run(name, func(t *testing.T) {
			s, j := newSite(t), jar{}
			u, _ := url.Parse(j.start(t, s, "/sign-in"))
			q := u.Query()
			tt.change(s, j, q)
			a := j.call(t, s, "GET", callbackPath+"?"+q.Encode())
			expect(t, name, a, http.StatusBadRequest, "sign_in_failed")
			if strings.Contains(a.Body.String(), "geheim") || !strings.Contains(s.log.String(), tt.log) || j[sessionCookie] != "" || s.count(t) != 0 {
				t.Errorf("answer %s, cookies %v, log %s", a.Body, j, s.log)
			}
		})
	}
}

func TestCallbackWorksOnce(t *testing.T) {
	s, j := newSite(t), jar{}
	back := j.start(t, s, "/sign-in")
	before := jar{}
	for k, v := range j {
		before[k] = v
	}
	expect(t, "first", j.call(t, s, "GET", back), http.StatusSeeOther, "")
	expect(t, "again", j.call(t, s, "GET", back), http.StatusBadRequest, "sign_in_failed")
	expect(t, "again with the old cookie", before.call(t, s, "GET", back), http.StatusBadRequest, "sign_in_failed")
}

func TestSeveralTabsSignIn(t *testing.T) {
	s, j := newSite(t), jar{}
	one, two := j.start(t, s, "/sign-in?return_to=/one"), j.start(t, s, "/sign-in?return_to=/two")
	for path, back := range map[string]string{"/one": one, "/two": two} {
		if a := j.call(t, s, "GET", back); a.Header().Get("Location") != publicURL+path {
			t.Errorf("%s: %d %s", path, a.Code, a.Header().Get("Location"))
		}
	}
	if n := s.count(t); n != 1 {
		t.Errorf("%d sessions, want only the newest one of this browser", n)
	}
}

func TestManyStartedSignIns(t *testing.T) {
	p := authtest.New(t)
	path := "/realms/" + strings.Repeat("a", 200-len(p.URL+"/realms/"))
	p.Config.Handler, p.URL = http.StripPrefix(path, p.Config.Handler), p.URL+path // the issuer has 200 characters
	s := siteOf(t, p)
	j := signedInBrowser(t, s)
	j[knownCookie] = "1"
	var last string
	for i := range 12 {
		last = j.start(t, s, "/sign-in?return_to=/"+strings.Repeat("a", 1023))
		size := len("Cookie: ")
		for name, value := range j {
			size += len(name+"="+value) + len("; ")
		}
		if size > 8000 || len(j) > 2+maxAttempts {
			t.Fatalf("after %d: %d cookies with %d bytes", i+1, len(j), size)
		}
	}
	if j[sessionCookie] == "" {
		t.Error("the browser lost its session")
	}
	expect(t, "the newest one works", j.call(t, s, "GET", last), http.StatusSeeOther, "")
}

func TestProviderDown(t *testing.T) {
	s, j := newSite(t), jar{}
	back := j.start(t, s, "/sign-in")
	s.provider.Set(func() { s.provider.Down = true })
	expect(t, "callback", j.call(t, s, "GET", back), http.StatusServiceUnavailable, "unavailable")
	fresh := newSite(t)
	fresh.provider.Set(func() { fresh.provider.Down = true })
	expect(t, "sign-in", jar{}.call(t, fresh, "GET", "/sign-in"), http.StatusServiceUnavailable, "unavailable")
}

func TestBlockedUserHasNoSession(t *testing.T) {
	s := newSite(t)
	j, waiting := signedInBrowser(t, s), jar{}
	back := waiting.start(t, s, "/sign-in")
	if _, err := access.Block(t.Context(), s.db, "ada", true, operator); err != nil {
		t.Fatal(err)
	}
	expect(t, "open session", j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
	expect(t, "sign-in", waiting.call(t, s, "GET", back), http.StatusForbidden, "forbidden")
	// Blocked after the check of the user, but before the session is stored.
	var userID string
	if err := s.db.QueryRow(t.Context(), "SELECT id FROM users").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.User, ID: userID, Source: "i"}, CorrelationID: "c"}
	if _, err := s.sessions.Start(t.Context(), userID, auth.Grant{}, "", by); !errors.Is(err, access.ErrBlocked) || s.count(t) != 0 {
		t.Errorf("a session for a blocked user: %v", err)
	}
	if _, err := access.Block(t.Context(), s.db, "ada", false, operator); err != nil {
		t.Fatal(err)
	}
	expect(t, "after unblocking", j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
}

func TestOtherSites(t *testing.T) {
	s := newSite(t)
	j := signedInBrowser(t, s)
	const change = "/api/v1/grants/grt_1" // refused for ada: 403 forbidden means that the request got through
	for name, tt := range map[string]struct {
		method  string
		headers []string
		code    string
	}{
		"own page":                  {"DELETE", []string{"Sec-Fetch-Site", "same-origin"}, "forbidden"},
		"older browser":             {"DELETE", []string{"Origin", publicURL}, "forbidden"},
		"other site":                {"DELETE", []string{"Sec-Fetch-Site", "cross-site"}, "cross_site"},
		"subdomain":                 {"DELETE", []string{"Sec-Fetch-Site", "same-site"}, "cross_site"},
		"other site, older browser": {"DELETE", []string{"Origin", "https://evil.example"}, "cross_site"},
		"without TLS":               {"DELETE", []string{"Origin", "http://packstation.example", "Host", "packstation.example"}, "cross_site"},
		"right origin, other site":  {"DELETE", []string{"Origin", publicURL, "Sec-Fetch-Site", "cross-site"}, "cross_site"},
		"sandboxed page":            {"DELETE", []string{"Origin", "null"}, "cross_site"},
		"no header":                 {"DELETE", nil, "cross_site"},
	} {
		expect(t, name, j.call(t, s, tt.method, change, tt.headers...), http.StatusForbidden, tt.code)
	}
	expect(t, "reading from a link on another site", j.call(t, s, "GET", "/api/v1/me", "Sec-Fetch-Site", "cross-site"), http.StatusOK, "")
	expect(t, "sign out from another site", j.call(t, s, "DELETE", "/api/v1/session", "Sec-Fetch-Site", "cross-site"), http.StatusForbidden, "cross_site")
	expect(t, "still signed in", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
}

func TestTokenTakesPrecedence(t *testing.T) {
	s := newSite(t)
	j := signedInBrowser(t, s)
	for _, header := range []string{"Bearer x", "Basic YTpi", ""} {
		expect(t, header, j.call(t, s, "GET", "/api/v1/me", "Authorization", header), http.StatusUnauthorized, "unauthenticated")
		expect(t, "sign out, "+header, j.call(t, s, "DELETE", "/api/v1/session", "Authorization", header), http.StatusUnauthorized, "unauthenticated")
	}
	h, _ := newAPI(t) // without sign-in for browsers
	expect(t, "session with a token", call(t, h, "ada", "GET", "/api/v1/session", ""), http.StatusNotFound, "not_found")
	expect(t, "sign out with a token", call(t, h, "ada", "DELETE", "/api/v1/session", ""), http.StatusNotFound, "not_found")
	expect(t, "sign out without anything", call(t, h, "", "DELETE", "/api/v1/session", ""), http.StatusUnauthorized, "unauthenticated")
	expect(t, "cookie", call(t, h, "", "GET", "/api/v1/me", "", "Cookie", sessionCookie+"=x"), http.StatusUnauthorized, "unauthenticated")
	for _, path := range []string{"/sign-in", callbackPath} {
		expect(t, path, call(t, h, "", "GET", path, ""), http.StatusNotFound, "not_found")
	}
}

func TestExpiredAccessToken(t *testing.T) {
	s := newSite(t)
	s.provider.Access["groups"] = []string{"admins"}
	j := signedInBrowser(t, s)
	expect(t, "admin", j.call(t, s, "GET", "/api/v1/grants"), http.StatusOK, "")
	s.provider.Set(func() { s.provider.Access["groups"], s.provider.Lifetime = []string{"staff"}, 5*time.Hour })
	expect(t, "before the token expires", j.call(t, s, "GET", "/api/v1/grants"), http.StatusOK, "")
	asked := s.provider.Asked

	s.now = s.now.Add(61 * time.Minute)
	s.provider.Set(func() { s.provider.Down = true })
	expect(t, "provider down", j.call(t, s, "GET", "/api/v1/me"), http.StatusServiceUnavailable, "unavailable")
	s.provider.Set(func() { s.provider.Down, s.provider.Delay = false, 50*time.Millisecond })

	var all sync.WaitGroup
	for range 10 {
		all.Go(func() {
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/me", nil)
			r.Header.Set("Cookie", sessionCookie+"="+j[sessionCookie])
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "access:manage") {
				t.Errorf("at the moment of expiry: %d %s", rec.Code, rec.Body)
			}
		})
	}
	all.Wait()
	if n := s.provider.Asked - asked; n != 1 {
		t.Errorf("asked the provider %d times, want once", n)
	}
	expect(t, "no admin any more", j.call(t, s, "GET", "/api/v1/grants"), http.StatusForbidden, "forbidden")

	s.now = s.now.Add(119 * time.Minute)
	expect(t, "with the token from the refresh", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
	s.now = s.now.Add(119 * time.Minute)
	expect(t, "second refresh", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
}

// A session keeps the difference between a token without the groups claim and one with an empty claim. So does a file.
func TestSessionWithoutTheGroups(t *testing.T) {
	s := newSite(t)
	if _, err := s.db.Exec(t.Context(), "INSERT INTO grants (id, role, group_name) VALUES ('gr_1', 'submitter', 'local:everyone')"); err != nil {
		t.Fatal(err)
	}
	upload := func(j jar, want bool) {
		t.Helper()
		a := j.send(t, s, "POST", submissions, `{"filename":"f"}`, "Sec-Fetch-Site", "same-origin")
		expect(t, "create", a, http.StatusCreated, "")
		var unknown bool
		if err := s.db.QueryRow(t.Context(), "SELECT uploader_groups_unknown FROM submissions WHERE id = $1", text(a, "id")).Scan(&unknown); err != nil || unknown != want {
			t.Errorf("groups unknown: %v, %v, want %v", unknown, err, want)
		}
	}
	s.provider.Access["groups"] = nil
	upload(signedInBrowser(t, s), true)
	s.provider.Set(func() { s.provider.Access["groups"] = []string{} })
	j := signedInBrowser(t, s)
	upload(j, false)
	s.provider.Set(func() { s.provider.Access["groups"], s.provider.Lifetime = nil, 150*time.Minute })
	s.now = s.now.Add(61 * time.Minute)
	upload(j, true)
	upload(j, true) // now with what the refresh has stored
	s.provider.Set(func() { s.provider.Access["groups"] = []string{} })
	s.now = s.now.Add(119 * time.Minute)
	upload(j, false)
}

func TestRefreshEndsTheSession(t *testing.T) {
	for name, change := range map[string]func(*authtest.Provider){
		"refused":          func(p *authtest.Provider) { p.Refuse = "invalid_grant" },
		"somebody else":    func(p *authtest.Provider) { p.Access["sub"] = "eve" },
		"token not for us": func(p *authtest.Provider) { p.Access["aud"] = "other" },
	} {
		s := newSite(t)
		j := signedInBrowser(t, s)
		s.provider.Set(func() { change(s.provider) })
		s.now = s.now.Add(61 * time.Minute)
		expect(t, name, j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
		if s.count(t) != 0 {
			t.Errorf("%s: the session is still there", name)
		}
	}
	s := newSite(t)
	s.provider.NoRefresh = true
	j := signedInBrowser(t, s)
	expect(t, "before", j.call(t, s, "GET", "/api/v1/me"), http.StatusOK, "")
	s.now = s.now.Add(61 * time.Minute)
	expect(t, "without a refresh token", j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
}

// The provider has accepted the old refresh token, so only the new one works afterwards.
func TestSessionSurvivesAnOutage(t *testing.T) {
	for name, tt := range map[string]struct{ broken, repaired func(*authtest.Provider) }{
		"the page of a firewall": {func(p *authtest.Provider) { p.Page = http.StatusForbidden }, func(p *authtest.Provider) { p.Page = 0 }},
		"new key, and no answer for the keys": {
			func(p *authtest.Provider) { p.NewKey(t); p.KeysDown = true },
			func(p *authtest.Provider) { p.KeysDown = false },
		},
	} {
		s := newSite(t)
		j := signedInBrowser(t, s)
		s.provider.Set(func() { tt.broken(s.provider) })
		s.now = s.now.Add(61 * time.Minute)
		for range 2 {
			expect(t, name, j.call(t, s, "GET", "/api/v1/me"), http.StatusServiceUnavailable, "unavailable")
		}
		s.provider.Set(func() { tt.repaired(s.provider); s.provider.Lifetime = 3 * time.Hour })
		// The keys are not fetched again at once.
		var last answer
		for range 30 {
			if last = j.call(t, s, "GET", "/api/v1/me"); last.Code != http.StatusServiceUnavailable {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		expect(t, name+", afterwards", last, http.StatusOK, "")
	}
}

func TestSessionLimits(t *testing.T) {
	s := newSite(t)
	s.provider.Lifetime = 24 * time.Hour
	j, begin := signedInBrowser(t, s), s.now
	me := func(what string, after time.Duration, status int, headers ...string) {
		t.Helper()
		s.now = begin.Add(after)
		code := map[bool]string{true: "unauthenticated"}[status == http.StatusUnauthorized]
		expect(t, what, j.call(t, s, "GET", "/api/v1/me", headers...), status, code)
	}
	me("active", 119*time.Minute, 200)
	me("in the background", 3*time.Hour, 200, "X-Packstation-Background", "true")
	me("two hours after the last action", 3*time.Hour+59*time.Minute, 401)
	if s.count(t) != 0 {
		t.Error("the session is still there")
	}

	j, begin = signedInBrowser(t, s), s.now
	for h := range 11 {
		me("every hour", time.Duration(h+1)*time.Hour, 200)
	}
	read := j.call(t, s, "GET", "/api/v1/session")
	if read.body["idle_until"] != read.body["ends_at"] {
		t.Errorf("idle_until is after the end: %s", read.Body)
	}
	me("after 12 hours", 12*time.Hour, 401)

	// Sessions that nobody opens again are removed when the next person signs in.
	signedInBrowser(t, s)
	s.now = s.now.Add(twoHours)
	signedInBrowser(t, s)
	if n := s.count(t); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
	j = signedInBrowser(t, s)
	if _, err := s.db.Exec(t.Context(), "UPDATE sources SET claim = 'oid'"); err != nil {
		t.Fatal(err)
	}
	expect(t, "another user ID claim is configured", j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
	if _, err := s.db.Exec(t.Context(), "UPDATE sources SET claim = 'sub'"); err != nil {
		t.Fatal(err)
	}
	j = signedInBrowser(t, s)
	s.sessions.Refreshers = map[string]session.Refresher{"https://another": s.options.Browsers.Providers[0]}
	expect(t, "another provider is configured", j.call(t, s, "GET", "/api/v1/me"), http.StatusUnauthorized, "unauthenticated")
}

func TestSignOutWithoutTheProvider(t *testing.T) {
	s := newSite(t)
	j := signedInBrowser(t, s)
	s.provider.Set(func() { s.provider.Down = true })
	s.now = s.now.Add(61 * time.Minute) // the access token has expired
	expect(t, "sign out", j.call(t, s, "DELETE", "/api/v1/session", "Sec-Fetch-Site", "same-origin"), http.StatusOK, "")
	if s.count(t) != 0 {
		t.Error("the session is still there")
	}
}

// Whoever reads the database cannot use what they find.
func TestDatabaseHasNoSecrets(t *testing.T) {
	s := newSite(t)
	one, two := signedInBrowser(t, s), signedInBrowser(t, s)
	rows, err := s.db.Query(t.Context(), "SELECT s::text, encode(refresh_token, 'escape') || encode(id_hash, 'escape') FROM sessions s")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for ; rows.Next(); n++ {
		var row, refresh string
		if err := rows.Scan(&row, &refresh); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{one[sessionCookie], two[sessionCookie], "refresh-"} {
			if strings.Contains(row, secret) || strings.Contains(refresh, secret) {
				t.Errorf("found %q in %s", secret, row)
			}
		}
	}
	if n != 2 || strings.Contains(s.log.String(), one[sessionCookie]) {
		t.Errorf("%d rows, log %s", n, s.log)
	}
}

// The pages check the same addresses, see TestOwnPath in internal/ui. An empty result is refused.
func TestLocalPath(t *testing.T) {
	data, err := os.ReadFile("testdata/return_to.json")
	if err != nil {
		t.Fatal(err)
	}
	var addresses map[string]string
	if err := json.Unmarshal(data, &addresses); err != nil {
		t.Fatal(err)
	}
	addresses["/"+strings.Repeat("a", maxReturn-1)] = "/" + strings.Repeat("a", maxReturn-1)
	addresses["/"+strings.Repeat("a", maxReturn)] = ""
	for in, want := range addresses {
		if got := localPath(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
