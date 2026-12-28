package acceptance

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A browser keeps cookies and sends them back. The tests do that by hand, because they also send wrong ones.

const sessionCookie = "__Host-packstation"

// attempt is a sign-in that has reached the identity provider.
type attempt struct {
	cookie string     // of the browser that started it
	asked  url.Values // what the provider was asked
}

// need skips the test while there is no sign-in with a browser.
func need(t *testing.T, ids ...string) {
	t.Helper()
	for _, op := range operations() {
		if slices.Contains(ids, op.id) && !isBuilt(t, op) {
			notBuilt(t, op.id)
		}
	}
}

func startSignIn(t *testing.T, query string, headers ...string) attempt {
	t.Helper()
	need(t, "signIn", "finishSignIn")
	r := send(t, "", "GET", "/sign-in"+query, nil, headers...).want(t, http.StatusSeeOther)
	r.checkContract(t, "GET", "/sign-in")
	to, err := url.Parse(r.header.Get("Location"))
	if err != nil || !strings.HasPrefix(to.String(), idp.server.URL+"/authorize?") {
		t.Fatalf("sent to %q, want the identity provider (%v)", to, err)
	}
	cookies := cookiesOf(r)
	if len(cookies) != 1 {
		t.Fatalf("%d cookies, want 1", len(cookies))
	}
	return attempt{cookies[0].Name + "=" + cookies[0].Value, to.Query()}
}

func cookiesOf(r reply) []*http.Cookie {
	return (&http.Response{Header: r.header}).Cookies()
}

// finish comes back from the provider. An empty cookie means a browser without one.
func (a attempt) finish(t *testing.T, code string, more ...string) reply {
	t.Helper()
	q := url.Values{"state": {a.asked.Get("state")}, "code": {code}}
	for pair := range slices.Chunk(more, 2) {
		q.Set(pair[0], pair[1])
	}
	var headers []string
	if a.cookie != "" {
		headers = []string{"Cookie", a.cookie}
	}
	r := send(t, "", "GET", "/sign-in/callback?"+q.Encode(), nil, headers...)
	r.checkContract(t, "GET", "/sign-in/callback")
	return r
}

func sessionOf(r reply) string {
	for _, c := range cookiesOf(r) {
		if c.Name == sessionCookie && c.Value != "" && c.MaxAge >= 0 {
			return sessionCookie + "=" + c.Value
		}
	}
	return ""
}

// signIn returns the session cookie of a person.
func signIn(t *testing.T, p person, change ...func(*signedIn)) string {
	t.Helper()
	a := startSignIn(t, "")
	r := a.finish(t, idp.authorize(p, a.asked, change...)).want(t, http.StatusSeeOther)
	session := sessionOf(r)
	if session == "" {
		t.Fatalf("no session cookie: %q", r.header.Values("Set-Cookie"))
	}
	return session
}

// browse sends a request as a page of Packstation does.
func browse(t *testing.T, session, method, path string, body any, headers ...string) reply {
	t.Helper()
	return send(t, "", method, path, body, append([]string{"Cookie", session, "Sec-Fetch-Site", "same-origin"}, headers...)...)
}

func mayBrowse(t *testing.T, session, permission string) bool {
	t.Helper()
	return slices.Contains(browse(t, session, "GET", "/api/v1/me", nil).want(t, http.StatusOK).texts("permissions"), permission)
}

func TestABrowserSignsIn(t *testing.T) {
	p := newPerson(t, "auditor")
	a := startSignIn(t, "?return_to="+url.QueryEscape("/downloads?q=a b&x=1"), "Host", "evil.example.net", "X-Forwarded-Host", "evil.example.net")
	for name, want := range map[string]string{
		"response_type": "code", "client_id": clientID, "code_challenge_method": "S256",
		"redirect_uri": publicURL + "/sign-in/callback", // from the configuration, not from the request
	} {
		if got := a.asked.Get(name); got != want {
			t.Errorf("the provider is asked with %s=%q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if len(a.asked.Get(name)) < 16 {
			t.Errorf("%s is %q: too short to be unknown to others", name, a.asked.Get(name))
		}
	}
	if !slices.Contains(strings.Fields(a.asked.Get("scope")), "openid") {
		t.Errorf("asked for %q, want openid", a.asked.Get("scope"))
	}
	again := startSignIn(t, "")
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if again.asked.Get(name) == a.asked.Get(name) {
			t.Errorf("%s is the same for two sign-ins", name)
		}
	}

	r := a.finish(t, idp.authorize(p, a.asked)).want(t, http.StatusSeeOther)
	if to := strings.TrimPrefix(r.header.Get("Location"), publicURL); to != "/downloads?q=a b&x=1" && to != "/downloads?q=a%20b&x=1" {
		t.Errorf("sent to %q afterwards", r.header.Get("Location"))
	}
	session := sessionOf(r)
	me := browse(t, session, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	if me.str("id") != p.id(t) || !slices.Contains(me.texts("permissions"), "audit:read") {
		t.Errorf("the browser is signed in as %s, want the same person as with a token", me.body)
	}
	if s := browse(t, session, "GET", "/api/v1/session", nil).want(t, http.StatusOK); s.str("ends_at") < s.str("idle_until") {
		t.Errorf("the session ends before it is idle: %s", s.body)
	}
}

// A cookie that a script can read, or that is sent over HTTP, can be taken away.
func TestTheCookiesAreProtected(t *testing.T) {
	need(t, "signIn", "finishSignIn", "signOut")
	first := send(t, "", "GET", "/sign-in", nil).want(t, http.StatusSeeOther)
	a := startSignIn(t, "")
	last := a.finish(t, idp.authorize(newPerson(t), a.asked)).want(t, http.StatusSeeOther)
	all := slices.Concat(cookiesOf(first), cookiesOf(last), cookiesOf(browse(t, sessionOf(last), "DELETE", "/api/v1/session", nil).want(t, http.StatusOK)))
	for _, c := range all {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
			t.Errorf("not protected: %s", c.Raw)
		}
	}
	for _, r := range []reply{first, last} {
		if !strings.Contains(r.header.Get("Cache-Control"), "no-store") {
			t.Errorf("an answer with a cookie can be cached: %q", r.header.Get("Cache-Control"))
		}
	}
}

// Otherwise a link to Packstation could lead to a copy of it that asks for a password.
func TestSignInDoesNotLeadElsewhere(t *testing.T) {
	need(t, "signIn")
	for _, to := range []string{
		"https://evil.example.net/", "//evil.example.net", "///evil.example.net", `/\evil.example.net`, `\\evil.example.net`, "/\t/evil.example.net", "/\n/evil.example.net",
		"evil.example.net", "javascript:alert(1)", "http:evil.example.net", " //evil.example.net", "/%\r\nSet-Cookie: x=1", publicURL + ".evil.example.net/", "",
	} {
		r := send(t, "", "GET", "/sign-in?return_to="+url.QueryEscape(to), nil)
		if r.status != http.StatusBadRequest {
			t.Errorf("return_to %q: got %d to %q, want 400", to, r.status, r.header.Get("Location"))
		}
		if len(cookiesOf(r)) != 0 {
			t.Errorf("return_to %q: a refused sign-in sets a cookie", to)
		}
	}
}

// Someone else could sign a person in with their own account and get what that person uploads.
func TestASignInEndsInTheBrowserThatStartedIt(t *testing.T) {
	p, stranger := newPerson(t), newPerson(t)
	start := func() attempt { return startSignIn(t, "") }
	other := start()
	with := func(change func(*signedIn)) func(attempt) reply {
		return func(a attempt) reply { return a.finish(t, idp.authorize(p, a.asked, change)) }
	}
	id := func(name string, value any) func(attempt) reply {
		return with(func(s *signedIn) { s.id[name] = value })
	}
	access := func(name string, value any) func(attempt) reply {
		return with(func(s *signedIn) { s.access[name] = value })
	}
	for what, finish := range map[string]func(attempt) reply{
		"no cookie": func(a attempt) reply {
			code := idp.authorize(p, a.asked)
			a.cookie = ""
			return a.finish(t, code)
		},
		"the cookie of another attempt": func(a attempt) reply {
			code := idp.authorize(p, a.asked)
			a.cookie = other.cookie
			return a.finish(t, code)
		},
		"another state": func(a attempt) reply {
			return a.finish(t, idp.authorize(p, a.asked), "state", other.asked.Get("state"))
		},
		"no state":           func(a attempt) reply { return a.finish(t, idp.authorize(p, a.asked), "state", "") },
		"the code of others": func(a attempt) reply { return a.finish(t, idp.authorize(stranger, other.asked)) },
		"an invented code":   func(a attempt) reply { return a.finish(t, "invented") },
		"no code":            func(a attempt) reply { return a.finish(t, "") },
		"another issuer": func(a attempt) reply {
			return a.finish(t, idp.authorize(p, a.asked), "iss", "https://sso.example.net")
		},
		"another nonce":                       id("nonce", other.asked.Get("nonce")),
		"no nonce":                            id("nonce", nil),
		"an ID token for another application": id("aud", "mail"),
		"an ID token of another issuer":       id("iss", "https://sso.example.net"),
		"an expired ID token":                 id("exp", time.Now().Add(-time.Hour).Unix()),
		"tokens of two people":                access("sub", stranger.sub),
		"an access token for another API":     access("aud", "mail"),
		"an access token of another issuer":   access("iss", "https://sso.example.net"),
		"an expired access token":             access("exp", time.Now().Add(-time.Hour).Unix()),
		"an ID token with a broken signature": with(func(s *signedIn) { s.broken = "id" }),
		"an access token that is not signed":  with(func(s *signedIn) { s.broken = "access" }),
		"an answer without an ID token":       with(func(s *signedIn) { s.id = nil }),
		"an answer without an access token":   with(func(s *signedIn) { s.access = nil }),
		"a refusal, although there is a code": func(a attempt) reply { return a.finish(t, idp.authorize(p, a.asked), "error", "access_denied") },
		"a refusal with an explanation in it": func(a attempt) reply {
			return a.finish(t, "", "error", "access_denied", "error_description", "call-0800-evil")
		},
	} {
		r := finish(start())
		if r.status != http.StatusBadRequest || r.str("code") != "sign_in_failed" || sessionOf(r) != "" {
			t.Errorf("%s: got %d %.200s, cookies %q, want 400 sign_in_failed", what, r.status, r.body, r.header.Values("Set-Cookie"))
		}
		if strings.Contains(string(r.body), "call-0800-evil") || strings.Contains(string(r.body), "access_denied") {
			t.Errorf("%s: the page repeats what is in the address: %s", what, r.body)
		}
	}

	// A code works once, also in the right browser.
	a := start()
	code := idp.authorize(p, a.asked)
	a.finish(t, code).want(t, http.StatusSeeOther)
	a.finish(t, code).want(t, http.StatusBadRequest, "sign_in_failed")
	// Two tabs can sign in at once.
	first, second := start(), start()
	both := first.cookie + "; " + second.cookie
	if name, _, _ := strings.Cut(first.cookie, "="); strings.HasPrefix(second.cookie, name+"=") {
		both = second.cookie // a browser keeps one cookie of each name
	}
	first.cookie, second.cookie = both, both
	first.finish(t, idp.authorize(p, first.asked)).want(t, http.StatusSeeOther)
	second.finish(t, idp.authorize(p, second.asked)).want(t, http.StatusSeeOther)
}

// The browser adds the cookie to every request to Packstation, also when the page of somebody else sends it.
func TestAnotherSiteCannotUseTheSession(t *testing.T) {
	p := newPerson(t, "submitter", "releaser", "admin")
	session := signIn(t, p)
	for _, op := range operations() {
		if op.method == "GET" || op.method == "HEAD" || op.public || !isBuilt(t, op) {
			continue
		}
		for what, headers := range map[string][]string{
			"another site":               {"Sec-Fetch-Site", "cross-site"},
			"another name of the domain": {"Sec-Fetch-Site", "same-site"},
			"another origin":             {"Origin", "https://evil.example.net"},
			"the same host over HTTP":    {"Origin", strings.Replace(publicURL, "https:", "http:", 1)},
			"no origin":                  {"Origin", "null"},
			"neither header":             {},
			"another site, right origin": {"Sec-Fetch-Site", "cross-site", "Origin", publicURL},
		} {
			r := send(t, "", op.method, op.path, map[string]any{}, append([]string{"Cookie", session}, headers...)...)
			if r.status != http.StatusForbidden || r.str("code") != "cross_site" {
				t.Errorf("%s from %s: got %d %.200s, want 403 cross_site", op.id, what, r.status, r.body)
			}
		}
	}
	create := func(headers ...string) reply {
		return send(t, "", "POST", "/api/v1/groups", map[string]any{"name": "local:" + unique("group")}, headers...)
	}
	create("Cookie", session, "Sec-Fetch-Site", "same-origin").want(t, http.StatusCreated)
	create("Cookie", session, "Origin", publicURL).want(t, http.StatusCreated)
	create("Authorization", "Bearer "+p.token()).want(t, http.StatusCreated)                                        // no browser
	send(t, "", "GET", "/api/v1/me", nil, "Cookie", session, "Sec-Fetch-Site", "cross-site").want(t, http.StatusOK) // a link
}

func TestATokenCountsMoreThanTheCookie(t *testing.T) {
	session, other := signIn(t, admin), newPerson(t)
	for what, header := range map[string]string{"not a token": "Bearer x", "no token": "Bearer ", "another kind": "Basic YTpi"} {
		if r := browse(t, session, "GET", "/api/v1/me", nil, "Authorization", header); r.status != http.StatusUnauthorized {
			t.Errorf("a cookie saves a request with a wrong token (%s): got %d", what, r.status)
		}
	}
	if got := browse(t, session, "GET", "/api/v1/me", nil, "Authorization", "Bearer "+other.token()).want(t, http.StatusOK).str("id"); got != other.id(t) {
		t.Errorf("signed in as %s, want the person in the token", got)
	}
	send(t, other.token(), "GET", "/api/v1/session", nil).want(t, http.StatusNotFound)
	send(t, "x", "GET", "/api/v1/session", nil).want(t, http.StatusUnauthorized)
}

func TestAnInventedSessionOpensNothing(t *testing.T) {
	session := signIn(t, admin)
	for _, cookie := range []string{sessionCookie + "=", sessionCookie + "=x", session + "x", session[:len(session)-1], strings.TrimPrefix(session, "__Host-"), strings.ToLower(sessionCookie) + "=" + strings.ToLower(strings.TrimPrefix(session, sessionCookie+"="))} {
		if r := browse(t, cookie, "GET", "/api/v1/me", nil); r.status != http.StatusUnauthorized {
			t.Errorf("the cookie %.30q opens the API: %d", cookie, r.status)
		}
	}
}

func TestSignOutEndsTheSession(t *testing.T) {
	p := newPerson(t)
	one, other := signIn(t, p), signIn(t, p)
	if one == other {
		t.Fatal("two browsers have the same session")
	}
	r := browse(t, one, "DELETE", "/api/v1/session", nil).want(t, http.StatusOK)
	if cookies := cookiesOf(r); len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].MaxAge >= 0 {
		t.Errorf("the browser keeps the cookie: %q", r.header.Values("Set-Cookie"))
	}
	browse(t, one, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized)
	browse(t, one, "DELETE", "/api/v1/session", nil).want(t, http.StatusUnauthorized)
	browse(t, other, "GET", "/api/v1/me", nil).want(t, http.StatusOK)

	// Signing in again in the same browser leaves no session behind that nobody knows of.
	a := startSignIn(t, "")
	a.cookie += "; " + other
	next := sessionOf(a.finish(t, idp.authorize(p, a.asked)).want(t, http.StatusSeeOther))
	if next == other {
		t.Error("the session ID stays the same after a new sign-in")
	}
	browse(t, other, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized)
	browse(t, next, "GET", "/api/v1/me", nil).want(t, http.StatusOK)

	for action, want := range map[string]int{"session.create": 3, "session.end": 1} {
		n := len(call(t, newPerson(t, "auditor"), "GET", "/api/v1/events?result=ok&action="+action+"&actor_id="+p.id(t), nil).want(t, http.StatusOK).items())
		if n < want {
			t.Errorf("%d events %s, want at least %d", n, action, want)
		}
	}
}

func TestASessionHasTheRightsOfNow(t *testing.T) {
	group := unique("group")
	p := person{sub: unique("person"), name: "P", groups: []string{group}}
	session := signIn(t, p)
	if mayBrowse(t, session, "audit:read") {
		t.Fatal("a right without a grant")
	}
	grant := grantTo(t, "auditor", group)
	if !mayBrowse(t, session, "audit:read") {
		t.Error("a new grant does not reach the session")
	}
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
	if mayBrowse(t, session, "audit:read") {
		t.Error("a deleted grant still works in the session")
	}
}

// soon makes the access tokens end after three seconds.
func soon(s *signedIn) {
	s.lasts = 3 * time.Second
	s.access["exp"] = time.Now().Add(s.lasts).Unix()
}

// The provider decides who still works here and in which groups.
func TestTheProviderIsAskedAgain(t *testing.T) {
	leaver, mover, stays, without := newPerson(t, "auditor"), newPerson(t, "auditor"), newPerson(t, "auditor"), newPerson(t, "auditor")
	leaves, moves, busy := signIn(t, leaver, soon), signIn(t, mover, soon), signIn(t, stays, soon)
	short := signIn(t, without, soon, func(s *signedIn) { s.noRefresh = true })
	taken := newPerson(t)
	swapped := signIn(t, taken, soon)
	idp.change(taken.sub, func(s *signedIn) { s.access["sub"], s.access["groups"] = stays.sub, stays.groups })
	idp.change(stays.sub, func(s *signedIn) { s.access["exp"] = time.Now().Add(2 * time.Second).Unix() })
	idp.change(leaver.sub, nil)
	idp.change(mover.sub, func(s *signedIn) { s.access["groups"] = []string{} })
	for _, session := range []string{leaves, moves, busy, short} {
		if !mayBrowse(t, session, "audit:read") {
			t.Error("the right ended before the access token")
		}
	}
	time.Sleep(4 * time.Second)

	// The refresh token works once, so only one of these requests may use it.
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if r := browse(t, busy, "GET", "/api/v1/me", nil); r.status != http.StatusOK {
				t.Errorf("one of several requests at the end of the token: %d %s", r.status, r.body)
			}
		})
	}
	all.Wait()
	if !mayBrowse(t, busy, "audit:read") {
		t.Error("the groups got lost with the new token")
	}
	time.Sleep(3 * time.Second) // the next refresh needs the refresh token of the last one
	if r := browse(t, busy, "GET", "/api/v1/me", nil); r.status != http.StatusOK {
		t.Errorf("the second refresh fails: %d %s", r.status, r.body)
	}
	if mayBrowse(t, moves, "audit:read") {
		t.Error("a right stays although the person left the group")
	}
	browse(t, leaves, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized)
	browse(t, short, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized)
	browse(t, swapped, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized) // the new token is for another person
}
