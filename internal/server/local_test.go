package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // as in authenticator apps
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/session"
)

const (
	localUsers = "/api/v1/local-users"
	sessions   = "/api/v1/session"
	setup      = "/api/v1/setup"
	finish     = "/api/v1/setup/finish"
	password   = "correct horse battery"
)

// newLocalSite is a site with local users, and with the token "root" of an admin.
func newLocalSite(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	s.sessions.Local = true
	users, err := local.New(s.db, s.sessions, []byte(strings.Repeat("k", 32)), "packstation.example", func() time.Time { return s.now })
	if err != nil {
		t.Fatal(err)
	}
	s.options.Tokens, s.options.Local = tokens{}, users
	s.Handler = checkContract(t, Handler(s.options))
	return s
}

// otp is the second factor, written independently of the server.
func otp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secret, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1e6)
}

func newLocalUser(t *testing.T, s *site, username, more string) (id, setupCode string) {
	t.Helper()
	a := call(t, s, admin, "POST", localUsers, fmt.Sprintf(`{"username":%q,"name":"Jane Doe"%s}`, username, more))
	expect(t, "create "+username, a, 201, "")
	return text(a, "id"), text(a, "setup_code")
}

func setUp(t *testing.T, s *site, setupCode string) (secret string) {
	t.Helper()
	a := call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, setupCode))
	expect(t, "setup", a, 200, "")
	secret = text(a, "secret")
	setUpKnown(t, s, setupCode, secret)
	return secret
}

// setUpKnown finishes the setup in a browser and returns its cookies.
func setUpKnown(t *testing.T, s *site, setupCode, secret string) jar {
	t.Helper()
	j := jar{}
	expect(t, "finish", j.send(t, s, "POST", finish, fmt.Sprintf(`{"setup_code":%q,"password":%q,"code":%q}`, setupCode, password, otp(t, secret, s.now))), 204, "")
	if len(j) != 1 || j[knownCookie] == "" {
		t.Errorf("cookies after the setup: %v", j)
	}
	return j
}

func credentials(username, password, code string) string {
	return fmt.Sprintf(`{"username":%q,"password":%q,"code":%q}`, username, password, code)
}

func localEvents(t *testing.T, s *site) string {
	t.Helper()
	var all string
	if err := s.db.QueryRow(t.Context(), `SELECT coalesce(string_agg(concat_ws(' ', actor_type, actor_name, actor_source, action, result), ', ' ORDER BY seq), '')
		FROM audit_events WHERE actor_type = 'user' AND actor_source = 'local'`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestLocalUserSignsIn(t *testing.T) {
	s := newLocalSite(t)
	if a := call(t, s, "", "GET", "/api/v1/sign-in-methods", ""); a.Code != 200 || waysAt(a) != 1 || a.body["local"] != true {
		t.Errorf("methods: %s", a.Body)
	}
	id, code := newLocalUser(t, s, "jane", `,"email":"jane@example.org"`)
	if a := call(t, s, admin, "GET", localUsers+"/"+id, ""); a.body["state"] != "not_set_up" || a.body["setup_code_expires_at"] == nil || strings.Contains(a.Body.String(), code) {
		t.Errorf("before the setup: %s", a.Body)
	}
	first := call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code))
	expect(t, "first setup", first, 200, "")
	secret := setUp(t, s, strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if secret == text(first, "secret") || first.body["username"] != "jane" || !strings.HasPrefix(text(first, "otpauth_uri"), "otpauth://totp/packstation.example:jane?") {
		t.Errorf("setup: %s, then the secret %s", first.Body, secret)
	}
	expect(t, "code of the setup", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 400, "sign_in_failed")
	expect(t, "setup code again", call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), 400, "sign_in_failed")

	s.now = s.now.Add(30 * time.Second)
	j := jar{}
	in := j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now)), "Sec-Fetch-Site", "same-origin")
	expect(t, "sign in", in, 201, "")
	if len(j) != 2 || len(j[sessionCookie]) < 26 || j[knownCookie] == "" || in.body["ends_at"] == nil || strings.Contains(in.Body.String(), j[sessionCookie]) {
		t.Fatalf("cookies %v, body %s", j, in.Body)
	}
	me := j.call(t, s, "GET", "/api/v1/me")
	if me.body["id"] != id || me.body["source"] != "local" || me.body["username"] != "jane" || me.body["name"] != "Jane Doe" {
		t.Errorf("me: %s", me.Body)
	}
	expect(t, "code again", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 400, "sign_in_failed")

	// The old session of the same browser ends.
	s.now = s.now.Add(30 * time.Second)
	before := jar{sessionCookie: j[sessionCookie]}
	expect(t, "sign in again", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now)), "Origin", publicURL), 201, "")
	expect(t, "old session", before.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
	if user := call(t, s, admin, "GET", localUsers+"/"+id, ""); user.body["state"] != "ready" || user.body["last_used_at"] == nil || user.body["setup_code_expires_at"] != nil {
		t.Errorf("after the sign-in: %s", user.Body)
	}
	out := j.call(t, s, "DELETE", sessions, "Sec-Fetch-Site", "same-origin")
	if url, there := out.body["provider_sign_out_url"]; out.Code != 200 || !there || url != nil || len(j) != 1 || j[knownCookie] == "" || s.count(t) != 0 {
		t.Errorf("sign out: %d %s, %v", out.Code, out.Body, j)
	}
	if got, want := localEvents(t, s), "user Jane Doe local local_user.setup ok, user Jane Doe local session.create refused, user Jane Doe local session.create ok, user Jane Doe local session.create refused, user Jane Doe local session.create ok, user Jane Doe local session.end ok"; got != want {
		t.Errorf("events: %s\nwant: %s", got, want)
	}
	var encrypted []byte
	raw, _ := base32.StdEncoding.DecodeString(secret)
	if err := s.db.QueryRow(t.Context(), "SELECT secret FROM local_users").Scan(&encrypted); err != nil || len(raw) != 20 || len(encrypted) <= 20 || bytes.Contains(encrypted, raw) {
		t.Errorf("the secret %x is stored as %x, %v", raw, encrypted, err)
	}
	stored := dump(t, s.db) + s.log.String()
	for name, secret := range map[string]string{"setup code": code, "password": password, "secret": secret, "session": before[sessionCookie]} {
		if strings.Contains(stored, secret) {
			t.Errorf("the %s is in the database or in the log", name)
		}
	}
}

func TestLocalSignInRefused(t *testing.T) {
	s := newLocalSite(t)
	id, code := newLocalUser(t, s, "jane", "")
	newLocalUser(t, s, "new", "")
	secret := setUp(t, s, code)
	blocked, code := newLocalUser(t, s, "blocked", "")
	theirs := setUp(t, s, code)
	expect(t, "block", call(t, s, admin, "PATCH", localUsers+"/"+blocked, `{"blocked":true}`), 200, "")
	s.now = s.now.Add(30 * time.Second)
	right := otp(t, secret, s.now)

	var first string
	for name, body := range map[string]string{
		"wrong password": credentials("jane", "wrong horse battery", right), "wrong code": credentials("jane", password, "00000x"),
		"old code": credentials("jane", password, otp(t, secret, s.now.Add(-2*time.Minute))), "not set up": credentials("new", password, right),
		"unknown": credentials("geheim", password, right), "no username": credentials("Geheim 1!", password, right),
		"blocked": credentials("blocked", password, otp(t, theirs, s.now)), "upper case": credentials("JANE", password, right),
	} {
		began := time.Now()
		a := call(t, s, "", "POST", sessions, body)
		took := time.Since(began)
		expect(t, name, a, 400, "sign_in_failed")
		if took < 250*time.Millisecond {
			t.Errorf("%s was answered after %v", name, took)
		}
		delete(a.body, "correlation_id")
		if first == "" {
			first = fmt.Sprint(a.body)
		}
		if fmt.Sprint(a.body) != first || len(a.Header().Values("Set-Cookie")) > 0 {
			t.Errorf("%s has a different answer: %v, %v", name, a.body, a.Header())
		}
	}
	expect(t, "no directory", call(t, s, "", "POST", sessions, `{"source":"default","username":"jane","password":"x"}`), 404, "not_found")
	if s.count(t) != 0 {
		t.Error("a session was started")
	}
	var events string
	if err := s.db.QueryRow(t.Context(), "SELECT string_agg(reason, ', ' ORDER BY reason) FROM audit_events WHERE action = 'session.create' AND result = 'refused' AND actor_id IS NOT NULL").Scan(&events); err != nil ||
		events != "the user is blocked, the user is not set up, wrong or used code, wrong or used code, wrong password" {
		t.Errorf("events: %s, %v", events, err)
	}
	if all := s.log.String() + dump(t, s.db); strings.Contains(strings.ToLower(all), "geheim") || strings.Contains(all, "wrong horse") || !strings.Contains(s.log.String(), "there is no such local user") || !strings.Contains(s.log.String(), id) {
		t.Errorf("log: %s", s.log)
	}
	for name, body := range map[string]string{
		"empty": `{}`, "long password": credentials("jane", strings.Repeat("x", 256), right), "long code": credentials("jane", password, strings.Repeat("1", 17)), "no code": credentials("jane", password, ""),
	} {
		expect(t, name, call(t, s, "", "POST", sessions, body), 422, "invalid")
	}
	for name, headers := range map[string][]string{"other site": {"Sec-Fetch-Site", "cross-site"}, "subdomain": {"Sec-Fetch-Site", "same-site"}, "older browser": {"Origin", "https://evil.example"}, "without TLS": {"Origin", "http://packstation.example", "Host", "packstation.example"}} {
		for path, body := range map[string]string{sessions: credentials("jane", password, right), setup: `{"setup_code":"x"}`, finish: `{"setup_code":"x","password":"x","code":"x"}`} {
			expect(t, name+" "+path, call(t, s, "", "POST", path, body, headers...), 403, "cross_site")
		}
	}
	// Nothing of this has used up the code.
	expect(t, "right", call(t, s, "", "POST", sessions, credentials("jane", password, right)), 201, "")
}

func TestLocalSignInLimit(t *testing.T) {
	s := newLocalSite(t)
	_, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	s.now = s.now.Add(30 * time.Second)
	signIn := func(username, password, code string) answer {
		for {
			if a := call(t, s, "", "POST", sessions, credentials(username, password, code)); a.Code != http.StatusServiceUnavailable {
				return a // else the computer is busy, and the attempt does not count
			}
		}
	}
	for _, username := range []string{"jane", "unknown"} { // all at once: only five may be checked
		var wg sync.WaitGroup
		codes := make([]int, 12)
		for i := range codes {
			wg.Go(func() {
				a := signIn(username, "wrong horse battery", "000000")
				codes[i] = a.Code
				if wait, _ := strconv.Atoi(a.Header().Get("Retry-After")); a.Code == http.StatusTooManyRequests && (wait < 1 || wait > 5 || a.body["code"] != "too_many_attempts") {
					t.Errorf("%s: Retry-After %d, %s", username, wait, a.Body)
				}
			})
		}
		wg.Wait()
		slices.Sort(codes)
		if fmt.Sprint(codes) != "[400 400 400 400 400 429 429 429 429 429 429 429]" {
			t.Errorf("%s: %v", username, codes)
		}
		expect(t, "even if right", call(t, s, "", "POST", sessions, credentials(username, password, otp(t, secret, s.now))), 429, "too_many_attempts")
	}
	if got := strings.Count(localEvents(t, s), "session.create refused"); got != 5 {
		t.Errorf("%d refused sign-ins in the audit trail, want 5", got)
	}
	s.now = s.now.Add(5 * time.Second)
	expect(t, "after the wait", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
	s.now = s.now.Add(30 * time.Second)
	var wg sync.WaitGroup
	var good [4]int
	for i := range good {
		wg.Go(func() {
			good[i] = signIn("jane", password, otp(t, secret, s.now)).Code
		})
	}
	wg.Wait()
	slices.Sort(good[:])
	if good != [4]int{201, 400, 400, 400} {
		t.Errorf("one code at the same time: %v", good)
	}
}

// Whoever knows a username can guess all day. That must not keep its owner out.
func TestKnownBrowser(t *testing.T) {
	s := newLocalSite(t)
	s.options.Proxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} // where the tests seem to come from
	s.Handler = checkContract(t, Handler(s.options))
	id, code := newLocalUser(t, s, "jane", "")
	secret := text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), "secret")
	browser := setUpKnown(t, s, code, secret)
	_, code = newLocalUser(t, s, "eve", "")
	foreign := setUpKnown(t, s, code, text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), "secret"))
	attack := func() {
		var wg sync.WaitGroup
		for i := range 50 {
			wg.Go(func() {
				from := fmt.Sprintf("2001:db8:0:%x::1", i)
				for call(t, s, "", "POST", sessions, credentials("jane", "wrong horse battery", "000000"), "X-Forwarded-For", from).Code == http.StatusServiceUnavailable {
					continue // too many at the same time
				}
			})
		}
		wg.Wait()
	}
	attack()
	s.now = s.now.Add(time.Second)
	right := func() string { return credentials("jane", password, otp(t, secret, s.now)) }
	from := []string{"X-Forwarded-For", "203.0.113.1"}
	expect(t, "unknown browser", call(t, s, "", "POST", sessions, right(), from...), 429, "too_many_attempts")
	expect(t, "browser of somebody else", foreign.send(t, s, "POST", sessions, right(), from...), 429, "too_many_attempts")
	for i := range 5 {
		expect(t, fmt.Sprint("wrong password ", i), browser.send(t, s, "POST", sessions, credentials("jane", "wrong horse battery", "000000"), from...), 400, "sign_in_failed")
	}
	expect(t, "known, too many", browser.send(t, s, "POST", sessions, right(), from...), 429, "too_many_attempts")
	s.now = s.now.Add(30 * time.Second)
	expect(t, "known", browser.send(t, s, "POST", sessions, right(), from...), 201, "")
	expect(t, "me", browser.call(t, s, "GET", "/api/v1/me"), 200, "")

	// A new device needs a new setup code.
	s.now = s.now.Add(5 * time.Minute)
	attack()
	next := call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", "")
	secret = text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, text(next, "setup_code"))), "secret")
	device := setUpKnown(t, s, text(next, "setup_code"), secret)
	s.now = s.now.Add(30 * time.Second)
	expect(t, "new device", device.send(t, s, "POST", sessions, right(), from...), 201, "")
}

// whenRead is a request body that does something before it is read.
type whenRead struct {
	io.Reader
	do func()
}

func (b *whenRead) Read(p []byte) (int, error) {
	if b.do != nil {
		b.do()
		b.do = nil
	}
	return b.Reader.Read(p)
}

// localAdmin returns a local user with the admin role who is signed in.
func localAdmin(t *testing.T, s *site, username string) (id string, j jar) {
	t.Helper()
	id, code := newLocalUser(t, s, username, "")
	secret := setUp(t, s, code)
	expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"admin","user_id":%q}`, id)), 201, "")
	s.now = s.now.Add(30 * time.Second)
	j = jar{}
	expect(t, "sign in", j.send(t, s, "POST", sessions, credentials(username, password, otp(t, secret, s.now))), 201, "")
	return id, j
}

func TestSetupCodeStopsOpenRequests(t *testing.T) {
	for _, finished := range []bool{false, true} {
		s := newLocalSite(t)
		id, j := localAdmin(t, s, "jane")
		eve, _ := newLocalUser(t, s, "eve", "")
		body := &whenRead{strings.NewReader(fmt.Sprintf(`{"role":"admin","user_id":%q}`, eve)), func() {
			next := call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", "")
			expect(t, "new setup code", next, 201, "")
			if finished {
				setUp(t, s, text(next, "setup_code"))
			}
		}}
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/grants", body)
		r.Header.Set("Cookie", sessionCookie+"="+j[sessionCookie])
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("with the setup finished %v: %d %s", finished, w.Code, w.Body)
		}
	}
}

// An admin who changes their own account twice at once: each request has a lock that the other one needs.
func TestChangesOfTheOwnAccountAtOnce(t *testing.T) {
	s := newLocalSite(t)
	id, j := localAdmin(t, s, "jane")
	for round := range 3 {
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Go(func() {
				name := fmt.Sprintf(`{"name":"Jane %d%d"}`, round, i)
				headers := []string{"Cookie", sessionCookie + "=" + j[sessionCookie], "Sec-Fetch-Site", "same-origin"}
				expect(t, name, call(t, s, "", "PATCH", localUsers+"/"+id, name, headers...), 200, "")
			})
		}
		wg.Wait()
	}
}

func TestPasswordOfDecomposedCharacters(t *testing.T) {
	s := newLocalSite(t)
	_, code := newLocalUser(t, s, "jane", "")
	secret := text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), "secret")
	long := strings.Repeat("e\u0302\u0301", 128) // 384 code points, which are 128 characters
	expect(t, "finish", call(t, s, "", "POST", finish, fmt.Sprintf(`{"setup_code":%q,"password":"%s","code":%q}`, code, long, otp(t, secret, s.now))), 204, "")
	s.now = s.now.Add(30 * time.Second)
	expect(t, "sign in", call(t, s, "", "POST", sessions, fmt.Sprintf(`{"username":"jane","password":"%s","code":%q}`, long, otp(t, secret, s.now))), 201, "")
	expect(t, "too long", call(t, s, "", "POST", sessions, credentials("jane", strings.Repeat("\u00e4", 256), "000000")), 422, "invalid")
}

func TestOtherKey(t *testing.T) {
	s := newLocalSite(t)
	if err := s.options.Local.CheckKey(t.Context()); err != nil {
		t.Errorf("without a user: %v", err)
	}
	_, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	if err := s.options.Local.CheckKey(t.Context()); err != nil {
		t.Errorf("the right key: %v", err)
	}
	users, err := local.New(s.db, s.sessions, []byte(strings.Repeat("q", 32)), "packstation.example", func() time.Time { return s.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := users.CheckKey(t.Context()); err == nil || !strings.Contains(err.Error(), "auth.local.keyFile") {
		t.Errorf("another key: %v", err)
	}
	s.options.Local = users
	s.Handler = checkContract(t, Handler(s.options))
	s.now = s.now.Add(30 * time.Second)
	var answers []string
	for _, p := range []string{"wrong horse battery", password} {
		if strings.Contains(s.log.String(), "level=ERROR") {
			t.Errorf("an error for a wrong password: %s", s.log)
		}
		a := call(t, s, "", "POST", sessions, credentials("jane", p, otp(t, secret, s.now)))
		delete(a.body, "correlation_id")
		answers = append(answers, fmt.Sprint(a.Code, a.body))
	}
	if answers[0] != answers[1] || !strings.Contains(s.log.String(), "level=ERROR") || !strings.Contains(s.log.String(), "auth.local.keyFile") {
		t.Errorf("answers %q, log %s", answers, s.log)
	}
}

// brokenStore cannot start a session.
type brokenStore struct{ session.Store }

func (brokenStore) Add(context.Context, session.Session, []byte, time.Time, time.Time, session.Claim, audit.Source) error {
	return errors.New("the database is away")
}

func TestErrorsAreNoFailedAttempts(t *testing.T) {
	s := newLocalSite(t)
	_, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	s.now = s.now.Add(30 * time.Second)
	works := s.sessions.Store
	s.sessions.Store = brokenStore{works}
	for range 6 {
		expect(t, "without a database", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 500, "internal")
	}
	s.sessions.Store = works
	expect(t, "with it", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
}

func TestPublicRequestsAreSmall(t *testing.T) {
	s := newLocalSite(t)
	for _, path := range []string{sessions, setup, finish} {
		expect(t, path, call(t, s, "", "POST", path, `{"x":"`+strings.Repeat("x", 8<<10)+`"}`), 413, "too_large")
	}
	longest := strings.Repeat(`\ud83d\ude00`, 255)
	expect(t, "the longest", call(t, s, "", "POST", sessions, `{"username":"`+longest+`","password":"`+longest+`","code":"`+strings.Repeat(`\u0031`, 16)+`"}`), 400, "sign_in_failed")
}

func TestSetupCode(t *testing.T) {
	s := newLocalSite(t)
	id, code := newLocalUser(t, s, "jane", "")
	body := func(code, password, otp string) string {
		return fmt.Sprintf(`{"setup_code":%q,"password":%q,"code":%q}`, code, password, otp)
	}
	var valid float64
	if err := s.db.QueryRow(t.Context(), "SELECT extract(epoch FROM setup_expires_at - now()) / 3600 FROM local_users").Scan(&valid); err != nil || valid < 71.9 || valid > 72 {
		t.Errorf("the setup code is valid for %v hours, %v", valid, err)
	}
	expect(t, "finish first", call(t, s, "", "POST", finish, body(code, password, "123456")), 422, "invalid")
	old := text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), "secret")
	secret := text(call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), "secret")
	for name, tt := range map[string]struct{ body, field string }{
		"replaced secret": {body(code, password, otp(t, old, s.now)), "code"}, "wrong code": {body(code, password, "00000x"), "code"},
		"short": {body(code, "short", otp(t, secret, s.now)), "password"}, "common": {body(code, "qwerty123456", otp(t, secret, s.now)), "password"},
		"username": {body(code, "I am Jane Doe", otp(t, secret, s.now)), "password"},
	} {
		a := call(t, s, "", "POST", finish, tt.body)
		expect(t, name, a, 422, "invalid")
		if !strings.Contains(a.Body.String(), `"field":"`+tt.field+`"`) {
			t.Errorf("%s: %s", name, a.Body)
		}
	}
	for name, headers := range map[string][]string{"create": {localUsers, `{"username":"x","name":"X"}`}, "setup code": {localUsers + "/" + id + "/setup-code", ""}} {
		expect(t, name+" with a key", call(t, s, admin, "POST", headers[0], headers[1], "Idempotency-Key", "k"), 400, "bad_request")
	}

	// A new code replaces the one before.
	next := call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", "")
	expect(t, "new code", next, 201, "")
	expect(t, "replaced", call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), 400, "sign_in_failed")
	expect(t, "replaced, finish", call(t, s, "", "POST", finish, body(code, password, otp(t, secret, s.now))), 400, "sign_in_failed")
	secret = setUp(t, s, text(next, "setup_code"))
	s.now = s.now.Add(30 * time.Second)
	j := jar{}
	expect(t, "sign in", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")

	// Who lost the second factor or whose password is known gets a new code: nothing old works any more.
	next = call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", "")
	s.now = s.now.Add(30 * time.Second)
	expect(t, "old session", j.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
	expect(t, "old password", call(t, s, "", "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 400, "sign_in_failed")
	for _, name := range []string{"blocked", "too old"} {
		if name == "blocked" {
			expect(t, "block", call(t, s, admin, "PATCH", localUsers+"/"+id, `{"blocked":true}`), 200, "")
		} else if _, err := s.db.Exec(t.Context(), "UPDATE local_users SET setup_expires_at = clock_timestamp()"); err != nil {
			t.Fatal(err)
		}
		expect(t, name, call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, text(next, "setup_code"))), 400, "sign_in_failed")
		expect(t, name+", finish", call(t, s, "", "POST", finish, body(text(next, "setup_code"), password, "123456")), 400, "sign_in_failed")
		if name == "blocked" {
			expect(t, "unblock", call(t, s, admin, "PATCH", localUsers+"/"+id, `{"blocked":false}`), 200, "")
			expect(t, "unblocked", call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, text(next, "setup_code"))), 200, "")
		}
	}
}

func TestLocalUsersTurnedOff(t *testing.T) {
	s := newLocalSite(t)
	id, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	s.now = s.now.Add(30 * time.Second)
	j := jar{}
	expect(t, "sign in", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
	s.options.Local, s.sessions.Local = nil, false
	s.Handler = checkContract(t, Handler(s.options))
	expect(t, "session", j.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
	if a := call(t, s, "", "GET", "/api/v1/sign-in-methods", ""); a.body["local"] != false || waysAt(a) != 1 {
		t.Errorf("methods: %s", a.Body)
	}
	for path, body := range map[string]string{sessions: credentials("jane", password, "123456"), setup: `{"setup_code":"x"}`, finish: `{"setup_code":"x","password":"x","code":"x"}`} {
		expect(t, path, call(t, s, "", "POST", path, body), 404, "not_found")
	}
	expect(t, "create", call(t, s, admin, "POST", localUsers, `{"username":"kim","name":"Kim"}`), 404, "not_found")
	expect(t, "setup code", call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", ""), 404, "not_found")
	expect(t, "list", call(t, s, admin, "GET", localUsers, ""), 200, "")
	expect(t, "read", call(t, s, admin, "GET", localUsers+"/"+id, ""), 200, "")
	expect(t, "block", call(t, s, admin, "PATCH", localUsers+"/"+id, `{"blocked":true}`), 200, "")
	s.options.Browsers = nil // only the API
	s.Handler = checkContract(t, Handler(s.options))
	if a := call(t, s, "", "GET", "/api/v1/sign-in-methods", ""); a.body["local"] != false || waysAt(a) != 0 {
		t.Errorf("methods: %s", a.Body)
	}
}

func TestLocalUsersWithoutProvider(t *testing.T) {
	s := newLocalSite(t)
	_, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	s.options.Browsers = &Browsers{PublicURL: publicURL, Sessions: s.sessions}
	s.Handler = checkContract(t, Handler(s.options))
	s.now = s.now.Add(30 * time.Second)
	j := jar{}
	expect(t, "sign in", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
	expect(t, "me", j.call(t, s, "GET", "/api/v1/me"), 200, "")
	if a := call(t, s, "", "GET", "/api/v1/sign-in-methods", ""); a.body["local"] != true || waysAt(a) != 0 {
		t.Errorf("methods: %s", a.Body)
	}
	if a := call(t, s, "", "GET", "/sign-in", ""); a.Code != 404 && a.Code != 303 {
		t.Errorf("/sign-in: %d %s", a.Code, a.Body)
	}
	expect(t, "sign out", j.call(t, s, "DELETE", sessions, "Sec-Fetch-Site", "same-origin"), 200, "")
}

func TestManageLocalUsers(t *testing.T) {
	s := newLocalSite(t)
	ada := text(call(t, s, "ada:staff", "GET", "/api/v1/me", ""), "id")
	expect(t, "no admin", call(t, s, "ada:staff", "GET", localUsers, ""), 403, "forbidden")
	jane, _ := newLocalUser(t, s, "jane", fmt.Sprintf(`,"same_person":%q`, ada))
	robot := newAccount(t, s, "robot")
	for name, tt := range map[string]struct {
		body, code string
		status     int
	}{
		"taken":                {`{"username":"jane","name":"J"}`, "already_exists", 409},
		"upper case":           {`{"username":"Kim","name":"K"}`, "invalid", 422},
		"no name":              {`{"username":"kim"}`, "invalid", 422},
		"no email":             {`{"username":"kim","name":"K","email":"kim"}`, "invalid", 422},
		"destination":          {`{"username":"kim","name":"K","destination":"central"}`, "invalid", 422},
		"person unknown":       {`{"username":"kim","name":"K","same_person":"usr_x"}`, "invalid", 422},
		"person is local":      {fmt.Sprintf(`{"username":"kim","name":"K","same_person":%q}`, jane), "invalid", 422},
		"person is a program":  {fmt.Sprintf(`{"username":"kim","name":"K","same_person":%q}`, robot), "invalid", 422},
		"password in the body": {`{"username":"kim","name":"K","password":"x"}`, "invalid", 422},
	} {
		expect(t, name, call(t, s, admin, "POST", localUsers, tt.body), tt.status, tt.code)
	}
	path := localUsers + "/" + jane
	count := func() (n int) {
		if err := s.db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action IN ('local_user.update', 'user.block', 'user.unblock')").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tt := range []struct {
		body, code     string
		status, events int
		want           string
	}{
		{`{"name":"Jane D"}`, "", 200, 1, `"name":"Jane D"`},
		{`{"name":"Jane D"}`, "", 200, 0, `"name":"Jane D"`},
		{`{"email":"j@example.org"}`, "", 200, 1, `"email":"j@example.org"`},
		{`{"email":null}`, "", 200, 1, `"email":null`},
		{`{"same_person":null}`, "", 200, 1, `"same_person":null`},
		{fmt.Sprintf(`{"same_person":%q}`, ada), "", 200, 1, `"same_person":{"id":"` + ada},
		{`{"blocked":true}`, "", 200, 1, `"blocked":true`},
		{`{"blocked":true}`, "", 200, 0, `"blocked":true`},
		{`{"blocked":false,"name":"Jane"}`, "", 200, 2, `"blocked":false`},
		{`{}`, "invalid", 422, 0, ""}, {`{"email":""}`, "invalid", 422, 0, ""}, {`{"email":1}`, "invalid", 422, 0, ""},
		{`{"username":"kim"}`, "invalid", 422, 0, ""}, {fmt.Sprintf(`{"same_person":%q}`, robot), "invalid", 422, 0, ""},
	} {
		before := count()
		a := call(t, s, admin, "PATCH", path, tt.body)
		expect(t, tt.body, a, tt.status, tt.code)
		if got := count() - before; got != tt.events || !strings.Contains(a.Body.String(), tt.want) {
			t.Errorf("%s: %d events, %s", tt.body, got, a.Body)
		}
	}
	for method, path := range map[string]string{"GET": localUsers + "/" + ada, "PATCH": localUsers + "/usr_x", "POST": localUsers + "/" + robot + "/setup-code"} {
		expect(t, path, call(t, s, admin, method, path, map[string]string{"PATCH": `{"name":"x"}`}[method]), 404, "not_found")
	}
	for i := range 4 {
		newLocalUser(t, s, fmt.Sprintf("user-%d", i), "")
	}
	seen, cursor := map[string]bool{}, ""
	for range 5 {
		page := call(t, s, admin, "GET", localUsers+"?limit=2"+cursor, "")
		for _, item := range page.items() {
			seen[item.(map[string]any)["username"].(string)] = true
		}
		next, _ := page.body["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = "&cursor=" + next
	}
	if len(seen) != 5 {
		t.Errorf("listed %v", seen)
	}
	expect(t, "same name", call(t, s, "jane doe", "GET", "/api/v1/me", ""), 200, "")
	for query, want := range map[string]int{"q=jane": 6, "q=jane&source=local": 5, "q=jane&source=provider": 1, "q=jane&source=service": 0, "q=robot&source=service": 1, "q=user-&source=local": 4} {
		users := call(t, s, admin, "GET", "/api/v1/users?"+query, "")
		if len(users.items()) != want {
			t.Errorf("%s: %s, want %d", query, users.Body, want)
		}
	}
	expect(t, "other source", call(t, s, admin, "GET", "/api/v1/users?q=jane&source=x", ""), 400, "bad_request")
	// They sign in on Central Packstation only, so nothing names a destination.
	for _, path := range []string{path, localUsers, "/api/v1/users?q=jane&source=local", "/api/v1/events?action=local_user.create"} {
		if a := call(t, s, admin, "GET", path, ""); a.Code != 200 || !strings.Contains(a.Body.String(), `"jane"`) || strings.Contains(a.Body.String(), "destination") {
			t.Errorf("%s: %d %s", path, a.Code, a.Body)
		}
	}
}

// A block or a new setup code ends the sessions for good. They do not come back when the user can sign in again.
func TestLocalSessionsDoNotComeBack(t *testing.T) {
	s := newLocalSite(t)
	id, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	signIn := func(j jar) {
		t.Helper()
		s.now = s.now.Add(30 * time.Second)
		expect(t, "sign in", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
		expect(t, "me", j.call(t, s, "GET", "/api/v1/me"), 200, "")
	}
	blocked, renewed := jar{}, jar{}
	signIn(blocked)
	for _, on := range []string{"true", "false"} {
		expect(t, "blocked: "+on, call(t, s, admin, "PATCH", localUsers+"/"+id, `{"blocked":`+on+`}`), 200, "")
	}
	expect(t, "after the block", blocked.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")

	signIn(renewed)
	next := call(t, s, admin, "POST", localUsers+"/"+id+"/setup-code", "")
	expect(t, "new code", next, 201, "")
	secret = setUp(t, s, text(next, "setup_code"))
	expect(t, "after the new setup", renewed.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
	signIn(jar{})
}

// Requests that a page sends by itself do not count as use.
func TestBackgroundIsNoUse(t *testing.T) {
	s := newLocalSite(t)
	_, code := newLocalUser(t, s, "jane", "")
	secret := setUp(t, s, code)
	s.now = s.now.Add(30 * time.Second)
	j := jar{}
	expect(t, "sign in", j.send(t, s, "POST", sessions, credentials("jane", password, otp(t, secret, s.now))), 201, "")
	if _, err := s.db.Exec(t.Context(), "UPDATE users SET used_at = NULL"); err != nil {
		t.Fatal(err)
	}
	for _, background := range []string{"true", "false"} {
		expect(t, "me", j.call(t, s, "GET", "/api/v1/me", "X-Packstation-Background", background), 200, "")
		var used bool
		if err := s.db.QueryRow(t.Context(), "SELECT used_at IS NOT NULL FROM users WHERE issuer = 'local'").Scan(&used); err != nil || used == (background == "true") {
			t.Errorf("background %s: used %v, %v", background, used, err)
		}
	}
}

// waysAt counts the identity providers in the answer about the ways to sign in.
func waysAt(a answer) int {
	all, _ := a.body["providers"].([]any)
	return len(all)
}
