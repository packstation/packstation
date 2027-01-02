package ui_test

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // as in authenticator apps
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/auth/authtest"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/server"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/ui"
)

// asAdmin starts everything behind the pages and signs in.
func asAdmin(t *testing.T) (*pgxpool.Pool, func(method, path, from string, form ...url.Values) (int, string, string)) {
	t.Helper()
	db, provider := dbtest.New(t), authtest.New(t)
	provider.Set(func() { provider.Access["groups"] = []string{"admins"} })
	if _, err := access.Init(t.Context(), db, "admins", audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	tokens := auth.New(auth.Config{Issuer: provider.URL, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: log})
	browser := tokens.Browser(authtest.ClientID, authtest.Secret, authtest.Redirect, []string{"openid"})

	s := httptest.NewUnstartedServer(nil)
	s.StartTLS() // browsers send the session cookie only with TLS
	t.Cleanup(s.Close)
	hsts := time.Hour
	users, err := local.New(db, &session.Sessions{Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Log: log, Local: true}, []byte(strings.Repeat("k", 32)), "packstation.example", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = server.Handler(server.Options{
		Local: users, DB: db, Tokens: tokens, Log: log, HSTSMaxAge: &hsts,
		Submissions: &submission.Submissions{DB: db, Log: log, MaxTotalBytes: 1 << 30}, Values: &metrics.Central{DB: db, Log: log, Failed: &metrics.Counter{}}, Zone: time.UTC,
		Browsers: &server.Browsers{PublicURL: s.URL, Providers: []server.Provider{{Browser: browser}}, Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Refreshers: map[string]session.Refresher{provider.URL: browser}, Log: log,
		}},
		Pages: func(api http.Handler) http.Handler {
			return ui.Handler(api, ui.Options{Zone: time.UTC, Log: log, Workers: true})
		},
	})
	client := s.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	do := func(method, path, from string, form ...url.Values) (int, string, string) {
		t.Helper()
		body := ""
		if len(form) > 0 {
			body = form[0].Encode()
		}
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if method == http.MethodPost {
			r.Header.Set("Sec-Fetch-Site", from)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		answer, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Header.Values("Strict-Transport-Security"); len(got) != 1 || got[0] != "max-age=3600" {
			t.Errorf("%s %s: Strict-Transport-Security is %q", method, path, got)
		}
		return res.StatusCode, res.Header.Get("Location"), string(answer)
	}

	_, signIn, _ := do("GET", "/access", "")
	if signIn != "/sign-in/local?return_to=%2Faccess" { // offers both ways
		t.Fatalf("not signed in: %s", signIn)
	}
	_, page, _ := do("GET", "/sign-in?return_to=%2Faccess", "")
	code, state := provider.SignIn(t, page)
	status, back, body := do("GET", "/sign-in/callback?"+url.Values{"code": {code}, "state": {state}, "iss": {provider.URL}}.Encode(), "")
	if status != http.StatusSeeOther || back != s.URL+"/access" {
		t.Fatalf("callback: %d %s %s", status, back, body)
	}
	return db, do
}

// seenIn is what the question on this page says, as its form sends it.
func seenIn(page string) string {
	_, seen, _ := strings.Cut(page, `name="seen" value="`)
	seen, _, _ = strings.Cut(seen, `"`)
	return seen
}

// The pages with everything behind them: sign in, change the roles, sign out.
func TestWithTheServer(t *testing.T) {
	db, do := asAdmin(t)
	var status int
	var body string
	const role = "/access/roles/submitter"
	revoke := regexp.MustCompile(`name="revoke" value="([\w-]+)"`)
	if _, _, body = do("GET", role, ""); !strings.Contains(body, `<small>Off</small>`) {
		t.Fatalf("before: %s", body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"everyone": {"yes"}}); status != http.StatusConflict {
		t.Fatalf("without the question: %d %s", status, body)
	}
	seen := seenIn(body)
	if status, _, body = do("POST", role+"/edit", "cross-site", url.Values{"everyone": {"yes"}, "seen": {seen}}); status != http.StatusForbidden {
		t.Fatalf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"everyone": {"yes"}, "seen": {seen}}); status != http.StatusSeeOther {
		t.Fatalf("allow: %d %s", status, body)
	}
	_, _, body = do("GET", role+"/edit?draft=yes&ask=yes", "")
	found := revoke.FindStringSubmatch(body)
	seen = seenIn(body)
	if found == nil || !strings.Contains(body, "<dialog open") {
		t.Fatalf("after: %s", body)
	}
	if status, _, body = do("POST", role+"/edit", "cross-site", url.Values{"revoke": {found[1]}, "seen": {seen}}); status != http.StatusForbidden {
		t.Errorf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", role+"/edit", "same-origin", url.Values{"revoke": {found[1]}, "seen": {seen}}); status != http.StatusSeeOther {
		t.Errorf("revoke: %d %s", status, body)
	}
	if _, _, body = do("GET", role, ""); !strings.Contains(body, `<small>Off</small>`) {
		t.Errorf("still there: %s", body)
	}

	// One click is one request in the audit trail.
	var requests, events int
	err := db.QueryRow(t.Context(), "SELECT count(DISTINCT correlation_id), count(*) FROM audit_events WHERE action IN ('grant.create', 'grant.delete') AND actor_type = 'user'").Scan(&requests, &events)
	if err != nil || requests != 2 || events != 2 {
		t.Errorf("audit trail: %d requests, %d events, %v", requests, events, err)
	}

	if status, _, body = do("POST", "/sign-out", "cross-site"); status != http.StatusForbidden {
		t.Errorf("sign out from another site: %d %s", status, body)
	}
	if status, _, body = do("POST", "/sign-out", "same-origin"); status != http.StatusOK || !strings.Contains(body, "Signed out") {
		t.Errorf("sign out: %d %s", status, body)
	}
	if _, signIn, _ := do("GET", "/access", ""); !strings.HasPrefix(signIn, "/sign-in") {
		t.Errorf("the session goes on: %q", signIn)
	}
}

// All roles of one click are one request, and each new one has an event of its own.
func TestSeveralRolesAreOneRequest(t *testing.T) {
	db, do := asAdmin(t)
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "submitter", Group: "ops"}, by)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"kind": {"group"}, "group_chosen": {`{"group":true,"id":"ops","title":"ops"}`}, "role": {"submitter", "releaser", "auditor"}}
	status, to, page := do("POST", "/access/new", "same-origin", form)
	if status != http.StatusSeeOther || !strings.HasPrefix(to, "/access/groups/") || strings.Count(to, "given=") != 2 || strings.Count(to, "had=") != 1 {
		t.Fatalf("%d to %q %s", status, to, page)
	}
	var given, requests int
	if err := db.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT correlation_id) FROM audit_events
		WHERE action = 'grant.create' AND actor_type = 'user' AND details->>'group' = 'ops'`).Scan(&given, &requests); err != nil || given != 2 || requests != 1 {
		t.Errorf("%d events of %d requests, %v", given, requests, err)
	}
}

// otp is what an authenticator app shows.
func otp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1e6)
}

// A local user sets up the account and signs in with the pages only, without an identity provider and through a proxy.
func TestLocalUserWithTheServer(t *testing.T) {
	db := dbtest.New(t)
	source := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	_, setupCode, err := access.InitLocal(t.Context(), db, access.NewLocalUser{Username: "jane"}, source)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	now := time.Now()
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	t.Cleanup(s.Close)
	sessions := &session.Sessions{Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Log: log, Local: true}
	users, err := local.New(db, sessions, []byte(strings.Repeat("k", 32)), "packstation.example", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Handler = server.Handler(server.Options{
		DB: db, Log: log, Local: users, Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Browsers: &server.Browsers{PublicURL: s.URL, Sessions: sessions},
		Pages:    func(api http.Handler) http.Handler { return ui.Handler(api, ui.Options{Zone: time.UTC, Log: log}) },
	})
	client := s.Client()
	if client.Jar, err = cookiejar.New(nil); err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path, from string, form url.Values) (int, string, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string]string{"Accept": "text/html", "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": from, "X-Forwarded-For": "192.0.2.7"} {
			r.Header.Set(name, value)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header.Get("Location"), string(body)
	}
	cookies := func() (names []string) {
		u, _ := url.Parse(s.URL)
		for _, c := range client.Jar.Cookies(u) {
			names = append(names, c.Name)
		}
		slices.Sort(names)
		return names
	}

	if _, to, _ := do("GET", "/access", "none", nil); to != "/sign-in/local?return_to=%2Faccess" {
		t.Fatalf("not signed in: %s", to)
	}
	status, _, page := do("POST", "/setup", "same-origin", url.Values{"setup_code": {setupCode}})
	uri := regexp.MustCompile(`name="uri" value="([^"]+)"`).FindStringSubmatch(page)
	if status != http.StatusOK || uri == nil {
		t.Fatalf("setup: %d %s", status, page)
	}
	address := html.UnescapeString(uri[1])
	secret, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	const password = "correct horse battery"
	finish := url.Values{"setup_code": {setupCode}, "password": {password}, "code": {"0"}, "uri": {address}}
	if status, _, page = do("POST", "/setup/finish", "same-origin", finish); status != http.StatusUnprocessableEntity || !strings.Contains(page, uri[1]) {
		t.Errorf("wrong code: %d %s", status, page)
	}
	finish.Set("code", otp(t, secret.Query().Get("secret"), now))
	if status, to, page := do("POST", "/setup/finish", "same-origin", finish); status != http.StatusSeeOther || to != "/setup/done" {
		t.Fatalf("finish: %d %s %s", status, to, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation-known"}) {
		t.Errorf("cookies after the setup: %v", got)
	}

	now = now.Add(time.Minute)
	in := url.Values{"username": {"jane"}, "password": {"wrong"}, "code": {otp(t, secret.Query().Get("secret"), now)}, "return_to": {"/access"}}
	if status, _, page = do("POST", "/sign-in/local", "same-origin", in); status != http.StatusBadRequest || !strings.Contains(page, "Not signed in") {
		t.Errorf("wrong password: %d %s", status, page)
	}
	in.Set("password", password)
	if status, _, _ = do("POST", "/sign-in/local", "cross-site", in); status != http.StatusForbidden {
		t.Errorf("form on another site: %d", status)
	}
	if status, to, page := do("POST", "/sign-in/local", "same-origin", in); status != http.StatusSeeOther || to != "/access" {
		t.Fatalf("sign in: %d %s %s", status, to, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation", "__Host-packstation-known"}) {
		t.Errorf("cookies after the sign-in: %v", got)
	}
	if status, _, page = do("GET", "/access", "same-origin", nil); status != http.StatusOK || !strings.Contains(page, "jane") {
		t.Errorf("signed in: %d %s", status, page)
	}

	// The address of the browser, and not of the proxy, is in the audit trail.
	var refused, signedIn int
	err = db.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE result = 'refused'), count(*) FILTER (WHERE result <> 'refused')
		FROM audit_events WHERE action = 'session.create' AND source_ip = '192.0.2.7'`).Scan(&refused, &signedIn)
	if err != nil || refused != 1 || signedIn != 1 {
		t.Errorf("audit trail: %d refused, %d signed in, %v", refused, signedIn, err)
	}

	if status, _, page = do("POST", "/sign-out", "same-origin", nil); status != http.StatusOK || !strings.Contains(page, `href="/sign-in/local?return_to=%2F"`) {
		t.Errorf("sign out: %d %s", status, page)
	}
	if got := cookies(); !slices.Equal(got, []string{"__Host-packstation-known"}) {
		t.Errorf("cookies after the sign-out: %v", got)
	}
}

// The page reads what the API sends, and not only what the tests of the page make up.
func TestStatisticsFromTheAPI(t *testing.T) {
	db, do := asAdmin(t)
	dbtest.AsOwner(t, db, `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'sub_1', id, '{}', 'f', '{central}', now(), 'REJECTED', now() FROM users`)
	dbtest.AsOwner(t, db, "INSERT INTO objects (id, submission_id, storage_key, digest, bytes) VALUES ('obj_1', 'sub_1', 'a', repeat('a', 64), 5000000)")
	status, _, page := do("GET", "/statistics?period=24h", "")
	if status != http.StatusOK {
		t.Fatalf("%d %s", status, page)
	}
	for _, want := range []string{"5 MB", "1.07 GB", "<dt>Rejected</dt><dd class=\"value\">1</dd>"} {
		if !strings.Contains(page, want) {
			t.Errorf("no %q in\n%s", want, page)
		}
	}
}
