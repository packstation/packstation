package ui_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/auth/authtest"
	"github.com/podcd/packstation/internal/database/dbtest"
	"github.com/podcd/packstation/internal/server"
	"github.com/podcd/packstation/internal/session"
	"github.com/podcd/packstation/internal/ui"
)

// The pages with everything behind them: sign in, change the roles, sign out.
func TestWithTheServer(t *testing.T) {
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
	s.Config.Handler = server.Handler(server.Options{
		DB: db, Tokens: tokens, Log: log,
		Browsers: &server.Browsers{PublicURL: s.URL, Provider: browser, Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Issuer: provider.URL, Refresher: browser, Log: log,
		}},
		Pages: func(api http.Handler) http.Handler { return ui.Handler(api, ui.Options{Zone: time.UTC, Log: log}) },
	})
	client := s.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	do := func(method, path, from string) (int, string, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept", "text/html")
		if method == http.MethodPost {
			r.Header.Set("Sec-Fetch-Site", from)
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

	_, signIn, _ := do("GET", "/access", "")
	if signIn != "/sign-in?return_to=%2Faccess" {
		t.Fatalf("not signed in: %s", signIn)
	}
	_, page, _ := do("GET", signIn, "")
	code, state := provider.SignIn(t, page)
	status, back, body := do("GET", "/sign-in/callback?"+url.Values{"code": {code}, "state": {state}, "iss": {provider.URL}}.Encode(), "")
	if status != http.StatusSeeOther || back != s.URL+"/access" {
		t.Fatalf("callback: %d %s %s", status, back, body)
	}

	revoke := regexp.MustCompile(`href="(/access\?revoke=([\w-]+))"[^>]*aria-label="Revoke Submitter from Everyone who signs in"`)
	_, _, body = do("GET", "/access", "")
	if revoke.MatchString(body) || !strings.Contains(body, "Allow uploads for everyone") {
		t.Fatalf("before: %s", body)
	}
	if status, _, body = do("POST", "/access/everyone", "cross-site"); status != http.StatusForbidden {
		t.Fatalf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", "/access/everyone", "same-origin"); status != http.StatusSeeOther {
		t.Fatalf("allow: %d %s", status, body)
	}
	_, _, body = do("GET", "/access", "")
	found := revoke.FindStringSubmatch(body)
	if found == nil {
		t.Fatalf("after: %s", body)
	}
	if _, _, body = do("GET", found[1], ""); !strings.Contains(body, "<dialog open") {
		t.Errorf("question: %s", body)
	}
	target := "/access/grants/" + found[2] + "/revoke"
	if status, _, body = do("POST", target, "cross-site"); status != http.StatusForbidden {
		t.Errorf("form on another site: %d %s", status, body)
	}
	if status, _, body = do("POST", target, "same-origin"); status != http.StatusSeeOther {
		t.Errorf("revoke: %d %s", status, body)
	}
	if _, _, body = do("GET", "/access", ""); revoke.MatchString(body) {
		t.Errorf("still there: %s", body)
	}

	// One click is one request in the audit trail.
	var requests, events int
	err = db.QueryRow(t.Context(), "SELECT count(DISTINCT correlation_id), count(*) FROM audit_events WHERE action IN ('grant.create', 'grant.delete') AND actor_type = 'user'").Scan(&requests, &events)
	if err != nil || requests != 2 || events != 2 {
		t.Errorf("audit trail: %d requests, %d events, %v", requests, events, err)
	}

	if status, _, body = do("POST", "/sign-out", "cross-site"); status != http.StatusForbidden {
		t.Errorf("sign out from another site: %d %s", status, body)
	}
	if status, _, body = do("POST", "/sign-out", "same-origin"); status != http.StatusOK || !strings.Contains(body, "Signed out") {
		t.Errorf("sign out: %d %s", status, body)
	}
	if _, signIn, _ = do("GET", "/access", ""); !strings.HasPrefix(signIn, "/sign-in") {
		t.Errorf("the session goes on: %q", signIn)
	}
}
