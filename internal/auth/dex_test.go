package auth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestDex signs in a person and a program at a real provider, set up by scripts/dex.yaml.
func TestDex(t *testing.T) {
	issuer := os.Getenv("PACKSTATION_TEST_OIDC_ISSUER")
	if issuer == "" {
		t.Skip("PACKSTATION_TEST_OIDC_ISSUER is not set; run make test-dex")
	}
	token := func(client string, form url.Values) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, issuer+"/token", strings.NewReader(form.Encode())) //nolint:gosec // the address comes from the test script
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(client, client+"-secret")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req) //nolint:gosec // as above
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var answer struct {
			AccessToken      string `json:"access_token"`
			ErrorDescription string `json:"error_description"`
		}
		if err := json.NewDecoder(res.Body).Decode(&answer); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("token for %s: %s, %s, %v", client, res.Status, answer.ErrorDescription, err)
		}
		return answer.AccessToken
	}
	const forPackstation = " audience:server:client_id:packstation"
	v := New(Config{Issuer: issuer, Audiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: slog.New(slog.DiscardHandler)})

	person := url.Values{"grant_type": {"password"}, "username": {"ada@example.org"}, "password": {"password"}, "scope": {"openid profile email groups" + forPackstation}}
	got, err := v.Verify(t.Context(), token("cli", person))
	if err != nil {
		t.Fatal(err)
	}
	want := Token{Issuer: issuer, Claim: "sub", Subject: got.Subject, Name: "Ada Example", Email: "ada@example.org", Groups: []string{"research", "research/admins"}, ClientID: "cli"}
	if age := time.Since(got.IssuedAt); age < -time.Second || age > time.Minute {
		t.Errorf("person: issued at %v", got.IssuedAt)
	}
	if got.Expires.Before(time.Now()) {
		t.Errorf("person: expires at %v", got.Expires)
	}
	got.IssuedAt, got.Expires = time.Time{}, time.Time{}
	if got.Subject == "" || !reflect.DeepEqual(got, want) {
		t.Errorf("person: got %+v, want %+v", got, want)
	}

	t.Run("browser", func(t *testing.T) { testDexBrowser(t, v) })

	// A program has no name and no groups, so it gets its rights by user ID.
	program := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid" + forPackstation}}
	got, err = v.Verify(t.Context(), token("ci", program))
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject == "" || got.ClientID != "ci" || len(got.Groups) != 0 {
		t.Errorf("program: got %+v", got)
	}

	// Without the extra scope the token is for the client itself.
	program.Set("scope", "openid")
	if got, err := v.Verify(t.Context(), token("ci", program)); err == nil {
		t.Errorf("a token for another audience is accepted: %+v", got)
	}
}

// testDexBrowser goes the way of a browser. The person is one that Dex has for tests, who signs in without a password.
func testDexBrowser(t *testing.T, v *Verifier) {
	const redirect = "https://packstation.example/sign-in/callback"
	b := v.Browser("ui", "ui-secret", redirect, []string{"openid", "profile", "email", "groups", "offline_access", "audience:server:client_id:packstation"})
	at := Attempt{State: "state", Nonce: "nonce", Verifier: strings.Repeat("v", 43)}
	page, err := b.URL(t.Context(), at)
	if err != nil {
		t.Fatal(err)
	}
	var back *url.URL
	browser := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), redirect) {
			back = r.URL
			return http.ErrUseLastResponse
		}
		return nil
	}}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, page+"&connector_id=mock", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := browser.Do(r) //nolint:gosec // the address comes from the test script
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if back == nil || back.Query().Get("state") != at.State {
		t.Fatalf("Dex did not send the browser back, but to %v", back)
	}
	g, err := b.Finish(t.Context(), back.Query().Get("code"), back.Query().Get("iss"), at)
	if err != nil || g.Token.Name != "Kilgore Trout" || !reflect.DeepEqual(g.Token.Groups, []string{"authors"}) || g.Refresh == "" {
		t.Fatalf("got %+v, %v", g, err)
	}
	next, err := b.Refresh(t.Context(), g.Refresh)
	if err != nil || next.Token.Subject != g.Token.Subject || next.Refresh == "" {
		t.Errorf("refresh: %+v, %v", next, err)
	}
	if _, err := b.Refresh(t.Context(), "wrong"); !errors.Is(err, ErrRefused) {
		t.Errorf("a wrong refresh token: %v", err)
	}
	if _, err := v.Browser("ui", "wrong", redirect, nil).Refresh(t.Context(), next.Refresh); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a wrong secret: %v", err)
	}
}
