package auth

import (
	"encoding/json"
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
		res, err := http.DefaultClient.Do(req) //nolint:gosec // as above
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
	want := Token{Issuer: issuer, Subject: got.Subject, Name: "Ada Example", Email: "ada@example.org", Groups: []string{"research", "research/admins"}, ClientID: "cli"}
	if age := time.Since(got.IssuedAt); age < -time.Second || age > time.Minute {
		t.Errorf("person: issued at %v", got.IssuedAt)
	}
	got.IssuedAt = time.Time{}
	if got.Subject == "" || !reflect.DeepEqual(got, want) {
		t.Errorf("person: got %+v, want %+v", got, want)
	}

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
