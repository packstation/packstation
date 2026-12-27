package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// provider signs any claims. It can be switched off and can change its key.
type provider struct {
	*httptest.Server
	key  *ecdsa.PrivateKey
	kid  string
	down atomic.Bool
	hits atomic.Int32
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{}
	p.newKey(t, "1")
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		var body any = map[string]string{"issuer": p.URL, "jwks_uri": p.URL + "/keys"}
		if r.URL.Path == "/keys" {
			body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: p.kid, Algorithm: "ES256", Use: "sig"}}}
		}
		if p.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *provider) newKey(t *testing.T, kid string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.key, p.kid = key, kid
}

func (p *provider) token(t *testing.T, change map[string]any) string {
	t.Helper()
	claims := map[string]any{"iss": p.URL, "aud": "packstation", "sub": "ada", "exp": time.Now().Add(time.Hour).Unix()}
	maps.Copy(claims, change)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: p.key, KeyID: p.kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (p *provider) config() Config {
	return Config{Issuer: p.URL, Audiences: []string{"packstation", "ci"}, UserIDClaim: "sub", GroupsClaim: "groups"}
}

// What every endpoint refuses is tested in test/acceptance. These are the details of reading a token.
func TestVerify(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	for name, tt := range map[string]struct {
		claims map[string]any
		want   Token
		err    string
	}{
		"only what is required": {nil, Token{Subject: "ada"}, ""},
		"everything": {
			map[string]any{"name": "Ada", "preferred_username": "al", "email": "a@x", "groups": []string{"b", "a", "b", ""}, "client_id": "cli", "azp": "other"},
			Token{Subject: "ada", Name: "Ada", Email: "a@x", Groups: []string{"a", "b"}, ClientID: "cli"}, "",
		},
		"other names for the same things": {map[string]any{"preferred_username": "al", "azp": "cli"}, Token{Subject: "ada", Name: "al", ClientID: "cli"}, ""},
		"the second audience":             {map[string]any{"aud": []string{"mail", "ci"}}, Token{Subject: "ada"}, ""},
		"one group as text":               {map[string]any{"groups": "a"}, Token{Subject: "ada", Groups: []string{"a"}}, ""},
		"groups of another kind":          {map[string]any{"groups": map[string]string{"a": "b"}}, Token{Subject: "ada"}, ""},
		"groups that are not all text":    {map[string]any{"groups": []any{"a", 1}}, Token{Subject: "ada"}, ""},
		"a group nobody can store":        {map[string]any{"groups": []string{"a", "b\x00", strings.Repeat("x", 256)}}, Token{Subject: "ada", Groups: []string{"a"}}, ""},

		"no audience":               {map[string]any{"aud": nil}, Token{}, "issued for"},
		"part of an audience":       {map[string]any{"aud": "packstation2"}, Token{}, "issued for"},
		"not valid yet":             {map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}, Token{}, "not before"},
		"user ID is a number":       {map[string]any{"sub": 7}, Token{}, ""},
		"user ID with a zero":       {map[string]any{"sub": "a\x00"}, Token{}, "user ID"},
		"an ID token":               {map[string]any{"typ": "id"}, Token{}, "ID token"},
		"an ID token, marked other": {map[string]any{"token_use": "id"}, Token{}, "ID token"},
	} {
		got, err := v.Verify(t.Context(), p.token(t, tt.claims))
		if tt.want.Subject == "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%s: got %+v, %v, want an error with %q", name, got, err, tt.err)
			}
			continue
		}
		tt.want.Issuer = p.URL
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %+v, %v, want %+v", name, got, err, tt.want)
		}
	}
}

func TestOtherClaims(t *testing.T) {
	p := newProvider(t)
	cfg := p.config()
	cfg.UserIDClaim, cfg.GroupsClaim = "oid", "roles"
	raw := p.token(t, map[string]any{"oid": "42", "roles": []string{"r"}, "groups": []string{"g"}})
	if got, err := New(cfg).Verify(t.Context(), raw); err != nil || got.Subject != "42" || !reflect.DeepEqual(got.Groups, []string{"r"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := New(cfg).Verify(t.Context(), p.token(t, nil)); err == nil {
		t.Errorf("a token without the user ID claim is accepted: %+v", got)
	}
}

func TestProviderOutage(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	v.pause = 500 * time.Millisecond
	raw := p.token(t, nil)

	p.down.Store(true)
	for range 2 { // the second one does not ask the provider again
		if _, err := v.Verify(t.Context(), raw); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("while the provider is down from the start: got %v", err)
		}
	}
	if n := p.hits.Load(); n != 1 {
		t.Errorf("the provider was asked %d times, want 1", n)
	}
	p.down.Store(false)
	time.Sleep(2 * v.pause)
	if err := v.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.down.Store(true) // again, before its keys were needed
	if _, err := v.Verify(t.Context(), raw); !errors.Is(err, ErrUnavailable) {
		t.Errorf("the keys cannot be fetched: got %v", err)
	}
	p.down.Store(false)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Fatalf("after the provider came back: %v", err)
	}
	p.down.Store(true)
	if _, err := v.Verify(t.Context(), raw); err != nil {
		t.Errorf("tokens must stay valid while the provider is down: %v", err)
	}
	p.down.Store(false)

	old := p.token(t, nil)
	p.newKey(t, "2")
	if _, err := v.Verify(t.Context(), p.token(t, nil)); err != nil {
		t.Errorf("after the provider changed its key: %v", err)
	}
	if _, err := v.Verify(t.Context(), old); err == nil {
		t.Error("a token signed with a key the provider has withdrawn is accepted")
	}
}
