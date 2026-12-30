package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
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
	more []any                          // other keys that the provider has
	keys []any                          // instead of its own key
	urls func(url string) (keys string) // where the keys are, if not here
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{}
	p.newKey(t, "1")
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		jwks := p.URL + "/keys"
		if p.urls != nil {
			jwks = p.urls(p.URL)
		}
		var body any = map[string]string{"issuer": p.URL, "jwks_uri": jwks}
		if r.URL.Path == "/keys" {
			body = map[string]any{"keys": p.keys}
			if p.keys == nil {
				body = map[string]any{"keys": append(slices.Clone(p.more), jose.JSONWebKey{Key: &p.key.PublicKey, KeyID: p.kid, Algorithm: "ES256", Use: "sig"})}
			}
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

func TestIssuedAt(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	if got, err := v.Verify(t.Context(), p.token(t, map[string]any{"iat": at.Unix()})); err != nil || !got.IssuedAt.Equal(at) {
		t.Errorf("got %v, %v, want %v", got.IssuedAt, err, at)
	}
	if got, err := v.Verify(t.Context(), p.token(t, nil)); err != nil || !got.IssuedAt.IsZero() {
		t.Errorf("without the claim: %v, %v", got.IssuedAt, err)
	}
}

func (p *provider) config() Config {
	return Config{Issuer: p.URL, Audiences: []string{"packstation", "ci"}, UserIDClaim: "sub", GroupsClaim: "groups", AllowHTTP: true, Log: slog.New(slog.DiscardHandler)}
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
			Token{Subject: "ada", Name: "Ada", Username: "al", Email: "a@x", Groups: []string{"a", "b"}, ClientID: "cli"}, "",
		},
		"other names for the same things": {map[string]any{"preferred_username": "al", "azp": "cli"}, Token{Subject: "ada", Name: "al", Username: "al", ClientID: "cli"}, ""},
		"a username that is not text":     {map[string]any{"name": "Ada", "preferred_username": 7}, Token{Subject: "ada", Name: "Ada"}, ""},
		"a username with a zero":          {map[string]any{"name": "Ada", "preferred_username": "a\x00"}, Token{Subject: "ada", Name: "Ada"}, ""},
		"the second audience":             {map[string]any{"aud": []string{"mail", "ci"}}, Token{Subject: "ada"}, ""},
		"one group as text":               {map[string]any{"groups": "a"}, Token{Subject: "ada", Groups: []string{"a"}}, ""},
		"groups of another kind":          {map[string]any{"groups": map[string]string{"a": "b"}}, Token{Subject: "ada"}, ""},
		"groups that are not all text":    {map[string]any{"groups": []any{"a", 1}}, Token{Subject: "ada"}, ""},
		"groups that are null":            {map[string]any{"groups": nil}, Token{Subject: "ada"}, ""},
		"groups that are empty text":      {map[string]any{"groups": ""}, Token{Subject: "ada"}, ""},
		"an empty list of groups":         {map[string]any{"groups": []string{}}, Token{Subject: "ada", Groups: []string{}}, ""},
		"only groups of Packstation":      {map[string]any{"groups": []string{"local:x"}}, Token{Subject: "ada", Groups: []string{}}, ""},
		"a group nobody can store":        {map[string]any{"groups": []string{"a", "b\x00", strings.Repeat("x", 256)}}, Token{Subject: "ada", Groups: []string{"a"}}, ""},

		"a long name, username and email are cut": {
			map[string]any{"name": strings.Repeat("\u00e4", 256), "preferred_username": strings.Repeat("u", 256), "email": strings.Repeat("e", 256), "groups": []string{strings.Repeat("\u00e4", 255)}},
			Token{Subject: "ada", Name: strings.Repeat("\u00e4", 255), Username: strings.Repeat("u", 255), Email: strings.Repeat("e", 255), Groups: []string{strings.Repeat("\u00e4", 255)}}, "",
		},
		"a group of Packstation": {map[string]any{"groups": []string{"local:staff", "local", "local:", "LOCAL:x", " \t\u00a0local:x", "Service:x", "ldap:x", " LDAP:x", "ldap", "ldaps:x"}}, Token{Subject: "ada", Groups: []string{"ldap", "ldaps:x", "local"}}, ""},
		"the longest user ID":    {map[string]any{"sub": strings.Repeat("\u00e4", 255)}, Token{Subject: strings.Repeat("\u00e4", 255)}, ""},
		"a longer user ID":       {map[string]any{"sub": strings.Repeat("a", 256)}, Token{}, "more than 255"},
		"a longer client ID":     {map[string]any{"client_id": strings.Repeat("a", 256)}, Token{}, "more than 255"},

		"no audience":               {map[string]any{"aud": nil}, Token{}, "not for one of apiAudiences"},
		"part of an audience":       {map[string]any{"aud": "packstation2"}, Token{}, `the token is for ["packstation2"], not for one of apiAudiences ["packstation" "ci"]`},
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
		tt.want.Issuer, tt.want.Claim = p.URL, "sub"
		if left := time.Until(got.Expires); left < 59*time.Minute || left > time.Hour {
			t.Errorf("%s: expires at %v", name, got.Expires)
		}
		got.Expires = time.Time{}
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

// The provider cannot get around its prefix, and names of Packstation stay reserved behind it.
func TestPrefixOfTheGroups(t *testing.T) {
	p := newProvider(t)
	cfg := p.config()
	cfg.Prefix = "first:"
	long := strings.Repeat("g", MaxLength-len(cfg.Prefix))
	for _, tt := range []struct {
		groups any
		want   []string
	}{
		{[]string{"ops", "first:ops", "local:ops", "a:b", long, long + "g"}, []string{"first:a:b", "first:first:ops", "first:" + long, "first:ops"}},
		{"ops", []string{"first:ops"}},
		{[]string{}, []string{}},
		{nil, nil},
	} {
		got, err := New(cfg).Verify(t.Context(), p.token(t, map[string]any{"groups": tt.groups}))
		if err != nil || got.Prefix != cfg.Prefix || !reflect.DeepEqual(got.Groups, tt.want) {
			t.Errorf("%v: got %+v, %v", tt.groups, got, err)
		}
	}
}

func TestProviderOutage(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	v.pause, v.interval = 500*time.Millisecond, 0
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
	time.Sleep(2 * v.pause)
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

// Everybody can send tokens with invented keys. They must not keep the provider busy or hold up others.
func TestJunkTokens(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	good := p.token(t, nil)
	if _, err := v.Verify(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	before := p.hits.Load()
	kid := p.kid
	p.kid = "invented"
	junk := p.token(t, nil)
	p.kid = kid
	for range 200 {
		if _, err := v.Verify(t.Context(), junk); err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("junk: %v", err)
		}
	}
	if n := p.hits.Load() - before; n > 1 {
		t.Errorf("the provider was asked %d times", n)
	}
	if _, err := v.Verify(t.Context(), good); err != nil {
		t.Error(err)
	}
}

func TestOddKeys(t *testing.T) {
	p := newProvider(t)
	p.more = []any{
		map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "kid": "new", "pub": "AAAA"},
		map[string]string{"kty": "EC", "crv": "P-256", "kid": "broken", "x": "AA", "y": "AA"},
		map[string]string{"kty": "oct", "kid": "shared", "k": "c2VjcmV0"},
		"text", nil,
	}
	var log strings.Builder
	cfg := p.config()
	cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	if _, err := New(cfg).Verify(t.Context(), p.token(t, nil)); err != nil {
		t.Errorf("the good key is not used: %v", err)
	}
	if n := strings.Count(log.String(), "skipped a key"); n != len(p.more) {
		t.Errorf("%d skipped keys in the log, want %d:\n%s", n, len(p.more), log.String())
	}
}

// An answer without a usable key is a mistake of the provider. The keys from before stay.
func TestNoUsableKey(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	v.pause, v.interval = 0, 0
	good := p.token(t, nil)
	if _, err := v.Verify(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	p.keys = []any{map[string]string{"kty": "AKP", "alg": "ML-DSA-65", "kid": "new", "pub": "AAAA"}}
	p.kid = "2"
	other := p.token(t, nil)
	for _, keys := range [][]any{p.keys, {}} {
		p.keys = keys
		if _, err := v.Verify(t.Context(), other); !errors.Is(err, ErrUnavailable) {
			t.Errorf("a token with a key that may exist: %v", err)
		}
		if _, err := v.Verify(t.Context(), good); err != nil {
			t.Errorf("the keys from before are gone: %v", err)
		}
	}
}

// Whoever asks first may leave. The others still get the answer of the provider.
func TestTheFirstCallerLeaves(t *testing.T) {
	p := newProvider(t)
	v := New(p.config())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := v.Connect(ctx); err != nil {
		t.Errorf("the configuration: %v", err)
	}
	if _, err := v.Verify(ctx, p.token(t, nil)); err != nil {
		t.Errorf("the keys: %v", err)
	}
}

func TestPagesOnlyWithHTTPS(t *testing.T) {
	b := New(Config{}).Browser("ui", "", "", nil)
	if b.usable("http://sso.example.org/authorize") || !b.usable("https://sso.example.org/authorize") {
		t.Error("the browser may only be sent to an https address")
	}
}

func TestOnlyHTTPS(t *testing.T) {
	plain := newProvider(t)
	overHTTP := plain.URL
	secure := &provider{key: plain.key, kid: plain.kid}
	handler := plain.Config.Handler
	redirect := false
	secure.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect && r.URL.Path == "/keys" {
			http.Redirect(w, r, overHTTP+"/keys", http.StatusFound)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer secure.Close()
	address := plain.URL
	plain.urls = func(string) string { return address + "/keys" }
	for name, tt := range map[string]struct {
		keys                string
		redirect, allow, ok bool
	}{
		"https":                   {secure.URL, false, false, true},
		"keys over http":          {plain.URL, false, false, false},
		"keys over http, allowed": {plain.URL, false, true, true},
		"a redirect to http":      {secure.URL, true, false, false},
		"a redirect, allowed":     {secure.URL, true, true, true},
	} {
		address, redirect = tt.keys, tt.redirect
		plain.URL = secure.URL // what the provider calls itself
		cfg := plain.config()
		cfg.AllowHTTP = tt.allow
		v := New(cfg)
		if tt.allow {
			v.http.Transport = secure.Client().Transport
		} else {
			v.http.Transport = onlyHTTPS{secure.Client().Transport}
			if _, ok := New(cfg).http.Transport.(onlyHTTPS); !ok {
				t.Error("http is not refused by default")
			}
		}
		_, err := v.Verify(t.Context(), plain.token(t, nil))
		if (err == nil) != tt.ok || err != nil && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: got %v, want success %v", name, err, tt.ok)
		}
		plain.URL = overHTTP
	}
}
