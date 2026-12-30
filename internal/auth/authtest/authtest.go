// Package authtest is an identity provider for tests of the sign-in with a browser.
package authtest

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// What the application is registered with.
const (
	ClientID = "ui"
	Secret   = "ui-secret" //nolint:gosec // of a provider that exists only during a test
	Redirect = "https://packstation.example/sign-in/callback"
)

// Claims are the content of a token.
type Claims = map[string]any

// Provider is strict: codes and refresh tokens work once, and it checks PKCE, the redirect URI and the secret. Change
// its fields only with Set.
type Provider struct {
	*httptest.Server
	Down      bool                // it answers every request with 502
	Access    Claims              // changes to access tokens
	ID        Claims              // changes to ID tokens
	Lifetime  time.Duration       // of access tokens
	NoRefresh bool                // it gives no refresh tokens
	Refuse    string              // it answers requests for a token with this error
	Delay     time.Duration       // before it answers a request for a token
	Discovery Claims              // changes to its own description
	Asked     int                 // requests for a token
	Page      int                 // it answers requests for a token with this status and a page
	KeysDown  bool                // it answers requests for its keys with 502
	Hold      func(*http.Request) // called before it answers
	Back      string              // the registered redirect URI, if it is not Redirect

	mu      sync.Mutex
	key     *ecdsa.PrivateKey
	keyID   string
	codes   map[string]url.Values
	refresh map[string]bool
}

// New starts a provider for a user ada in the group staff.
func New(t *testing.T) *Provider {
	t.Helper()
	p := &Provider{codes: map[string]url.Values{}, refresh: map[string]bool{}, Lifetime: time.Hour, Access: Claims{}, ID: Claims{}}
	p.NewKey(t)
	p.Server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.Close)
	return p
}

// NewKey gives the provider another key to sign with. Call it in Set.
func (p *Provider) NewKey(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.key, p.keyID = key, rand.Text()
}

// Set changes the provider.
func (p *Provider) Set(change func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change()
}

// SignIn does what the page of the provider does: ada signs in, and the browser gets a code. page is the address
// that Packstation sent the browser to.
func (p *Provider) SignIn(t *testing.T, page string) (code, state string) {
	t.Helper()
	u, err := url.Parse(page)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != ClientID || q.Get("redirect_uri") != cmp.Or(p.Back, Redirect) || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
		t.Fatalf("the provider would refuse %s", page)
	}
	code = rand.Text()
	p.Set(func() { p.codes[code] = q })
	return code, q.Get("state")
}

func (p *Provider) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	hold := p.Hold
	p.mu.Unlock()
	if hold != nil {
		hold(r)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Page != 0 && r.URL.Path == "/token" {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(p.Page)
		_, _ = w.Write([]byte("<h1>Blocked</h1>"))
		return
	}
	status, body := http.StatusOK, any(nil)
	switch {
	case p.Down, p.KeysDown && r.URL.Path == "/keys":
		status = http.StatusBadGateway
	case r.URL.Path == "/keys":
		body = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: p.keyID, Algorithm: "ES256", Use: "sig"}}}
	case r.URL.Path == "/token":
		p.Asked++
		time.Sleep(p.Delay)
		status, body = p.token(r)
	default:
		d := Claims{
			"issuer": p.URL, "jwks_uri": p.URL + "/keys", "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"end_session_endpoint": p.URL + "/logout",
		}
		maps.Copy(d, p.Discovery)
		body = d
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (p *Provider) token(r *http.Request) (int, any) {
	refused := func(code string) (int, any) {
		return http.StatusBadRequest, Claims{"error": code, "error_description": "description of the provider"}
	}
	if p.Refuse != "" {
		return refused(p.Refuse)
	}
	if id, secret, ok := r.BasicAuth(); !ok || id != ClientID || secret != Secret {
		return refused("invalid_client")
	}
	nonce := ""
	switch r.FormValue("grant_type") { //nolint:gosec // only a test sends requests
	case "authorization_code":
		q := p.codes[r.FormValue("code")]
		delete(p.codes, r.FormValue("code"))
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if q == nil || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || r.FormValue("redirect_uri") != q.Get("redirect_uri") {
			return refused("invalid_grant")
		}
		nonce = q.Get("nonce")
	case "refresh_token":
		if !p.refresh[r.FormValue("refresh_token")] {
			return refused("invalid_grant")
		}
		delete(p.refresh, r.FormValue("refresh_token"))
	}
	now := time.Now()
	access := Claims{"iss": p.URL, "aud": "packstation", "sub": "ada", "name": "Ada", "client_id": ClientID, "groups": []string{"staff"}, "iat": now.Unix(), "exp": now.Add(p.Lifetime).Unix()}
	id := Claims{"iss": p.URL, "aud": ClientID, "sub": "ada", "nonce": nonce, "exp": now.Add(time.Minute).Unix()}
	maps.Copy(access, p.Access)
	maps.Copy(id, p.ID)
	answer := Claims{"access_token": p.sign(access), "id_token": p.sign(id), "token_type": "Bearer"}
	if !p.NoRefresh {
		refresh := "refresh-" + rand.Text()
		p.refresh[refresh], answer["refresh_token"] = true, refresh
	}
	return http.StatusOK, answer
}

// Token returns a signed token with these claims.
func (p *Provider) Token(c Claims) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sign(c)
}

func (p *Provider) sign(c Claims) string {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: p.key, KeyID: p.keyID}}, nil)
	if err != nil {
		panic(err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	signed, err := signer.Sign(data)
	if err != nil {
		panic(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return raw
}
