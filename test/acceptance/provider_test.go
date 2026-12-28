package acceptance

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// provider is an OIDC identity provider that signs any claims a test asks for.
type provider struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu      sync.Mutex
	codes   map[string]code
	refresh map[string]*signedIn // each token works once
	changes map[string]func(*signedIn)
}

// signedIn is what the provider issues to a person after a sign-in. A test can change it.
type signedIn struct {
	id, access map[string]any
	lasts      time.Duration // of each access token
	noRefresh  bool
	broken     string // "id" or "access": this one gets a signature that is wrong
}

type code struct {
	signedIn

	asked url.Values
}

// authorize is the person who signs in at the provider. It returns the code that goes back with the browser.
func (p *provider) authorize(who person, asked url.Values, change ...func(*signedIn)) string {
	s := signedIn{access: who.claims(), lasts: time.Hour, id: map[string]any{
		"iss": p.server.URL, "aud": clientID, "sub": who.sub, "nonce": asked.Get("nonce"), "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}}
	for _, c := range change {
		c(&s)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c := rand.Text()
	p.codes[c] = code{s, asked}
	return c
}

// change is what an administrator of the provider does: it applies to the next refresh. nil removes the person.
func (p *provider) change(sub string, change func(*signedIn)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.changes[sub] = change
}

// exchange is the token endpoint. It returns nil for a refusal.
func (p *provider) exchange(r *http.Request) map[string]any {
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != clientID || secret != clientSecret {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var s signedIn
	first := r.PostFormValue("grant_type") == "authorization_code"
	if first {
		c, ok := p.codes[r.PostFormValue("code")]
		delete(p.codes, r.PostFormValue("code"))
		proof := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if !ok || b64(proof[:]) != c.asked.Get("code_challenge") || r.PostFormValue("redirect_uri") != c.asked.Get("redirect_uri") {
			return nil
		}
		s = c.signedIn
	} else {
		old := p.refresh[r.PostFormValue("refresh_token")]
		if old == nil {
			return nil
		}
		delete(p.refresh, r.PostFormValue("refresh_token"))
		s = *old
		s.access = maps.Clone(s.access)
		s.access["iat"], s.access["exp"] = time.Now().Unix(), time.Now().Add(time.Hour).Unix()
		s.lasts = time.Hour
		if change, ok := p.changes[s.access["sub"].(string)]; ok {
			if change == nil {
				return nil
			}
			change(&s)
		}
	}
	answer := map[string]any{"token_type": "Bearer", "expires_in": int(s.lasts.Seconds())}
	sign := func(name string, claims map[string]any) string {
		if token := p.token(claims); s.broken != name {
			return token
		}
		return unsigned("RS256", claims) + "." + b64([]byte("wrong"))
	}
	if s.access != nil {
		answer["access_token"] = sign("access", s.access)
	}
	if s.id != nil && first {
		answer["id_token"] = sign("id", s.id)
	}
	if !s.noRefresh {
		token := rand.Text()
		p.refresh[token] = &s
		answer["refresh_token"] = token
	}
	return answer
}

func newProvider() (*provider, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	p := &provider{key: key, codes: map[string]code{}, refresh: map[string]*signedIn{}, changes: map[string]func(*signedIn){}}
	mux := http.NewServeMux()
	answer := func(path string, body func() any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body())
		})
	}
	answer("/.well-known/openid-configuration", func() any {
		return map[string]any{
			"issuer": p.server.URL, "jwks_uri": p.server.URL + "/keys",
			"authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token",
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
	})
	answer("/keys", func() any {
		return map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "1", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}}
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		answer := p.exchange(r)
		w.Header().Set("Content-Type", "application/json")
		if answer == nil {
			w.WriteHeader(http.StatusBadRequest)
			answer = map[string]any{"error": "invalid_grant"}
		}
		_ = json.NewEncoder(w).Encode(answer)
	})
	p.server = httptest.NewServer(mux)
	return p, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *provider) token(claims map[string]any) string { return signRS256(claims, p.key) }

func signRS256(claims map[string]any, key *rsa.PrivateKey) string {
	in := unsigned("RS256", claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + b64(sig)
}

// signWithPublicKey makes a token that passes where a server takes the public key, as PEM, for a shared secret.
func (p *provider) signWithPublicKey(claims map[string]any) string {
	in := unsigned("HS256", claims)
	der, err := x509.MarshalPKIXPublicKey(&p.key.PublicKey)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	mac.Write([]byte(in))
	return in + "." + b64(mac.Sum(nil))
}

func unsigned(alg string, claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": "1"})
	body, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	return b64(header) + "." + b64(body)
}
