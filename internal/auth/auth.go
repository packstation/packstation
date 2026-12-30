// Package auth checks access tokens from the identity provider.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/net/http/httpproxy"
)

const (
	providerTimeout = 10 * time.Second

	// MaxLength is how many characters a name, an ID or an email address can have. They end up in every audit event.
	MaxLength = 255
)

// Reserved reports whether a name looks like one that only Packstation gives to its own users and groups. The provider
// must not put a user into such a group. "ldap:" is not used yet.
func Reserved(name string) bool {
	name = strings.ToLower(strings.TrimLeftFunc(name, unicode.IsSpace))
	return strings.HasPrefix(name, "local:") || strings.HasPrefix(name, "service:") || strings.HasPrefix(name, "ldap:")
}

// ErrUnavailable means that a token cannot be checked, because the provider does not answer, or not in
// a way that can be used.
var ErrUnavailable = errors.New("the identity provider cannot be used")

// algorithms are the signatures to accept. All of them use a key pair: with a shared secret, the public key of the
// provider could be used to sign.
var algorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// Config says which tokens to accept.
type Config struct {
	Issuer      string
	Audiences   []string // a token has to name one of them
	UserIDClaim string
	GroupsClaim string
	Prefix      string // in front of the name of each group, so that providers cannot name groups of each other. Empty for one of them.
	AllowHTTP   bool   // also for the keys and for redirects
	Proxy       string // URL of an HTTP proxy, instead of the one in HTTPS_PROXY. NO_PROXY applies to both.
	Log         *slog.Logger
}

// Token is what a valid token says about its owner.
type Token struct {
	Issuer   string
	Prefix   string    // of the names of its groups
	Claim    string    // name of the user ID claim
	Subject  string    // its value
	Name     string    // empty if there is none
	Username string    // empty if there is none. For display and search only: it can change or be given to somebody else.
	Email    string    // empty if there is none
	Emails   []string  // of a user of a directory, which can have several: all of them. Email is one of them.
	Groups   []string  // with the prefix; nil if the token does not name them. That is not the same as an empty list.
	ClientID string    // the application it was issued to, empty if the provider does not say
	IssuedAt time.Time // zero if the provider does not say
	Expires  time.Time
}

// Addresses returns all email addresses.
func (t Token) Addresses() []string {
	if len(t.Emails) > 0 || t.Email == "" {
		return slices.Clone(t.Emails)
	}
	return []string{t.Email}
}

// Verifier checks tokens of one provider. It reads the keys of the provider when the first token arrives and keeps
// them, so tokens can be checked while the provider is down.
type Verifier struct {
	cfg  Config
	http *http.Client

	interval time.Duration // between two fetches of the keys
	pause    time.Duration // after a failed attempt to reach the provider

	mu     sync.Mutex
	keys   *keys // nil until the provider has answered
	failed time.Time

	pages atomic.Pointer[pages] // set together with keys; reading them does not wait for the provider
}

// New returns a Verifier. It does not connect.
func New(cfg Config) *Verifier {
	client := &http.Client{Timeout: providerTimeout, Transport: http.DefaultTransport}
	if cfg.Proxy != "" {
		proxy := (&httpproxy.Config{HTTPProxy: cfg.Proxy, HTTPSProxy: cfg.Proxy, NoProxy: httpproxy.FromEnvironment().NoProxy}).ProxyFunc()
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = func(r *http.Request) (*url.URL, error) { return proxy(r.URL) }
		client.Transport = t
	}
	if !cfg.AllowHTTP {
		client.Transport = onlyHTTPS{client.Transport}
	}
	return &Verifier{cfg: cfg, http: client, interval: 10 * time.Second, pause: 5 * time.Second}
}

// onlyHTTPS refuses everything else, also where a redirect or the answer of the provider leads to.
type onlyHTTPS struct{ http.RoundTripper }

func (o onlyHTTPS) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("not an https address, and allowHttp is not set")
	}
	return o.RoundTripper.RoundTrip(r)
}

// Connect asks the provider for its configuration unless that has worked before.
func (v *Verifier) Connect(ctx context.Context) error {
	_, err := v.connect(ctx)
	return err
}

func (v *Verifier) connect(ctx context.Context) (*keys, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil {
		return v.keys, nil
	}
	if time.Since(v.failed) < v.pause { // requests must not queue up behind a provider that does not answer
		return nil, fmt.Errorf("%w: the last attempt failed a moment ago", ErrUnavailable)
	}
	// Not the context of the request: others wait for this answer too.
	p, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), v.http), v.cfg.Issuer)
	var claims struct {
		URL string `json:"jwks_uri"`
		pages
	}
	if err == nil {
		err = p.Claims(&claims)
	}
	if err != nil {
		v.failed = time.Now()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, notFound(v.cfg.Issuer, err))
	}
	v.pages.Store(&claims.pages)
	v.keys = &keys{url: claims.URL, http: v.http, log: v.cfg.Log, interval: v.interval, pause: v.pause}
	return v.keys, nil
}

// signature is how the OIDC library checks one. It keeps the error, because the library passes on only its text.
type signature struct {
	keys *keys
	err  error
}

func (s *signature) VerifySignature(ctx context.Context, raw string) (payload []byte, err error) {
	payload, s.err = s.keys.verify(ctx, raw)
	return payload, s.err
}

// signed checks signature, issuer and expiry of a token.
func (v *Verifier) signed(ctx context.Context, raw string) (*oidc.IDToken, error) {
	k, err := v.connect(ctx)
	if err != nil {
		return nil, err
	}
	s := &signature{keys: k}
	var algs []string
	for _, a := range algorithms {
		algs = append(algs, string(a))
	}
	// The callers check the audience, because there can be several.
	t, err := oidc.NewVerifier(v.cfg.Issuer, s, &oidc.Config{SkipClientIDCheck: true, SupportedSigningAlgs: algs}).Verify(ctx, raw)
	if errors.Is(s.err, ErrUnavailable) || errors.Is(s.err, errUnknownKey) {
		return nil, s.err
	}
	if err != nil {
		return nil, brief{err}
	}
	return t, nil
}

// Verify checks a token. The error says why a token is refused, for the log. It is ErrUnavailable if the token may be
// fine, but cannot be checked.
func (v *Verifier) Verify(ctx context.Context, raw string) (Token, error) {
	t, err := v.signed(ctx, raw)
	if err != nil {
		return Token{}, err
	}
	if !slices.ContainsFunc(t.Audience, func(a string) bool { return slices.Contains(v.cfg.Audiences, a) }) {
		return Token{}, brief{fmt.Errorf("the token is for %q, not for one of apiAudiences %q", t.Audience, v.cfg.Audiences)}
	}
	var claims map[string]json.RawMessage
	if err := t.Claims(&claims); err != nil {
		return Token{}, err
	}
	text := func(name string) string { return text(claims, name) }
	first := func(names ...string) string {
		for _, name := range names {
			if s := text(name); s != "" {
				return s
			}
		}
		return ""
	}
	// An ID token is for the application a person signs in to, not for this API. Not every provider marks them.
	if strings.EqualFold(text("typ"), "ID") || text("token_use") == "id" {
		return Token{}, errors.New("an ID token, not an access token")
	}
	token := Token{
		Issuer: t.Issuer, Prefix: v.cfg.Prefix, Claim: v.cfg.UserIDClaim, Subject: text(v.cfg.UserIDClaim), Name: first("name", "preferred_username"), Username: text("preferred_username"), Email: text("email"),
		ClientID: first("client_id", "azp", "cid", "appid"), IssuedAt: t.IssuedAt, Expires: t.Expiry,
	}
	if token.Subject == "" {
		return Token{}, fmt.Errorf("no user ID in the claim %q", v.cfg.UserIDClaim)
	}
	if tooLong(token.Subject) || tooLong(token.ClientID) { // cut, they could be those of somebody else
		return Token{}, fmt.Errorf("the user ID or the client ID has more than %d characters", MaxLength)
	}
	token.Name, token.Username, token.Email = cut(token.Name), cut(token.Username), cut(token.Email)
	token.Groups = slices.DeleteFunc(groups(claims[v.cfg.GroupsClaim]), func(g string) bool {
		reserved := Reserved(g)
		if reserved {
			v.cfg.Log.Warn("ignored a group in a token, because its name is reserved for Packstation", "group", g, "subject", token.Subject)
		}
		return reserved || tooLong(v.cfg.Prefix+g)
	})
	for i := range token.Groups {
		token.Groups[i] = v.cfg.Prefix + token.Groups[i]
	}
	return token, nil
}

func text(claims map[string]json.RawMessage, name string) string {
	var s string
	if json.Unmarshal(claims[name], &s) != nil || strings.ContainsRune(s, 0) { // the database cannot store a zero
		return ""
	}
	return s
}

func tooLong(s string) bool { return utf8.RuneCountInString(s) > MaxLength }

func cut(s string) string {
	if tooLong(s) {
		return string([]rune(s)[:MaxLength])
	}
	return s
}

// groups reads a list of names or a single name. It returns nil for anything else, and an empty list for an empty one.
func groups(claim json.RawMessage) []string {
	var one string
	var all []string
	if json.Unmarshal(claim, &one) == nil && one != "" {
		all = []string{one}
	} else if json.Unmarshal(claim, &all) != nil {
		return nil
	}
	all = slices.DeleteFunc(all, func(g string) bool { return g == "" || tooLong(g) || strings.ContainsRune(g, 0) })
	slices.Sort(all)
	return slices.Compact(all)
}
