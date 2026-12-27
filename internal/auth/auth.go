// Package auth checks access tokens from the identity provider.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	providerTimeout = 10 * time.Second

	maxGroupName = 255
)

// ErrUnavailable means that no token can be checked, because the provider has not answered since the start.
var ErrUnavailable = errors.New("the identity provider has not answered yet")

// algorithms are the signatures to accept. All of them use a key pair: with a shared secret, the public key of the
// provider could be used to sign.
var algorithms = []string{
	oidc.RS256, oidc.RS384, oidc.RS512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.EdDSA,
}

// Config says which tokens to accept.
type Config struct {
	Issuer      string
	Audiences   []string // a token has to name one of them
	UserIDClaim string
	GroupsClaim string
}

// Token is what a valid token says about its owner.
type Token struct {
	Issuer   string
	Subject  string // value of the user ID claim
	Name     string // empty if there is none
	Email    string // empty if there is none
	Groups   []string
	ClientID string // the application it was issued to, empty if the provider does not say
}

// Verifier checks tokens of one provider. It reads the keys of the provider when the first token arrives and keeps
// them, so tokens can be checked while the provider is down.
type Verifier struct {
	cfg  Config
	http *http.Client

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier // nil until the provider has answered
	failed   time.Time
	pause    time.Duration // after a failed attempt
}

// New returns a Verifier. It does not connect.
func New(cfg Config) *Verifier {
	return &Verifier{cfg: cfg, pause: 5 * time.Second, http: &http.Client{Timeout: providerTimeout}}
}

// Connect asks the provider for its configuration unless that has worked before.
func (v *Verifier) Connect(ctx context.Context) error {
	_, err := v.connect(ctx)
	return err
}

func (v *Verifier) connect(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	if time.Since(v.failed) < v.pause { // requests must not queue up behind a provider that does not answer
		return nil, ErrUnavailable
	}
	// Not the context of the request: others wait for this answer too.
	p, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), v.http), v.cfg.Issuer)
	if err != nil {
		v.failed = time.Now()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	// The audience is checked in Verify, because there can be several.
	v.verifier = p.VerifierContext(oidc.ClientContext(context.WithoutCancel(ctx), v.http), &oidc.Config{SkipClientIDCheck: true, SupportedSigningAlgs: algorithms})
	return v.verifier, nil
}

// Verify checks a token. The error says why a token is refused, for the log.
func (v *Verifier) Verify(ctx context.Context, raw string) (Token, error) {
	verifier, err := v.connect(ctx)
	if err != nil {
		return Token{}, err
	}
	t, err := verifier.Verify(ctx, raw) // signature, issuer and expiry
	// The library has no error value for this. The token may be fine, so the caller must not be told to sign in again.
	if err != nil && strings.Contains(err.Error(), "failed to verify signature: fetching keys") {
		return Token{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err != nil {
		return Token{}, err
	}
	if !slices.ContainsFunc(t.Audience, func(a string) bool { return slices.Contains(v.cfg.Audiences, a) }) {
		return Token{}, fmt.Errorf("issued for %q", t.Audience)
	}
	var claims map[string]json.RawMessage
	if err := t.Claims(&claims); err != nil {
		return Token{}, err
	}
	text := func(name string) string {
		var s string
		if json.Unmarshal(claims[name], &s) != nil || strings.ContainsRune(s, 0) { // the database cannot store a zero
			return ""
		}
		return s
	}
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
		Issuer: t.Issuer, Subject: text(v.cfg.UserIDClaim), Name: first("name", "preferred_username"), Email: text("email"),
		ClientID: first("client_id", "azp", "cid", "appid"),
	}
	if token.Subject == "" {
		return Token{}, fmt.Errorf("no user ID in the claim %q", v.cfg.UserIDClaim)
	}
	token.Groups = groups(claims[v.cfg.GroupsClaim])
	return token, nil
}

// groups reads a list of names or a single name. Anything else counts as no groups.
func groups(claim json.RawMessage) []string {
	var one string
	var all []string
	if json.Unmarshal(claim, &one) == nil && one != "" {
		all = []string{one}
	} else if json.Unmarshal(claim, &all) != nil {
		return nil
	}
	all = slices.DeleteFunc(all, func(g string) bool { return g == "" || len(g) > maxGroupName || strings.ContainsRune(g, 0) })
	slices.Sort(all)
	return slices.Compact(all)
}
