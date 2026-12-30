package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/trust"
)

// ErrRefused means that the provider does not sign somebody in, or not any longer.
var ErrRefused = errors.New("the identity provider refused")

// pages are the addresses of the provider that sign-in with a browser needs.
type pages struct {
	SignIn      string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	SignOut     string   `json:"end_session_endpoint"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	NamesIssuer bool     `json:"authorization_response_iss_parameter_supported"` // RFC 9207
}

const (
	maxFinishing = 16              // sign-ins that ask the provider at the same time
	finishWait   = 3 * time.Second // for one of these places
)

// Browser signs people in with a browser: the authorization code flow with PKCE.
type Browser struct {
	tokens *Verifier
	client oauth2.Config

	// Everybody can start a request to the provider with an invented code. Too many, and it could stop answering
	// Packstation, also for the people who are signed in.
	finishing chan struct{}
}

// Grant is what the provider gives for a sign-in.
type Grant struct {
	Token   Token
	Refresh string // empty if the provider gives none
}

// Attempt holds the secrets of one sign-in. They connect its start with its end.
type Attempt struct{ State, Nonce, Verifier string }

// Browser returns the sign-in for an application that is registered at the provider. redirect is where the provider
// sends the browser afterwards.
func (v *Verifier) Browser(clientID, secret, redirect string, scopes []string) *Browser {
	return &Browser{
		tokens: v, client: oauth2.Config{ClientID: clientID, ClientSecret: secret, RedirectURL: redirect, Scopes: scopes},
		finishing: make(chan struct{}, maxFinishing),
	}
}

func (b *Browser) connect(ctx context.Context) (context.Context, *oauth2.Config, error) {
	if err := b.tokens.Connect(ctx); err != nil {
		return nil, nil, err
	}
	p := b.tokens.known()
	if !b.usable(p.SignIn) || !b.usable(p.Token) {
		return nil, nil, fmt.Errorf("%w: it does not name https addresses for signing in", ErrUnavailable)
	}
	c := b.client
	c.Endpoint = oauth2.Endpoint{AuthURL: p.SignIn, TokenURL: p.Token, AuthStyle: oauth2.AuthStyleInParams}
	// Without a list, the standard says basic. A client without a secret has nothing to put there.
	if c.ClientSecret != "" && (len(p.AuthMethods) == 0 || slices.Contains(p.AuthMethods, "client_secret_basic")) {
		c.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	return oidc.ClientContext(ctx, b.tokens.http), &c, nil
}

// known returns the addresses without asking the provider. They are empty until it has answered once.
func (v *Verifier) known() pages {
	if p := v.pages.Load(); p != nil {
		return *p
	}
	return pages{}
}

func (b *Browser) usable(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http" && b.tokens.cfg.AllowHTTP)
}

// URL returns the page of the provider where a person signs in.
func (b *Browser) URL(ctx context.Context, a Attempt) (string, error) {
	_, c, err := b.connect(ctx)
	if err != nil {
		return "", err
	}
	return c.AuthCodeURL(a.State, oidc.Nonce(a.Nonce), oauth2.S256ChallengeOption(a.Verifier)), nil
}

// SignOutURL returns the page of the provider for signing out there, or nothing if none is known. It does not ask the
// provider, so that signing out works while the provider is down.
func (b *Browser) SignOutURL() string {
	page := b.tokens.known().SignOut
	if !b.usable(page) {
		return ""
	}
	u, _ := url.Parse(page)
	q := u.Query()
	q.Set("client_id", b.client.ClientID)
	u.RawQuery = q.Encode()
	return u.String()
}

// Issuer returns the issuer of the provider.
func (b *Browser) Issuer() string { return b.tokens.cfg.Issuer }

// Prefix returns what is in front of the names of its groups, see Config.
func (b *Browser) Prefix() string { return b.tokens.cfg.Prefix }

// Finish trades the code that the browser brought back for the tokens of the person. issuer is the one that the answer
// names, or empty. With another one, the code is not sent: it could be from another provider.
func (b *Browser) Finish(ctx context.Context, code, issuer string, a Attempt) (Grant, error) {
	if issuer != "" && issuer != b.Issuer() {
		return Grant{}, notAccepted{fmt.Errorf("the answer is from another identity provider, %q", legible.Start(issuer, maxAnswer))}
	}
	select {
	case b.finishing <- struct{}{}:
		defer func() { <-b.finishing }()
	case <-time.After(finishWait):
		return Grant{}, fmt.Errorf("%w: too many sign-ins at the same time", ErrUnavailable)
	}
	ctx, c, err := b.connect(ctx)
	if err != nil {
		return Grant{}, err
	}
	if issuer == "" && b.tokens.known().NamesIssuer {
		return Grant{}, notAccepted{errors.New("the answer does not name the identity provider, although this one always does")}
	}
	answer, err := c.Exchange(ctx, code, oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return Grant{}, refusal(err, ErrRefused)
	}
	g, err := b.grant(ctx, answer)
	if err != nil {
		return Grant{}, err
	}
	raw, _ := answer.Extra("id_token").(string)
	id, err := b.tokens.signed(ctx, raw)
	if err != nil {
		return Grant{}, badToken("ID token", err)
	}
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return Grant{}, badToken("ID token", brief{err})
	}
	switch {
	case !slices.Contains(id.Audience, b.client.ClientID):
		return Grant{}, badToken("ID token", brief{fmt.Errorf("the token is for %q, not for clientId %q", id.Audience, b.client.ClientID)})
	case id.Nonce != a.Nonce:
		return Grant{}, badToken("ID token", errors.New("the token belongs to another sign-in"))
	case text(claims, b.tokens.cfg.UserIDClaim) != g.Token.Subject:
		return Grant{}, badToken("ID token", fmt.Errorf("the ID token and the access token do not have the same user ID in the claim %q", b.tokens.cfg.UserIDClaim))
	}
	return g, nil
}

// Refresh returns new tokens, with the groups the person has now. The error is ErrRefused if the provider does not
// want to continue, and ErrUnavailable if it may do so later. Even then, the grant can have a new refresh token, which
// replaces the old one.
func (b *Browser) Refresh(ctx context.Context, refresh string) (Grant, error) {
	ctx, c, err := b.connect(ctx)
	if err != nil {
		return Grant{}, err
	}
	// The answer has the old refresh token if the provider did not send a new one.
	answer, err := c.TokenSource(ctx, &oauth2.Token{RefreshToken: refresh}).Token()
	if err != nil {
		return Grant{}, refusal(err, ErrUnavailable) // a strange answer is no reason to end a session
	}
	return b.grant(ctx, answer)
}

func (b *Browser) grant(ctx context.Context, answer *oauth2.Token) (Grant, error) {
	t, err := b.tokens.Verify(ctx, answer.AccessToken)
	if err != nil {
		err = badToken("access token", err)
	}
	return Grant{t, answer.RefreshToken}, err
}

// badToken is the error for a token that came from the provider itself. An unknown key does not count against it: the
// provider may have changed its key a moment ago.
func badToken(name string, err error) error {
	switch {
	case errors.Is(err, ErrUnavailable):
		return err
	case errors.Is(err, errUnknownKey):
		return fmt.Errorf("%w: %s: %w", ErrUnavailable, name, err)
	}
	return notAccepted{fmt.Errorf("the %s is not accepted: %w", name, err)}
}

// refusal tells an answer that is final from a problem that may pass. An answer that is neither a token nor an error
// counts as strange. The text has no part of the answer but the error and its description.
func refusal(err, strange error) error {
	var r *oauth2.RetrieveError
	if noAnswer := (*url.Error)(nil); errors.As(err, &noAnswer) {
		return fmt.Errorf("%w: %w", ErrUnavailable, trust.Advise(brief{err}))
	}
	if !errors.As(err, &r) {
		return fmt.Errorf("%w: %w", strange, brief{err})
	}
	kind, advice := ErrUnavailable, ""
	switch {
	case r.ErrorCode == "": // not from the provider, for example the page of a proxy
	case slices.Contains([]string{"invalid_client", "unauthorized_client", "invalid_scope"}, r.ErrorCode):
		advice = ". Check clientId, the client secret and scopes"
	case r.ErrorCode == "unsupported_grant_type": // a mistake in the configuration of the provider
	case r.ErrorCode == "temporarily_unavailable", r.ErrorCode == "server_error":
	case r.ErrorCode == "invalid_grant", slices.Contains([]int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden}, r.Response.StatusCode):
		kind = ErrRefused
	}
	return fmt.Errorf("%w: %s, %q, %q%s", kind, legible.Start(r.Response.Status, maxAnswer), legible.Start(r.ErrorCode, maxAnswer), legible.Start(r.ErrorDescription, maxAnswer), advice)
}
