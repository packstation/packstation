package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ErrRefused means that the provider does not sign somebody in, or not any longer.
var ErrRefused = errors.New("the identity provider refused")

// pages are the addresses of the provider that sign-in with a browser needs.
type pages struct {
	SignIn      string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	SignOut     string   `json:"end_session_endpoint"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
}

// Browser signs people in with a browser: the authorization code flow with PKCE.
type Browser struct {
	tokens *Verifier
	client oauth2.Config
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
	return &Browser{v, oauth2.Config{ClientID: clientID, ClientSecret: secret, RedirectURL: redirect, Scopes: scopes}}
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
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pages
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

// Finish trades the code that the browser brought back for the tokens of the person.
func (b *Browser) Finish(ctx context.Context, code string, a Attempt) (Grant, error) {
	ctx, c, err := b.connect(ctx)
	if err != nil {
		return Grant{}, err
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
	if errors.Is(err, ErrUnavailable) {
		return Grant{}, err
	}
	if err != nil {
		return Grant{}, fmt.Errorf("%w: ID token: %w", ErrRefused, err)
	}
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return Grant{}, fmt.Errorf("%w: ID token: %w", ErrRefused, err)
	}
	switch {
	case !slices.Contains(id.Audience, b.client.ClientID):
		return Grant{}, fmt.Errorf("%w: the ID token is for %q", ErrRefused, id.Audience)
	case id.Nonce != a.Nonce:
		return Grant{}, fmt.Errorf("%w: the ID token belongs to another sign-in", ErrRefused)
	case text(claims, b.tokens.cfg.UserIDClaim) != g.Token.Subject:
		return Grant{}, fmt.Errorf("%w: the ID token and the access token do not have the same user ID in the claim %q", ErrRefused, b.tokens.cfg.UserIDClaim)
	}
	return g, nil
}

// Refresh returns new tokens, with the groups the person has now. The error is ErrRefused if the provider does not
// want to continue, and ErrUnavailable if it may do so later.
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
	if err != nil && !errors.Is(err, ErrUnavailable) {
		err = fmt.Errorf("%w: access token: %w", ErrRefused, err)
	}
	return Grant{t, answer.RefreshToken}, err
}

// refusal tells an answer that is final from a problem that may pass. An answer that is neither a token nor an error
// counts as strange. The text has no part of the answer but the error and its description.
func refusal(err, strange error) error {
	var r *oauth2.RetrieveError
	if noAnswer := (*url.Error)(nil); errors.As(err, &noAnswer) {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if !errors.As(err, &r) {
		return fmt.Errorf("%w: %w", strange, err)
	}
	kind := ErrUnavailable
	switch {
	case r.ErrorCode == "invalid_client", r.ErrorCode == "unauthorized_client": // a mistake in the configuration
	case r.ErrorCode == "invalid_grant", slices.Contains([]int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden}, r.Response.StatusCode):
		kind = ErrRefused
	}
	return fmt.Errorf("%w: %s, %q, %q", kind, r.Response.Status, cut(r.ErrorCode), cut(r.ErrorDescription))
}
