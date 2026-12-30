package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Verifiers checks tokens of several providers, each with an issuer of its own. An empty one refuses all tokens.
type Verifiers []*Verifier

// Verify lets the provider that the token names check it, see Verifier.Verify. Nothing is asked of the others, so one that
// is down does not stop the rest.
func (all Verifiers) Verify(ctx context.Context, raw string) (Token, error) {
	issuer, err := claimedIssuer(raw)
	if err != nil {
		return Token{}, brief{err}
	}
	for _, v := range all {
		if v.cfg.Issuer == issuer {
			return v.Verify(ctx, raw)
		}
	}
	return Token{}, fmt.Errorf("no identity provider with the issuer %q is in use", cut(issuer))
}

// claimedIssuer reads the issuer of a token without checking anything. It only says which provider has to check the token.
func claimedIssuer(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("not a signed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(payload, &claims)
	}
	if err != nil {
		return "", fmt.Errorf("not a JWT: %w", err)
	}
	return text(claims, "iss"), nil
}
