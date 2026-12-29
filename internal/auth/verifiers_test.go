package auth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestVerifiers(t *testing.T) {
	a, b, unused := newProvider(t), newProvider(t), newProvider(t)
	ofB := b.config()
	ofB.Prefix, ofB.UserIDClaim, ofB.Audiences = "b:", "oid", []string{"other"}
	all := Verifiers{New(a.config()), New(ofB)}
	claims := map[string]any{"aud": []string{"packstation", "other"}, "oid": "42", "groups": []string{"ops"}}
	with := func(name string, value any) map[string]any {
		changed := map[string]any{name: value}
		for k, v := range claims {
			if k != name {
				changed[k] = v
			}
		}
		return changed
	}

	if got, err := all.Verify(t.Context(), a.token(t, claims)); err != nil || got.Issuer != a.URL || got.Subject != "ada" || strings.Join(got.Groups, " ") != "ops" {
		t.Errorf("the first provider: %+v, %v", got, err)
	}
	if got, err := all.Verify(t.Context(), b.token(t, claims)); err != nil || got.Issuer != b.URL || got.Subject != "42" || strings.Join(got.Groups, " ") != "b:ops" {
		t.Errorf("the second provider: %+v, %v", got, err)
	}
	for name, raw := range map[string]string{
		"the issuer of the other one":           a.token(t, with("iss", b.URL)),
		"the issuer of the other one, reversed": b.token(t, with("iss", a.URL)),
		"only the audience of the other one":    b.token(t, with("aud", "packstation")),
		"a provider that is not configured":     unused.token(t, claims),
		"no issuer":                             a.token(t, with("iss", nil)),
		"the issuer with a slash":               a.token(t, with("iss", a.URL+"/")),
		"no token":                              "",
		"no JWT":                                "a.b.c",
		"no JSON":                               "e30." + base64.RawURLEncoding.EncodeToString([]byte("[]")) + ".x",
		"no signature":                          strings.TrimRight(a.token(t, claims), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"),
	} {
		if got, err := all.Verify(t.Context(), raw); err == nil || errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if n := unused.hits.Load(); n != 0 {
		t.Errorf("asked a provider that is not configured %d times", n)
	}
	if got, err := (Verifiers{}).Verify(t.Context(), a.token(t, claims)); err == nil || errors.Is(err, ErrUnavailable) {
		t.Errorf("without providers: %+v, %v", got, err)
	}

	// One that is down does not stop the other one.
	all = Verifiers{New(a.config()), New(ofB)}
	a.down.Store(true)
	if _, err := all.Verify(t.Context(), a.token(t, claims)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("the first one is down: %v", err)
	}
	if _, err := all.Verify(t.Context(), b.token(t, claims)); err != nil {
		t.Errorf("the second one, while the first one is down: %v", err)
	}
}
