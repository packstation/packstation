package auth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/trust"
)

const (
	maxAnswer = 200 // characters of a text from outside
	maxBrief  = 600 // the same for an error that also has text of Packstation, such as an address
)

// brief is an error with text from a provider or from a token, for the log.
type brief struct{ error }

func (b brief) Error() string { return legible.Start(b.error.Error(), maxBrief) }
func (b brief) Unwrap() error { return b.error }

// notFound says what is wrong with the issuer if the provider has no usable description of itself there.
func notFound(issuer string, err error) error {
	address := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	var other *oidc.IssuerMismatchError
	switch {
	case errors.As(err, new(*url.Error)): // no answer. It has the address.
		return trust.Advise(brief{err})
	case errors.As(err, &other):
		return fmt.Errorf("%s belongs to the issuer %q, not to %q. Check issuer", address, legible.Start(other.Discovered, maxAnswer), issuer)
	}
	return fmt.Errorf("%s: %s. Check issuer", address, legible.Start(err.Error(), maxAnswer))
}

// notAccepted is an ErrRefused for an answer of the provider that Packstation does not accept.
type notAccepted struct{ error }

func (notAccepted) Is(target error) bool { return target == ErrRefused }
func (e notAccepted) Unwrap() error      { return e.error }
