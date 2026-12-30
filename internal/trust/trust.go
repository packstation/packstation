// Package trust says what to do about a server whose certificate cannot be checked.
package trust

import (
	"crypto/x509"
	"fmt"
	"strings"
)

// Advise adds what to do if err says that the CA of a server is not known, and returns any other error as it is.
func Advise(err error) error {
	// Not errors.As: the LDAP library keeps only the text.
	if text := err.Error(); !strings.Contains(text, x509.UnknownAuthorityError{}.Error()) || strings.Contains(text, advice) {
		return err
	}
	return fmt.Errorf("%w. "+advice, err)
}

const advice = `Add its CA, see "Trust a private CA" in the guide`
