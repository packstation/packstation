package local

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"

	"github.com/packstation/packstation/internal/attempts"
)

const knownSize = 16 // random bytes, before the HMAC

// Known returns a value for the browser of a person who has just signed in or finished the setup. It gives no access.
// It only keeps the failed attempts of strangers from stopping this person: whoever knows a username could otherwise
// lock its owner out for good.
func (l *Users) Known(username string) string {
	random := make([]byte, knownSize)
	_, _ = rand.Read(random) // it never fails
	return base64.RawURLEncoding.EncodeToString(append(random, l.knownSum(random, username)...))
}

// knownSum is over the username and not the ID of the user, so that checking it does not need the database: how long
// that takes could say whether a username exists. No username is ever changed or used again.
func (l *Users) knownSum(random []byte, username string) []byte {
	mac := hmac.New(sha256.New, l.knownKey)
	mac.Write(random)
	mac.Write([]byte(username))
	return mac.Sum(nil)
}

// limits returns what an attempt counts for. An attempt from a known browser has a limit of its own.
func (l *Users) limits(username, ip, known string) []attempts.Limit {
	value, err := base64.RawURLEncoding.DecodeString(known)
	if err == nil && len(value) == knownSize+sha256.Size && hmac.Equal(value[knownSize:], l.knownSum(value[:knownSize], username)) {
		return attempts.Known(string(value[:knownSize]))
	}
	return attempts.Strangers(username, ip)
}
