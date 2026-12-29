package attempts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

const randomSize = 16

// Browsers recognizes the browsers in which somebody from a directory has signed in before. That gives no access. It only
// keeps the failed attempts of strangers from stopping this person.
type Browsers struct{ Key []byte }

// Browser is one of them.
type Browser struct{ random, owner string }

// New returns a value for the browser of somebody who has just signed in. It is made from the permanent ID: a name can belong
// to a local user too, or to somebody else later.
func (b Browsers) New(directory, entry string) string {
	random := make([]byte, randomSize)
	_, _ = rand.Read(random) // it never fails
	value := append(random, owner(directory, entry)...)
	return base64.RawURLEncoding.EncodeToString(append(value, b.sum(value)...))
}

// Read returns the browser with this value, before anybody knows which entry a typed name has. Belongs has to follow.
func (b Browsers) Read(value string) (Browser, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	const signed = randomSize + sha256.Size
	if err != nil || len(raw) != signed+sha256.Size || !hmac.Equal(raw[signed:], b.sum(raw[:signed])) {
		return Browser{}, false
	}
	return Browser{random: string(raw[:randomSize]), owner: string(raw[randomSize:signed])}, true
}

// Belongs reports whether this person has signed in here. If not, the attempt is one of a stranger, and has to fit into the
// limits for them before the password is sent.
func (b Browser) Belongs(directory, entry string) bool {
	return b.owner == string(owner(directory, entry))
}

// Limits returns what an attempt from this browser counts for.
func (b Browser) Limits() []Limit { return Known(b.random) }

func (b Browsers) sum(value []byte) []byte {
	mac := hmac.New(sha256.New, b.Key)
	mac.Write(value)
	return mac.Sum(nil)
}

func owner(directory, entry string) []byte {
	sum := sha256.Sum256([]byte(directory + "\x00" + entry))
	return sum[:]
}
