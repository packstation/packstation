package component

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// Overlap is how long the previous certificate still works after the first use of a renewed one. The component closes
// its old connections in that time.
const Overlap = 10 * time.Minute

// Certificate is what the main instance remembers about a certificate it has issued.
type Certificate struct {
	Number      int64       `json:"number"` // counts the certificates of a registration
	Join        int64       `json:"join"`   // the number of the certificate from the last join
	Fingerprint Fingerprint `json:"fingerprint"`
}

// after says whether this certificate is newer. The join counts first: a renewal of a certificate from before the last
// join can have a higher number after a restore, and it can be from a copy.
func (c Certificate) after(other Certificate) bool {
	return c.Join > other.Join || c.Join == other.Join && c.Number > other.Number
}

// Fingerprint is the SHA-256 of a certificate. In the database, it is hexadecimal.
type Fingerprint [sha256.Size]byte

// MarshalText returns the fingerprint in hexadecimal.
func (f Fingerprint) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, f[:]), nil }

// UnmarshalText reads what MarshalText returns.
func (f *Fingerprint) UnmarshalText(text []byte) error {
	if len(text) != 2*len(f) {
		return errors.New("a fingerprint has 64 hexadecimal digits")
	}
	_, err := hex.Decode(f[:], text)
	return err
}

// Certificates are those of one registration. The zero value has none yet.
type Certificates struct {
	Last     int64        `json:"last"`     // the highest number given out
	Current  *Certificate `json:"current"`  // the newest one that was used
	Renewed  *Certificate `json:"renewed"`  // issued, but not used yet. There is at most one.
	Previous *Certificate `json:"previous"` // works until PreviousEnd
	// PreviousEnd is Overlap after the first use of the current one.
	PreviousEnd time.Time `json:"previous_end"`
	// After a restore from a backup, the numbers above ForgottenAfter and up to ForgottenTo may have been given out
	// without a trace.
	ForgottenAfter int64 `json:"forgotten_after"`
	ForgottenTo    int64 `json:"forgotten_to"`
}

// Use says whether a component may use this certificate, and records its first use. The caller has checked that the CA
// issued it for this registration, and that it has not expired. If changed is true, save the certificates.
func (c *Certificates) Use(shown Certificate, now time.Time) (ok, changed bool) {
	switch {
	case c.Current != nil && *c.Current == shown:
		return true, false
	case c.Previous != nil && *c.Previous == shown:
		return now.Before(c.PreviousEnd), false
	case c.Renewed != nil && *c.Renewed == shown:
	case c.forgotten(shown.Number) && (c.Current == nil || shown.after(*c.Current)):
	default:
		return false, false
	}
	c.Previous, c.PreviousEnd = nil, time.Time{}
	if c.Current != nil && c.Current.Join == shown.Join { // a join ends everything before it at once
		c.Previous, c.PreviousEnd = c.Current, now.Add(Overlap)
	}
	if c.Renewed != nil && !c.Renewed.after(shown) {
		c.Renewed = nil
	}
	c.Current = &shown
	c.Last = max(c.Last, shown.Number)
	return true, true
}

// forgotten says whether a certificate with this number can exist although nothing is known about it. Without a restore
// that is not possible, so a number above the last one means that a backup was restored without saying so.
func (c *Certificates) forgotten(number int64) bool {
	return number > c.Last || number > c.ForgottenAfter && number <= c.ForgottenTo
}

// NextJoin returns the numbers for the certificate of a component that joins.
func (c *Certificates) NextJoin() (number, join int64) { return c.Last + 1, c.Last + 1 }

// Joined records that certificate. All earlier ones end at once.
func (c *Certificates) Joined(issued Certificate) {
	c.Last, c.Current = issued.Number, &issued
	c.Renewed, c.Previous, c.PreviousEnd = nil, nil, time.Time{}
}

// NextRenewal returns the numbers for a renewal of the current certificate. Call it only if there is one.
func (c *Certificates) NextRenewal() (number, join int64) { return c.Last + 1, c.Current.Join }

// Renewal records that certificate. An earlier renewal that was not used is refused from now on, so an answer that was
// lost does no harm.
func (c *Certificates) Renewal(issued Certificate) { c.Last, c.Renewed = issued.Number, &issued }
