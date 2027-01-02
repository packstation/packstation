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

// Certificate is what Central Packstation remembers about a certificate it has issued.
type Certificate struct {
	Number      int64       `json:"number"` // goes up with every certificate of a registration, see next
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
	// Ended refuses every certificate until the next join, because the CA was replaced. Whoever has the key of the old
	// one could make a certificate with a number that looks forgotten.
	Ended bool `json:"ended"`
	// CA is the fingerprint of the key of the CA that the component trusts. It is nil until the component connects, if it
	// has joined with a release that does not store it.
	CA *Fingerprint `json:"ca"`
}

// learns says whether the CA has to be stored for a component that shows this certificate from it. A component has no
// certificate from another CA than the one it trusts. Only the current certificate counts, because the others end soon.
func (c *Certificates) learns(shown Certificate, ca Fingerprint) bool {
	return c.Current != nil && *c.Current == shown && (c.CA == nil || *c.CA != ca)
}

// Use says whether a component may use this certificate, and records its first use. The caller has checked that the CA
// issued it for this registration, and that it has not expired. If changed is true, save the certificates.
func (c *Certificates) Use(shown Certificate, now time.Time) (ok, changed bool) {
	switch {
	case c.Ended:
		return false, false
	case c.Current != nil && *c.Current == shown:
		return true, false
	case c.Previous != nil && *c.Previous == shown:
		return now.Before(c.PreviousEnd), false
	case c.Renewed != nil && *c.Renewed == shown:
	case c.forgotten(shown):
	default:
		return false, false
	}
	c.Renewed, c.Previous, c.PreviousEnd = nil, nil, time.Time{} // every certificate that gets here is newer than all three
	if c.Current != nil && c.Current.Join == shown.Join {        // a join ends everything before it at once
		c.Previous, c.PreviousEnd = c.Current, now.Add(Overlap)
	}
	c.Current = &shown
	c.Last = max(c.Last, shown.Number)
	return true, true
}

// forgotten says whether this certificate was issued after the backup that the database was restored from. A join that
// the database knows is the current one at once, so a higher one can only be forgotten.
func (c *Certificates) forgotten(shown Certificate) bool {
	if c.Current == nil {
		return shown.Number > c.Last
	}
	return shown.Join > c.Current.Join || shown.Number > c.Last && shown.after(*c.Current)
}

// next returns a number that was never given out, also if the database was restored and does not know the last ones:
// they are from an earlier millisecond.
func (c *Certificates) next(now time.Time) int64 { return max(c.Last+1, now.UnixMilli()) }

// NextJoin returns the numbers for the certificate of a component that joins.
func (c *Certificates) NextJoin(now time.Time) (number, join int64) {
	n := c.next(now)
	return n, n
}

// Joined records that certificate. All earlier ones end at once.
func (c *Certificates) Joined(issued Certificate) {
	c.Last, c.Current = issued.Number, &issued
	c.Renewed, c.Previous, c.PreviousEnd = nil, nil, time.Time{}
	c.Ended = false
}

// NextRenewal returns the numbers for a renewal of the current certificate. Call it only if there is one.
func (c *Certificates) NextRenewal(now time.Time) (number, join int64) {
	return c.next(now), c.Current.Join
}

// Renewal records that certificate. An earlier renewal that was not used is refused from now on, so an answer that was
// lost does no harm.
func (c *Certificates) Renewal(issued Certificate) { c.Last, c.Renewed = issued.Number, &issued }
