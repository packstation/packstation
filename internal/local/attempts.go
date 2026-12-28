package local

import (
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"
)

const (
	freeAttempts        = 5   // for a username from one network, before there is a wait
	freeAttemptsAll     = 50  // for a username from all networks
	freeAttemptsNetwork = 100 // from one network for all usernames: a whole office can share it
	firstWait           = 5 * time.Second
	maxWait             = 15 * time.Minute
	forgetAfter         = time.Hour // since the last failed attempt, or the end of its wait
	// Who tries only a few passwords an hour would never have to wait. Usernames with less than freeAttempts are
	// forgotten earlier, or random ones could fill the memory. That is no more than the longest wait lets through.
	forgetNameAfter = 24 * time.Hour
)

// attempts counts failed sign-ins for each username, whether it exists or not, and for each network. They are in
// memory: a restart forgets them, and somebody who tries many names cannot fill the database. Only attempts that check
// a password count, and these are so slow that there can be about half a million of them in an hour.
type attempts struct {
	now func() time.Time

	mu    sync.Mutex
	all   map[key]*failed
	swept time.Time
}

type key [sha256.Size]byte

func keyOf(kind, value string) key { return sha256.Sum256([]byte(kind + " " + value)) }

type failed struct {
	n      int
	name   bool      // for a username from all networks
	until  time.Time // no attempt before this
	before time.Time // until, before the latest attempt
}

func (f *failed) forgotten(now time.Time) bool {
	after := forgetAfter
	if f.name && f.n >= freeAttempts {
		after = forgetNameAfter
	}
	return now.Sub(f.until) > after
}

type limit struct {
	key  key
	free int
	name bool
}

// limits returns what an attempt counts for. The first is for this username from this network.
func limits(username, ip string) []limit {
	network := networkOf(ip)
	return []limit{
		{key: keyOf("both", network+"\x00"+username), free: freeAttempts},
		{key: keyOf("name", username), free: freeAttemptsAll, name: true},
		{key: keyOf("network", network), free: freeAttemptsNetwork},
	}
}

// networkOf returns what counts as one network: an IPv4 address, or a /64 of IPv6, which one person usually has.
func networkOf(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	p, _ := addr.WithZone("").Prefix(64)
	return p.String()
}

// begin counts an attempt as failed, before it is checked: many at the same time would otherwise all be the first one.
// If it has to wait, it returns for how long, and does not count.
func (a *attempts) begin(all []limit) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	if wait := a.wait(all, now); wait > 0 {
		return wait
	}
	for _, l := range all {
		f := a.all[l.key]
		if f == nil || f.forgotten(now) {
			f = &failed{until: now, name: l.name}
			a.all[l.key] = f
		}
		f.n++
		f.before, f.until = f.until, now
		if f.n >= l.free {
			f.until = now.Add(min(maxWait, firstWait<<min(f.n-l.free, 10)))
		}
	}
	return 0
}

// waiting returns how long the next attempt has to wait. It counts nothing.
func (a *attempts) waiting(all []limit) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wait(all, a.now())
}

func (a *attempts) wait(all []limit, now time.Time) (wait time.Duration) {
	for _, l := range all {
		if f := a.all[l.key]; f != nil {
			wait = max(wait, f.until.Sub(now))
		}
	}
	return wait
}

// succeeded takes back what begin has counted, and forgets the failed attempts for this username from this network, or
// from this browser. The others still count: they can be somebody else.
func (a *attempts) succeeded(all []limit) {
	a.undo(all)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.all, all[0].key)
}

// undo takes back what begin has counted, for an attempt that was not checked to the end.
func (a *attempts) undo(all []limit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range all {
		if f := a.all[l.key]; f != nil {
			f.n, f.until = f.n-1, f.before
		}
	}
}

func (a *attempts) sweep(now time.Time) {
	if now.Sub(a.swept) < time.Minute {
		return
	}
	a.swept = now
	for k, f := range a.all {
		if f.forgotten(now) {
			delete(a.all, k)
		}
	}
}

// Networks counts failed attempts for each network, for requests without a username.
type Networks struct{ attempts attempts }

// NewNetworks returns an empty one.
func NewNetworks(now func() time.Time) *Networks {
	return &Networks{attempts{now: now, all: map[key]*failed{}}}
}

func (n *Networks) limits(ip string) []limit {
	return []limit{{key: keyOf("network", networkOf(ip)), free: freeAttemptsNetwork}}
}

// Begin counts an attempt as failed. If it has to wait, it returns for how long, and does not count.
func (n *Networks) Begin(ip string) time.Duration { return n.attempts.begin(n.limits(ip)) }

// Undo takes back what Begin has counted, for an attempt that worked or was not checked to the end.
func (n *Networks) Undo(ip string) { n.attempts.undo(n.limits(ip)) }
