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
)

// attempts counts failed sign-ins for each username, whether it exists or not, and for each network. They are in
// memory: a restart forgets them, and somebody who tries many names cannot fill the database. Only attempts that check
// a password count, and these are so slow that there can be about half a million of them until the first is forgotten.
type attempts struct {
	now func() time.Time

	mu    sync.Mutex
	all   map[[32]byte]*failed
	swept time.Time
}

type failed struct {
	n      int
	until  time.Time // no attempt before this
	before time.Time // until, before the latest attempt
}

type limit struct {
	key  [32]byte
	free int
}

// limits returns what an attempt counts for. The first is for this username from this network.
func limits(username, ip string) [3]limit {
	network := networkOf(ip)
	return [3]limit{
		{sha256.Sum256([]byte("both " + network + "\x00" + username)), freeAttempts},
		{sha256.Sum256([]byte("name " + username)), freeAttemptsAll},
		{sha256.Sum256([]byte("network " + network)), freeAttemptsNetwork},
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
func (a *attempts) begin(username, ip string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	all := limits(username, ip)
	if wait := a.wait(all, now); wait > 0 {
		return wait
	}
	for _, l := range all {
		f := a.all[l.key]
		if f == nil || now.Sub(f.until) > forgetAfter {
			f = &failed{until: now}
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
func (a *attempts) waiting(username, ip string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wait(limits(username, ip), a.now())
}

func (a *attempts) wait(all [3]limit, now time.Time) (wait time.Duration) {
	for _, l := range all {
		if f := a.all[l.key]; f != nil {
			wait = max(wait, f.until.Sub(now))
		}
	}
	return wait
}

// succeeded takes back what begin has counted, and forgets the failed attempts for this username from this network.
// The others still count: they can be somebody else.
func (a *attempts) succeeded(username, ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	all := limits(username, ip)
	delete(a.all, all[0].key)
	for _, l := range all[1:] {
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
	for key, f := range a.all {
		if now.Sub(f.until) > forgetAfter {
			delete(a.all, key)
		}
	}
}
