package local

import (
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"
)

const (
	freeAttempts    = 5  // from one network, before there is a wait
	freeAttemptsAll = 50 // from all networks together
	firstWait       = 5 * time.Second
	maxWait         = 15 * time.Minute
	forgetAfter     = time.Hour // since the end of the last wait
)

// attempts counts failed sign-ins for each username, whether it exists or not. They are in memory: a restart forgets
// them, and somebody who tries many names cannot fill the database. Only attempts that check a password count, and
// these are so slow that there can be about half a million of them until the first is forgotten.
type attempts struct {
	now func() time.Time

	mu    sync.Mutex
	all   map[[32]byte]*failed
	swept time.Time
}

type failed struct {
	n     int
	until time.Time // no attempt before this
}

func keys(username, network string) (one, all [32]byte) {
	return sha256.Sum256([]byte("n" + network + "\x00" + username)), sha256.Sum256([]byte("a" + username))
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
func (a *attempts) begin(username, ip string) (wait time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	one, all := keys(username, networkOf(ip))
	for _, key := range [][32]byte{one, all} {
		if f := a.all[key]; f != nil {
			wait = max(wait, f.until.Sub(now))
		}
	}
	if wait > 0 {
		return wait
	}
	for key, free := range map[[32]byte]int{one: freeAttempts, all: freeAttemptsAll} {
		f := a.all[key]
		if f == nil || now.Sub(f.until) > forgetAfter {
			f = &failed{until: now}
			a.all[key] = f
		}
		f.n++
		f.until = now
		if f.n >= free {
			f.until = now.Add(min(maxWait, firstWait<<min(f.n-free, 10)))
		}
	}
	return 0
}

// waiting returns how long the next attempt has to wait. It counts nothing.
func (a *attempts) waiting(username, ip string) (wait time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	one, all := keys(username, networkOf(ip))
	for _, key := range [][32]byte{one, all} {
		if f := a.all[key]; f != nil {
			wait = max(wait, f.until.Sub(a.now()))
		}
	}
	return wait
}

// succeeded takes back what begin has counted, and forgets the failed attempts from this network. Those from others
// still count: they can be somebody else.
func (a *attempts) succeeded(username, ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	one, all := keys(username, networkOf(ip))
	delete(a.all, one)
	if f := a.all[all]; f != nil {
		if f.n--; f.n < freeAttemptsAll {
			f.until = a.now()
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
