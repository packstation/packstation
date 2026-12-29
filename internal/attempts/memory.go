// Package attempts limits how often somebody can try a password.
package attempts

import (
	"net/netip"
	"sync"
	"time"
)

const (
	Free                = 5   // for a username from one network, before there is a wait
	freeAttemptsAll     = 50  // for a username from all networks
	freeAttemptsNetwork = 100 // from one network for all usernames: a whole office can share it
	firstWait           = 5 * time.Second
	maxWait             = 15 * time.Minute
	forgetAfter         = time.Hour // since the last failed attempt, or the end of its wait
	// Who tries only a few passwords an hour would never have to wait. Usernames with less than Free are
	// forgotten earlier, or random ones could fill the memory. That is no more than the longest wait lets through.
	forgetNameAfter = 24 * time.Hour
	// With this many counters, about 50 MB, there are no new ones for a username from one network, and with twice as many none
	// for a network. Nobody loses a counter then, and nobody is kept out. The limit for a username from all networks always
	// holds, see nameKey.
	maxCounted = 300_000
)

// Memory counts failed sign-ins for each username, whether it exists or not, and for each network. They are in
// memory: a restart forgets them, and somebody who tries many names cannot fill the database. Only attempts that check
// a password count.
type Memory struct {
	now func() time.Time

	mu    sync.Mutex
	all   map[key]*failed
	swept time.Time
}

// NewMemory starts without failed attempts. now is for tests; nil: the clock.
func NewMemory(now func() time.Time) *Memory {
	if now == nil {
		now = time.Now
	}
	return &Memory{now: now, all: map[key]*failed{}}
}

type failed struct {
	n      int
	name   bool      // for a username from all networks
	until  time.Time // no attempt before this
	before time.Time // until, before the latest attempt
}

func (f *failed) forgotten(now time.Time) bool {
	after := forgetAfter
	if f.name && f.n >= Free {
		after = forgetNameAfter
	}
	return now.Sub(f.until) > after
}

// Limit is one of the counters for an attempt.
type Limit struct {
	key  key
	free int
	name bool
	room int // how many counters there can be before a new one of this kind. 0: any number
}

// Strangers returns what an attempt counts for. The first is for this username from this network.
func Strangers(username, ip string) []Limit {
	network := Network(ip)
	return []Limit{
		{key: keyOf("both", network+"\x00"+username), free: Free, room: maxCounted},
		{key: nameKey(username), free: freeAttemptsAll, name: true},
		{key: keyOf("network", network), free: freeAttemptsNetwork, room: 2 * maxCounted},
	}
}

// nameKey returns one of 65,536 counters, so they never have to be left out. The price: a few usernames can share one.
func nameKey(username string) key {
	k := keyOf("name", username)
	return keyOf("names", string(k[:2]))
}

// Known returns the limit for a browser in which this person has signed in before.
func Known(browser string) []Limit {
	return []Limit{{key: keyOf("known", browser), free: Free}}
}

// Network returns what counts as one network: an IPv4 address, or a /64 of IPv6, which one person usually has.
func Network(ip string) string {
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

// Begin counts an attempt as failed, before it is checked: many at the same time would otherwise all be the first one.
// If it has to wait, it returns for how long, and does not count.
func (a *Memory) Begin(all []Limit) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.sweep(now)
	if wait := a.wait(all, now); wait > 0 {
		return wait
	}
	for _, l := range all {
		f := a.all[l.key]
		if f == nil && l.room > 0 && len(a.all) >= l.room {
			continue
		}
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

// Waiting returns how long the next attempt has to wait. It counts nothing.
func (a *Memory) Waiting(all []Limit) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wait(all, a.now())
}

func (a *Memory) wait(all []Limit, now time.Time) (wait time.Duration) {
	for _, l := range all {
		if f := a.all[l.key]; f != nil {
			wait = max(wait, f.until.Sub(now))
		}
	}
	return wait
}

// Succeeded takes back what Begin has counted, and forgets the failed attempts for this username from this network, or
// from this browser. The others still count: they can be somebody else.
func (a *Memory) Succeeded(all []Limit) {
	a.Undo(all)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.all, all[0].key)
}

// Undo takes back what Begin has counted, for an attempt that was not checked to the end.
func (a *Memory) Undo(all []Limit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range all {
		if f := a.all[l.key]; f != nil {
			f.n, f.until = f.n-1, f.before
		}
	}
}

func (a *Memory) sweep(now time.Time) {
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
