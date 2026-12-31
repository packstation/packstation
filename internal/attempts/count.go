package attempts

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/packstation/packstation/internal/directory"
)

const (
	forStrangers  = 2           // of the attempts for an entry. The rest is for browsers that are known.
	spare         = 2           // wrong passwords that somebody can still type elsewhere before the directory locks the account
	afterWindow   = time.Minute // clocks and servers of a domain are not exact
	longestQuiet  = 10 * 365 * 24 * time.Hour
	readAgain     = 24 * time.Hour
	retryKnown    = time.Minute      // after an error, with values from before
	retryUnknown  = 10 * time.Second // without them
	maxTypedNames = 100_000
)

// Rules say how many wrong passwords can reach a directory for one entry. They all come back after a time in which none has
// reached it, and not one by one: Active Directory starts its window again with each wrong password, so a few in every window
// would lock the account.
type Rules struct {
	Attempts int
	Quiet    time.Duration
}

// within returns the rules that never lock an account of this directory. They are never less strict.
func (r Rules) within(l directory.Lockout) Rules {
	if l.Threshold <= 0 {
		return r
	}
	window := longestQuiet
	if l.Window < longestQuiet-afterWindow {
		window = l.Window + afterWindow
	}
	return Rules{Attempts: min(r.Attempts, max(1, l.Threshold-spare)), Quiet: max(r.Quiet, window)}
}

// strangers returns how many of the attempts are for browsers that are not known. If there is only one, it is for everybody:
// nobody could sign in with a new browser otherwise.
func (r Rules) strangers() int { return max(1, min(forStrangers, r.Attempts-1)) }

// count is what was used of the rules.
type count struct {
	used, strangers int
	until           time.Time // the last moment at which an attempt could reach the directory
}

// none reports that no attempt is left.
func (c count) none(r Rules, known bool) bool {
	return c.used >= r.Attempts || !known && c.strangers >= r.strangers()
}

// add counts one more attempt, or reports that there is none left. until stays.
func (c count) add(now time.Time, r Rules, known bool) (count, bool) {
	if now.Sub(c.until) >= r.Quiet {
		c.used, c.strangers = 0, 0
	}
	if c.none(r, known) {
		return c, false
	}
	c.used++
	if !known {
		c.strangers++
	}
	return c, true
}

// Domain knows the rules for a directory.
type Domain struct {
	Configured Rules
	Lockout    func(context.Context) (directory.Lockout, error) // see directory.Directory
	// KeepQuiet stores the quiet time that follows from Lockout, see directory.Directory. Nil: it is not stored.
	KeepQuiet func(context.Context, time.Duration) error
	Log       *slog.Logger
	Now       func() time.Time // for tests; nil: the clock

	mu    sync.Mutex
	rules Rules // zero before the first answer
	err   error
	next  time.Time // when to ask the directory again
}

// Rules returns the rules of now. It asks the directory once a day. With an error, no password must be sent: nobody knows yet
// when the directory locks an account.
func (d *Domain) Rules(ctx context.Context) (Rules, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	if now().Before(d.next) {
		return d.rules, d.err
	}
	l, err := d.Lockout(ctx)
	switch {
	case err == nil:
		d.rules, d.err, d.next = d.Configured.within(l), nil, now().Add(readAgain)
		if l.Threshold == 1 {
			d.Log.Warn("the directory locks an account after one wrong password, so Packstation cannot prevent it")
		}
		if d.KeepQuiet != nil {
			if err := d.KeepQuiet(ctx, Rules{}.within(l).Quiet); err != nil {
				d.next = now().Add(retryKnown)
				d.Log.Warn("cannot store the lockout settings of the directory", "error", err)
			}
		}
	case errors.Is(err, directory.ErrLockoutUnknown):
		if d.rules == (Rules{}) {
			d.rules = d.Configured
		}
		d.err, d.next = nil, now().Add(readAgain)
		d.Log.Warn("the directory does not provide its lockout policy, so auth.ldap.failedSignIns is used", "attempts", d.rules.Attempts, "quiet", d.rules.Quiet)
	case d.rules != (Rules{}):
		d.next = now().Add(retryKnown)
	case ctx.Err() != nil: // this person has left, and the directory can be fine
		return Rules{}, err
	default:
		d.err, d.next = err, now().Add(retryUnknown)
	}
	return d.rules, d.err
}

// Names counts the failed sign-ins for each name as it was typed, whether it is in the directory or not. It stops nothing. It
// is only for the text on the page: the count of Entries would say who is in the directory. Without an answer from the
// directory, a sign-in has failed too.
type Names struct {
	Now func() time.Time // for tests; nil: the clock

	mu    sync.Mutex
	all   map[key]typed
	swept time.Time
}

type typed struct {
	all       count
	strangers count // without the attempts of known browsers. Strangers see only this one, or they would learn about the others.
	ends      time.Time
}

// Failed counts a failed sign-in and returns how long to wait before the next one, or 0 if there are attempts left. As for
// Entries, a sign-in that works takes none of them back.
func (n *Names) Failed(name string, known bool, r Rules) time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if n.all == nil {
		n.all = map[key]typed{}
	}
	if now.Sub(n.swept) >= time.Minute {
		n.swept = now
		for k, t := range n.all {
			if !now.Before(t.ends) {
				delete(n.all, k)
			}
		}
	}
	k := typedKey(name)
	t, counted := n.all[k]
	if (!counted || !known && t.strangers.used == 0) && len(n.all) >= maxTypedNames { // then the page says nothing, for all new names alike
		return 0
	}
	add := func(c *count) {
		if next, ok := c.add(now, r, known); ok {
			next.until = now
			*c, t.ends = next, now.Add(r.Quiet)
		}
	}
	add(&t.all)
	if !known {
		add(&t.strangers)
	}
	n.all[k] = t
	return t.wait(now, known, r)
}

// Wait returns what Failed has returned for this name, less the time since then. It counts nothing.
func (n *Names) Wait(name string, known bool, r Rules) time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.all[typedKey(name)].wait(n.now(), known, r)
}

func (n *Names) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func typedKey(name string) key { return keyOf("typed", strings.ToLower(name)) }

func (t typed) wait(now time.Time, known bool, r Rules) time.Duration {
	shown := t.all
	if !known {
		shown = t.strangers
	}
	if _, ok := shown.add(now, r, known); ok {
		return 0
	}
	return shown.until.Add(r.Quiet).Sub(now)
}

type key [sha256.Size]byte

func keyOf(kind, value string) key { return sha256.Sum256([]byte(kind + " " + value)) }
