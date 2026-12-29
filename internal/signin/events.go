package signin

import (
	"sync"
	"time"
)

const (
	// maxEvents is for the refused sign-ins of one user in the audit trail, for each kind. With the default limits, strangers
	// can send 48 passwords in this time, so all of them are recorded.
	maxEvents  = 50
	eventsTime = 24 * time.Hour
)

// events limits how many refused sign-ins of one user get into the audit trail. The limits for a username are not enough for
// that: a directory can find the same user with many spellings. Attempts that the directory got have a limit of their own, so
// that the others cannot hide them. It is in memory, and only users of Packstation are in it.
type events struct {
	now func() time.Time

	mu  sync.Mutex
	all map[kind]*recorded
}

type kind struct {
	user string // ID
	sent bool   // the directory got the password
}

type recorded struct {
	n     int
	until time.Time
}

// next reports whether the next event of a user is recorded, and what its reason has to say in addition.
func (e *events) next(k kind) (more string, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, now := e.all[k], e.now()
	if r == nil || !now.Before(r.until) {
		r = &recorded{until: now.Add(eventsTime)}
		e.all[k] = r
	}
	r.n++
	if r.n == maxEvents {
		which := "that did not reach the directory"
		if k.sent {
			which = "that reached the directory"
		}
		more = ". Until " + r.until.UTC().Format("2006-01-02 15:04 UTC") + ", further attempts of this user " + which + " are only in the log."
	}
	return more, r.n <= maxEvents
}
