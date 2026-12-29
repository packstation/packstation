// Package lookup keeps the rights of the users of an LDAP directory up to date. A directory does not say when somebody
// leaves a group or is disabled, so Packstation asks for each user who sends requests.
package lookup

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
)

const (
	current  = 5 * time.Minute // a result counts without a new lookup
	longest  = time.Hour       // a result counts if the directory gives no answer
	reminder = time.Hour       // between two log lines about the same problem
)

// ErrUnavailable means that there is no result that still counts.
var ErrUnavailable = errors.New("the directory gives no answer about the user")

var errNoGroups = errors.New("the search account cannot see any group, but there have been some")

// Reader is a directory.Directory.
type Reader interface {
	Read(ctx context.Context, id string) (directory.User, []string, error)
}

// Settings are the settings of Lookups.
type Settings struct {
	DB        *pgxpool.Pool
	Directory Reader
	ID        string           // the permanent ID of the directory, which is the source of its users
	Prefix    string           // of the names of its groups
	Name      string           // of the source in the metrics
	Errors    *metrics.Counter // failed lookups, with the labels source and reason
	Log       *slog.Logger
}

// Lookups asks one directory about its users.
type Lookups struct {
	Settings
	wait  time.Duration // of a request, for a lookup that has just begun
	limit time.Duration // of a lookup, with the wait for a connection
	pause time.Duration // after an error, before the next lookup of the user
	now   func() time.Time

	ctx     context.Context // ends with Close
	stop    context.CancelFunc
	running sync.WaitGroup

	mu     sync.Mutex
	users  map[string]*user     // who sent a request in the last minutes
	logged map[string]time.Time // when a problem was logged, by its reason
}

type user struct {
	asked    time.Time // the last request
	outdated bool      // there was no current result for it
	refused  bool      // The last lookup found a group of another directory. No earlier result counts then.
	next     time.Time // no lookup before this
	lookup   *lookup   // the one that is running
}

type lookup struct {
	begun time.Time
	done  chan struct{}
	err   error // after done
}

// New returns Lookups. Close ends them.
func New(s Settings) *Lookups {
	m := &Lookups{Settings: s, wait: 2 * time.Second, limit: 15 * time.Second, pause: 30 * time.Second, now: time.Now, users: map[string]*user{}, logged: map[string]time.Time{}}
	m.ctx, m.stop = context.WithCancel(context.Background())
	for _, reason := range []string{noAnswer, searchAccount, otherDirectory, attribute, noGroups, otherGroup, storing} {
		m.count(reason, 0)
	}
	return m
}

// Close stops all lookups and waits for them. What is not stored completely is not stored at all.
func (m *Lookups) Close() {
	m.mu.Lock() // so that none begins after it
	m.stop()
	m.mu.Unlock()
	m.running.Wait()
}

// Current makes sure that the last lookup of a user still counts, and asks the directory if it is too old. It has to run
// before each access.IdentifyDirectory. The error is ErrUnavailable if there is no result, and access.ErrNoSource if the user
// is not from this directory or has to sign in again. Whether the user is active is not an error here. asked means that
// there is a new result, which can have ended the session of the request.
func (m *Lookups) Current(ctx context.Context, id string) (asked bool, err error) {
	last, err := access.ReadLookup(ctx, m.DB, id)
	if err != nil {
		return false, err
	}
	if last.Source != m.ID {
		return false, access.ErrNoSource
	}
	known := last.State != "" && last.Age >= 0 // else the clock was set back, and the real age is not known
	fresh := known && last.Age < current
	u, running := m.ask(id, last, fresh)
	if fresh {
		return false, nil
	}
	if running != nil {
		// Only the first requests wait. Otherwise each click takes this long while the directory is down.
		timer := time.NewTimer(m.wait - m.now().Sub(running.begun))
		defer timer.Stop()
		select {
		case <-running.done:
			if running.err == nil || errors.Is(running.err, access.ErrNoSource) {
				return true, running.err
			}
		case <-timer.C:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.refused || !known || last.Age >= longest {
		return false, ErrUnavailable
	}
	return false, nil
}

// ask notes a request, and starts a lookup if one is needed. The lookup is nil if none is running.
func (m *Lookups) ask(id string, last access.LastLookup, fresh bool) (*user, *lookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.forget(now)
	u := m.users[id]
	if u == nil {
		u = &user{}
		m.users[id] = u
	}
	u.asked, u.outdated = now, !fresh
	if fresh { // maybe from another server
		u.refused = false
		return u, nil
	}
	if u.lookup == nil && !now.Before(u.next) && m.ctx.Err() == nil {
		l := &lookup{begun: now, done: make(chan struct{})}
		u.lookup = l
		m.running.Go(func() {
			err := m.look(id, last)
			m.finish(id, u, l, err)
		})
	}
	return u, u.lookup
}

func (m *Lookups) forget(now time.Time) {
	maps.DeleteFunc(m.users, func(_ string, u *user) bool {
		return u.lookup == nil && now.Sub(u.asked) >= current && !now.Before(u.next)
	})
}

// look asks the directory and stores the answer. The start is the time of last, which is a bit too early and never too late.
func (m *Lookups) look(id string, last access.LastLookup) error {
	ctx, cancel := context.WithTimeout(m.ctx, m.limit)
	defer cancel()
	found := access.Lookup{Start: last.Now}
	u, groups, err := m.Directory.Read(ctx, last.Subject)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		found.State = access.NotFound
	case err != nil:
		return err
	case u.Disabled:
		found.State = access.Disabled
	case u.Expired:
		found.State = access.Expired
	case u.NoGroupsVisible && last.Groups:
		return errNoGroups
	default:
		found.State, found.Name, found.Emails, found.PasswordChanged, found.MustChange = access.Active, u.Name, u.Emails, u.PasswordChanged, u.MustChange
		for _, g := range groups {
			found.Groups = append(found.Groups, m.Prefix+g)
		}
	}
	if err := access.StoreLookup(ctx, m.DB, m.ID, id, found); err != nil {
		return &storeError{err}
	}
	return nil
}

type storeError struct{ error }

func (e *storeError) Unwrap() error { return e.error }

func (m *Lookups) finish(id string, u *user, l *lookup, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer close(l.done)
	u.lookup, l.err = nil, err
	switch {
	case err == nil:
		u.refused, u.outdated = false, false
		m.works()
	case errors.Is(err, access.ErrNoSource): // the directory was moved or replaced in the meantime
	case m.ctx.Err() != nil:
	default:
		u.next = m.now().Add(m.pause)
		if errors.Is(err, access.ErrOtherDirectory) {
			u.refused = true
		}
		m.failed(id, err)
	}
}

// Outdated returns how many users sent a request in the last 5 minutes without a result that is current.
func (m *Lookups) Outdated() (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, u := range m.users {
		if u.outdated && now.Sub(u.asked) < current {
			n++
		}
	}
	return n
}
