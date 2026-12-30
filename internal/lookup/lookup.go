// Package lookup keeps the rights of the users of an LDAP directory up to date. A directory does not say when somebody
// leaves a group or is disabled, so Packstation asks for each user who sends requests, and once a day for those who are
// responsible for a service account.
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
	daily    = 24 * time.Hour  // a result about somebody who is responsible for a service account is not asked for again
	reminder = time.Hour       // between two log lines about the same problem
	over     = 5 * time.Minute // a problem has ended if it did not come back for this long
	failures = 3               // in a row, for different users: then the directory has the problem, and not the user
)

// ErrUnavailable means that there is no result that still counts.
var ErrUnavailable = errors.New("the directory gives no answer about the user")

// ErrNoGroups means that the search account has probably lost a right.
var ErrNoGroups = errors.New("the search account cannot see any group, but there have been some")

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

	mu       sync.Mutex
	users    map[string]*user   // who sent a request in the last minutes
	problems map[string]problem // by reason
}

type user struct {
	asked    time.Time // the last request
	outdated bool      // there was no current result for it
	refused  bool      // The last lookup found a group of another directory. No earlier result counts then.
	next     time.Time // no lookup before this
	lookup   *lookup   // the one that is running
}

type problem struct {
	logged, last time.Time
}

type lookup struct {
	begun time.Time
	done  chan struct{}
	err   error // after done
}

// New returns Lookups. Close ends them.
func New(s Settings) *Lookups {
	m := &Lookups{Settings: s, wait: 2 * time.Second, limit: 15 * time.Second, pause: 30 * time.Second, now: time.Now, users: map[string]*user{}, problems: map[string]problem{}}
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
// is not from this directory or has to sign in again. Whether the user is active is not an error here.
func (m *Lookups) Current(ctx context.Context, id string) error {
	last, err := access.ReadLookup(ctx, m.DB, id)
	if err != nil {
		return err
	}
	if last.Source != m.ID {
		return access.ErrNoSource
	}
	known := last.State != "" && last.Age >= 0 // else the clock was set back, and the real age is not known
	fresh := known && last.Age < current
	u, running := m.ask(id, last, fresh)
	if fresh {
		return nil
	}
	if running != nil {
		// Only the first requests wait. Otherwise each click takes this long while the directory is down.
		timer := time.NewTimer(m.wait - m.now().Sub(running.begun))
		defer timer.Stop()
		select {
		case <-running.done:
			if running.err == nil || errors.Is(running.err, access.ErrNoSource) {
				return running.err
			}
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.refused || !known || last.Age >= longest {
		return ErrUnavailable
	}
	return nil
}

// ask notes a request, and starts a lookup if one is needed. The lookup is nil if none is running.
func (m *Lookups) ask(id string, last access.LastLookup, fresh bool) (*user, *lookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.forget(now)
	u := m.user(id)
	u.asked, u.outdated = now, !fresh
	if fresh { // maybe from another server
		u.refused = false
		return u, nil
	}
	return u, m.begin(id, u, last)
}

func (m *Lookups) user(id string) *user {
	u := m.users[id]
	if u == nil {
		u = &user{}
		m.users[id] = u
	}
	return u
}

// begin returns the lookup that is running, or starts one. It is nil in the pause after an error.
func (m *Lookups) begin(id string, u *user, last access.LastLookup) *lookup {
	now := m.now()
	if u.lookup == nil && !now.Before(u.next) && m.ctx.Err() == nil {
		l := &lookup{begun: now, done: make(chan struct{})}
		u.lookup = l
		m.running.Go(func() {
			err := m.look(id, last)
			m.finish(id, u, l, err)
		})
	}
	return u.lookup
}

// AskResponsible asks about the users who are responsible for a service account, one after the other, if the last answer is
// older than a day. Somebody who has left sends no requests, but may still know a token. It ends after a few errors in a row,
// which are in the log as for any lookup, but not at the first one: it can be a problem of this user alone, each time. These
// users do not count for Outdated.
func (m *Lookups) AskResponsible(ctx context.Context) error {
	users, err := access.ResponsibleToAsk(ctx, m.DB, m.ID, daily)
	if err != nil {
		return err
	}
	failed := 0
	for _, id := range users {
		last, err := access.ReadLookup(ctx, m.DB, id)
		if errors.Is(err, access.ErrNoSource) {
			continue
		} else if err != nil {
			return err
		}
		if last.State != "" && last.Age >= 0 && last.Age < daily {
			continue // a request of the user was faster
		}
		m.mu.Lock()
		m.forget(m.now())
		l := m.begin(id, m.user(id), last)
		m.mu.Unlock()
		if l == nil {
			continue
		}
		select {
		case <-l.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		if l.err == nil || errors.Is(l.err, access.ErrNoSource) {
			failed = 0
		} else if reason := reasonOf(l.err); reason == attribute || reason == otherGroup {
			failed = 0 // the directory has answered
		} else if failed++; failed == failures {
			return nil
		}
	}
	return nil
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
	u, groups, err := m.Directory.Read(ctx, last.Subject)
	found, err := Answer(last.Now, m.Prefix, last.Groups, u, groups, err)
	if err != nil {
		return err
	}
	if err := access.StoreLookup(ctx, m.DB, m.ID, id, found); err != nil {
		return &storeError{err}
	}
	return nil
}

// Answer returns what the directory has said about a user who was read at start. The error is not nil if that is no answer.
// some says that Packstation knows groups which the search account should see.
func Answer(start time.Time, prefix string, some bool, u directory.User, groups []string, err error) (access.Lookup, error) {
	l := access.Lookup{Start: start}
	switch {
	case errors.Is(err, directory.ErrNotFound):
		l.State = access.NotFound
	case err != nil:
		return l, err
	case u.Disabled:
		l.State = access.Disabled
	case u.Expired:
		l.State = access.Expired
	case u.MustChange:
		l.State = access.MustChange
	case u.NoGroupsVisible && some:
		return l, ErrNoGroups
	default:
		l.State, l.Name, l.Username, l.Emails, l.PasswordChanged = access.Active, u.Name, u.Username, u.Emails, u.PasswordChanged
		l.Groups = []string{}
		for _, g := range groups {
			l.Groups = append(l.Groups, prefix+g)
		}
	}
	return l, nil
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
