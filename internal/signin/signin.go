// Package signin signs users of an LDAP directory in with their username and password.
//
// A stranger must not learn from it whether a username exists, and must not be able to lock an account. Both decide the
// order of the steps in here.
package signin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/session"
)

const (
	failureStep = 2 * time.Second  // each refusal comes after a multiple of this
	placeWait   = 2 * time.Second  // for other passwords that are checked
	longest     = 45 * time.Second // the whole sign-in. The password has a shorter limit, see attempts.Attempt.
	recordTime  = 5 * time.Second
	ownPolicy   = 2 // attempts of a user whose lockout policy is not the one of the domain
)

// The reasons in the metric. Without an answer, the directory may have counted the attempt.
const (
	notSent  = "not_sent"
	noAnswer = "no_answer"
)

// ErrUnavailable means that nobody can sign in with the directory at the moment.
var ErrUnavailable = errors.New("sign-in with the directory is not possible")

// RefusedError means that this person cannot sign in. The reason is only for the log and the audit trail.
type RefusedError struct {
	Reason string
	UserID string        // empty if Packstation does not know them
	Cause  error         // set: the check was not finished
	Wait   time.Duration // before the next attempt with this username. It says nothing about whether the username exists.
}

func (e *RefusedError) Error() string { return e.Reason }
func (e *RefusedError) Unwrap() error { return e.Cause }

// WaitError means that there were too many attempts, and that this one was not checked.
type WaitError struct{ Wait time.Duration }

func (e *WaitError) Error() string { return "too many attempts" }

// Source is a directory.Directory.
type Source interface {
	Place(ctx context.Context) (done func(), err error)
	Find(ctx context.Context, username string) (directory.User, error)
	CheckPassword(ctx context.Context, id, password string) (changed time.Time, err error)
	ReadForSignIn(ctx context.Context, id string) (directory.User, []string, error)
	ReadGroup(ctx context.Context, id string) (directory.Group, error)
	AnyGroup(ctx context.Context, ids []string, progress func(none []string)) (found string, err error)
	ReadGroups(ctx context.Context, ids []string) ([]directory.Group, error)
	SearchGroups(ctx context.Context, text string) (groups []directory.Group, more bool, err error)
}

// Settings are the settings of a sign-in with one directory.
type Settings struct {
	DB        *pgxpool.Pool
	Sessions  *session.Sessions
	Directory Source
	Provider  access.Provider // with the permanent ID of the directory as the issuer
	Domain    *attempts.Domain
	Key       []byte // from access.KnownKey
	// OwnGroups is set for Active Directory: the ID of a group contains the one of its domain, so no other directory has it.
	OwnGroups bool
	Name      string           // of the source in the metrics
	Errors    *metrics.Counter // passwords that were not checked, with the labels source and reason
	Log       *slog.Logger
	Now       func() time.Time // for tests; nil: the clock
}

// Users are the users of one directory.
type Users struct {
	Settings
	browsers attempts.Browsers
	turns    attempts.Turns
	memory   *attempts.Memory
	names    attempts.Names
	entries  attempts.Entries
	events   *events
	searched sync.Map      // IDs of groups that takeOver has not found, until a restart. With many, it needs more than one sign-in.
	copied   atomic.Int64  // see CopySince, in seconds
	step     time.Duration // failureStep, shorter in tests
}

// CopySince returns when Packstation noticed that this directory is a copy of the previous one, so that nobody can sign in
// before packstation move-sign-in. It is zero if it did not notice that.
func (s *Users) CopySince() time.Time {
	if at := s.copied.Load(); at != 0 {
		return time.Unix(at, 0)
	}
	return time.Time{}
}

// New returns the sign-in for the users of a directory.
func New(s Settings) *Users {
	now := s.Now
	if now == nil {
		now = time.Now
	}
	for _, reason := range []string{notSent, noAnswer} {
		s.Errors.Add(metrics.Labels("source", s.Name, "reason", reason), 0)
	}
	return &Users{
		Settings: s, browsers: attempts.Browsers{Key: s.Key}, memory: attempts.NewMemory(s.Now), names: attempts.Names{Now: s.Now},
		entries: attempts.Entries{DB: s.DB}, events: &events{now: now, all: map[kind]*recorded{}}, step: failureStep,
	}
}

// Attempt is what a browser sends to sign in.
type Attempt struct {
	Username, Password string
	Known              string // from Result, or anything
	Session            string // the ID of the session that the browser had before
}

// Result is for the browser of somebody who has signed in.
type Result struct {
	ID      string // of the session
	Session session.Session
	Known   string // recognizes the browser at the next attempt
}

// SignIn checks the password and starts a session. The error is a *RefusedError, a *WaitError or ErrUnavailable if the person
// cannot sign in. It goes on if the browser hangs up, so that no attempt is missing in the counts and in the audit trail.
func (s *Users) SignIn(ctx context.Context, try Attempt, by audit.Source) (Result, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), longest)
	defer cancel()
	began := time.Now()
	rules, err := s.Domain.Rules(ctx)
	if err != nil {
		return Result{}, unavailable(err)
	}
	name := strings.ToLower(try.Username)
	browser, known := s.browsers.Read(try.Known)
	strangers := attempts.Strangers(name, by.IP)
	limits := strangers
	if known {
		limits = browser.Limits()
	}

	end, err := s.turns.Enter(ctx, limits)
	if err != nil {
		if no := (*RefusedError)(nil); errors.As(err, &no) { // the first of two clicks
			err = no
		} else {
			err = &RefusedError{Reason: "another attempt from this browser is still running"}
		}
		s.pause(began)
		return Result{}, err
	}
	r, err := s.signIn(ctx, try, by, rules, browser, known, limits, strangers)
	// The longer wait, as in a refusal. It only shows where this username was tried: the first of strangers is the counter for
	// this username from this network. Anybody else gets the short one.
	if short := (*WaitError)(nil); errors.As(err, &short) && s.memory.Waiting(strangers[:1]) > 0 {
		short.Wait = max(short.Wait, s.names.Wait(try.Username, known, rules))
	}
	no := (*RefusedError)(nil)
	if !errors.As(err, &no) {
		end(nil)
		return r, err
	}
	// A valid cookie counts here, also if it is for somebody else: only the entry could tell, and that must not show.
	if no.Wait = s.names.Failed(try.Username, known, rules); no.Wait > 0 {
		no.Wait = max(no.Wait, s.memory.Waiting(limits))
	}
	s.pause(began)
	end(no) // after the pause: the second click gets the answer at the same time
	return Result{}, no
}

func (s *Users) pause(began time.Time) { time.Sleep(s.step - time.Since(began)%s.step) }

func unavailable(err error) error { return fmt.Errorf("%w: %w", ErrUnavailable, err) }

func (s *Users) signIn(ctx context.Context, try Attempt, by audit.Source, rules attempts.Rules, browser attempts.Browser, known bool, limits, strangers []attempts.Limit) (r Result, err error) {
	wait, cancel := context.WithTimeout(ctx, placeWait)
	done, err := s.Directory.Place(wait)
	cancel()
	if err != nil {
		return r, unavailable(err)
	}
	defer done()
	if wait := s.memory.Begin(limits); wait > 0 {
		return r, &WaitError{wait}
	}
	counted := [][]attempts.Limit{limits}
	defer func() {
		no := (*RefusedError)(nil)
		for _, l := range counted {
			switch {
			case err == nil:
				s.memory.Succeeded(l)
			case !errors.As(err, &no): // the person did nothing wrong
				s.memory.Undo(l)
			}
		}
	}()

	u, err := s.Directory.Find(ctx, try.Username)
	partly := errors.As(err, new(*directory.AttributeError)) && !errors.Is(err, directory.ErrNoAnswer) // or it is the top entry
	missing := partly || errors.Is(err, directory.ErrNotFound) || errors.Is(err, directory.ErrAmbiguous)
	if err != nil && !missing {
		return r, unavailable(err)
	}
	if known && (missing || !browser.Belongs(s.Provider.Issuer, u.ID)) { // the same for a username that does not exist
		known = false
		if wait := s.memory.Begin(strangers); wait > 0 {
			return r, &WaitError{wait}
		}
		counted = append(counted, strangers)
	}
	if partly {
		s.count(notSent)
		return r, &RefusedError{Reason: "the entry of the user cannot be read completely", Cause: err}
	} else if missing {
		return r, &RefusedError{Reason: err.Error()}
	}
	person, err := access.ReadNewcomer(ctx, s.DB, s.Provider, u.ID)
	if err != nil {
		return r, err
	}
	by.Actor = audit.Actor{Type: audit.User, ID: person.ID, Name: person.Name, Username: person.Username, Source: s.Provider.Issuer}
	if reason := inactive(u); reason != "" {
		return s.refuse(ctx, by, refusal{reason: reason})
	}

	// The rules of the domain say nothing about this user. So there is one attempt for strangers and one more for a known browser.
	// The waiting time stays the one of the domain, or it would show that this username exists.
	if u.OwnPolicy {
		rules.Attempts = min(rules.Attempts, ownPolicy)
	}
	changed, no, err := s.check(ctx, u.ID, try.Password, known, rules)
	if err != nil {
		return r, err
	} else if no != nil {
		return s.refuse(ctx, by, *no)
	}

	// The password was correct. From here on, the answer can say more.
	if person, err = access.ReadNewcomer(ctx, s.DB, s.Provider, u.ID); err != nil {
		return r, err
	}
	u, groups, err := s.Directory.ReadForSignIn(ctx, u.ID)
	found, err := lookup.Answer(person.Now, s.Provider.Prefix, person.Groups, u, groups, err)
	if err != nil {
		return r, unavailable(err)
	}
	if found.State == access.NotFound {
		return s.refuse(ctx, by, refusal{reason: "the user is not in the directory any more", sent: true})
	} else if reason := inactive(u); reason != "" {
		return s.refuse(ctx, by, refusal{reason: reason, sent: true})
	}
	// The answer can be from another server with another date. The session has to be as new as the stored answer, or it ends.
	found.PasswordChanged = changed
	if person.Successor {
		if err := s.takeOver(ctx, by, func(change func(pgx.Tx) error) error { return pgx.BeginFunc(ctx, s.DB, change) }); err != nil {
			return r, err
		}
	}
	return s.start(ctx, try, by, u.ID, found)
}

// refusal is why somebody who is in the directory cannot sign in.
type refusal struct {
	reason string
	cause  error // see RefusedError
	sent   bool  // the directory got the password
}

// refuse records that somebody whom Packstation knows cannot sign in. For others there is only the log, or a stranger could
// fill the audit trail.
func (s *Users) refuse(ctx context.Context, by audit.Source, no refusal) (Result, error) {
	if by.Actor.ID != "" {
		if more, ok := s.events.next(kind{by.Actor.ID, no.sent}); ok {
			if err := s.record(ctx, by, no.reason+more); err != nil {
				return Result{}, err
			}
		}
	}
	return Result{}, &RefusedError{Reason: no.reason, UserID: by.Actor.ID, Cause: no.cause}
}

// Problems that stop a sign-in, also with the correct password.
const (
	disabled   = "disabled"
	expired    = "expired"
	mustChange = "password_change_required"
	blocked    = "blocked"
	isCopy     = "directory_copy"           // see takeOver
	ofPrevious = "previous_directory_group" // see access.CheckDirectory
)

var reasons = map[string]string{
	disabled:   "the user is disabled in the directory",
	expired:    "the user is expired in the directory",
	mustChange: "the password has to be changed in the directory",
}

// problems returns why somebody who is in the directory cannot sign in.
func problems(u directory.User) []string {
	all := []string{}
	for _, p := range []struct {
		is   bool
		name string
	}{{u.Disabled, disabled}, {u.Expired, expired}, {u.MustChange, mustChange}} {
		if p.is {
			all = append(all, p.name)
		}
	}
	return all
}

// inactive returns the first of the problems for the log, or nothing.
func inactive(u directory.User) string {
	if all := problems(u); len(all) > 0 {
		return reasons[all[0]]
	}
	return ""
}

// check sends the password. Every problem of the directory is a refusal too, with its cause: some servers have another answer
// for an account that is locked, and it would say that the username exists.
func (s *Users) check(ctx context.Context, entry, password string, known bool, rules attempts.Rules) (changed time.Time, no *refusal, err error) {
	a, err := s.entries.Begin(ctx, s.Provider.Issuer, entry, known, rules)
	if errors.Is(err, attempts.ErrNoneLeft) || errors.Is(err, attempts.ErrAnother) {
		return changed, &refusal{reason: err.Error()}, nil
	} else if err != nil {
		return changed, nil, err
	}
	sending, cancel := a.Context(ctx)
	defer cancel()
	changed, err = s.Directory.CheckPassword(sending, entry, password)
	switch {
	case err == nil:
		return changed, nil, a.TakeBack(ctx)
	case errors.Is(err, directory.ErrNotSent):
		if back := a.TakeBack(ctx); back != nil {
			return changed, nil, back
		}
		if errors.Is(err, directory.ErrPassword) {
			return changed, &refusal{reason: "the password cannot be one"}, nil
		}
		s.count(notSent)
		return changed, &refusal{reason: "the password was not checked", cause: err}, nil
	case errors.Is(err, directory.ErrPassword):
		return changed, &refusal{reason: "wrong password", sent: true}, a.Wrong(ctx)
	}
	s.count(noAnswer)
	return changed, &refusal{reason: "the directory did not answer", cause: err, sent: true}, nil // it may have counted the attempt
}

// count is for an admin: the person only learns that they are not signed in.
func (s *Users) count(reason string) {
	s.Errors.Add(metrics.Labels("source", s.Name, "reason", reason), 1)
}

// start makes the user, if this is their first sign-in, and the session.
func (s *Users) start(ctx context.Context, try Attempt, by audit.Source, entry string, found access.Lookup) (Result, error) {
	t := auth.Token{
		Issuer: s.Provider.Issuer, Prefix: s.Provider.Prefix, Claim: s.Provider.Claim, Subject: entry, Name: found.Name, Username: found.Username, Emails: found.Emails, Groups: found.Groups, IssuedAt: found.Start,
	}
	if len(t.Emails) > 0 {
		t.Email = t.Emails[0]
	}
	user, err := access.Identify(ctx, s.DB, t, false)
	by.Actor.ID, by.Actor.Name, by.Actor.Username = user.ID, user.Name, user.Username
	if err == nil {
		err = access.StoreLookup(ctx, s.DB, s.Provider.Issuer, user.ID, found)
	}
	r := Result{Known: s.browsers.New(s.Provider.Issuer, entry)}
	if err == nil {
		r.ID, r.Session, err = s.Sessions.StartDirectory(ctx, s.Provider.Issuer, user.ID, found.PasswordChanged, try.Session, by)
	}
	var other *access.OtherDirectoryError
	switch {
	case errors.Is(err, access.ErrBlocked):
		return s.refuse(ctx, by, refusal{reason: "the user is blocked, not active in the directory any more, or has a new password", sent: true})
	case errors.As(err, &other):
		s.Log.Error("a user cannot sign in, because a group in the directory belongs to the previous directory. Leave it out with groupFilter, or see the guide if this directory is a copy of the previous one.",
			"user_id", user.ID, "group", other.Group, "previous", other.Directory, "directory", s.Provider.Issuer)
		return Result{}, unavailable(err)
	case errors.Is(err, access.ErrNoSource):
		return Result{}, unavailable(err)
	case err != nil:
		return Result{}, err
	}
	return r, nil
}

func (s *Users) record(ctx context.Context, by audit.Source, reason string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTime)
	defer cancel()
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		return audit.Record(ctx, tx, audit.Event{Source: by, Action: "session.create", Result: audit.Refused, Reason: reason})
	})
}

// takeOver gives the names of the groups to this directory, which has replaced the previous one. If it has one of the previous
// groups, it is a copy with the same users. Then a command on the host is right, and nobody can sign in before it. run runs the
// change in a transaction.
func (s *Users) takeOver(ctx context.Context, by audit.Source, run func(change func(pgx.Tx) error) error) error {
	by.Actor = audit.Actor{Type: audit.System}
	for range 3 { // groups can be added during the search
		groups, err := s.searchPrevious(ctx)
		if err != nil {
			return err
		}
		err = run(func(tx pgx.Tx) error {
			inForce, err := policy.InForce(ctx, tx)
			if err != nil {
				return err
			}
			p, err := policy.Parse(inForce.Document)
			if err != nil {
				return err
			}
			return access.TakeOver(ctx, tx, s.Provider, groups, p.RulesByGroup(), by)
		})
		if !errors.Is(err, access.ErrNotSearched) {
			return err
		}
	}
	return unavailable(access.ErrNotSearched)
}

// searchPrevious looks for the groups of the previous directory in this one, and returns their names if it has none of them. With
// one, it is a copy, and the error is ErrCopy.
func (s *Users) searchPrevious(ctx context.Context) (groups []string, err error) {
	if groups, err = access.GroupsToSearch(ctx, s.DB, s.Provider); err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range groups {
		id := strings.TrimPrefix(name, s.Provider.Prefix)
		if _, done := s.searched.Load(id); !done && !s.OwnGroups {
			ids = append(ids, id)
		}
	}
	found, err := s.Directory.AnyGroup(ctx, ids, func(none []string) {
		for _, id := range none {
			s.searched.Store(id, true)
		}
	})
	if err != nil {
		return nil, unavailable(err)
	}
	if found != "" {
		s.Log.Error("nobody can sign in with the directory, because it is a copy of the previous one. Run packstation move-sign-in and restart the server.", "group", s.Provider.Prefix+found, "directory", s.Provider.Issuer)
		s.copied.CompareAndSwap(0, time.Now().Unix())
		return nil, unavailable(ErrCopy)
	}
	s.copied.Store(0) // the group was removed from it
	return groups, nil
}
