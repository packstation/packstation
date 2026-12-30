package lookup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
)

// memory is a directory that a test can change.
type memory struct {
	mu     sync.Mutex
	user   directory.User
	groups []string
	err    error
	hold   chan struct{} // set: an answer waits until it is closed
	asked  int
	most   int // at the same time
	now    int
}

func (m *memory) set(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *memory) Read(ctx context.Context, _ string) (directory.User, []string, error) {
	m.mu.Lock()
	m.asked++
	m.now++
	m.most = max(m.most, m.now)
	hold := m.hold
	m.mu.Unlock()
	defer m.set(func() { m.now-- })
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return directory.User{}, nil, ctx.Err()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.user, m.groups, m.err
}

func (m *memory) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.asked
}

type place struct {
	*Lookups
	*testing.T
	dir  *memory
	db   *pgxpool.Pool
	user string
	log  *safeBuffer
	at   time.Time // added to the clock
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) take() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.b.Reset()
	return b.b.String()
}

var source = access.Provider{Issuer: "d1", Claim: "entryUUID", Prefix: "ldap:", Directory: true}

func signIn(t *testing.T, db *pgxpool.Pool, source access.Provider, name string, groups ...string) string {
	t.Helper()
	u, err := access.Identify(t.Context(), db, auth.Token{Issuer: source.Issuer, Claim: source.Claim, Prefix: source.Prefix, Subject: name, Groups: groups}, false)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func use(t *testing.T, db *pgxpool.Pool, source access.Provider) {
	t.Helper()
	if _, err := access.UseProviders(t.Context(), db, nil, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}, source); err != nil {
		t.Fatal(err)
	}
}

func newPlace(t *testing.T) *place {
	t.Helper()
	p := &place{T: t, dir: &memory{groups: []string{"g1"}}, db: dbtest.New(t), log: &safeBuffer{}, at: time.Now()}
	use(t, p.db, source)
	p.user = signIn(t, p.db, source, "ann", "ldap:g1")
	p.Lookups = New(Settings{DB: p.db, Directory: p.dir, ID: "d1", Prefix: "ldap:", Name: "default", Errors: &metrics.Counter{}, Log: slog.New(slog.NewTextHandler(p.log, nil))})
	p.now = func() time.Time { return p.at }
	t.Cleanup(p.Close)
	return p
}

// age makes the last lookup older, and lets the pause after an error pass.
func (p *place) age(d time.Duration) {
	p.Helper()
	p.mu.Lock()
	p.at = p.at.Add(time.Minute)
	p.mu.Unlock()
	if _, err := p.db.Exec(p.Context(), "UPDATE directory_users SET looked_at = clock_timestamp() - make_interval(secs => $1)", d.Seconds()); err != nil {
		p.Fatal(err)
	}
}

// rights is what a request of the user gets.
func (p *place) rights() string {
	p.Helper()
	if err := p.Current(p.Context(), p.user); err != nil {
		return err.Error()
	}
	u, err := access.IdentifyDirectory(p.Context(), p.db, p.user, time.Time{}, true)
	if err != nil {
		return err.Error()
	}
	return fmt.Sprint(u.Directory)
}

func (p *place) want(name, want string, asked int) {
	p.Helper()
	before := p.dir.count()
	if got := p.rights(); got != want {
		p.Errorf("%s: got %s, want %s", name, got, want)
	}
	if n := p.dir.count() - before; n != asked {
		p.Errorf("%s: the directory was asked %d times, want %d", name, n, asked)
	}
}

// Another server has another directory. It must not be asked about this user.
func TestUserOfAnotherDirectory(t *testing.T) {
	p := newPlace(t)
	p.ID = "d2"
	p.want("another directory", access.ErrNoSource.Error(), 0)
}

func TestAge(t *testing.T) {
	p := newPlace(t)
	p.want("the first request", "[ldap:g1]", 1)
	p.dir.set(func() { p.dir.groups = []string{"g2", "g3"} })
	p.want("again", "[ldap:g1]", 0)
	p.age(current - 5*time.Second)
	p.want("almost 5 minutes", "[ldap:g1]", 0)
	p.age(current)
	p.want("5 minutes", "[ldap:g2 ldap:g3]", 1)

	p.dir.set(func() { p.dir.err = directory.ErrNoAnswer })
	p.age(longest - 5*time.Second)
	p.want("no answer for almost an hour", "[ldap:g2 ldap:g3]", 1)
	p.want("the next request", "[ldap:g2 ldap:g3]", 0)
	p.age(longest)
	p.want("no answer for an hour", ErrUnavailable.Error(), 1)
	p.age(-time.Hour)
	p.want("one from the future", ErrUnavailable.Error(), 1)
	p.dir.set(func() { p.dir.err = nil })
	p.want("in the pause", ErrUnavailable.Error(), 0)
	p.mu.Lock()
	p.at = p.at.Add(p.pause)
	p.mu.Unlock()
	p.want("after the pause", "[ldap:g2 ldap:g3]", 1)
}

func TestAnswers(t *testing.T) {
	inactive := access.ErrNotActive.Error()
	for _, tt := range []struct {
		name string
		user directory.User
		err  error
		want string
		log  string // part of it. Empty: nothing is logged
	}{
		{"not found", directory.User{}, fmt.Errorf("read: %w", directory.ErrNotFound), inactive, ""},
		{"disabled", directory.User{Disabled: true, NoGroupsVisible: true}, nil, inactive, ""},
		{"expired", directory.User{Expired: true, NoGroupsVisible: true}, nil, inactive, ""},
		{"no group is visible", directory.User{NoGroupsVisible: true}, nil, "[ldap:g1]", "level=WARN msg=\"cannot look up users in the directory\" source=default reason=no_groups"},
		{"another directory", directory.User{}, fmt.Errorf("%w: %w", directory.ErrNoAnswer, &directory.OtherError{Address: "a", ID: "d2"}), "[ldap:g1]", "reason=other_directory"},
		{"search account", directory.User{}, directory.ErrSearchAccount, "[ldap:g1]", "reason=search_account"},
		{"attribute", directory.User{}, &directory.AttributeError{Name: "x"}, "[ldap:g1]", "reason=attribute"},
		{"down", directory.User{}, directory.ErrNoAnswer, "[ldap:g1]", "reason=no_answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newPlace(t)
			p.want("before", "[ldap:g1]", 1)
			p.age(10 * time.Minute)
			p.dir.set(func() { p.dir.user, p.dir.err, p.dir.groups = tt.user, tt.err, nil })
			p.want("after", tt.want, 1)
			log := p.log.take()
			if tt.log == "" && log != "" || !strings.Contains(log, tt.log) {
				t.Errorf("log: %s", log)
			}
			if tt.log != "" {
				p.age(longest)
				p.want("after an hour", ErrUnavailable.Error(), 1)
			}
		})
	}
}

// A user without any group, and a directory without any that Packstation has seen: nothing is missing.
func TestNoGroupsAtAll(t *testing.T) {
	p := newPlace(t)
	dbtest.AsOwner(t, p.db, "UPDATE users SET token_groups = NULL; UPDATE groups SET seen = false")
	p.dir.set(func() { p.dir.user.NoGroupsVisible, p.dir.groups = true, nil })
	p.want("no group", "[]", 1)
	p.age(10 * time.Minute)
	signIn(t, p.db, source, "bob", "ldap:g1")
	p.want("another user has one", "[]", 1)
	if got := p.log.take(); !strings.Contains(got, "reason=no_groups") {
		t.Errorf("log: %s", got)
	}
}

func TestSlowDirectory(t *testing.T) {
	p := newPlace(t)
	p.wait = 200 * time.Millisecond
	p.want("before", "[ldap:g1]", 1)
	p.age(10 * time.Minute)
	hold := make(chan struct{})
	p.dir.set(func() { p.dir.hold, p.dir.groups = hold, []string{"g2"} })

	begin := time.Now()
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			if got := p.rights(); got != "[ldap:g1]" {
				t.Errorf("without an answer: %s", got)
			}
		})
	}
	all.Wait()
	if d := time.Since(begin); d < p.wait || d > 10*p.wait {
		t.Errorf("the requests took %s", d)
	}
	if n := p.dir.count(); n != 2 {
		t.Errorf("asked %d times, want one for all requests", n-1)
	}
	if n := p.Outdated(); n != 1 {
		t.Errorf("%d users are outdated", n)
	}
	p.mu.Lock()
	p.at = p.at.Add(p.wait)
	p.mu.Unlock()
	begin = time.Now()
	p.rights()
	if d := time.Since(begin); d > p.wait/2 {
		t.Errorf("a later request waited for %s", d)
	}
	close(hold)
	for end := time.Now().Add(10 * time.Second); p.rights() != "[ldap:g2]" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	p.want("the answer came after the requests", "[ldap:g2]", 0)
	if n := p.Outdated(); n != 0 {
		t.Errorf("%d users are outdated", n)
	}
}

func TestLimitOfALookup(t *testing.T) {
	p := newPlace(t)
	p.limit = 50 * time.Millisecond
	p.dir.hold = make(chan struct{})
	p.want("no answer", ErrUnavailable.Error(), 1)
	if got := p.log.take(); !strings.Contains(got, "reason=no_answer") {
		t.Errorf("log: %s", got)
	}
}

func TestCloseDuringALookup(t *testing.T) {
	p := newPlace(t)
	p.dir.hold = make(chan struct{})
	done := make(chan string)
	go func() { done <- p.rights() }()
	for p.dir.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	p.Close()
	if got := <-done; got != ErrUnavailable.Error() {
		t.Errorf("got %s", got)
	}
	p.want("after it", ErrUnavailable.Error(), 0)
	if got := p.log.take(); got != "" {
		t.Errorf("log: %s", got)
	}
}

// The directory is a copy of the previous one. Its groups must not give the rights that the others had, and an earlier
// result does not count either.
func TestGroupOfThePreviousDirectory(t *testing.T) {
	p := newPlace(t)
	operator := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
		if _, err := access.AddGroup(t.Context(), tx, source, "ldap:g1", "", operator); err != nil {
			return err
		}
		_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "auditor", Group: "ldap:g1"}, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	next := source
	next.Issuer = "d2"
	use(t, p.db, next)
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
		return access.TakeOver(t.Context(), tx, next, []string{"ldap:g1"}, nil, operator)
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Current(t.Context(), p.user); !errors.Is(err, access.ErrNoSource) {
		t.Errorf("a user of the previous one: %v", err)
	}
	p.user, p.ID = signIn(t, p.db, next, "bob", "ldap:n"), "d2"
	p.dir.set(func() { p.dir.groups = []string{"n"} })
	p.want("before", "[ldap:n]", 1)
	p.dir.set(func() { p.dir.groups = []string{"n", "g1"} })
	p.age(10 * time.Minute)
	p.want("after", ErrUnavailable.Error(), 1)
	p.want("in the pause", ErrUnavailable.Error(), 0)
	log := p.log.take()
	for _, part := range []string{"level=ERROR", "reason=group_of_other_directory", "group=ldap:g1", "previous=d1", "directory=d2", "groupFilter"} {
		if !strings.Contains(log, part) {
			t.Errorf("%s is missing in the log: %s", part, log)
		}
	}

	// groupFilter leaves the group out. It gives no right then, and a rule of the policy still knows that it is unknown.
	p.age(10 * time.Minute)
	p.dir.set(func() { p.dir.groups = []string{"n"} })
	p.want("without the group", "[ldap:n]", 1)
	if p.users[p.user].refused {
		t.Error("an earlier result still does not count")
	}
	if u, err := access.IdentifyDirectory(t.Context(), p.db, p.user, time.Time{}, false); err != nil || u.Can(access.AuditRead) {
		t.Errorf("a right from the group: %+v, %v", u, err)
	}
	unknown, err := access.UnknownGroups(t.Context(), p.db, []string{"ldap:g1", "ldap:n"})
	if err != nil || len(unknown) != 1 || unknown[0].Group != "ldap:g1" || unknown[0].Reason != access.PreviousDirectory {
		t.Errorf("unknown groups: %+v, %v", unknown, err)
	}
}

// An error can be about one user, so the others do not wait after it.
func TestPauseOfOneUser(t *testing.T) {
	p := newPlace(t)
	bob := signIn(t, p.db, source, "bob")
	for _, user := range []string{p.user, bob} {
		if err := p.Current(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	}
	p.age(2 * longest)
	p.dir.set(func() { p.dir.err, p.dir.asked = directory.ErrNoAnswer, 0 })
	for _, user := range []string{p.user, bob, p.user, bob} {
		if err := p.Current(t.Context(), user); !errors.Is(err, ErrUnavailable) {
			t.Error(err)
		}
	}
	if n := p.dir.count(); n != 2 {
		t.Errorf("the directory was asked %d times, want once for each user", n)
	}
}

func TestLogAndMetrics(t *testing.T) {
	p := newPlace(t)
	p.want("before", "[ldap:g1]", 1)
	fail := func() {
		p.age(10 * time.Minute)
		p.rights()
	}
	p.dir.set(func() { p.dir.err = directory.ErrNoAnswer })
	fail()
	fail()
	if got := p.log.take(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=WARN") {
		t.Errorf("two errors: %s", got)
	}
	p.mu.Lock()
	p.at = p.at.Add(reminder)
	p.mu.Unlock()
	fail()
	if got := p.log.take(); strings.Count(got, "\n") != 1 {
		t.Errorf("after an hour: %s", got)
	}
	p.dir.set(func() { p.dir.err = &directory.AttributeError{Name: "x"} })
	fail()
	p.log.take()
	later := func(by time.Duration) {
		p.mu.Lock()
		p.at = p.at.Add(by)
		p.mu.Unlock()
	}
	for i := range 4 { // it fails now and then: one line an hour, as before
		p.dir.set(func() {
			if p.dir.err = nil; i%2 == 1 {
				p.dir.err = directory.ErrNoAnswer
			}
		})
		later(2 * time.Minute)
		fail()
	}
	if got := p.log.take(); got != "" {
		t.Errorf("every second lookup fails: %s", got)
	}
	p.dir.set(func() { p.dir.err = nil })
	later(over)
	fail()
	if got := p.log.take(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=INFO msg=\"lookups in the directory work again\" source=default reasons=[no_answer]") {
		t.Errorf("it works again: %s", got)
	}
	fail()
	p.dir.set(func() { p.dir.err = &directory.AttributeError{Name: "x"} })
	fail()
	if got := p.log.take(); got != "" { // this is about one user, so another one with success does not end it
		t.Errorf("the same problem of one user: %s", got)
	}
	sources := &Sources{}
	sources.Add(p.Lookups)
	central := &metrics.Central{DB: p.db, Failed: &metrics.Counter{}, Outdated: sources.Outdated, Lookups: p.Errors, Log: p.Lookups.Log}
	response := httptest.NewRecorder()
	metrics.Handler(central.Write).ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	page := response.Body.String()
	for _, line := range []string{
		`packstation_directory_users_outdated{source="default"} 1`,
		`packstation_directory_lookup_errors_total{source="default",reason="no_answer"} 5`,
		`packstation_directory_lookup_errors_total{source="default",reason="attribute"} 2`,
		`packstation_directory_lookup_errors_total{source="default",reason="database"} 0`,
	} {
		if !strings.Contains(page, line+"\n") {
			t.Errorf("%s is missing in %s", line, page)
		}
	}
	p.mu.Lock()
	p.at = p.at.Add(current)
	p.mu.Unlock()
	if n := p.Outdated(); n != 0 {
		t.Errorf("%d users are outdated without a request", n)
	}
	signIn(t, p.db, source, "bob")
	p.user = signIn(t, p.db, source, "bob")
	p.rights()
	if len(p.users) != 1 {
		t.Errorf("%d users are in memory", len(p.users))
	}
}

// Somebody who has left sends no requests, but may still know a token.
func TestAskResponsible(t *testing.T) {
	p := newPlace(t)
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	account := func(name string, valid time.Duration, users ...string) (account, token string) {
		t.Helper()
		err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
			a, err := access.AddService(t.Context(), tx, name, "", access.Limit{Users: users}, by)
			if err != nil || valid == 0 {
				return err
			}
			made, _, err := access.AddToken(t.Context(), tx, a.ID, access.NewToken{Name: "ci", Destination: access.Central, ExpiresAt: time.Now().Add(valid)}, by)
			account, token = a.ID, made.ID
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return account, token
	}
	bob, eve, dan := signIn(t, p.db, source, "bob"), signIn(t, p.db, source, "eve"), signIn(t, p.db, source, "dan")
	for _, user := range []string{p.user, bob, eve, dan} {
		if err := p.Current(t.Context(), user); err != nil {
			t.Fatal(err)
		}
	}
	first, token := account("first", time.Hour, p.user, bob)
	account("second", time.Hour, bob)
	account("without-token", 0, eve) // and nobody named dan
	ask := func(what string, asked int) {
		t.Helper()
		before := p.dir.count()
		if err := p.AskResponsible(t.Context()); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if n := p.dir.count() - before; n != asked {
			t.Errorf("%s: asked %d times, want %d", what, n, asked)
		}
		if n := p.Outdated(); n != 0 {
			t.Errorf("%s: %d users are outdated, but none sent a request", what, n)
		}
	}
	state := func(user string) (state string) {
		t.Helper()
		if err := p.db.QueryRow(t.Context(), "SELECT state FROM directory_users WHERE user_id = $1", user).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}

	p.age(23 * time.Hour)
	ask("less than a day", 0)
	p.age(25 * time.Hour)
	p.dir.set(func() { p.dir.err = directory.ErrNoAnswer })
	p.log.take()
	ask("no answer", 2)
	ask("both are in the pause", 0)
	if got := p.log.take(); strings.Count(got, "\n") != 1 {
		t.Errorf("no answer: %s", got)
	}
	p.age(25 * time.Hour)
	p.dir.set(func() { p.dir.err = &directory.AttributeError{Name: "x"} })
	ask("a problem of one user does not stop the others", 2)

	p.age(25 * time.Hour)
	p.dir.set(func() { p.dir.err, p.dir.most = directory.ErrNotFound, 0 })
	ask("they have left", 2)
	if a, b, e := state(p.user), state(bob), state(eve); a != "not_found" || b != "not_found" || e != "active" {
		t.Errorf("ann %s, bob %s, eve %s", a, b, e)
	}
	if p.dir.most != 1 {
		t.Errorf("%d at the same time", p.dir.most)
	}
	ask("the answer is new", 0)

	p.wait = time.Millisecond // of a request. This is none.
	p.age(25 * time.Hour)
	p.dir.set(func() { p.dir.err, p.dir.hold = nil, make(chan struct{}) })
	hold := p.dir.hold
	time.AfterFunc(100*time.Millisecond, func() { close(hold) })
	ask("a slow directory", 2)
	if a, b := state(p.user), state(bob); a != "active" || b != "active" {
		t.Errorf("they are back: ann %s, bob %s", a, b)
	}

	p.age(25 * time.Hour)
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error { return access.RevokeToken(t.Context(), tx, first, token, by) }); err != nil {
		t.Fatal(err)
	}
	ask("only one account has a token", 1)
	p.age(-time.Hour)
	ask("the clock was set back", 1)
	dbtest.AsOwner(t, p.db, "UPDATE service_tokens SET expires_at = clock_timestamp()")
	p.age(25 * time.Hour)
	ask("the token has expired", 0)
}

// The groups of one user can be too deep, for example. That is the same error as for a directory that is down.
func TestOneUserDoesNotStopTheOthers(t *testing.T) {
	p := newPlace(t)
	users := []string{p.user}
	for _, name := range []string{"bob", "eve", "dan", "kim", "lea"} {
		users = append(users, signIn(t, p.db, source, name))
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
		a, err := access.AddService(t.Context(), tx, "builds", "", access.Limit{Users: users}, by)
		if err != nil {
			return err
		}
		_, _, err = access.AddToken(t.Context(), tx, a.ID, access.NewToken{Name: "ci", Destination: access.Central, ExpiresAt: time.Now().Add(time.Hour)}, by)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	asked := []string{}
	fails, problem := func() bool { return true }, directory.ErrNoAnswer
	p.Directory = answers(func(id string) error {
		asked = append(asked, id)
		if fails() {
			return problem
		}
		return directory.ErrNotFound
	})
	round := func() {
		t.Helper()
		asked = asked[:0]
		if err := p.AskResponsible(t.Context()); err != nil {
			t.Fatal(err)
		}
		p.age(time.Hour)
	}

	first := map[string]bool{}
	for range 30 {
		round()
		if len(asked) != failures {
			t.Fatalf("no answer: asked about %q, want %d users", asked, failures)
		}
		first[asked[0]] = true
	}
	if len(first) < 2 {
		t.Error("each round begins with the same user")
	}

	problem = &directory.AttributeError{Name: "x"}
	round()
	if len(asked) != len(users) {
		t.Errorf("a problem of each user: asked about %q, want all %d", asked, len(users))
	}
	problem = directory.ErrNoAnswer

	fails = func() bool { return len(asked)%failures != 0 }
	round()
	if len(asked) != len(users) {
		t.Errorf("never %d errors in a row: asked about %q, want all %d", failures, asked, len(users))
	}

	// While the first one of the next round waits for an answer, all others send a request.
	fails = func() bool {
		if len(asked) == 1 {
			for _, user := range users {
				if err := p.db.QueryRow(t.Context(), "SELECT subject FROM users WHERE id = $1 AND subject <> $2", user, asked[0]).Scan(new(string)); err == nil {
					_ = p.Current(t.Context(), user)
				}
			}
		}
		return false
	}
	p.age(25 * time.Hour)
	round()
	if slices.Sort(asked); !slices.Equal(asked, []string{"ann", "bob", "dan", "eve", "kim", "lea"}) {
		t.Errorf("requests during the round: asked about %q, want each user once", asked)
	}
}

type answers func(id string) error

func (a answers) Read(_ context.Context, id string) (directory.User, []string, error) {
	return directory.User{}, nil, a(id)
}
