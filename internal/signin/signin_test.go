package signin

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
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/session"
)

const (
	right = "the right password"
	step  = 150 * time.Millisecond
	jane  = "0f8fad5b-d9cb-469f-a165-70867728950e"
	eve   = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
)

type entry struct {
	directory.User
	groups []string
}

// memory is a directory that a test can change.
type memory struct {
	mu     sync.Mutex
	users  map[string]*entry // by username
	groups []string          // that can be found
	names  map[string]string // of groups
	sent   []string          // the entries for which a password came
	places chan struct{}
	early  bool // the directory was asked without a place

	find, check, read, group error         // instead of an answer
	slow                     time.Duration // before the answer to a password
	during, reading          func()        // when a password is checked, and when the user is read after it
	searching                func()        // when an old group is searched
	searched                 []string      // the IDs of these groups
	most                     int           // groups that ReadGroups had to read at once
}

func (m *memory) Place(ctx context.Context) (func(), error) {
	select {
	case m.places <- struct{}{}:
		return func() { <-m.places }, nil
	case <-ctx.Done():
		return nil, directory.ErrNoAnswer
	}
}

func (m *memory) Find(_ context.Context, username string) (directory.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.early = m.early || len(m.places) == 0
	if m.find != nil {
		return directory.User{}, m.find
	}
	if u := m.users[strings.ToLower(strings.TrimSpace(username))]; u != nil {
		return u.User, nil
	}
	return directory.User{}, directory.ErrNotFound
}

func (m *memory) byID(id string) *entry {
	for _, u := range m.users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (m *memory) CheckPassword(ctx context.Context, id, password string) (time.Time, error) {
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > 15*time.Second {
		return time.Time{}, errors.New("a password needs its own time limit")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.check != nil && errors.Is(m.check, directory.ErrNotSent) {
		return time.Time{}, m.check
	}
	m.early = m.early || len(m.places) == 0
	m.sent = append(m.sent, id)
	time.Sleep(m.slow)
	if m.during != nil {
		m.during()
	}
	if m.check != nil {
		return time.Time{}, m.check
	}
	if password != right {
		return time.Time{}, directory.ErrPassword
	}
	return m.byID(id).PasswordChanged, nil
}

func (m *memory) ReadForSignIn(_ context.Context, id string) (directory.User, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reading != nil {
		m.reading()
	}
	if m.read != nil {
		return directory.User{}, nil, m.read
	}
	if u := m.byID(id); u != nil {
		return u.User, u.groups, nil
	}
	return directory.User{}, nil, directory.ErrNotFound
}

func (m *memory) ReadGroup(_ context.Context, id string) (directory.Group, error) {
	m.searched = append(m.searched, id)
	if m.searching != nil {
		m.searching()
	}
	if m.group != nil {
		return directory.Group{}, m.group
	}
	if slices.Contains(m.groups, id) {
		return directory.Group{ID: id, Name: m.names[id], DN: "CN=" + m.names[id] + ",OU=Lab,DC=example"}, nil
	}
	return directory.Group{}, directory.ErrNotFound
}

func (m *memory) AnyGroup(_ context.Context, ids []string, progress func([]string)) (string, error) {
	for part := range slices.Chunk(ids, 2) {
		m.searched = append(m.searched, part...)
		if m.searching != nil {
			m.searching()
		}
		if m.group != nil {
			return "", m.group
		}
		for _, id := range part {
			if slices.Contains(m.groups, id) {
				return id, nil
			}
		}
		progress(part)
	}
	return "", nil
}

func (m *memory) ReadGroups(_ context.Context, ids []string) (found []directory.Group, err error) {
	m.most = max(m.most, len(ids))
	for _, id := range ids {
		if slices.Contains(m.groups, id) {
			found = append(found, directory.Group{ID: id, Name: m.names[id], DN: "CN=" + m.names[id] + ",OU=Lab,DC=example"})
		}
	}
	if len(ids) == 0 { // nothing to ask for
		return nil, nil
	}
	return found, m.group
}

func (m *memory) SearchGroups(_ context.Context, text string) (found []directory.Group, more bool, err error) {
	for _, id := range m.groups {
		if strings.Contains(m.names[id], text) {
			found = append(found, directory.Group{ID: id, Name: m.names[id], DN: "CN=" + m.names[id] + ",OU=Lab,DC=example"})
		}
	}
	return found, len(found) > 2, m.group
}

type place struct {
	*Users
	*testing.T
	dir *memory
	db  *pgxpool.Pool
	log *bytes.Buffer
}

func provider(id string) access.Provider {
	return access.Provider{Issuer: id, Claim: "entryUUID", Prefix: "ldap:", Directory: true}
}

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}

func (p *place) use(id string) {
	p.Helper()
	if _, err := access.UseProviders(p.Context(), p.db, nil, operator, provider(id)); err != nil {
		p.Fatal(err)
	}
}

func newPlace(t *testing.T) *place {
	t.Helper()
	p := &place{T: t, db: dbtest.New(t), log: &bytes.Buffer{}, dir: &memory{places: make(chan struct{}, 4), users: map[string]*entry{
		"jane": {directory.User{ID: jane, Name: "Jane", Emails: []string{"jane@example"}, PasswordChanged: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, []string{"g1"}},
		"eve":  {directory.User{ID: eve, Name: "Eve"}, nil},
	}}}
	p.use("d1")
	if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	p.start("d1", nil)
	t.Cleanup(func() {
		if p.dir.early {
			t.Error("the directory was asked without a place")
		}
	})
	return p
}

// start is a start of the server: what was in memory is lost.
func (p *place) start(id string, now func() time.Time) {
	p.Helper()
	key, err := access.KnownKey(p.Context(), p.db)
	if err != nil {
		p.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(p.log, nil))
	p.Users = New(Settings{
		DB: p.db, Directory: p.dir, Provider: provider(id), Key: key, Name: "default", Errors: &metrics.Counter{}, Log: log, Now: now,
		Sessions: &session.Sessions{Store: session.Database{Pool: p.db}, Idle: time.Hour, Max: time.Hour, Directory: func(string) bool { return true }, Log: log},
		Domain: &attempts.Domain{Configured: attempts.Rules{Attempts: 3, Quiet: time.Hour}, Log: log, Lockout: func(context.Context) (directory.Lockout, error) {
			return directory.Lockout{Threshold: 10, Window: time.Minute}, nil
		}},
	})
	p.step = step
}

func (p *place) signIn(username, password, known, ip string) (Result, string) {
	p.Helper()
	r, err := p.SignIn(p.Context(), Attempt{Username: username, Password: password, Known: known}, audit.Source{IP: ip, CorrelationID: "corr"})
	var no *RefusedError
	var wait *WaitError
	switch {
	case err == nil:
		return r, "ok"
	case errors.As(err, &no) && no.Wait > 0:
		return r, "wait: " + no.Reason
	case errors.As(err, &no):
		return r, no.Reason
	case errors.As(err, &wait):
		return r, "limit"
	case errors.Is(err, ErrUnavailable):
		return r, "unavailable"
	}
	return r, "error: " + err.Error()
}

func (p *place) want(what, username, password, known, ip, want string) Result {
	p.Helper()
	r, got := p.signIn(username, password, known, ip)
	if got != want {
		p.Errorf("%s: got %q, want %q", what, got, want)
	}
	return r
}

func (p *place) text(sql string, args ...any) (s string) {
	p.Helper()
	if err := p.db.QueryRow(p.Context(), sql, args...).Scan(&s); err != nil {
		p.Fatal(err)
	}
	return s
}

func (p *place) used() string {
	p.Helper()
	return p.text("SELECT coalesce(string_agg(used || ' ' || strangers || ' ' || (until > clock_timestamp()), ','), '') FROM directory_attempts WHERE entry = $1", jane)
}

const (
	wrongPassword = "wrong password"
	notThere      = "not in the directory"
)

func TestSignIn(t *testing.T) {
	p := newPlace(t)
	p.want("wrong", "jane", "x", "", "192.0.2.1", wrongPassword)
	if n := p.text("SELECT count(*)::text FROM users"); n != "0" {
		t.Errorf("%s users after a wrong password", n)
	}
	r := p.want("right", "JANE", right, "", "192.0.2.1", "ok")
	if r.ID == "" || r.Known == "" || r.Session.UserID == "" || r.Session.PasswordChanged.IsZero() {
		t.Errorf("result: %+v", r)
	}
	if got := p.text("SELECT concat_ws(' ', issuer, claim, subject, name, username, email, array_to_string(token_groups, ','), (SELECT state FROM directory_users WHERE user_id = id), used_at IS NOT NULL) FROM users"); got != "d1 entryUUID "+jane+" Jane jane jane@example ldap:g1 active t" {
		t.Errorf("user: %s", got)
	}
	if s, err := p.Sessions.Open(t.Context(), r.ID, false); err != nil || s.UserID != r.Session.UserID || !s.Created.Equal(r.Session.Created) {
		t.Errorf("session: %+v, %v", s, err)
	}
	if got := p.used(); got != "1 1 false" {
		t.Errorf("attempts: %s", got)
	}

	// The next session replaces the one of this browser.
	if _, err := p.SignIn(t.Context(), Attempt{Username: "jane", Password: right, Session: r.ID}, audit.Source{IP: "192.0.2.1", CorrelationID: "corr"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Sessions.Open(t.Context(), r.ID, false); !errors.Is(err, session.ErrEnded) {
		t.Errorf("the earlier session: %v", err)
	}
	p.want("wrong, and correct ones in between take back nothing", "jane", "secret typed", "", "192.0.2.1", "wait: "+wrongPassword)
	if got := p.text("SELECT string_agg(concat_ws(' ', action, result, actor_name, actor_username, reason), ', ' ORDER BY seq) FROM audit_events WHERE actor_type = 'user'"); got != "session.create ok Jane jane, session.create ok Jane jane, session.create refused Jane jane wrong password" {
		t.Errorf("events: %s", got)
	}
	if got := p.text("SELECT string_agg(audit_events::text, ' ') FROM audit_events") + p.log.String(); strings.Contains(got, "secret typed") || strings.Contains(got, right) {
		t.Errorf("a password was recorded: %s", got)
	}
}

func count(yes bool) int {
	if yes {
		return 1
	}
	return 0
}

// Whatever the reason is, a stranger sees the same, and at the same time.
func TestRefusedAlike(t *testing.T) {
	const step = 600 * time.Millisecond // half of it is the room for a busy computer
	for name, tt := range map[string]struct {
		change func(*place)
		user   string
		reason string
		sent   int
	}{
		"unknown":          {nil, "nobody", notThere, 0},
		"two entries":      {func(p *place) { p.dir.find = directory.ErrAmbiguous }, "jane", "more than one entry has this username", 0},
		"partly readable":  {func(p *place) { p.dir.find = &directory.AttributeError{Name: "userAccountControl"} }, "jane", "the entry of the user cannot be read completely", 0},
		"wrong":            {nil, "jane", wrongPassword, 1},
		"slow":             {func(p *place) { p.dir.slow = step + step*2/3 }, "jane", wrongPassword, 1},
		"disabled":         {func(p *place) { p.dir.users["jane"].Disabled = true }, "jane", "the user is disabled in the directory", 0},
		"expired":          {func(p *place) { p.dir.users["jane"].Expired = true }, "jane", "the user is expired in the directory", 0},
		"has to change it": {func(p *place) { p.dir.users["jane"].MustChange = true }, "jane", "the password has to be changed in the directory", 0},
		"no answer":        {func(p *place) { p.dir.check = directory.ErrNoAnswer }, "jane", "the directory did not answer", 1},
		"no connection":    {func(p *place) { p.dir.check = fmt.Errorf("%w: %w", directory.ErrNotSent, directory.ErrNoAnswer) }, "jane", "the password was not checked", 0},
		"empty":            {func(p *place) { p.dir.check = fmt.Errorf("%w: %w", directory.ErrNotSent, directory.ErrPassword) }, "jane", "the password cannot be one", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPlace(t)
			p.step = step
			if tt.change != nil {
				tt.change(p)
			}
			began := time.Now()
			_, err := p.SignIn(t.Context(), Attempt{Username: tt.user, Password: "x"}, audit.Source{IP: "192.0.2.1", CorrelationID: "corr"})
			took := time.Since(began)
			no := (*RefusedError)(nil)
			if !errors.As(err, &no) || no.Reason != tt.reason || no.Wait != 0 {
				t.Errorf("got %v", err)
			}
			if late := took % step; late > step/2 || took < step {
				t.Errorf("the answer came after %s", took)
			}
			if len(p.dir.sent) != tt.sent {
				t.Errorf("%d passwords were sent, want %d", len(p.dir.sent), tt.sent)
			}
			if n := p.text("SELECT count(*)::text FROM users"); n != "0" {
				t.Errorf("%s users", n)
			}
			if got := p.text("SELECT count(*)::text FROM directory_attempts WHERE used > 0"); got != fmt.Sprint(tt.sent) {
				t.Errorf("%s attempts are counted", got)
			}
			page := httptest.NewRecorder()
			metrics.Handler((&metrics.Central{DB: p.db, Failed: &metrics.Counter{}, Passwords: p.Errors, Log: slog.New(slog.DiscardHandler)}).Write).ServeHTTP(page, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
			for reason, n := range map[string]int{"no_answer": count(name == "no answer"), "not_sent": count(name == "no connection" || name == "partly readable")} {
				if line := fmt.Sprintf("packstation_directory_password_errors_total{source=\"default\",reason=%q} %d\n", reason, n); !strings.Contains(page.Body.String(), line) {
					t.Errorf("%s is missing", line)
				}
			}
		})
	}
}

// The limits, for a username that exists and for one that does not.
func TestLimitsShowNothing(t *testing.T) {
	p := newPlace(t)
	for i := range 4 {
		for name, reason := range map[string]string{"jane": wrongPassword, "nobody": notThere} {
			if i >= 2 && name == "jane" {
				reason = attempts.ErrNoneLeft.Error()
			}
			if i >= 1 {
				reason = "wait: " + reason // it is the second one of a stranger, so there is none left
			}
			p.want(fmt.Sprintf("%s, %d", name, i), name, "x", "", fmt.Sprintf("192.0.2.%d", i), reason)
		}
	}
	if len(p.dir.sent) != 2 {
		t.Errorf("%d passwords were sent for strangers", len(p.dir.sent))
	}
	p.want("the right one from a stranger", "jane", right, "", "192.0.2.9", "wait: "+attempts.ErrNoneLeft.Error())
	p.start("d1", nil)
	p.want("after a restart", "jane", right, "", "192.0.2.9", attempts.ErrNoneLeft.Error())

	for i := range attempts.Free { // the case makes no difference
		p.want("in small letters", []string{"nobody", "NOBODY"}[i%2], "x", "", "192.0.2.50", []string{notThere, "wait: " + notThere}[min(i, 1)])
	}
	p.want("too many", "Nobody", "x", "", "192.0.2.50", "limit")

	// One network, many names.
	for i := range 200 {
		if _, got := p.signIn(fmt.Sprintf("nobody%d", i), "x", "", "198.51.100.1"); got == "limit" {
			if i != 100 {
				t.Errorf("the limit of the network came after %d", i)
			}
			break
		}
		p.step = time.Nanosecond
	}
	p.want("somebody else from there", "eve", right, "", "198.51.100.1", "limit")
	p.want("somebody else", "eve", right, "", "198.51.100.2", "ok")
}

// An attempt that is not checked says how long the wait really is, and the same for a username that does not exist.
func TestLongerWait(t *testing.T) {
	p := newPlace(t)
	known := p.want("eve", "eve", right, "", "192.0.2.1", "ok").Known
	wait := func(username, known, ip string) time.Duration {
		_, err := p.SignIn(t.Context(), Attempt{Username: username, Password: "x", Known: known}, audit.Source{IP: ip, CorrelationID: "corr"})
		if e := (*WaitError)(nil); errors.As(err, &e) {
			return e.Wait
		}
		return 0
	}
	for i, name := range []string{"jane", "nobody"} {
		stranger, employee := fmt.Sprintf("192.0.2.%d", 10+i), fmt.Sprintf("192.0.2.%d", 20+i)
		for range attempts.Free {
			p.signIn(name, "x", "", stranger)
		}
		if got := wait(name, "", stranger); got < 59*time.Minute || got > time.Hour {
			t.Errorf("%s: %s", name, got)
		}
		for range attempts.Free {
			p.signIn(name, "x", known, employee)
		}
		if got := wait(name, known, employee); got < 59*time.Minute || got > time.Hour {
			t.Errorf("%s, in the browser of somebody else: %s", name, got)
		}
		p.start("d1", nil)
	}

	// The wait for the username is almost over, but the short one is not.
	for _, name := range []string{"jane", "nobody"} {
		var later time.Duration
		p.start("d1", func() time.Time { return time.Now().Add(later) })
		for range attempts.Free {
			p.signIn(name, "x", "", "192.0.2.30")
		}
		later = time.Hour - 3*time.Second
		_, err := p.SignIn(t.Context(), Attempt{Username: name, Password: "x"}, audit.Source{IP: "192.0.2.30", CorrelationID: "corr"})
		if no := (*RefusedError)(nil); !errors.As(err, &no) || no.Wait < 8*time.Second || no.Wait > 10*time.Second {
			t.Errorf("%s, at the end of the wait: %v, %+v", name, err, no)
		}
	}
	p.start("d1", nil)

	// The longer wait only shows where this username was tried.
	p.step = time.Nanosecond
	for range attempts.Free {
		for _, name := range []string{"jane", "nobody"} {
			p.signIn(name, "x", "", "192.0.2.40")
			p.signIn(name, "x", known, "192.0.2.41")
		}
	}
	for i := range 100 {
		p.signIn(fmt.Sprintf("nobody%d", i), "x", "", "198.51.100.1")
	}
	for range attempts.Free {
		p.signIn("other", "x", known, "198.51.100.2")
	}
	for _, name := range []string{"jane", "nobody", "somebody"} {
		if got := wait(name, "", "198.51.100.1"); got <= 0 || got > 5*time.Second {
			t.Errorf("%s, from another network: %s", name, got)
		}
		if got := wait(name, known, "198.51.100.2"); got <= 0 || got > 5*time.Second {
			t.Errorf("%s, in another browser: %s", name, got)
		}
	}
}

func TestKnownBrowser(t *testing.T) {
	p := newPlace(t)
	janes := p.want("jane", "jane", right, "", "192.0.2.1", "ok").Known
	eves := p.want("eve", "eve", right, "", "192.0.2.1", "ok").Known
	for range attempts.Free + 2 { // a success counts for nothing
		p.want("again", "jane", right, janes, "192.0.2.1", "ok")
		p.want("with the browser of somebody else", "jane", right, eves, "192.0.2.4", "ok")
	}
	p.want("stranger", "jane", "x", "", "192.0.2.2", wrongPassword)
	p.want("stranger", "jane", "x", "", "192.0.2.2", "wait: "+wrongPassword)
	for range attempts.Free - 2 {
		p.want("stranger", "jane", "x", "", "192.0.2.2", "wait: "+attempts.ErrNoneLeft.Error())
	}
	p.want("too many from here", "jane", "x", "", "192.0.2.2", "limit")
	p.want("the browser of somebody else", "jane", right, eves, "192.0.2.3", "wait: "+attempts.ErrNoneLeft.Error())
	end := "AA"
	if janes[len(janes)-2] == 'A' {
		end = "BA" // it has to be another cookie each time. The last character alone is not enough: it has bits that nobody reads.
	}
	p.want("no real cookie", "jane", right, janes[:len(janes)-2]+end, "192.0.2.3", "wait: "+attempts.ErrNoneLeft.Error())
	p.want("her own browser", "jane", right, janes, "192.0.2.2", "ok")

	// A success forgets the failed attempts from before.
	p.start("d1", nil)
	p.Domain.Configured.Attempts = 8
	dbtest.AsOwner(t, p.db, "DELETE FROM directory_attempts")
	for _, wrong := range []int{attempts.Free - 1, 2} {
		for range wrong {
			p.want("wrong", "jane", "x", janes, "192.0.2.1", wrongPassword)
		}
		if wrong > 2 {
			p.want("right", "jane", right, janes, "192.0.2.1", "ok")
		}
	}
	dbtest.AsOwner(t, p.db, "DELETE FROM directory_attempts")

	// A cookie gives no way around the limits for strangers, and says nothing about the username.
	p.start("d1", nil)
	p.step = time.Nanosecond
	for name := range map[string]bool{"jane": true, "nobody": true} {
		var got string
		for range attempts.Free + 1 {
			_, got = p.signIn(name, "x", eves, "192.0.2.77")
		}
		if got != "limit" {
			t.Errorf("%s with the cookie of somebody else: %s", name, got)
		}
		p.want("the same without it", name, "x", "", "192.0.2.77", "limit")
		p.start("d1", nil)
		p.step = time.Nanosecond
	}
}

func TestDirectoryIsDown(t *testing.T) {
	for name, change := range map[string]func(*place){
		"find": func(p *place) { p.dir.find = directory.ErrNoAnswer },
		"top entry": func(p *place) {
			p.dir.find = fmt.Errorf("%w: %w", directory.ErrNoAnswer, &directory.AttributeError{Name: "entryUUID"})
		},
		"read": func(p *place) { p.dir.read = directory.ErrNoAnswer },
		"rules": func(p *place) {
			p.Domain.Lockout = func(context.Context) (directory.Lockout, error) { return directory.Lockout{}, directory.ErrNoAnswer }
		},
		"full": func(p *place) {
			for range cap(p.dir.places) {
				p.dir.places <- struct{}{}
			}
		},
		"no groups are visible": func(p *place) {
			p.want("before", "jane", right, "", "192.0.2.1", "ok")
			p.dir.users["jane"].NoGroupsVisible, p.dir.users["jane"].groups = true, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPlace(t)
			change(p)
			began := time.Now()
			for range attempts.Free + 2 { // it is not the fault of the person, so there is no limit
				p.want("down", "jane", right, "", "192.0.2.1", "unavailable")
				if name == "full" {
					if d := time.Since(began); d > 2*placeWait {
						t.Errorf("it waited for %s", d)
					}
					break
				}
			}
		})
	}
}

// What the directory says after the password counts, not what it said before.
func TestChangeDuringASignIn(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*place)
		want   string
	}{
		"disabled":    {func(p *place) { p.dir.users["jane"].Disabled = true }, "the user is disabled in the directory"},
		"removed":     {func(p *place) { delete(p.dir.users, "jane") }, "the user is not in the directory any more"},
		"must change": {func(p *place) { p.dir.users["jane"].MustChange = true }, "the password has to be changed in the directory"},
		"blocked":     {func(p *place) { dbtest.AsOwner(p.T, p.db, "UPDATE users SET blocked_at = now()") }, "the user is blocked, not active in the directory any more, or has a new password"},
		"a later lookup says no": {func(p *place) {
			dbtest.AsOwner(p.T, p.db, "UPDATE directory_users SET state = 'disabled', looked_at = clock_timestamp()")
		}, "the user is blocked, not active in the directory any more, or has a new password"},
		"other directory": {func(p *place) {
			dbtest.AsOwner(p.T, p.db, "UPDATE sources SET claim = NULL")
		}, "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPlace(t)
			p.want("before", "jane", right, "", "192.0.2.1", "ok")
			sessions := p.text("SELECT count(*)::text FROM sessions")
			done := false
			p.dir.reading = func() { tt.change(p); done = true }
			p.want("after", "jane", right, "", "192.0.2.1", tt.want)
			if got := p.text("SELECT count(*)::text FROM sessions"); got != sessions || !done {
				t.Errorf("%s sessions, before %s", got, sessions)
			}
		})
	}
}

// The password can be checked by one server and the user read from another one, and one of them does not have the new
// password yet. The person can sign in, and the next lookup decides.
func TestServersWithTwoDates(t *testing.T) {
	before, after := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	for _, dates := range [][2]time.Time{{before, after}, {after, before}, {before, {}}, {{}, before}, {{}, {}}} {
		p := newPlace(t)
		p.dir.users["jane"].PasswordChanged = dates[0]
		p.dir.reading = func() { p.dir.users["jane"].PasswordChanged = dates[1] }
		r := p.want("sign-in", "jane", right, "", "192.0.2.1", "ok")
		if !r.Session.PasswordChanged.Equal(dates[0]) {
			t.Errorf("%v: the session has %s", dates, r.Session.PasswordChanged)
		}
		if u, err := access.IdentifyDirectory(t.Context(), p.db, r.Session.UserID, r.Session.PasswordChanged, false); err != nil {
			t.Errorf("%v: the first request: %+v, %v", dates, u, err)
		}
	}
}

// Another policy than the one of the domain can lock this user earlier.
func TestUserWithAPolicyOfTheirOwn(t *testing.T) {
	begin := func(attempts int) (*place, string) {
		p := newPlace(t)
		p.Domain.Configured.Attempts = attempts
		known := p.want("jane", "jane", right, "", "192.0.2.1", "ok").Known
		p.dir.users["jane"].OwnPolicy, p.dir.sent = true, nil
		return p, known
	}
	none, wait := attempts.ErrNoneLeft.Error(), "wait: "
	sent := func(p *place, want int) {
		t.Helper()
		if len(p.dir.sent) != want {
			t.Errorf("%d passwords were sent, want %d", len(p.dir.sent), want)
		}
	}

	p, known := begin(5)
	for name, reason := range map[string]string{"jane": wrongPassword, "nobody": notThere} {
		p.want("the first one of a stranger, "+name, name, "x", "", "198.51.100.1", reason)
	}
	for name, reason := range map[string]string{"jane": none, "nobody": notThere} {
		p.want("the same waiting time for both, "+name, name, "x", "", "198.51.100.1", wait+reason)
	}
	sent(p, 1)
	p.want("the known browser", "jane", right, known, "192.0.2.1", "ok")
	p.want("wrong in the known browser", "jane", "x", known, "192.0.2.1", wrongPassword)
	p.want("nothing is left", "jane", right, known, "192.0.2.1", none)
	sent(p, 3)

	p, known = begin(5)
	p.want("the known browser first", "jane", "x", known, "192.0.2.1", wrongPassword)
	p.want("one for a stranger", "jane", "x", "", "198.51.100.1", wrongPassword)
	p.want("no more for a stranger", "jane", right, "", "198.51.100.1", wait+none)
	p.want("no more for the known browser", "jane", right, known, "192.0.2.1", none)
	sent(p, 2)

	p, known = begin(1)
	p.want("the domain allows less", "jane", "x", "", "198.51.100.1", wait+wrongPassword)
	p.want("the domain allows less", "jane", right, known, "192.0.2.1", wait+none)
	sent(p, 1)
}

// What somebody types wrong in a browser that is known is not shown to strangers.
func TestMistakesInAKnownBrowser(t *testing.T) {
	p := newPlace(t)
	known := p.want("jane", "jane", right, "", "192.0.2.1", "ok").Known
	p.want("wrong", "jane", "x", known, "192.0.2.1", wrongPassword)
	p.want("wrong again", "jane", "x", known, "192.0.2.1", wrongPassword)
	for name, reason := range map[string]string{"jane": wrongPassword, "nobody": notThere} {
		p.want("the first one of a stranger, "+name, name, "x", "", "198.51.100.1", reason)
	}
	p.want("the known browser sees the attempt of the stranger", "jane", "x", known, "192.0.2.1", "wait: "+attempts.ErrNoneLeft.Error())
	for name, reason := range map[string]string{"jane": attempts.ErrNoneLeft.Error(), "nobody": notThere} {
		p.want("the second one of a stranger, "+name, name, "x", "", "198.51.100.1", "wait: "+reason)
	}
}

// A blocked person cannot come back with a new account that has the same address. The log and the audit trail name the new one.
func TestNewAccountOfABlockedPerson(t *testing.T) {
	p := newPlace(t)
	p.want("jane", "jane", right, "", "192.0.2.1", "ok")
	dbtest.AsOwner(t, p.db, "UPDATE users SET blocked_at = now()")
	p.dir.users["eve"].Emails = p.dir.users["jane"].Emails
	_, err := p.SignIn(t.Context(), Attempt{Username: "eve", Password: right}, audit.Source{IP: "192.0.2.2", CorrelationID: "corr"})
	no := (*RefusedError)(nil)
	if !errors.As(err, &no) || no.UserID == "" || no.UserID != p.text("SELECT id FROM users WHERE name = 'Eve'") {
		t.Errorf("got %+v, %v", no, err)
	}
	if got := p.text("SELECT string_agg(actor_name || ' ' || reason, ', ') FROM audit_events WHERE action = 'session.create' AND result = 'refused'"); got != "Eve "+no.Reason {
		t.Errorf("recorded: %s", got)
	}
}

// A directory finds the same user with many spellings, and each has limits of its own.
func TestEventsOfOneUser(t *testing.T) {
	p := newPlace(t)
	now := time.Now()
	p.start("d1", func() time.Time { return now })
	p.step = time.Nanosecond
	p.want("the first sign-in", "jane", right, "", "192.0.2.1", "ok")
	p.want("the first sign-in of another user", "eve", right, "", "192.0.2.1", "ok")
	events := func(name string) string { // that did not reach the directory, and that did, each with the notes about the log
		return p.text(`SELECT concat_ws(' ', count(*) FILTER (WHERE NOT sent), count(*) FILTER (WHERE reason LIKE '%did not reach the directory are only in the log.'),
			count(*) FILTER (WHERE sent), count(*) FILTER (WHERE reason LIKE '%that reached the directory are only in the log.'))
			FROM (SELECT reason, reason LIKE $2 || '%' AS sent FROM audit_events WHERE action = 'session.create' AND result = 'refused' AND actor_name = $1) e`, name, wrongPassword)
	}
	ip := 0
	try := func(n int) {
		for range n {
			ip++
			if _, got := p.signIn(strings.Repeat(" ", 1+ip/10)+"jane", "x", "", fmt.Sprintf("198.51.%d.%d", ip>>8, ip&255)); !strings.Contains(got, wrongPassword) && !strings.Contains(got, attempts.ErrNoneLeft.Error()) {
				t.Fatalf("attempt %d: %s", ip, got)
			}
		}
	}
	try(maxEvents + 1) // the first 2 reach the directory
	if got := events("Jane"); got != fmt.Sprint(maxEvents-1, " 0 2 0") {
		t.Errorf("before the limit: %s", got)
	}
	try(maxEvents)
	if got := events("Jane"); got != fmt.Sprint(maxEvents, " 1 2 0") {
		t.Errorf("above the limit: %s", got)
	}
	// They do not hide what reaches the directory later.
	for sent := 2; sent < maxEvents+4; sent += 2 {
		dbtest.AsOwner(t, p.db, "DELETE FROM directory_attempts")
		try(2)
		want := fmt.Sprint(maxEvents, " 1 ", sent+2, " 0")
		if sent+2 >= maxEvents {
			want = fmt.Sprint(maxEvents, " 1 ", maxEvents, " 1")
		}
		if got := events("Jane"); got != want {
			t.Fatalf("%d reached the directory: %s, want %s", sent+2, got, want)
		}
	}
	p.want("another user", "eve", "x", "", "192.0.2.1", wrongPassword)
	if got := events("Eve"); got != "0 0 1 0" {
		t.Errorf("another user: %s", got)
	}
	dbtest.AsOwner(t, p.db, "DELETE FROM directory_attempts")
	p.want("the right password", "jane", right, "", "192.0.2.1", "ok")
	if got := p.text("SELECT count(*)::text FROM audit_events WHERE action = 'session.create' AND result = 'ok' AND actor_name = 'Jane'"); got != "2" {
		t.Errorf("%s correct sign-ins are recorded", got)
	}
	now = now.Add(eventsTime)
	try(3)
	if got := events("Jane"); got != fmt.Sprint(maxEvents+1, " 1 ", maxEvents+2, " 1") {
		t.Errorf("a day later: %s", got)
	}
}

// A refusal is of the right kind: the directory got the password, or not.
func TestKindsOfEvents(t *testing.T) {
	disabled := func(p *place) { p.dir.users["jane"].Disabled = true }
	for name, tt := range map[string]struct {
		change   func(*place)
		password string
	}{
		"wrong":         {nil, "x"},
		"no answer":     {func(p *place) { p.dir.check = directory.ErrNoAnswer }, right},
		"no connection": {func(p *place) { p.dir.check = fmt.Errorf("%w: %w", directory.ErrNotSent, directory.ErrNoAnswer) }, right},
		"empty":         {func(p *place) { p.dir.check = fmt.Errorf("%w: %w", directory.ErrNotSent, directory.ErrPassword) }, right},
		"none left":     {func(p *place) { dbtest.AsOwner(t, p.db, "UPDATE directory_attempts SET used = 3, strangers = 2") }, right},
		"disabled":      {disabled, right},
		"disabled now":  {func(p *place) { p.dir.reading = func() { disabled(p) } }, right},
		"deleted now":   {func(p *place) { p.dir.read = directory.ErrNotFound }, right},
		"blocked": {func(p *place) {
			if err := pgx.BeginFunc(t.Context(), p.db, func(tx pgx.Tx) error {
				return access.SetBlocked(t.Context(), tx, p.text("SELECT id FROM users"), true, operator)
			}); err != nil {
				t.Fatal(err)
			}
		}, right},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPlace(t)
			p.step = time.Nanosecond
			p.want("the first sign-in", "jane", right, "", "192.0.2.1", "ok")
			if tt.change != nil {
				tt.change(p)
			}
			p.dir.sent = nil
			_, got := p.signIn("jane", tt.password, "", "192.0.2.1")
			want := kind{p.text("SELECT id FROM users"), len(p.dir.sent) > 0}
			if len(p.events.all) != 1 || p.events.all[want] == nil {
				t.Errorf("%q: want sent %v, got %v", got, want.sent, p.events.all)
			}
		})
	}
}

// Somebody presses the button twice.
func TestTwoClicks(t *testing.T) {
	for _, tt := range []struct {
		password, want string
		sent           int
	}{{right, "ok", 2}, {"x", wrongPassword, 1}} {
		p := newPlace(t)
		p.dir.slow = 50 * time.Millisecond
		var all sync.WaitGroup
		for range 2 {
			all.Go(func() {
				if _, got := p.signIn("jane", tt.password, "", "192.0.2.1"); got != tt.want {
					t.Errorf("%s: %s", tt.password, got)
				}
			})
		}
		all.Wait()
		if len(p.dir.sent) != tt.sent {
			t.Errorf("%s: %d passwords were sent", tt.password, len(p.dir.sent))
		}
	}
}

// Two servers and many networks at once never send more than the limit.
func TestManyAtOnce(t *testing.T) {
	p := newPlace(t)
	first := p.Users
	p.start("d1", nil)
	var all sync.WaitGroup
	for i := range 40 {
		all.Go(func() {
			server := first
			if i%2 == 0 {
				server = p.Users
			}
			_, _ = server.SignIn(t.Context(), Attempt{Username: "jane", Password: "x"}, audit.Source{IP: fmt.Sprintf("192.0.2.%d", i), CorrelationID: "corr"})
		})
	}
	all.Wait()
	if n := len(p.dir.sent); n < 1 || n > 2 {
		t.Errorf("%d passwords were sent for strangers", n)
	}
}

func TestSignInAfterAnotherDirectory(t *testing.T) {
	replaced := func(t *testing.T) *place {
		p := newPlace(t)
		p.want("the first directory", "jane", right, "", "192.0.2.1", "ok")
		p.use("d2")
		p.start("d2", nil)
		p.dir.users["jane"].groups = []string{"g2"}
		return p
	}
	holder := "SELECT issuer FROM sources WHERE prefix = 'ldap:'"

	p := replaced(t)
	p.want("wrong", "jane", "x", "", "192.0.2.1", wrongPassword)
	if got := p.text(holder); got != "d1" {
		t.Errorf("a wrong password has replaced the directory: %s", got)
	}
	p.want("right", "jane", right, "", "192.0.2.1", "ok")
	if got := p.text(holder) + p.text("SELECT count(*)::text FROM users"); got != "d22" {
		t.Errorf("after the first sign-in: %s", got)
	}
	p.want("again", "jane", right, "", "192.0.2.1", "ok")
	p.dir.users["jane"].groups = []string{"g1"}
	p.want("a group of the previous one", "jane", right, "", "192.0.2.1", "unavailable")
	if got := p.log.String(); !strings.Contains(got, "group=ldap:g1 previous=d1 directory=d2") {
		t.Errorf("log: %s", got)
	}

	for name, change := range map[string]func(*place){
		"a copy":            func(p *place) { p.dir.groups = []string{"g1"} },
		"an error is no no": func(p *place) { p.dir.group = directory.ErrNoAnswer },
	} {
		p := replaced(t)
		change(p)
		p.want(name, "jane", right, "", "192.0.2.1", "unavailable")
		if got := p.text(holder); got != "d1" {
			t.Errorf("%s has replaced the directory: %s", name, got)
		}
		if got := strings.Contains(p.log.String(), "packstation move-sign-in"); got != (name != "an error is no no") {
			t.Errorf("%s: log: %s", name, p.log)
		}
	}
	p = replaced(t)
	p.dir.searching = sync.OnceFunc(func() {
		dbtest.AsOwner(t, p.db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:late', 'grp_late', true, 'd1')")
	})
	p.want("a group is added during the search", "jane", right, "", "192.0.2.1", "ok")

	// The time was not enough for all groups. The next sign-in goes on with the rest.
	p = replaced(t)
	dbtest.AsOwner(t, p.db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:g0', 'grp_0', true, 'd1'), ('ldap:g3', 'grp_3', true, 'd1'), ('ldap:g4', 'grp_4', true, 'd1')")
	p.dir.searching = func() {
		p.dir.group = nil
		if len(p.dir.searched) == 4 {
			p.dir.group = directory.ErrNoAnswer
		}
	}
	p.want("too many groups for one sign-in", "jane", right, "", "192.0.2.1", "unavailable")
	p.want("the rest", "jane", right, "", "192.0.2.1", "ok")
	if want := []string{"g0", "g1", "g3", "g4", "g3", "g4"}; !slices.Equal(p.dir.searched, want) {
		t.Errorf("searched %q, want %q", p.dir.searched, want)
	}

	// A restart forgets what was not found: the directory can have the group by now.
	p = replaced(t)
	dbtest.AsOwner(t, p.db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:g3', 'grp_3', true, 'd1'), ('ldap:g4', 'grp_4', true, 'd1')")
	p.dir.searching = func() {
		if len(p.dir.searched) == 3 {
			p.dir.group = directory.ErrNoAnswer
		}
	}
	p.want("only the first two groups", "jane", right, "", "192.0.2.1", "unavailable")
	p.dir.group, p.dir.groups = nil, []string{"g1"}
	p.start("d2", nil)
	p.want("it has the group now", "jane", right, "", "192.0.2.1", "unavailable")
	if !strings.Contains(p.log.String(), "packstation move-sign-in") {
		t.Errorf("log: %s", p.log)
	}

	p = replaced(t)
	p.OwnGroups, p.dir.group = true, directory.ErrNoAnswer
	p.want("Active Directory needs no search", "jane", right, "", "192.0.2.1", "ok")
}

func TestHangUp(t *testing.T) {
	p := newPlace(t)
	ctx, cancel := context.WithCancel(t.Context())
	p.dir.during = cancel
	if _, err := p.SignIn(ctx, Attempt{Username: "jane", Password: "x"}, audit.Source{IP: "192.0.2.1", CorrelationID: "corr"}); err == nil {
		t.Error("signed in")
	}
	if got := p.used(); got != "1 1 false" {
		t.Errorf("attempts: %s", got)
	}
	ctx, cancel = context.WithCancel(t.Context())
	p.dir.during = cancel
	if r, err := p.SignIn(ctx, Attempt{Username: "jane", Password: right}, audit.Source{IP: "192.0.2.1", CorrelationID: "corr"}); err != nil || r.ID == "" {
		t.Errorf("with the right password: %v", err)
	}
}
