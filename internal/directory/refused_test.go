package directory_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
)

// host is how the directory names a server in what it stores.
func host(s *server) string { return strings.TrimPrefix(s.address, "ldaps://") }

// searches counts how often the servers got the password of the search account.
func searches(servers ...*server) (n int) {
	for _, s := range servers {
		binds, _, _ := s.got()
		n += len(binds)
	}
	return n
}

// restarted returns a Directory that knows only what is stored.
func restarted(t *testing.T, r directory.Refusals, password string, servers ...*server) *directory.Directory {
	t.Helper()
	d := open(t, func(c *directory.Settings) { c.CAFile, c.Refusals = together(t, servers...), r }, servers...)
	d.SetPassword(password)
	return d
}

// different returns a password with another stored byte. One password in 256 has the same one.
func different(t *testing.T, r directory.Refusals, s *server) string {
	t.Helper()
	for i := range 100 {
		p := fmt.Sprint("another ", i)
		if wait, _, err := r.Wait(t.Context(), host(s), "cn=search", p); err != nil {
			t.Fatal(err)
		} else if wait == 0 {
			return p
		}
	}
	t.Fatal("every password counts as the refused one")
	return ""
}

func refusesAll(s *server) {
	s.locked(func() { s.bind = func(string, string) reply { return reply{code: 49} } })
}

func acceptsOnly(s *server, want string) {
	s.locked(func() {
		s.bind = func(_, password string) reply {
			if password == want {
				return reply{}
			}
			return reply{code: 49}
		}
	})
}

// inADay reports whether the error says that the password is tried again in about 24 hours.
func inADay(err error) bool {
	_, at, _ := strings.Cut(err.Error(), "tried again at ")
	at, _, _ = strings.Cut(at, " or ")
	next, parseErr := time.Parse("2006-01-02 15:04 UTC", at)
	return parseErr == nil && (time.Until(next)-24*time.Hour).Abs() < 5*time.Minute
}

func TestARestartWithARefusedPassword(t *testing.T) {
	for _, n := range []int{1, 3} {
		t.Run(fmt.Sprint(n, " servers"), func(t *testing.T) {
			r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
			var all []*server
			for range n {
				all = append(all, serve(t, "ldaps", "localhost"))
				refusesAll(all[len(all)-1])
			}
			for i := range 3 {
				d := restarted(t, r, "old password", all...)
				var wait sync.WaitGroup
				for range 5 {
					wait.Go(func() {
						_, err := d.Find(t.Context(), "jane")
						if !errors.Is(err, directory.ErrSearchAccount) || !inADay(err) || strings.Contains(err.Error(), "old password") {
							t.Errorf("start %d: %v", i, err)
						}
					})
				}
				wait.Wait()
				if got := searches(all...); got != 1 {
					t.Fatalf("start %d: %d attempts", i, got)
				}
			}

			if _, stored, err := r.Wait(t.Context(), host(all[0]), "cn=search", "old password"); err != nil || !stored {
				t.Fatalf("nothing is stored: %v", err)
			}

			// Another password is tried at once, and what was stored is gone.
			right := different(t, r, all[0])
			for _, s := range all {
				acceptsOnly(s, right)
			}
			if _, err := restarted(t, r, right, all...).Find(t.Context(), "jane"); err != nil {
				t.Fatal(err)
			}
			if _, stored, err := r.Wait(t.Context(), host(all[0]), "cn=search", right); err != nil || stored {
				t.Errorf("still stored: %v, %v", stored, err)
			}
		})
	}
}

// One server belongs to another directory. A restart does not send the password to it again, and the other one is used.
func TestARestartWithOneServerLeftOut(t *testing.T) {
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
	right, wrong := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
	refusesAll(wrong)
	leaveOut := func(d *directory.Directory) error {
		if _, err := d.Find(t.Context(), "jane"); err != nil {
			return err
		}
		right.locked(func() { right.down = true })
		right.cut()
		_, err := d.Find(t.Context(), "jane")
		right.locked(func() { right.down = false })
		return err
	}
	for i := range 3 {
		if err := leaveOut(restarted(t, r, "search password", right, wrong)); !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrSearchAccount) {
			t.Errorf("start %d: %v", i, err)
		}
		if got := searches(wrong); got != 1 {
			t.Fatalf("start %d: %d attempts", i, got)
		}
	}
	if _, stored, err := r.Wait(t.Context(), host(right), "cn=search", "search password"); err != nil || stored {
		t.Errorf("the right server: %v, %v", stored, err)
	}
}

func TestAfterTheQuietTime(t *testing.T) {
	const quiet = 2 * time.Second
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: quiet}
	s := serve(t, "ldaps", "localhost")
	refusesAll(s)
	one, two := restarted(t, r, "search password", s), restarted(t, r, "search password", s) // two Packstation servers
	if err := one.KeepQuiet(t.Context(), 0); err != nil {                                    // Otherwise it is 24 hours.
		t.Fatal(err)
	}
	try := func(what string, attempts int) {
		t.Helper()
		for _, d := range []*directory.Directory{one, two, one, two} {
			if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
				t.Errorf("%s: %v", what, err)
			}
		}
		if got := searches(s); got != attempts {
			t.Fatalf("%s: %d attempts, want %d", what, got, attempts)
		}
	}
	try("at once", 1)
	time.Sleep(quiet + 100*time.Millisecond)
	try("after the quiet time", 2)
	time.Sleep(quiet + 100*time.Millisecond)
	acceptsOnly(s, "search password")
	for _, d := range []*directory.Directory{one, two} {
		if _, err := d.Find(t.Context(), "jane"); err != nil {
			t.Errorf("accepted again: %v", err)
		}
	}
}

// packstation retry-search-account runs in another process.
func TestRetryTheSearchAccount(t *testing.T) {
	db := dbtest.New(t)
	r := attempts.SearchAccounts{DB: db, Quiet: time.Hour}
	first, second := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
	all := []*server{first, second}
	for _, s := range all {
		refusesAll(s)
	}
	d := restarted(t, r, "password", all...)
	find := func(what string, want error, attempts int) {
		t.Helper()
		for range 3 {
			if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, want) || (err == nil) != (want == nil) {
				t.Errorf("%s: %v, want %v", what, err, want)
			}
		}
		if got := searches(all...); got != attempts {
			t.Errorf("%s: %d attempts, want %d", what, got, attempts)
		}
	}
	read := func() {
		t.Helper()
		if err := d.ReadRefusals(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	retry := func(account string) (servers []string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
			servers, err = attempts.RetrySearchAccount(t.Context(), tx, account, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "corr"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return servers
	}
	events := func() (n int) {
		t.Helper()
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'directory.retry_search_account' AND details->>'account' = 'cn=search' AND jsonb_array_length((details->'servers')::jsonb) = 2").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	read() // nothing was refused yet
	find("refused", directory.ErrSearchAccount, 1)
	read()
	find("without the command", directory.ErrSearchAccount, 1)
	if got := retry("cn=other"); len(got) != 0 || events() != 0 {
		t.Errorf("another account: %q, %d events", got, events())
	}
	read()
	find("the command for another account", directory.ErrSearchAccount, 1)

	if got := retry("cn=search"); len(got) != 2 || events() != 1 {
		t.Errorf("servers: %q, %d events", got, events())
	}
	read()
	find("the command, but it is still wrong", directory.ErrSearchAccount, 2)
	read()
	find("only once", directory.ErrSearchAccount, 2)

	for _, s := range all {
		acceptsOnly(s, "password")
	}
	retry("cn=search")
	read()
	find("the account was unlocked", nil, 3)
	if got := retry("cn=search"); len(got) != 0 || events() != 2 {
		t.Errorf("nothing is refused: %q, %d events", got, events())
	}
}

// The window of the domain is longer than the configured quiet time. It is known from before the restart.
func TestARestartInADomainWithALongWindow(t *testing.T) {
	db := dbtest.New(t)
	r := attempts.SearchAccounts{DB: db, Quiet: time.Hour}
	s := serve(t, "ldaps", "localhost")
	log := slog.New(slog.DiscardHandler)
	domain := &attempts.Domain{Configured: attempts.Rules{Attempts: 3, Quiet: time.Hour}, Log: log, Lockout: func(context.Context) (directory.Lockout, error) {
		return directory.Lockout{Threshold: 5, Window: 24 * time.Hour}, nil
	}, KeepQuiet: restarted(t, r, "search password", s).KeepQuiet}
	if _, err := domain.Rules(t.Context()); err != nil {
		t.Fatal(err)
	}
	refusesAll(s)
	for _, tt := range []struct {
		after string
		want  int
	}{{"0", 1}, {"2 hours", 1}, {"21 hours", 1}, {"2 hours", 2}} {
		dbtest.AsOwner(t, db, "UPDATE search_accounts SET refused_at = refused_at - interval '"+tt.after+"'")
		if _, err := restarted(t, r, "wrong", s).Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
			t.Error(err)
		}
		if got := searches(s); got != tt.want {
			t.Fatalf("%s later: %d attempts, want %d", tt.after, got, tt.want)
		}
	}
}

// broken fails like a database that is away.
type broken struct {
	directory.Refusals
	wait, refused, accepted bool
}

var errBroken = errors.New("no database")

func (b broken) Wait(ctx context.Context, server, account, password string) (time.Duration, bool, error) {
	if b.wait {
		return 0, false, errBroken
	}
	return b.Refusals.Wait(ctx, server, account, password)
}

func (b broken) Refused(ctx context.Context, servers []string, account, password string) (time.Duration, error) {
	if b.refused {
		return 0, errBroken
	}
	return b.Refusals.Refused(ctx, servers, account, password)
}

func (b broken) Accepted(ctx context.Context, server, account string) error {
	if b.accepted {
		return errBroken
	}
	return b.Refusals.Accepted(ctx, server, account)
}

func TestRefusalsWithoutADatabase(t *testing.T) {
	db := dbtest.New(t)
	r := attempts.SearchAccounts{DB: db, Quiet: time.Hour}
	s := serve(t, "ldaps", "localhost")

	if _, err := restarted(t, broken{Refusals: r, wait: true}, "search password", s).Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) || !errors.Is(err, errBroken) || errors.Is(err, directory.ErrSearchAccount) {
		t.Error(err)
	}
	if got := searches(s); got != 0 {
		t.Errorf("%d attempts, although the refusals cannot be read", got)
	}

	var log strings.Builder
	d := open(t, func(c *directory.Settings) {
		c.Refusals, c.Log = broken{Refusals: r, refused: true}, slog.New(slog.NewTextHandler(&log, nil))
	}, s)
	d.SetPassword("wrong")
	for range 3 {
		if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) || !strings.Contains(err.Error(), "does not try this password again. Set another one") {
			t.Error(err)
		}
	}
	if got := log.String(); strings.Count(got, "Set the right password before you restart") != 1 {
		t.Errorf("log: %s", got)
	}
	if got := searches(s); got != 1 {
		t.Errorf("%d attempts, although the refusal cannot be stored", got)
	}

	if _, err := r.Refused(t.Context(), []string{host(s)}, "cn=search", "wrong"); err != nil {
		t.Fatal(err)
	}
	right := different(t, r, s)
	acceptsOnly(s, right)
	if _, err := restarted(t, broken{Refusals: r, accepted: true}, right, s).Find(t.Context(), "jane"); err != nil {
		t.Errorf("accepted, but this cannot be stored: %v", err)
	}
}

// The request that got the refusal is gone before it is stored.
func TestARefusalAfterTheRequestEnded(t *testing.T) {
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
	s := serve(t, "ldaps", "localhost")
	ctx, cancel := context.WithCancel(t.Context())
	s.bind = func(string, string) reply { return reply{code: 49} }
	d := restarted(t, hangUp{r, cancel}, "wrong", s)
	_, _ = d.Find(ctx, "jane")
	_, _ = restarted(t, r, "wrong", s).Find(t.Context(), "jane")
	if got := searches(s); got != 1 {
		t.Errorf("%d attempts", got)
	}
}

// hangUp ends the request when the refusal is about to be stored.
type hangUp struct {
	directory.Refusals
	cancel func()
}

func (h hangUp) Refused(ctx context.Context, servers []string, account, password string) (time.Duration, error) {
	h.cancel()
	return h.Refusals.Refused(ctx, servers, account, password)
}

// The password is changed while Packstation asks whether the old one was refused.
func TestANewPasswordDuringTheQuestion(t *testing.T) {
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
	s := serve(t, "ldaps", "localhost")
	if _, err := r.Refused(t.Context(), []string{host(s)}, "cn=search", "old password"); err != nil {
		t.Fatal(err)
	}
	right := different(t, r, s)
	acceptsOnly(s, right)
	change := &changeInWait{Refusals: r}
	d := restarted(t, change, "old password", s)
	change.change = sync.OnceFunc(func() { d.SetPassword(right) })
	if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrSearchAccount) {
		t.Errorf("during the change: %v", err)
	}
	if got := searches(s); got != 0 {
		t.Errorf("the old password was sent %d times", got)
	}
	if _, err := d.Find(t.Context(), "jane"); err != nil {
		t.Errorf("after it: %v", err)
	}
}

type changeInWait struct {
	directory.Refusals
	change func()
}

func (c *changeInWait) Wait(ctx context.Context, server, account, password string) (time.Duration, bool, error) {
	wait, stored, err := c.Refusals.Wait(ctx, server, account, password)
	c.change()
	return wait, stored, err
}

// The password is changed while a server refuses the old one. The refusal still counts: a restart can bring the old one back.
func TestANewPasswordDuringTheRefusal(t *testing.T) {
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
	s := serve(t, "ldaps", "localhost")
	d := restarted(t, r, "old password", s)
	s.locked(func() {
		s.bind = func(string, string) reply {
			d.SetPassword("new password")
			return reply{code: 49}
		}
	})
	if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrSearchAccount) {
		t.Errorf("during the change: %v", err)
	}
	if _, err := restarted(t, r, "old password", s).Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
		t.Errorf("the old one after a restart: %v", err)
	}
	if got := searches(s); got != 1 {
		t.Errorf("the old password was sent %d times", got)
	}
}

// The password was right once, and all servers refuse it now. After the quiet time, that costs one attempt and not two.
func TestOneAttemptAfterTheQuietTime(t *testing.T) {
	const quiet = 2 * time.Second
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: quiet}
	one, two := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
	d := restarted(t, r, "search password", one, two)
	if err := d.KeepQuiet(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Find(t.Context(), "jane"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*server{one, two} {
		refusesAll(s)
		s.cut()
	}
	for i, want := range []int{3, 4} { // the first one was accepted, and the next two ask both servers
		if i > 0 {
			time.Sleep(quiet + 100*time.Millisecond)
		}
		for range 3 {
			if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
				t.Error(err)
			}
		}
		if got := searches(one, two); got != want {
			t.Fatalf("round %d: %d attempts, want %d", i, got, want)
		}
	}
}

func TestAnswers(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	r := attempts.SearchAccounts{DB: dbtest.New(t), Quiet: time.Hour}
	d := restarted(t, r, "search password", s)
	if l, err := d.Answers(t.Context()); err != nil || l != nil {
		t.Errorf("another directory than Active Directory: %+v, %v", l, err)
	}
	refusesAll(s)
	d.SetPassword("wrong")
	_, err := d.Answers(t.Context())
	if next := time.Until(directory.NextTry(err)); !errors.Is(err, directory.ErrSearchAccount) || next < 23*time.Hour || next > 25*time.Hour { // a day, because its rule was never read
		t.Errorf("refused: %v, again in %v", err, next)
	}
	sent := searches(s)
	if _, err := d.Answers(t.Context()); !errors.Is(err, directory.ErrSearchAccount) || searches(s) != sent {
		t.Errorf("the refused password was sent again: %v", err)
	}
	d.SetPassword("")
	if _, err := d.Answers(t.Context()); !errors.Is(err, directory.ErrSearchAccount) || !directory.NextTry(err).IsZero() {
		t.Errorf("no password: %v", err)
	}
	if !directory.NextTry(directory.ErrNoAnswer).IsZero() {
		t.Error("another error has a time")
	}
}
