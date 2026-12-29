package attempts

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func failedOf(ctx context.Context, db rower, user string) (*Failed, error) {
	source, entry, err := EntryOf(ctx, db, user)
	if err != nil {
		return nil, err
	}
	return ReadFailed(ctx, db, source, entry)
}

func TestFailedSignIns(t *testing.T) {
	e := newEntries(t)
	dbtest.AsOwner(t, e.db, "INSERT INTO users (id, issuer, claim, subject, name) VALUES ('usr_jane', 'dir', 'entryUUID', 'jane', 'Jane'), ('usr_eve', 'dir', 'entryUUID', 'eve', 'Eve'), ('usr_other', 'https://sso', 'sub', 'jane', 'Jane')")
	want := func(what string, count int, in SignIn, quiet time.Duration) {
		t.Helper()
		got, err := failedOf(t.Context(), e.db, "usr_jane")
		if err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			if got != nil {
				t.Errorf("%s: %+v", what, got)
			}
			return
		}
		if left := time.Until(got.Until); got.Count != count || got.SignIn != in || (left-quiet).Abs() > time.Minute {
			t.Errorf("%s: %+v in %s, want %d, %s in %s", what, got, left, count, in, quiet)
		}
	}
	reset := func(what string, wantErr error) {
		t.Helper()
		err := pgx.BeginFunc(t.Context(), e.db, func(tx pgx.Tx) error {
			source, entry, err := EntryOf(t.Context(), tx, "usr_jane")
			return errors.Join(err, ResetFailed(t.Context(), tx, source, entry, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "corr"}))
		})
		if !errors.Is(err, wantErr) {
			t.Errorf("%s: %v", what, err)
		}
	}
	recorded := func() (s string) {
		t.Helper()
		if err := e.db.QueryRow(t.Context(), "SELECT coalesce(string_agg(details::text, ' ' ORDER BY seq), '') FROM audit_events WHERE action = 'user.reset_failed_sign_ins'").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	want("no attempt", 0, "", 0)
	reset("no attempt", nil)
	first := e.begin("the right one", false, nil)
	want("the right one is running", 0, "", 0)
	e.end(first.TakeBack)
	want("the right one", 0, "", 0)
	e.end(e.begin("wrong", false, nil).Wrong)
	want("one", 1, Possible, time.Hour)
	e.end(e.begin("wrong", false, nil).Wrong)
	want("two of strangers", 2, KnownBrowser, time.Hour)
	e.end(e.begin("wrong", true, nil).Wrong)
	want("all", 3, Impossible, time.Hour)
	for user := range map[string]bool{"usr_eve": true, "usr_other": true, "usr_x": true} {
		if got, err := failedOf(t.Context(), e.db, user); got != nil || err != nil {
			t.Errorf("%s: %+v, %v", user, got, err)
		}
	}
	if got := recorded(); got != "" {
		t.Errorf("recorded: %s", got)
	}

	other, err := e.Begin(t.Context(), "dir", "eve", false, usual)
	if err != nil {
		t.Fatal(err)
	}
	e.end(other.Wrong)
	copied, err := e.Begin(t.Context(), "copy", "jane", false, usual) // the same ID in another directory
	if err != nil {
		t.Fatal(err)
	}
	e.end(copied.Wrong)
	reset("all", nil)
	if got, err := ReadFailed(t.Context(), e.db, "copy", "jane"); err != nil || got == nil || got.Count != 1 {
		t.Errorf("another directory: %+v, %v", got, err)
	}
	if got, err := failedOf(t.Context(), e.db, "usr_eve"); err != nil || got == nil || got.Count != 1 {
		t.Errorf("another user: %+v, %v", got, err)
	}
	reset("again", nil)
	want("reset", 0, "", 0)
	if got := recorded(); got != `{"count": 3, "entry": "jane", "source": "dir", "user_id": "usr_jane"}` {
		t.Errorf("recorded: %s", got)
	}
	e.end(e.begin("a stranger, after it", false, nil).Wrong)
	want("after it", 1, Possible, time.Hour)

	a := e.begin("running", false, nil)
	want("another one is running", 1, Possible, time.Hour)
	reset("running", ErrRunning)
	e.later("31 seconds")
	if err := e.db.QueryRow(t.Context(), "SELECT until FROM directory_attempts WHERE entry = 'jane'").Scan(&a.until); err != nil { // as if the time had passed
		t.Fatal(err)
	}
	reset("it took too long", nil)
	e.end(a.TakeBack) // does not bring the one from before back
	want("the end of an old attempt", 0, "", 0)

	// The rules of the last attempt count, for example for a user with a policy of their own.
	b, err := e.Begin(t.Context(), "dir", "jane", false, Rules{Attempts: 1, Quiet: 3 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.end(b.Wrong)
	want("other rules", 1, Impossible, 3*time.Hour)
	e.later("3 hours")
	want("over", 0, "", 0)
	reset("over", nil)
	if got := recorded(); got != `{"count": 3, "entry": "jane", "source": "dir", "user_id": "usr_jane"} {"count": 2, "entry": "jane", "source": "dir", "user_id": "usr_jane"}` {
		t.Errorf("recorded: %s", got)
	}

	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := EntryOf(ended, e.db, "usr_jane"); err == nil {
		t.Error("no error without the database")
	}
	if _, err := ReadFailed(ended, e.db, "dir", "jane"); err == nil {
		t.Error("no error without the database")
	}
}

// between runs something before the first change in a transaction.
type between struct {
	pgx.Tx
	run func()
}

func (b *between) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if b.run != nil {
		b.run()
		b.run = nil
	}
	return b.Tx.Exec(ctx, sql, args...)
}

// Its password is on the way to the directory, so it has to be counted.
func TestASignInDuringTheReset(t *testing.T) {
	e := newEntries(t)
	dbtest.AsOwner(t, e.db, "INSERT INTO users (id, issuer, claim, subject, name) VALUES ('usr_jane', 'dir', 'entryUUID', 'jane', 'Jane')")
	e.end(e.begin("before", false, nil).Wrong)

	var a *Attempt
	begun := make(chan error, 1)
	signIn := func() {
		go func() {
			var err error
			a, err = e.Begin(t.Context(), "dir", "jane", false, usual)
			begun <- err
		}()
		for end := time.Now().Add(20 * time.Second); len(begun) == 0; time.Sleep(5 * time.Millisecond) {
			var waits bool
			if err := e.db.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')").Scan(&waits); err != nil || time.Now().After(end) {
				t.Fatalf("the sign-in has neither begun nor does it wait: %v", err)
			}
			if waits {
				return
			}
		}
	}
	if err := pgx.BeginFunc(t.Context(), e.db, func(tx pgx.Tx) error {
		return ResetFailed(t.Context(), &between{tx, signIn}, "dir", "jane", audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "corr"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-begun; err != nil {
		t.Fatal(err)
	}
	if got := e.stored(); got != "1 1 t" {
		t.Errorf("while it runs: %s", got)
	}
	e.end(a.Wrong)
	if got := e.stored(); got != "1 1 f" {
		t.Errorf("after a wrong password: %s", got)
	}
}

// Two wrong passwords can block somebody before their first sign-in, and then there is no user for the reset.
func TestResetForSomebodyWhoNeverSignedIn(t *testing.T) {
	e := newEntries(t)
	e.end(e.begin("wrong", false, nil).Wrong)
	e.end(e.begin("wrong", false, nil).Wrong)
	e.begin("blocked", false, ErrNoneLeft)
	if got, err := ReadFailed(t.Context(), e.db, "dir", "jane"); err != nil || got == nil || got.Count != 2 {
		t.Errorf("%+v, %v", got, err)
	}
	for _, of := range [][2]string{{"other", "jane"}, {"dir", "eve"}, {"dir", "jane"}, {"dir", "jane"}} {
		if err := pgx.BeginFunc(t.Context(), e.db, func(tx pgx.Tx) error {
			return ResetFailed(t.Context(), tx, of[0], of[1], audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "corr"})
		}); err != nil {
			t.Error(err)
		}
	}
	var recorded string
	if err := e.db.QueryRow(t.Context(), "SELECT string_agg(details::text, ' ') FROM audit_events").Scan(&recorded); err != nil || recorded != `{"count": 2, "entry": "jane", "source": "dir"}` {
		t.Errorf("recorded: %s, %v", recorded, err)
	}
	e.end(e.begin("after it", false, nil).TakeBack)
}
