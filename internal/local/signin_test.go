package local

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/session"
)

// A refusal of a user who exists is also written to the audit trail. The time of the answer must not show it, also with a slow
// database, and after a wait for others who sign in.
func TestTimeOfAFailedSignIn(t *testing.T) {
	db := dbtest.New(t)
	sessions := &session.Sessions{Store: session.Database{Pool: db}, Idle: time.Hour, Max: time.Hour, Log: slog.New(slog.DiscardHandler)}
	l, err := New(db, sessions, make([]byte, 32), "packstation.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.AsOwner(t, db, "INSERT INTO users (id, issuer, claim, subject, name) SELECT 'usr_' || n, 'local', 'username', 'jane' || n, 'Jane' FROM generate_series(1, 15) n")
	dbtest.AsOwner(t, db, "INSERT INTO local_users (user_id, setup_hash, setup_expires_at) SELECT 'usr_' || n, sha256(n::text::bytea), now() + interval '1 hour' FROM generate_series(1, 15) n")
	dbtest.AsOwner(t, db, "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END'")
	dbtest.AsOwner(t, db, "CREATE TRIGGER slow BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION slow()")
	nobody() // the first one takes longer

	// The difference has to come every time. Once, it can come from a computer that stops for a moment.
	tries := 0
	same := func(wait time.Duration) (is bool, took [2]time.Duration) {
		tries++
		var free []func()
		for n := range maxHashing {
			done, err := l.hashing.enter(t.Context(), fmt.Sprint("network ", n))
			if err != nil {
				t.Fatal(err)
			}
			free = append(free, done)
		}
		time.AfterFunc(wait, func() {
			for _, done := range free {
				done()
			}
		})
		var both sync.WaitGroup // at the same time, so that a busy computer is the same for both
		for i, username := range []string{fmt.Sprint("jane", tries), fmt.Sprint("eve", tries)} {
			by := audit.Source{IP: fmt.Sprintf("192.0.%d.%d", i, tries), CorrelationID: "c"}
			both.Go(func() {
				began := time.Now()
				_, _, err := l.SignIn(t.Context(), Attempt{Username: username, Password: "wrong", Code: "123456"}, by)
				took[i] = time.Since(began)
				if no := (*RefusedError)(nil); !errors.As(err, &no) || (no.UserID != "") != (i == 0) {
					t.Errorf("%s: %v", username, err)
				}
			})
		}
		both.Wait()
		return (took[0] - took[1]).Abs() <= 150*time.Millisecond, took
	}
	for _, wait := range []time.Duration{0, 220 * time.Millisecond, 700 * time.Millisecond} { // the event passes no limit, half a step, a whole step
		var all []string
		for range 5 {
			ok, took := same(wait)
			if ok || t.Failed() {
				all = nil
				break
			}
			all = append(all, fmt.Sprintf("%s for a user and %s for nobody", took[0], took[1]))
		}
		if all != nil {
			t.Errorf("after a wait of %s: %s", wait, strings.Join(all, ", "))
		}
	}
	var recorded int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'session.create'").Scan(&recorded); err != nil || recorded != tries {
		t.Errorf("%d events after %d tries, %v", recorded, tries, err)
	}
}
