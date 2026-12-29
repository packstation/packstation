package local

import (
	"errors"
	"fmt"
	"log/slog"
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
	dbtest.AsOwner(t, db, "INSERT INTO users (id, issuer, claim, subject, name) VALUES ('usr_jane', 'local', 'username', 'jane', 'Jane')")
	dbtest.AsOwner(t, db, "INSERT INTO local_users (user_id, setup_hash, setup_expires_at) VALUES ('usr_jane', '\\x01', now() + interval '1 hour')")
	dbtest.AsOwner(t, db, "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END'")
	dbtest.AsOwner(t, db, "CREATE TRIGGER slow BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION slow()")
	nobody() // the first one takes longer

	for i, wait := range []time.Duration{0, 800 * time.Millisecond} { // the work ends early in a step, and near its end
		took := map[string]time.Duration{}
		for _, username := range []string{"jane", "eve"} {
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
			began := time.Now()
			_, _, err := l.SignIn(t.Context(), Attempt{Username: username, Password: "wrong", Code: "123456"}, audit.Source{IP: fmt.Sprintf("192.0.2.%d", i), CorrelationID: "c"})
			took[username] = time.Since(began)
			if no := (*RefusedError)(nil); !errors.As(err, &no) || (no.UserID != "") != (username == "jane") {
				t.Fatalf("%s: %v", username, err)
			}
		}
		if (took["jane"] - took["eve"]).Abs() > 150*time.Millisecond {
			t.Errorf("after a wait of %s: %s for a user, %s for nobody", wait, took["jane"], took["eve"])
		}
	}
	var recorded int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'session.create'").Scan(&recorded); err != nil || recorded != 2 {
		t.Errorf("%d events, %v", recorded, err)
	}
}
