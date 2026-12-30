package workflow_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	. "github.com/packstation/packstation/internal/workflow"
)

// allowed lists every change of state by a person (u), a worker (w) or the system (s). It is written out a second
// time, so that a slip in the table of the package shows.
const allowed = `
RECEIVING         QUARANTINED s, CANCELLED us
QUARANTINED       INSPECTING w, EVALUATING s, CANCELLED us
INSPECTING        EVALUATING s, INSPECTION_FAILED s, CANCELLED us
INSPECTION_FAILED QUARANTINED u, REJECTED u, CANCELLED us
EVALUATING        PENDING_RELEASE s, RELEASING s, REJECTED s, QUARANTINED s, INSPECTION_FAILED s
PENDING_RELEASE   RELEASING u, REJECTED u, EVALUATING s, QUARANTINED s, CANCELLED us
RELEASING         RELEASED s, RELEASE_FAILED s, REJECTED u
RELEASE_FAILED    RELEASING u, REJECTED u, EVALUATING s, QUARANTINED s, CANCELLED s
RELEASED          REVOKED uo, EXPIRED s
REJECTED
CANCELLED
REVOKED
EXPIRED           RELEASING u, REJECTED u, QUARANTINED us, EVALUATING s`

var actors = map[string]audit.Actor{
	"u": {Type: audit.User, ID: "usr_1", Name: "Kim", Source: "https://login.example.com"},
	"w": {Type: audit.Worker, ID: "cmp_1"},
	"s": {Type: audit.System},
	"m": {Type: audit.Substation, ID: "cmp_2"},
	"o": {Type: audit.Operator},
}

func by(actor, correlationID string) audit.Source {
	return audit.Source{Actor: actors[actor], CorrelationID: correlationID}
}

func create(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	if _, err := db.Exec(t.Context(), "INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'i', 's') ON CONFLICT DO NOTHING"); err != nil {
		t.Fatal(err)
	}
	var sub string
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		sub, err = Create(t.Context(), tx, Submission{Source: by("u", "c0"), Filename: "a.txt", Destinations: []string{"central"}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func move(ctx context.Context, db *pgxpool.Pool, s Step) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return Move(ctx, tx, s) })
}

func value[T any](t *testing.T, db *pgxpool.Pool, sql string, args ...any) (v T) {
	t.Helper()
	if err := db.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestResponsibleAtTheUpload(t *testing.T) {
	db := dbtest.New(t)
	create(t, db)
	if _, err := db.Exec(t.Context(), "INSERT INTO service_accounts (user_id, responsible_groups, responsible_users) VALUES ('usr_1', '{ops}', '{usr_1}')"); err != nil {
		t.Fatal(err)
	}
	sub := create(t, db)
	if got := value[string](t, db, "SELECT responsible_groups::text || responsible_users::text FROM submissions WHERE id = $1", sub); got != "{ops}{usr_1}" {
		t.Errorf("stored %s", got)
	}
}

func TestOnlyTheListedChanges(t *testing.T) {
	db := dbtest.New(t)
	sub := create(t, db)
	want := map[[3]string]bool{}
	var states []string
	for line := range strings.Lines(strings.TrimSpace(allowed)) {
		from, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		states = append(states, from)
		for change := range strings.SplitSeq(rest, ",") {
			if to, by, ok := strings.Cut(strings.TrimSpace(change), " "); ok {
				for _, a := range by {
					want[[3]string{from, to, string(a)}] = true
				}
			}
		}
	}

	for _, from := range states {
		for _, to := range states {
			for by, actor := range actors {
				if _, err := db.Exec(t.Context(), "UPDATE submissions SET state = $1", from); err != nil {
					t.Fatal(err)
				}
				before := value[int](t, db, "SELECT count(*) FROM audit_events")
				err := move(t.Context(), db, Step{Submission: sub, To: State(to), Source: audit.Source{Actor: actor, CorrelationID: "c"}})
				state, events := value[string](t, db, "SELECT state FROM submissions"), value[int](t, db, "SELECT count(*) FROM audit_events")-before
				if want[[3]string{from, to, by}] {
					if err != nil || state != to || events != 1 {
						t.Errorf("%s to %s by %s: got %v, state %s, %d events", from, to, actor.Type, err, state, events)
					}
				} else if !errors.Is(err, ErrNotAllowed) || state != from || events != 0 {
					t.Errorf("%s to %s by %s must be refused: got %v, state %s, %d events", from, to, actor.Type, err, state, events)
				}
			}
		}
	}
}

// Only a person or an operator refuses content. The policy can reject a file because of its audience.
func TestRefusedContent(t *testing.T) {
	db := dbtest.New(t)
	digest := func(n int) string { return fmt.Sprintf("%064d", n) }
	n := 0
	for _, tt := range []struct {
		from, to State
		by       string
		want     bool
	}{
		{Released, Revoked, "u", true},
		{Released, Revoked, "o", true},
		{InspectionFailed, Rejected, "u", true},
		{PendingRelease, Rejected, "u", true},
		{Releasing, Rejected, "u", true},
		{ReleaseFailed, Rejected, "u", true},
		{Expired, Rejected, "u", true},
		{Evaluating, Rejected, "s", false},
		{PendingRelease, Cancelled, "u", false},
		{PendingRelease, Cancelled, "s", false},
		{Released, Expired, "s", false},
		{PendingRelease, Releasing, "u", false},
	} {
		for range 2 { // the second time, the content is known already
			sub := create(t, db)
			if _, err := db.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1, $1, $2, 3, $1)", sub, digest(n)); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(t.Context(), "UPDATE submissions SET state = $2 WHERE id = $1", sub, tt.from); err != nil {
				t.Fatal(err)
			}
			if err := move(t.Context(), db, Step{Submission: sub, To: tt.to, Source: by(tt.by, "c")}); err != nil {
				t.Errorf("%s to %s by %s: %v", tt.from, tt.to, tt.by, err)
			}
			if got := value[bool](t, db, "SELECT EXISTS (SELECT FROM refused_contents WHERE digest = $1)", digest(n)); got != tt.want {
				t.Errorf("%s to %s by %s: refused %t", tt.from, tt.to, tt.by, got)
			}
		}
		n++
	}
}

func TestEventsDescribeTheChange(t *testing.T) {
	db := dbtest.New(t)
	sub := create(t, db)
	digest := strings.Repeat("ab", 32)
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_1', $1, $2, 3, 'K')", sub, digest); err != nil {
			return err
		}
		return Move(t.Context(), tx, Step{Submission: sub, To: Quarantined, Source: by("s", "c1")})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := move(t.Context(), db, Step{Submission: sub, To: Cancelled, Source: by("u", "c2"), Reason: "wrong file"}); err != nil {
		t.Fatal(err)
	}

	rows, _ := db.Query(t.Context(), `
		SELECT concat_ws(' ', action, actor_type, actor_id, actor_name, coalesce(old_state, '-'), new_state, result, left(digest, 4), reason, correlation_id)
		FROM audit_events WHERE submission_id = $1 ORDER BY seq`, sub)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	want := []string{
		"submission.create user usr_1 Kim - RECEIVING ok c0",
		"submission.store system RECEIVING QUARANTINED ok abab c1",
		"submission.cancel user usr_1 Kim QUARANTINED CANCELLED ok abab wrong file c2",
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got  %q, %v\nwant %q", got, err, want)
	}
	if !value[bool](t, db, `SELECT s.state_reason = 'wrong file' AND s.state_changed_at = e.time AND s.created_at < e.time
		FROM submissions s JOIN audit_events e ON e.submission_id = s.id AND e.new_state = s.state`) {
		t.Error("the submission and its last event do not agree on the time or the reason")
	}
}

func TestMoveIsUndoneWithoutItsEvent(t *testing.T) {
	db := dbtest.New(t)
	sub := create(t, db)
	if err := move(t.Context(), db, Step{Submission: sub, To: Cancelled, Source: by("u", "")}); err == nil {
		t.Error("an event without a correlation ID was accepted")
	}
	if state := value[string](t, db, "SELECT state FROM submissions"); state != string(Receiving) {
		t.Errorf("the state is %s, although there is no event for it", state)
	}
}

func TestMoveOfAnUnknownSubmission(t *testing.T) {
	if err := move(t.Context(), dbtest.New(t), Step{Submission: "sub_x", To: Cancelled, Source: by("u", "c")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v, want ErrNotFound", err)
	}
}

// Two people act on the same file at the same moment: one wins, the other is refused.
func TestOnlyOneOfTwoChangesWins(t *testing.T) {
	db := dbtest.New(t)
	for range 10 {
		sub := create(t, db)
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				errs <- move(t.Context(), db, Step{Submission: sub, To: Cancelled, Source: by("u", "c")})
			}()
		}
		a, b := <-errs, <-errs
		if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrNotAllowed) {
			t.Errorf("got %v and %v, want one success and one refusal", a, b)
		}
		if n := value[int](t, db, "SELECT count(*) FROM audit_events WHERE submission_id = $1", sub); n != 2 {
			t.Errorf("%d events, want 2", n)
		}
	}
}

// A transaction that began first can make its change last. The times must still be in the order of the changes.
func TestTimesFollowTheOrderOfTheChanges(t *testing.T) {
	db := dbtest.New(t)
	sub := create(t, db)
	err := pgx.BeginFunc(t.Context(), db, func(early pgx.Tx) error {
		if _, err := early.Exec(t.Context(), "SELECT now()"); err != nil {
			return err
		}
		if err := move(t.Context(), db, Step{Submission: sub, To: Quarantined, Source: by("s", "c")}); err != nil {
			return err
		}
		return Move(t.Context(), early, Step{Submission: sub, To: Cancelled, Source: by("u", "c")})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !value[bool](t, db, "SELECT max(time) FILTER (WHERE new_state = 'CANCELLED') > max(time) FILTER (WHERE new_state = 'QUARANTINED') FROM audit_events") {
		t.Error("the last change has an earlier time than the one before it")
	}
}

func TestOpen(t *testing.T) {
	for _, state := range States {
		if in := !strings.Contains(WhereOpen, "'"+string(state)+"'"); in != slices.Contains(Open, state) {
			t.Errorf("%s: %t in WhereOpen, but not in Open, or the other way round", state, in)
		}
	}
}
