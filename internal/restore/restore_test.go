package restore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/database"
	"github.com/podcd/packstation/internal/database/dbtest"
	"github.com/podcd/packstation/internal/policy"
)

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "kim"}, CorrelationID: "c"}

func begin(t *testing.T, db *pgxpool.Pool) (r Report) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		r, err = Begin(t.Context(), tx, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

func moved(t *testing.T, db *pgxpool.Pool) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Moved(t.Context(), tx, operator) })
}

func finish(t *testing.T, db *pgxpool.Pool, at time.Time) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := Finish(t.Context(), tx, at, operator)
		return err
	})
}

func read(t *testing.T, db *pgxpool.Pool) Mode {
	t.Helper()
	m, err := Read(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func value(t *testing.T, db *pgxpool.Pool, sql string) (v string) {
	t.Helper()
	if err := db.QueryRow(t.Context(), "SELECT ("+sql+")::text").Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func TestBegin(t *testing.T) {
	db := dbtest.New(t)
	if r := begin(t, db); r.NewestEvent != nil || r.PolicyAfter != "" || len(r.Admins) != 0 {
		t.Errorf("of an empty database: %+v", r)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		if _, err := access.Init(t.Context(), tx, "admins", operator); err != nil {
			return err
		}
		return policy.Init(t.Context(), tx, operator)
	}); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject, name, blocked_at) VALUES ('usr_1', 'i', 'ada', 'Ada', NULL), ('usr_2', 'local', 'new', 'New', NULL), ('usr_3', 'local', 'late', 'Late', NULL), ('usr_4', 'local', 'ready', 'Ready', NULL), ('usr_5', 'i', 'eve', 'Eve', now())",
		"INSERT INTO grants (id, role, user_id, expires_at) VALUES ('grt_1', 'admin', 'usr_1', NULL), ('grt_2', 'admin', 'usr_2', now() - interval '1 hour'), ('grt_3', 'admin', 'usr_5', NULL), ('grt_4', 'auditor', 'usr_4', NULL)",
		"INSERT INTO sessions (id_hash, user_id, client_id, token_groups, token_at, token_expires_at, created_at, seen_at) VALUES ('a', 'usr_1', '', '{}', now(), now(), now(), now()), ('b', 'usr_4', '', '{}', now(), now(), now(), now())",
		"INSERT INTO local_users (user_id, destination, setup_hash, setup_expires_at, setup_secret) VALUES ('usr_2', 'main', 'x', now() + interval '1 day', 's'), ('usr_3', 'main', 'y', '2020-01-01', NULL)",
		"INSERT INTO local_users (user_id, destination, password, secret) VALUES ('usr_4', 'main', 'p', 's')",
		"INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'w1', '{clamav}', now()), ('cmp_2', 'worker', 'w2', '{clamav}', now())",
		"INSERT INTO join_tokens (hash, component_id, created_at, expires_at, used_at) VALUES ('a', 'cmp_1', now(), now() + interval '1 day', NULL), ('b', 'cmp_2', now(), now() + interval '1 day', '2020-01-01')",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	document := value(t, db, "SELECT document FROM policy_versions WHERE version = 1")
	newest := value(t, db, "SELECT max(time) FROM audit_events")

	first := *read(t, db).RestoredAt
	r := begin(t, db)
	if r.Sessions != 2 || r.JoinTokens != 1 || r.SetupCodes != 1 || r.PolicyBefore != "policy-1" || r.PolicyAfter != "policy-1001" {
		t.Errorf("got %+v", r)
	}
	if want := "[group admins user usr_1 Ada user usr_5 Eve (blocked)]"; fmt.Sprint(r.Admins) != want {
		t.Errorf("admins %q, want %q", r.Admins, want)
	}
	for sql, want := range map[string]string{
		"SELECT count(*) FROM sessions": "0",
		"SELECT count(*) FROM join_tokens WHERE used_at IS NULL AND replaced_at IS NULL":                                     "0",
		"SELECT replaced_at IS NULL FROM join_tokens WHERE hash = 'b'":                                                       "true", // it was used
		"SELECT setup_expires_at <= now() AND setup_secret IS NULL FROM local_users WHERE user_id = 'usr_2'":                 "true",
		"SELECT setup_expires_at = '2020-01-01' FROM local_users WHERE user_id = 'usr_3'":                                    "true",
		"SELECT password || convert_from(secret, 'UTF8') FROM local_users WHERE user_id = 'usr_4'":                           "ps", // an admin compares these
		"SELECT string_agg(version::text, ' ' ORDER BY version) FROM policy_versions":                                        "1 1001",
		"SELECT count(DISTINCT document) FROM policy_versions":                                                               "1",
		"SELECT details->>'policy_version' FROM audit_events WHERE action = 'instance.restore' AND seq > 3":                  "policy-1001",
		"SELECT string_agg(concat_ws(' ', actor_type, actor_name), ',') FROM audit_events WHERE action = 'instance.restore'": "operator kim,operator kim",
	} {
		if got := value(t, db, sql); got != want {
			t.Errorf("%s: got %q, want %q", sql, got, want)
		}
	}
	if got := value(t, db, "SELECT (details->>'newest_event_at')::timestamptz FROM audit_events WHERE action = 'instance.restore' ORDER BY seq DESC LIMIT 1"); got != newest {
		t.Errorf("the newest event before is from %s, want %s", got, newest)
	}
	if v, err := policy.Current(t.Context(), db); err != nil || v.Name() != "policy-1001" || v.Document != document || v.SavedBy != nil {
		t.Errorf("policy in force: %+v, %v", v, err)
	}
	if m := read(t, db); !m.On || !m.RestoredAt.After(first) || m.FinishedAt != nil {
		t.Errorf("mode %+v", m)
	}
}

func TestFinish(t *testing.T) {
	db := dbtest.New(t)
	if m := read(t, db); m.On || m.RestoredAt != nil || m.FinishedAt != nil {
		t.Errorf("before: %+v", m)
	}
	if err := finish(t, db, time.Now()); !errors.Is(err, ErrNotRestoring) {
		t.Errorf("without a restore: %v", err)
	}
	begin(t, db)
	earlier := *read(t, db).RestoredAt
	begin(t, db)
	if err := finish(t, db, earlier); !errors.Is(err, ErrNotRestoring) || !read(t, db).On {
		t.Errorf("the restore before the last one: %v", err)
	}
	at := *read(t, db).RestoredAt
	both := make(chan error, 2)
	for range 2 {
		go func() { both <- finish(t, db, at) }()
	}
	if a, b := <-both, <-both; (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrNotRestoring) {
		t.Errorf("two at once: %v and %v", a, b)
	}
	if m := read(t, db); m.On || !m.RestoredAt.Equal(at) || m.FinishedAt == nil {
		t.Errorf("after: %+v", m)
	}
	begin(t, db)
	if m := read(t, db); !m.On || m.FinishedAt != nil {
		t.Errorf("restored again: %+v", m)
	}
}

func TestMoved(t *testing.T) {
	db := dbtest.New(t)
	if err := moved(t, db); !errors.Is(err, ErrNotMoved) {
		t.Errorf("the same database: %v", err)
	}
	for _, restoring := range []bool{false, true} { // the mode stays as it is
		if restoring {
			begin(t, db)
		}
		for _, change := range []string{"cluster_id = cluster_id + 1", "database_id = 1", "table_id = 1"} {
			if _, err := db.Exec(t.Context(), "UPDATE instance SET "+change); err != nil {
				t.Fatal(err)
			}
			if err := database.Available(t.Context(), db); !errors.Is(err, database.ErrRestored) {
				t.Errorf("%s: %v", change, err)
			}
			if err := moved(t, db); err != nil {
				t.Errorf("%s: %v", change, err)
			}
			if err := database.Available(t.Context(), db); restoring != errors.Is(err, database.ErrRestoring) || !restoring && err != nil {
				t.Errorf("after %s: %v", change, err)
			}
		}
	}
	if n := value(t, db, "SELECT count(*) FROM audit_events WHERE action = 'instance.move'"); n != "6" {
		t.Errorf("%s events", n)
	}
}

// The work stops with the mode, starts again after it, and is never there twice.
func TestOutside(t *testing.T) {
	db := dbtest.New(t)
	begin(t, db)
	var running, starts, most atomic.Int32
	ctx, end := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		outside(ctx, db, slog.New(slog.DiscardHandler), 10*time.Millisecond, func(ctx context.Context) {
			starts.Add(1)
			most.Store(max(most.Load(), running.Add(1)))
			<-ctx.Done()
			time.Sleep(100 * time.Millisecond) // it ends its work first
			running.Add(-1)
		})
	}()
	becomes := func(what string, want, started int32) {
		t.Helper()
		for range 200 {
			if running.Load() == want && starts.Load() == started {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if running.Load() != want || starts.Load() != started {
			t.Errorf("%s: %d running after %d starts, want %d after %d", what, running.Load(), starts.Load(), want, started)
		}
	}
	becomes("in restore mode", 0, 0)
	if err := finish(t, db, *read(t, db).RestoredAt); err != nil {
		t.Fatal(err)
	}
	becomes("after it", 1, 1)
	begin(t, db)
	for running.Load() == 1 && ctx.Err() == nil && read(t, db).On { // it is over while the work still ends
		time.Sleep(20 * time.Millisecond)
		if err := finish(t, db, *read(t, db).RestoredAt); err != nil {
			t.Fatal(err)
		}
	}
	becomes("after a short one", 1, 2)
	if n := most.Load(); n != 1 {
		t.Errorf("%d at the same time", n)
	}
	if _, err := db.Exec(t.Context(), "UPDATE instance SET table_id = 1"); err != nil {
		t.Fatal(err)
	}
	becomes("with another database", 0, 2)
	if err := db.Ping(t.Context()); !errors.Is(err, database.ErrRestored) {
		t.Errorf("the connections from before still work: %v", err)
	}
	end()
	<-done
}

// Without an answer from the database, nobody knows, so the work goes on.
func TestOutsideWithoutDatabase(t *testing.T) {
	db := dbtest.New(t)
	started, ended := make(chan struct{}), make(chan struct{})
	ctx, end := context.WithCancel(t.Context())
	defer end()
	go outside(ctx, db, slog.New(slog.DiscardHandler), 10*time.Millisecond, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		close(ended)
	})
	<-started
	db.Close()
	select {
	case <-ended:
		t.Error("the work has ended")
	case <-time.After(200 * time.Millisecond):
	}
	end()
	<-ended

	begun := make(chan struct{})
	ctx, end = context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer end()
	outside(ctx, db, slog.New(slog.DiscardHandler), 10*time.Millisecond, func(context.Context) { close(begun) })
	select {
	case <-begun:
		t.Error("the work has started")
	default:
	}
}
