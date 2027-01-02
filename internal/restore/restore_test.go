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

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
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
		_, err := Finish(t.Context(), tx, at, Files{}, operator)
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
	if r := begin(t, db); r.NewestEvent != nil || r.PolicyAfter != "" || r.FormAfter != "form-1001" || len(r.Admins) != 0 {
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
		"INSERT INTO local_users (user_id, setup_hash, setup_expires_at, setup_secret) VALUES ('usr_2', sha256('x'), now() + interval '1 day', 's'), ('usr_3', sha256('y'), '2020-01-01', NULL)",
		"INSERT INTO local_users (user_id, password, secret) VALUES ('usr_4', 'p', 's')",
		"INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'w1', '{clamav}', now()), ('cmp_2', 'worker', 'w2', '{clamav}', now())",
		`INSERT INTO form_versions (version, fields, created_by) VALUES (1002, '[{"id":"a","label":"A","type":"text","required":true}]', 'usr_1')`,
		`INSERT INTO approval_form_versions (version, reason_required, fields, created_by) VALUES (1002, false, '[{"id":"b","label":"B","type":"text","required":true}]', 'usr_1')`,
		"INSERT INTO join_tokens (hash, component_id, created_at, expires_at, used_at) VALUES ('a', 'cmp_1', now(), now() + interval '1 day', NULL), ('b', 'cmp_2', now(), now() + interval '1 day', '2020-01-01')",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	document := value(t, db, "SELECT document FROM policy_versions WHERE version = 1")
	questions := value(t, db, "SELECT fields FROM form_versions WHERE version = 1002")
	newest := value(t, db, "SELECT max(time) FROM audit_events")

	first := *read(t, db).RestoredAt
	r := begin(t, db)
	if r.Sessions != 2 || r.JoinTokens != 1 || r.SetupCodes != 2 || r.PolicyBefore != "policy-1" || r.PolicyAfter != "policy-1001" || r.FormBefore != "form-1002" || r.FormAfter != "form-2002" || r.ApprovalBefore != "approval-1002" || r.ApprovalAfter != "approval-2002" {
		t.Errorf("got %+v", r)
	}
	if want := "[group admins user usr_1 Ada user usr_5 Eve (blocked)]"; fmt.Sprint(r.Admins) != want {
		t.Errorf("admins %q, want %q", r.Admins, want)
	}
	for sql, want := range map[string]string{
		"SELECT count(*) FROM sessions": "0",
		"SELECT count(*) FROM join_tokens WHERE used_at IS NULL AND replaced_at IS NULL":                                                                                                     "0",
		"SELECT replaced_at IS NULL FROM join_tokens WHERE hash = 'b'":                                                                                                                       "true", // it was used
		"SELECT setup_expires_at <= now() AND setup_secret IS NULL FROM local_users WHERE user_id = 'usr_2'":                                                                                 "true",
		"SELECT count(*) FROM local_users WHERE setup_hash IN (sha256('x'), sha256('y'))":                                                                                                    "0",
		"SELECT setup_expires_at = '2020-01-01' FROM local_users WHERE user_id = 'usr_3'":                                                                                                    "true",
		"SELECT password || convert_from(secret, 'UTF8') FROM local_users WHERE user_id = 'usr_4'":                                                                                           "ps", // an admin compares these
		"SELECT string_agg(version::text, ' ' ORDER BY version) FROM policy_versions":                                                                                                        "1 1001",
		"SELECT count(DISTINCT document) FROM policy_versions":                                                                                                                               "1",
		"SELECT details->>'policy_version' FROM audit_events WHERE action = 'instance.restore' AND seq > 3":                                                                                  "policy-1001",
		"SELECT string_agg(version::text, ' ' ORDER BY version) FROM form_versions":                                                                                                          "1 1001 1002 2002",
		"SELECT fields::text FROM form_versions WHERE version = 2002 AND created_by IS NULL":                                                                                                 questions,
		"SELECT concat_ws(' ', details->>'previous_form_version', details->>'form_version') FROM audit_events WHERE action = 'instance.restore' ORDER BY seq DESC LIMIT 1":                   "form-1002 form-2002",
		"SELECT string_agg(version::text || reason_required, ' ' ORDER BY version) FROM approval_form_versions":                                                                              "1true 1001true 1002false 2002false",
		"SELECT count(*) FROM approval_form_versions a JOIN approval_form_versions b USING (fields) WHERE a.version = 1002 AND b.version = 2002 AND b.created_by IS NULL":                    "1",
		"SELECT concat_ws(' ', details->>'previous_approval_form_version', details->>'approval_form_version') FROM audit_events WHERE action = 'instance.restore' ORDER BY seq DESC LIMIT 1": "approval-1002 approval-2002",
		"SELECT string_agg(concat_ws(' ', actor_type, actor_name), ',') FROM audit_events WHERE action = 'instance.restore'":                                                                 "operator kim,operator kim",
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
	if r := begin(t, db); r.SetupCodes != 0 {
		t.Errorf("%d setup codes were ended twice", r.SetupCodes)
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

// A release that was not complete in the backup needs a new decision. Nothing happens to one that was, or to a file that
// waits for something else, and --moved does nothing at all.
func TestUnfinishedReleases(t *testing.T) {
	db := dbtest.New(t)
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'i', 'ada')",
		"INSERT INTO policy_versions (version, document) VALUES (1, '')",
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT id, 'usr_1', '{}', 'f', '{central}', now(), state, now()
			FROM (VALUES ('waits', 'RELEASING'), ('runs', 'RELEASING'), ('done', 'RELEASED'), ('failed', 'RELEASE_FAILED'), ('scans', 'INSPECTING')) s (id, state)`,
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_' || id, id, false, 1, repeat('a', 64), '{}', '{}', '{central}', 'REQUIRE_APPROVAL', 'default', now(), 86400 FROM submissions`,
		"INSERT INTO authorizations (id, evaluation_id, releaser, expires_at) SELECT 'aut_' || id, 'evl_' || id, 'usr_1', now() + interval '1 day' FROM submissions WHERE id <> 'scans'",
		`INSERT INTO jobs (id, submission_id, uploader, kind, authorization_id, status, attempts, holder, taken_at, held_until)
			SELECT 'job_' || s.id, s.id, 'usr_1', 'release', 'aut_' || s.id, status, 1, 'central-1', now(), now() + interval '1 hour'
			FROM (VALUES ('waits', 'waiting'), ('runs', 'running'), ('done', 'finished'), ('failed', 'failed')) s (id, status)`,
		"INSERT INTO jobs (id, submission_id, uploader, kind, scanner) VALUES ('job_scans', 'scans', 'usr_1', 'scan', 'clamav')",
		"UPDATE instance SET table_id = 1",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	const all = "SELECT string_agg(concat_ws(' ', s.id, s.state, j.status, s.state_reason), ', ' ORDER BY s.id) FROM submissions s JOIN jobs j ON j.submission_id = s.id"
	before := value(t, db, all)
	if err := moved(t, db); err != nil {
		t.Fatal(err)
	}
	if got := value(t, db, all); got != before {
		t.Errorf("after a move: %s", got)
	}

	for _, want := range []int{2, 0} {
		if r := begin(t, db); r.Releases != want {
			t.Errorf("%d releases were stopped, want %d", r.Releases, want)
		}
	}
	if got, want := value(t, db, all), "done RELEASED finished, failed RELEASE_FAILED failed, runs RELEASE_FAILED failed The database was restored., "+
		"scans INSPECTING waiting, waits RELEASE_FAILED failed The database was restored."; got != want {
		t.Errorf("after a restore: %s", got)
	}
	if got := value(t, db, "SELECT string_agg(concat_ws(' ', actor_type, submission_id, reason), ', ' ORDER BY seq) FROM audit_events WHERE action = 'submission.fail_release'"); got != "system runs The database was restored., system waits The database was restored." {
		t.Errorf("events: %s", got)
	}
	if got := value(t, db, "SELECT string_agg(details->>'unfinished_releases', ' ' ORDER BY seq) FROM audit_events WHERE action = 'instance.restore'"); got != "2 0" {
		t.Errorf("in the events of the restore: %s", got)
	}
}

// A scan that ran at the time of the backup gets no answer any more.
func TestRunningScan(t *testing.T) {
	db := dbtest.New(t)
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')",
		"INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'w1', '{clamav}', now())",
		"INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, state, created_at, state_changed_at) VALUES ('sub_1', 'usr_1', '{}', 'f', '{main}', 'INSPECTING', now(), now())",
		"INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, attempts, holder, taken_at, held_until) VALUES ('job_1', 'sub_1', 'usr_1', 'scan', 'clamav', 'running', 1, 'cmp_1', now() - interval '1 day', now() - interval '1 day')",
		"INSERT INTO scan_attempts (job_id, attempt, worker, started_at) VALUES ('job_1', 1, 'cmp_1', now() - interval '1 day')",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	begin(t, db)
	const attempt = "SELECT concat_ws(' ', attempt, coalesce(outcome, 'running')) FROM scan_attempts"
	if got := value(t, db, attempt); got != "1 running" {
		t.Errorf("in restore mode: %s", got)
	}
	if n, err := queue.New(db, queue.Config{Attempts: 3}).Expire(t.Context()); err != nil || n != 1 {
		t.Errorf("%d expired, %v", n, err)
	}
	if got := value(t, db, attempt); got != "1 lost" {
		t.Errorf("after it: %s", got)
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
	var running, starts, stops, most atomic.Int32
	ctx, end := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		outside(ctx, db, slog.New(slog.DiscardHandler), 10*time.Millisecond, func(ctx context.Context) {
			starts.Add(1)
			most.Store(max(most.Load(), running.Add(1)))
			<-ctx.Done()
			stops.Add(1)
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
	for end := time.Now().Add(10 * time.Second); stops.Load() == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if err := finish(t, db, *read(t, db).RestoredAt); err != nil { // it is over while the work still ends
		t.Fatal(err)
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
