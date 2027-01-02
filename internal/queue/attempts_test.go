package queue

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/workflow"
)

// attempts returns what is stored about the attempts at a job.
func attempts(t *testing.T, db *pgxpool.Pool, job string) string {
	t.Helper()
	return value[string](t, db, `SELECT coalesce(string_agg(concat_ws(' ', attempt, worker, coalesce(outcome, 'running'), error), ', ' ORDER BY attempt), '') FROM scan_attempts WHERE job_id = $1`, job)
}

// recorded checks that every attempt at a scan has its row, and that only those of running jobs are open.
func recorded(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	const wrong = `SELECT count(*) FROM jobs j LEFT JOIN LATERAL (
			SELECT count(*) AS n, count(*) FILTER (WHERE ended_at IS NULL) AS open, max(attempt) FILTER (WHERE ended_at IS NULL) AS last FROM scan_attempts WHERE job_id = j.id
		) a ON true
		WHERE a.n <> CASE kind WHEN 'scan' THEN attempts ELSE 0 END OR a.open <> CASE WHEN kind = 'scan' AND status = 'running' THEN 1 ELSE 0 END OR a.last <> attempts`
	var n int
	if err := db.QueryRow(context.WithoutCancel(t.Context()), wrong).Scan(&n); err != nil || n != 0 { // also after the test
		t.Errorf("%v, the attempts of %d jobs are not recorded as they were", err, n)
	}
}

func TestAttempts(t *testing.T) {
	q, db := setup(t)
	q.cfg.Pause = 0
	sub := stored(t, db, clamav...)
	want := func(what, job, all string) {
		t.Helper()
		if got := attempts(t, db, job); got != all {
			t.Errorf("%s: got %q, want %q", what, got, all)
		}
		recorded(t, db)
	}

	j := take(t, q, "w1", clamav...)
	want("taken", j.Job, "1 w1 running")
	if !value[bool](t, db, "SELECT a.started_at = j.taken_at FROM scan_attempts a JOIN jobs j ON j.id = a.job_id") {
		t.Error("the attempt has another start than the job")
	}
	if err := q.Return(t.Context(), j.Hold, worker("w1")); err != nil {
		t.Fatal(err)
	}
	want("returned", j.Job, "1 w1 returned")
	j = take(t, q, "w2", clamav...)
	want("taken again", j.Job, "1 w1 returned, 2 w2 running")
	if _, err := q.Fail(t.Context(), j.Hold, "engine error", worker("w2")); err != nil {
		t.Fatal(err)
	}
	want("failed", j.Job, "1 w1 returned, 2 w2 failed engine error")
	take(t, q, "w1", clamav...)
	later(t, db, cfg.Hold)
	expire(t, q, 1)
	want("lost", j.Job, "1 w1 returned, 2 w2 failed engine error, 3 w1 lost There was no answer in time.")
	if _, err := finish(t.Context(), db, Hold{j.Job, "w1", 3}); err == nil {
		t.Error("finished after it was lost")
	}
	want("too late", j.Job, "1 w1 returned, 2 w2 failed engine error, 3 w1 lost There was no answer in time.")
	j = take(t, q, "w2", clamav...)
	end(t, db, j)
	want("finished", j.Job, "1 w1 returned, 2 w2 failed engine error, 3 w1 lost There was no answer in time., 4 w2 finished")
	state(t, db, sub, workflow.Evaluating)
	if n := value[int](t, db, "SELECT count(*) FROM scan_attempts WHERE ended_at < started_at OR ended_at > clock_timestamp()"); n != 0 {
		t.Errorf("%d attempts have a wrong end", n)
	}
}

func TestAttemptsOfStoppedScanner(t *testing.T) {
	q, db := setup(t)
	q.cfg.Pause = 0
	stored(t, db, "clamav")
	var j Job
	for range 3 {
		exec(t, db, "UPDATE jobs SET run_after = now()")
		j = take(t, q, "w", "clamav")
		if _, _, err := q.Stopped(t.Context(), j.Hold, worker("w")); err != nil {
			t.Fatal(err)
		}
	}
	const reason = "The scanner stopped during the scan."
	if got, want := attempts(t, db, j.Job), "1 w returned "+reason+", 2 w returned "+reason+", 3 w failed The scanner stopped while it scanned this file."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	recorded(t, db)
}

// The stop is recorded for the uploader, but the attempt had ended before.
func TestAttemptsStoppedAfterCancel(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, "clamav")
	j := take(t, q, "w", "clamav")
	in(t, db, func(tx pgx.Tx) error { return move(t, tx, sub, workflow.Cancelled, user) })
	if _, _, err := q.Stopped(t.Context(), j.Hold, worker("w")); !errors.Is(err, ErrNotHeld) {
		t.Fatal(err)
	}
	if got := attempts(t, db, j.Job); got != "1 w cancelled" {
		t.Errorf("got %q", got)
	}
}

func TestAttemptsReturnedTooOften(t *testing.T) {
	q, db := setup(t)
	stored(t, db, clamav...)
	var j Job
	for range maxReturns + 1 {
		exec(t, db, "UPDATE jobs SET run_after = now()")
		j = take(t, q, "w1", clamav...)
		if err := q.Return(t.Context(), j.Hold, worker("w1")); err != nil {
			t.Fatal(err)
		}
	}
	if got := attempts(t, db, j.Job); strings.Count(got, "returned") != maxReturns || !strings.HasSuffix(got, "11 w1 failed It was interrupted too often.") {
		t.Errorf("got %q", got)
	}
	recorded(t, db)
}

func TestAttemptsGivenUp(t *testing.T) {
	q, db := setup(t)
	stored(t, db, both...)
	other := take(t, q, "w2", "second")
	j := take(t, q, "w1", clamav...)
	if err := q.GiveUp(t.Context(), j.Hold, "The stored file is damaged.", worker("w1")); err != nil {
		t.Fatal(err)
	}
	if got := attempts(t, db, j.Job); got != "1 w1 failed The stored file is damaged." {
		t.Errorf("got %q", got)
	}
	if got := attempts(t, db, other.Job); got != "1 w2 cancelled" { // the submission has failed
		t.Errorf("the other scan: %q", got)
	}
	recorded(t, db)
}

func TestAttemptsCancelled(t *testing.T) {
	q, db := setup(t)
	q.cfg.Pause = 0
	sub := stored(t, db, both...)
	kept := take(t, q, "w1", clamav...)
	unrelated := stored(t, db, clamav...)
	other := take(t, q, "w1", clamav...)
	if other.Submission != unrelated {
		t.Fatalf("took %+v", other)
	}
	waits := take(t, q, "w2", "second")
	if _, err := q.Fail(t.Context(), waits.Hold, "no", worker("w2")); err != nil {
		t.Fatal(err)
	}
	in(t, db, func(tx pgx.Tx) error { return move(t, tx, sub, workflow.Cancelled, user) })
	for job, want := range map[string]string{kept.Job: "1 w1 cancelled", waits.Job: "1 w2 failed no", other.Job: "1 w1 running"} {
		if got := attempts(t, db, job); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	recorded(t, db)
}

// The scan goes on if the policy no longer requires its scanner, so its attempt does too.
func TestAttemptsUnneeded(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, both...)
	j := take(t, q, "w1", clamav...)
	in(t, db, func(tx pgx.Tx) error { _, _, err := Drop(t.Context(), tx, sub, nil); return err })
	if got := attempts(t, db, j.Job); got != "1 w1 running" {
		t.Errorf("after the change of the policy: %q", got)
	}
	recorded(t, db)
	end(t, db, j)
	if got := attempts(t, db, j.Job); got != "1 w1 finished" {
		t.Errorf("at the end: %q", got)
	}
	recorded(t, db)
}

func TestAttemptsOfReleases(t *testing.T) {
	q, db := setup(t)
	releasing(t, db)
	j, err := q.TakeRelease(t.Context(), "main-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Fail(t.Context(), j.Hold, "no", audit.Source{CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	if got := attempts(t, db, j.Job); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestForget(t *testing.T) {
	q, db := setup(t)
	q.cfg.KeepAttempts = 48 * time.Hour
	stored(t, db, clamav...)
	j := take(t, q, "w1", clamav...)
	const old = maxForget + 5 // more than one step
	exec(t, db, `INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome)
		SELECT $1, 100 + n, 'w1', now() - interval '50 hours', now() - interval '49 hours', 'finished' FROM generate_series(1, $2::int) n`, j.Job, old)
	exec(t, db, `INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome) VALUES ($1, 2, 'w1', now() - interval '50 hours', now() - interval '47 hours', 'failed')`, j.Job)
	dbtest.AsOwner(t, db, "UPDATE scan_attempts SET started_at = now() - interval '90 hours' WHERE attempt = 1") // still running
	if n, err := q.Forget(t.Context()); err != nil || n != old {
		t.Errorf("deleted %d, %v, want %d", n, err, old)
	}
	if got := attempts(t, db, j.Job); got != "1 w1 running, 2 w1 failed" {
		t.Errorf("left are %q", got)
	}
	exec(t, db, "DELETE FROM scan_attempts WHERE attempt = 2") // the job had only one, see recorded
}

// A server of version 0.1 that still runs after the update ends and repeats scans without a record of it.
func TestForgetAttemptsWithoutAnEnd(t *testing.T) {
	q, db := setup(t)
	q.cfg.KeepAttempts = 48 * time.Hour
	var jobs []string
	for range 3 {
		stored(t, db, clamav...)
		jobs = append(jobs, take(t, q, "w1", clamav...).Job)
	}
	exec(t, db, "UPDATE jobs SET status = 'finished', error = NULL WHERE id = $1", jobs[0])
	exec(t, db, "UPDATE jobs SET attempts = 2 WHERE id = $1", jobs[1])
	if n, err := q.Forget(t.Context()); err != nil || n != 2 {
		t.Errorf("deleted %d, %v, want 2", n, err)
	}
	for i, want := range []string{"", "", "1 w1 running"} {
		if got := attempts(t, db, jobs[i]); got != want {
			t.Errorf("job %d: %q, want %q", i, got, want)
		}
	}
	exec(t, db, "UPDATE jobs SET status = 'waiting', attempts = 0 WHERE id <> $1", jobs[2]) // see recorded
}
