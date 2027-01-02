package queue

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/workflow"
)

var (
	cfg        = Config{Hold: 5 * time.Minute, MaxScanTime: 30 * time.Minute, Attempts: 3, Pause: 30 * time.Second}
	user       = audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Ada", Source: "https://login.example.com"}, CorrelationID: "c"}
	clamav     = []string{"clamav"}
	both       = []string{"clamav", "second"}
	errNothing = errors.New("nothing was saved")
)

func worker(name string) audit.Source {
	return audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: name}, CorrelationID: "c"}
}

func setup(t *testing.T) (*Queue, *pgxpool.Pool) {
	t.Helper()
	db := dbtest.New(t)
	exec(t, db, "INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 's', 'Ada')")
	exec(t, db, "INSERT INTO components (id, kind, name, scanners, created_at) SELECT w, 'worker', w, '{clamav}', now() FROM unnest('{w,w0,w1,w2,w3,w4,w5,w6,w7,w9}'::text[]) w")
	t.Cleanup(func() { recorded(t, db) }) // however the scans of a test end
	return New(db, cfg), db
}

func exec(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if tag, err := db.Exec(t.Context(), sql, args...); err != nil || tag.RowsAffected() == 0 {
		t.Fatalf("%s: %v, %v", sql, tag, err)
	}
}

func value[T any](t *testing.T, db *pgxpool.Pool, sql string, args ...any) (v T) {
	t.Helper()
	if err := db.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func in(t *testing.T, db *pgxpool.Pool, f func(tx pgx.Tx) error) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), db, f); err != nil {
		t.Fatal(err)
	}
}

func move(t *testing.T, tx pgx.Tx, sub string, to workflow.State, by audit.Source) error {
	return workflow.Move(t.Context(), tx, workflow.Step{Source: by, Submission: sub, To: to})
}

// stored makes a submission that waits for its scans.
func stored(t *testing.T, db *pgxpool.Pool, scanners ...string) (sub string) {
	t.Helper()
	return storedBy(t, db, user, scanners...)
}

func storedBy(t *testing.T, db *pgxpool.Pool, uploader audit.Source, scanners ...string) (sub string) {
	t.Helper()
	in(t, db, func(tx pgx.Tx) (err error) {
		if sub, err = workflow.Create(t.Context(), tx, workflow.Submission{Source: uploader, Filename: "f", Destinations: []string{"central"}}); err != nil {
			return err
		}
		if err := AddScans(t.Context(), tx, sub, scanners); err != nil {
			return err
		}
		return move(t, tx, sub, workflow.Quarantined, system("c"))
	})
	return sub
}

func state(t *testing.T, db *pgxpool.Pool, sub string, want workflow.State) {
	t.Helper()
	if got := value[workflow.State](t, db, "SELECT state FROM submissions WHERE id = $1", sub); got != want {
		t.Errorf("the submission is %s, want %s", got, want)
	}
}

func status(t *testing.T, db *pgxpool.Pool, job, want string) {
	t.Helper()
	if got := value[string](t, db, "SELECT status FROM jobs WHERE id = $1", job); got != want {
		t.Errorf("the job is %s, want %s", got, want)
	}
}

// later moves the times of all jobs into the past, as if d had gone by.
func later(t *testing.T, db *pgxpool.Pool, d time.Duration) {
	t.Helper()
	exec(t, db, "UPDATE jobs SET held_until = held_until - $1::interval, taken_at = taken_at - $1::interval, run_after = run_after - $1::interval", d)
}

func take(t *testing.T, q *Queue, name string, scanners ...string) Job {
	t.Helper()
	j, err := q.TakeScan(t.Context(), scanners, worker(name))
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func empty(t *testing.T, q *Queue, scanners ...string) {
	t.Helper()
	if j, err := q.TakeScan(t.Context(), scanners, worker("w9")); !errors.Is(err, ErrEmpty) {
		t.Errorf("took %+v, %v, want nothing", j, err)
	}
}

func finish(ctx context.Context, db *pgxpool.Pool, h Hold) (last bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { last, err = Finish(ctx, tx, h, worker(h.Holder)); return err })
	return last, err
}

func expire(t *testing.T, q *Queue, want int) {
	t.Helper()
	if n, err := q.Expire(t.Context()); err != nil || n != want {
		t.Errorf("%d attempts expired, %v, want %d", n, err, want)
	}
}

func TestScans(t *testing.T) {
	q, db := setup(t)
	empty(t, q, both...)
	first := stored(t, db, both...)
	second := stored(t, db, clamav...)
	empty(t, q, "other")
	empty(t, q)
	if _, err := q.TakeScan(t.Context(), clamav, audit.Source{CorrelationID: "c"}); err == nil || errors.Is(err, ErrEmpty) {
		t.Errorf("a worker without a name: %v", err)
	}

	a := take(t, q, "w1", clamav...)
	if a.Submission != first || a.Scanner != "clamav" || a.Attempt != 1 || time.Until(a.Until).Round(time.Minute) != cfg.Hold {
		t.Errorf("got %+v", a)
	}
	state(t, db, first, workflow.Inspecting)
	if b := take(t, q, "w2", clamav...); b.Submission != second {
		t.Errorf("got %+v, want the scan of the second file", b)
	}
	empty(t, q, clamav...)
	b := take(t, q, "w2", both...)
	if b.Submission != first || b.Scanner != "second" {
		t.Errorf("got %+v", b)
	}
	if last, err := finish(t.Context(), db, a.Hold); err != nil || last {
		t.Errorf("the first of two: %v, %v", last, err)
	}
	state(t, db, first, workflow.Inspecting)
	if last, err := finish(t.Context(), db, b.Hold); err != nil || !last {
		t.Errorf("the second of two: %v, %v", last, err)
	}
	state(t, db, first, workflow.Evaluating)
	if _, err := finish(t.Context(), db, b.Hold); !errors.Is(err, ErrNotHeld) {
		t.Errorf("finished twice: %v", err)
	}
	if got := value[string](t, db, "SELECT string_agg(actor_type || ' ' || action, ', ' ORDER BY seq) FROM audit_events WHERE submission_id = $1", first); got != "user submission.create, system submission.store, worker submission.inspect, system submission.evaluate" {
		t.Errorf("recorded %s", got)
	}
}

// person adds a user who can upload.
func person(t *testing.T, db *pgxpool.Pool, id string) audit.Source {
	t.Helper()
	exec(t, db, "INSERT INTO users (id, issuer, subject, name) VALUES ($1, 'i', $1, $1)", id)
	by := user
	by.Actor.ID = id
	return by
}

// next takes a clamav scan and checks whose file it is.
func next(t *testing.T, q *Queue, db *pgxpool.Pool, uploader audit.Source) Job {
	t.Helper()
	j := take(t, q, "w1", clamav...)
	if got := value[string](t, db, "SELECT uploader FROM submissions WHERE id = $1", j.Submission); got != uploader.Actor.ID {
		t.Errorf("the turn of %s, want %s", got, uploader.Actor.ID)
	}
	return j
}

func end(t *testing.T, db *pgxpool.Pool, j Job) {
	t.Helper()
	if _, err := finish(t.Context(), db, j.Hold); err != nil {
		t.Error(err)
	}
}

func TestOneScanAtATime(t *testing.T) {
	q, db := setup(t)
	second := person(t, db, "usr_2")
	first := stored(t, db, clamav...)
	for range 9 {
		stored(t, db, clamav...)
	}
	running := next(t, q, db, user)
	if running.Submission != first {
		t.Error("the oldest file of the uploader is not the first one")
	}
	storedBy(t, db, second, clamav...)
	storedBy(t, db, second, clamav...)
	end(t, db, running)
	for _, whose := range []audit.Source{second, user, second, user, user} {
		end(t, db, next(t, q, db, whose))
	}
}

func TestTwoScansAtATime(t *testing.T) {
	q, db := setup(t)
	second := person(t, db, "usr_2")
	for range 4 {
		stored(t, db, clamav...)
	}
	for range 3 {
		storedBy(t, db, second, clamav...)
	}
	a, b := next(t, q, db, user), next(t, q, db, second)
	end(t, db, b)
	b = next(t, q, db, second) // the last scan of the other one started earlier, but still runs
	end(t, db, a)
	a = next(t, q, db, user)
	end(t, db, b)
	end(t, db, next(t, q, db, second))
	end(t, db, next(t, q, db, user)) // both, because nobody else waits
	end(t, db, a)
}

// A failed scan and one that was given back count as a turn, and do not hold up the other files of their uploader.
func TestTurnsWithPauses(t *testing.T) {
	q, db := setup(t)
	second, third := person(t, db, "usr_2"), person(t, db, "usr_3")
	for _, by := range []audit.Source{user, user, user, second, second, second, third, third, third} {
		storedBy(t, db, by, clamav...)
	}
	for round := range 3 {
		if _, err := q.Fail(t.Context(), next(t, q, db, user).Hold, "x", worker("w1")); err != nil {
			t.Error(err)
		}
		j := next(t, q, db, second)
		if err := q.Return(t.Context(), j.Hold, worker("w1")); err != nil {
			t.Error(err)
		}
		exec(t, db, "UPDATE jobs SET run_after = now() + interval '1 hour' WHERE id = $1", j.Job)
		if round < 2 {
			end(t, db, next(t, q, db, third))
		}
	}
	end(t, db, next(t, q, db, third)) // the first two have only files that pause
	empty(t, q, clamav...)
	later(t, db, 2*time.Hour)
	for _, whose := range []audit.Source{user, second, user, second, user, second} {
		end(t, db, next(t, q, db, whose))
	}
}

// A file that is locked, for example because its uploader withdraws it at that moment, does not hold up anything.
func TestLockedFiles(t *testing.T) {
	q, db := setup(t)
	second := person(t, db, "usr_2")
	one, two := stored(t, db, clamav...), stored(t, db, clamav...)
	storedBy(t, db, second, clamav...)
	in(t, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", one); err != nil {
			return err
		}
		j := next(t, q, db, user)
		if j.Submission != two {
			t.Error("the other file of the same uploader was not found")
		}
		end(t, db, j)
		end(t, db, next(t, q, db, second))
		storedBy(t, db, second, clamav...)
		end(t, db, next(t, q, db, second)) // not their turn, but the only file of the other one is locked
		empty(t, q, clamav...)
		return nil
	})
	end(t, db, next(t, q, db, user))
}

// Each scanner has its own turns: a worker for one of them does not care how busy another one is.
func TestTurnsOfAScanner(t *testing.T) {
	q, db := setup(t)
	second := person(t, db, "usr_2")
	stored(t, db, both...)
	stored(t, db, both...)
	storedBy(t, db, second, both...)
	take(t, q, "w2", "second")
	next(t, q, db, user)
	next(t, q, db, second)
	next(t, q, db, user)
	if j := take(t, q, "w1", both...); value[string](t, db, "SELECT uploader FROM submissions WHERE id = $1", j.Submission) != "usr_2" {
		t.Error("the running scans of all scanners that were asked for did not count")
	}
}

func TestReleasesTakeNoTurns(t *testing.T) {
	q, db := setup(t)
	second := person(t, db, "usr_2")
	want := []string{releasing(t, db), releasing(t, db), releasingBy(t, db, second)}
	for _, sub := range want {
		if j, err := q.TakeRelease(t.Context(), "central-1"); err != nil || j.Submission != sub {
			t.Errorf("got %+v, %v, want %s", j, err, sub)
		}
	}
}

// Two scans that end at the same time: one of them has to be the last one.
func TestTwoEndTogether(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, both...)
	a, b := take(t, q, "w1", clamav...), take(t, q, "w2", "second")
	done := make(chan error, 1)
	in(t, db, func(tx pgx.Tx) error {
		if last, err := Finish(t.Context(), tx, a.Hold, worker("w1")); err != nil || last {
			t.Errorf("the first: %v, %v", last, err)
		}
		go func() {
			last, err := finish(t.Context(), db, b.Hold)
			if err == nil && !last {
				err = errors.New("not the last one")
			}
			done <- err
		}()
		select {
		case err := <-done:
			t.Errorf("the second did not wait for the first: %v", err)
			done <- nil
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err := <-done; err != nil {
		t.Errorf("the second: %v", err)
	}
	state(t, db, sub, workflow.Evaluating)
}

func TestTheSameScanOnlyOnce(t *testing.T) {
	_, db := setup(t)
	sub := stored(t, db, clamav...)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return AddScans(t.Context(), tx, sub, clamav) }); err == nil {
		t.Error("two open jobs for the same scan")
	}
}

func TestOnlyTheHolder(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, clamav...)
	old := take(t, q, "w1", clamav...).Hold
	refused := func(what string, h Hold) {
		t.Helper()
		if _, err := q.Extend(t.Context(), h); !errors.Is(err, ErrNotHeld) {
			t.Errorf("%s: extend: %v", what, err)
		}
		if _, err := q.Fail(t.Context(), h, "x", worker(h.Holder)); !errors.Is(err, ErrNotHeld) {
			t.Errorf("%s: fail: %v", what, err)
		}
		if _, err := finish(t.Context(), db, h); !errors.Is(err, ErrNotHeld) {
			t.Errorf("%s: finish: %v", what, err)
		}
	}
	refused("another worker", Hold{old.Job, "w2", old.Attempt})
	refused("an attempt that was not", Hold{old.Job, "w1", 2})
	refused("no such job", Hold{"job_x", "w1", 1})
	later(t, db, cfg.Hold)
	refused("too late", old)
	expire(t, q, 1)
	expire(t, q, 0)
	refused("back in the queue", old)
	later(t, db, cfg.Pause)
	again := take(t, q, "w1", clamav...).Hold // the same worker, which may still work on its first attempt
	refused("the attempt before", old)
	if last, err := finish(t.Context(), db, again); err != nil || !last {
		t.Errorf("%v, %v", last, err)
	}
	state(t, db, sub, workflow.Evaluating)
}

func TestExtend(t *testing.T) {
	q, db := setup(t)
	stored(t, db, clamav...)
	j := take(t, q, "w1", clamav...)
	for gone := 4 * time.Minute; gone < cfg.MaxScanTime; gone += 4 * time.Minute {
		later(t, db, 4*time.Minute)
		until, err := q.Extend(t.Context(), j.Hold)
		if want := min(cfg.Hold, cfg.MaxScanTime-gone); err != nil || time.Until(until).Round(time.Minute) != want {
			t.Fatalf("after %v: held for %v, %v, want %v", gone, time.Until(until), err, want)
		}
	}
	later(t, db, 90*time.Second) // the last minute
	expire(t, q, 0)
	if _, err := q.TakeScan(t.Context(), clamav, worker("w2")); !errors.Is(err, ErrEmpty) {
		t.Errorf("another worker in the last minute: %v", err)
	}
	if _, err := q.Extend(t.Context(), j.Hold); err != nil {
		t.Errorf("in the last minute: %v", err)
	}
	later(t, db, 30*time.Second)
	if _, err := q.Extend(t.Context(), j.Hold); !errors.Is(err, ErrNotHeld) {
		t.Errorf("after the longest time: %v", err)
	}
	expire(t, q, 1)
}

func TestNoAttemptsLeft(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(fmt.Sprintf("crash %v", crash), func(t *testing.T) {
			q, db := setup(t)
			sub := stored(t, db, both...)
			other := take(t, q, "w2", "second")
			for n := 1; n <= cfg.Attempts; n++ {
				j := take(t, q, "w1", clamav...)
				if j.Attempt != n {
					t.Errorf("attempt %d, want %d", j.Attempt, n)
				}
				if crash {
					exec(t, db, "UPDATE jobs SET held_until = now() WHERE id = $1", j.Job)
					expire(t, q, 1)
				} else if final, err := q.Fail(t.Context(), j.Hold, "engine error", worker("w1")); err != nil || final != (n == cfg.Attempts) {
					t.Errorf("attempt %d: final %v, %v", n, final, err)
				}
				if n == cfg.Attempts {
					status(t, db, j.Job, "failed")
					break
				}
				state(t, db, sub, workflow.Inspecting)
				pause := cfg.Pause * time.Duration(math.Pow(4, float64(n-1)))
				empty(t, q, clamav...)
				exec(t, db, "UPDATE jobs SET run_after = run_after - $2::interval WHERE id = $1", j.Job, pause-10*time.Second)
				empty(t, q, clamav...)
				exec(t, db, "UPDATE jobs SET run_after = run_after - '10 seconds'::interval WHERE id = $1", j.Job)
			}
			state(t, db, sub, workflow.InspectionFailed)
			status(t, db, other.Job, "cancelled")
			if _, err := finish(t.Context(), db, other.Hold); !errors.Is(err, ErrNotHeld) {
				t.Errorf("the other scan: %v", err)
			}
			if got := value[string](t, db, "SELECT state_reason FROM submissions WHERE id = $1", sub); got != "clamav could not scan the file." {
				t.Errorf("reason %q", got)
			}

			in(t, db, func(tx pgx.Tx) error { // somebody asks for another try
				if err := AddScans(t.Context(), tx, sub, both); err != nil {
					return err
				}
				return move(t, tx, sub, workflow.Quarantined, user)
			})
			for _, s := range both {
				if j := take(t, q, "w1", s); j.Attempt != 1 {
					t.Errorf("a new job starts with attempt %d", j.Attempt)
				} else if last, err := finish(t.Context(), db, j.Hold); err != nil || last != (s == "second") {
					t.Errorf("%s: %v, %v", s, last, err)
				}
			}
			state(t, db, sub, workflow.Evaluating)
		})
	}
}

func TestLongestPause(t *testing.T) {
	_, db := setup(t)
	c := cfg
	c.Attempts = 10
	q := New(db, c)
	stored(t, db, clamav...)
	for want := cfg.Pause; ; want = min(4*want, time.Hour) {
		j := take(t, q, "w1", clamav...)
		final, err := q.Fail(t.Context(), j.Hold, "x", worker("w1"))
		if err != nil {
			t.Fatal(err)
		}
		if final {
			break
		}
		if got := time.Until(value[time.Time](t, db, "SELECT run_after FROM jobs")); (want - got).Abs() > 5*time.Second {
			t.Errorf("after attempt %d: a pause of %v, want %v", j.Attempt, got, want)
		}
		exec(t, db, "UPDATE jobs SET run_after = now()")
	}
}

func TestCancelledWhileScanning(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, both...)
	j := take(t, q, "w1", clamav...)
	in(t, db, func(tx pgx.Tx) error { return move(t, tx, sub, workflow.Cancelled, user) })
	if _, err := q.Extend(t.Context(), j.Hold); !errors.Is(err, ErrNotHeld) {
		t.Errorf("extend: %v", err)
	}
	empty(t, q, both...)
	later(t, db, time.Hour)
	expire(t, q, 0)
	state(t, db, sub, workflow.Cancelled)
}

// authorize stores an authorization with the evaluation that it needs.
func authorize(t *testing.T, db *pgxpool.Pool, sub string) (authorization string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), "INSERT INTO policy_versions (version, document) VALUES (1, '') ON CONFLICT DO NOTHING"); err != nil {
		t.Fatal(err)
	}
	authorization = "aut_" + sub
	exec(t, db, `INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
		VALUES ('evl_' || $1::text, $1, true, 1, repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'default', now(), 86400)`, sub)
	exec(t, db, "INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ($1, 'evl_' || $2::text, 'r', now() + interval '1 day')", authorization, sub)
	return authorization
}

// releasing makes a submission that waits for its copy. How it got there is not the point here.
func releasing(t *testing.T, db *pgxpool.Pool) (sub string) {
	t.Helper()
	return releasingBy(t, db, user)
}

func releasingBy(t *testing.T, db *pgxpool.Pool, uploader audit.Source) (sub string) {
	t.Helper()
	sub = storedBy(t, db, uploader)
	exec(t, db, "UPDATE submissions SET state = 'PENDING_RELEASE' WHERE id = $1", sub)
	in(t, db, func(tx pgx.Tx) error {
		if err := AddRelease(t.Context(), tx, sub, authorize(t, db, sub)); err != nil {
			return err
		}
		return move(t, tx, sub, workflow.Releasing, user)
	})
	return sub
}

func TestGiveUp(t *testing.T) {
	q, db := setup(t)
	sub := releasing(t, db)
	j, err := q.TakeRelease(t.Context(), "central-1")
	if err != nil {
		t.Fatal(err)
	}
	other := j.Hold
	other.Attempt++
	if err := q.GiveUp(t.Context(), other, "Too late.", user); !errors.Is(err, ErrNotHeld) {
		t.Errorf("without the job: %v", err)
	}
	if err := q.GiveUp(t.Context(), j.Hold, "Too late.", user); err != nil {
		t.Fatal(err)
	}
	state(t, db, sub, workflow.ReleaseFailed)
	if got := value[string](t, db, "SELECT concat_ws(' ', j.status, j.attempts, j.error, s.state_reason) FROM jobs j JOIN submissions s ON s.id = j.submission_id"); got != "failed 1 Too late. Too late." {
		t.Errorf("job and submission: %s", got)
	}
	later(t, db, 24*time.Hour)
	if _, err := q.TakeRelease(t.Context(), "central-1"); !errors.Is(err, ErrEmpty) {
		t.Errorf("afterwards: %v", err)
	}
}

func TestRelease(t *testing.T) {
	q, db := setup(t)
	sub := releasing(t, db)
	empty(t, q, both...) // no worker ever gets this
	j, err := q.TakeRelease(t.Context(), "central-1")
	if err != nil || j.Submission != sub {
		t.Fatalf("got %+v, %v", j, err)
	}
	for range 20 { // a large file takes as long as it takes
		later(t, db, 4*time.Minute)
		if until, err := q.Extend(t.Context(), j.Hold); err != nil || time.Until(until).Round(time.Minute) != cfg.Hold {
			t.Fatalf("held until %v, %v", until, err)
		}
	}
	in(t, db, func(tx pgx.Tx) error {
		if last, err := Finish(t.Context(), tx, j.Hold, system("c")); err != nil || !last {
			t.Errorf("%v, %v", last, err)
		}
		return move(t, tx, sub, workflow.Released, system("c"))
	})
	status(t, db, j.Job, "finished")

	sub = releasing(t, db)
	for n := 1; n <= cfg.Attempts; n++ {
		j, err := q.TakeRelease(t.Context(), "central-1")
		if err != nil {
			t.Fatal(err)
		}
		if final, err := q.Fail(t.Context(), j.Hold, "no space", system("c")); err != nil || final != (n == cfg.Attempts) {
			t.Errorf("attempt %d: %v, %v", n, final, err)
		}
		exec(t, db, "UPDATE jobs SET run_after = now()")
	}
	state(t, db, sub, workflow.ReleaseFailed)
}

// A process can end at any point. The connection is cut at each step, and the file must still get through with every
// result counted once.
func TestKilledAtEachStep(t *testing.T) {
	kill := func(t *testing.T, db *pgxpool.Pool, step func(tx pgx.Tx) error) {
		t.Helper()
		err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			if err := step(tx); err != nil {
				t.Errorf("before the kill: %v", err)
			}
			exec(t, db, "SELECT pg_terminate_backend($1)", tx.Conn().PgConn().PID())
			return nil
		})
		if err == nil {
			t.Error("the connection was not cut")
		}
	}
	for name, step := range map[string]func(t *testing.T, q *Queue, db *pgxpool.Pool) (attempts int){
		"after it took the job": func(t *testing.T, q *Queue, _ *pgxpool.Pool) int {
			take(t, q, "w1", clamav...)
			return 1
		},
		"after it extended the job": func(t *testing.T, q *Queue, _ *pgxpool.Pool) int {
			if _, err := q.Extend(t.Context(), take(t, q, "w1", clamav...).Hold); err != nil {
				t.Error(err)
			}
			return 1
		},
		"while the result is saved": func(t *testing.T, q *Queue, db *pgxpool.Pool) int {
			j := take(t, q, "w1", clamav...)
			kill(t, db, func(tx pgx.Tx) error { _, err := Finish(t.Context(), tx, j.Hold, worker("w1")); return err })
			return 1
		},
		"while a failure is saved": func(t *testing.T, q *Queue, db *pgxpool.Pool) int {
			j := take(t, q, "w1", clamav...)
			kill(t, db, func(tx pgx.Tx) error {
				if _, err := lock(t.Context(), tx, j.Job); err != nil {
					return err
				}
				_, err := q.fail(t.Context(), tx, held, []any{j.Job, j.Holder, j.Attempt}, cfg.Attempts, "failed", "x", "", "c")
				return err
			})
			return 1
		},
		"while it takes the job": func(t *testing.T, _ *Queue, db *pgxpool.Pool) int {
			kill(t, db, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), "UPDATE jobs SET status = 'running', attempts = 1, holder = 'w1', taken_at = now(), held_until = now()")
				return err
			})
			return 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			q, db := setup(t)
			sub := stored(t, db, clamav...)
			attempts := step(t, q, db)
			if attempts > 0 {
				empty(t, q, clamav...) // nobody else gets it while it is held
				later(t, db, cfg.Hold)
				expire(t, q, 1)
				later(t, db, cfg.Pause)
			}
			j := take(t, q, "w2", clamav...)
			if j.Attempt != attempts+1 {
				t.Errorf("attempt %d, want %d", j.Attempt, attempts+1)
			}
			if last, err := finish(t.Context(), db, j.Hold); err != nil || !last {
				t.Errorf("%v, %v", last, err)
			}
			state(t, db, sub, workflow.Evaluating)
			if n := value[int](t, db, "SELECT count(*) FROM audit_events WHERE action = 'submission.evaluate'"); n != 1 {
				t.Errorf("evaluated %d times", n)
			}
			recorded(t, db)
		})
	}
}

// Many workers at once, some of which give up, fail or vanish. No job is lost, held twice or finished twice.
func TestManyWorkers(t *testing.T) {
	_, db := setup(t)
	c := cfg
	c.Attempts, c.Pause = 1000, 0
	q := New(db, c)
	const files = 40
	people := []audit.Source{user, person(t, db, "usr_2"), person(t, db, "usr_3")}
	for n := range files {
		storedBy(t, db, people[n%len(people)], both...)
	}
	var mu sync.Mutex
	holding, finished := map[string]string{}, map[string]int{}
	var wg sync.WaitGroup
	for n := range 8 {
		wg.Go(func() {
			name := fmt.Sprint("w", n)
			for round := 0; ; round++ {
				j, err := q.TakeScan(t.Context(), both, worker(name))
				if errors.Is(err, ErrEmpty) {
					// Another worker may be holding the last ones, or have locked them for a moment.
					if value[int](t, db, "SELECT count(*) FROM jobs WHERE status IN ('waiting', 'running')") == 0 {
						return
					}
					// Expire skips a job that is locked at that moment, so it runs again and again, as in Run.
					if _, err := q.Expire(t.Context()); err != nil {
						t.Error(err)
						return
					}
					time.Sleep(time.Millisecond)
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				if other := holding[j.Job]; other != "" {
					t.Errorf("%s and %s hold the same job", other, name)
				}
				holding[j.Job] = name
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				delete(holding, j.Job)
				mu.Unlock()
				switch (n + round) % 5 {
				case 0:
					_, err = q.Fail(t.Context(), j.Hold, "x", worker(name))
				case 1: // vanishes
					_, err = db.Exec(t.Context(), "UPDATE jobs SET held_until = now() WHERE id = $1 AND attempts = $2", j.Job, j.Attempt)
					if err == nil {
						_, err = q.Expire(t.Context())
					}
				case 2: // the transaction with the result does not get through
					err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
						if _, err := Finish(t.Context(), tx, j.Hold, worker(name)); err != nil {
							return err
						}
						return errNothing
					})
					if errors.Is(err, errNothing) {
						_, err = q.Fail(t.Context(), j.Hold, "x", worker(name))
					}
				default:
					if _, err = finish(t.Context(), db, j.Hold); err == nil {
						mu.Lock()
						finished[j.Job]++
						mu.Unlock()
					}
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if len(finished) != 2*files {
		t.Errorf("%d jobs finished, want %d", len(finished), 2*files)
	}
	for job, n := range finished {
		if n != 1 {
			t.Errorf("%s finished %d times", job, n)
		}
	}
	if n := value[int](t, db, "SELECT count(*) FROM submissions WHERE state = 'EVALUATING'"); n != files {
		t.Errorf("%d files are evaluated, want %d", n, files)
	}
	if n := value[int](t, db, "SELECT count(*) FROM audit_events WHERE action = 'submission.evaluate'"); n != files {
		t.Errorf("%d evaluations, want %d", n, files)
	}
	recorded(t, db)
}

// Each attempt that counts is reported once, however it ends. An interrupted one does not count until there are too many.
func TestReportsFailedAttempts(t *testing.T) {
	q, db := setup(t)
	var failed []string
	q.cfg.Pause = 0
	q.cfg.Failed = func(kind, scanner string) { failed = append(failed, kind+" "+scanner) }
	want := func(what string, all ...string) {
		t.Helper()
		if !slices.Equal(failed, all) {
			t.Errorf("%s: got %q, want %q", what, failed, all)
		}
		failed = nil
	}
	stored(t, db, "clamav")

	j := take(t, q, "w", "clamav")
	if err := q.Return(t.Context(), j.Hold, worker("w")); err != nil {
		t.Fatal(err)
	}
	want("returned")
	j = take(t, q, "w", "clamav")
	for range 2 { // the second time, the job is not held any more
		_, _ = q.Fail(t.Context(), j.Hold, "no", worker("w"))
	}
	want("failed", "scan clamav")
	take(t, q, "w", "clamav")
	later(t, db, cfg.Hold)
	expire(t, q, 1)
	want("no answer", "scan clamav")

	exec(t, db, "UPDATE jobs SET returned = 10, attempts = attempts + 9, run_after = now()")
	exec(t, db, "INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome) SELECT id, n, 'w', now(), now(), 'returned' FROM jobs, generate_series(attempts - 8, attempts) n")
	j = take(t, q, "w", "clamav")
	if err := q.Return(t.Context(), j.Hold, worker("w")); err != nil {
		t.Fatal(err)
	}
	want("returned too often", "scan clamav")
	state(t, db, j.Submission, workflow.InspectionFailed)

	releasing(t, db)
	r, err := q.TakeRelease(t.Context(), "central")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Fail(t.Context(), r.Hold, "no", audit.Source{CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	want("release", "release ")
}

// stop takes the only job that waits and says that the scanner has stopped.
func stop(t *testing.T, q *Queue, db *pgxpool.Pool, sub string) (final bool) {
	t.Helper()
	exec(t, db, "UPDATE jobs SET run_after = now() WHERE submission_id = $1 AND status = 'waiting'", sub)
	j := take(t, q, "w", clamav...)
	got, final, err := q.Stopped(t.Context(), j.Hold, worker("w"))
	if err != nil || got != sub {
		t.Fatalf("stopped: %q, %v, want %q", got, err, sub)
	}
	if _, _, err := q.Stopped(t.Context(), j.Hold, worker("w")); !errors.Is(err, ErrNotHeld) {
		t.Errorf("the same again: %v", err)
	}
	return final
}

func seconds(t *testing.T, db *pgxpool.Pool, sub string) float64 {
	t.Helper()
	return value[float64](t, db, "SELECT extract(epoch FROM run_after - clock_timestamp())::float8 FROM jobs WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", sub)
}

// The first time that the scanner stops can be because of another file. After that the file is alone, and it is over after two
// more times. Interruptions and failed attempts between them change nothing.
func TestStopped(t *testing.T) {
	q, db := setup(t)
	var failed int
	q.cfg.Failed = func(string, string) { failed++ }
	sub := stored(t, db, clamav...)
	for i, pause := range []float64{60, 300} {
		if stop(t, q, db, sub) {
			t.Fatalf("over after %d", i+1)
		}
		if s := seconds(t, db, sub); s < pause*0.7 || s > pause*1.3 {
			t.Errorf("pause %d is %.0f s", i+1, s)
		}
		if n := value[int](t, db, "SELECT attempts - returned FROM jobs"); n != i {
			t.Errorf("%d attempts count after %d stops", n, i+1)
		}
		exec(t, db, "UPDATE jobs SET run_after = now()")
		if err := q.Return(t.Context(), take(t, q, "w", clamav...).Hold, worker("w")); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			exec(t, db, "UPDATE jobs SET run_after = now()")
			if final, err := q.Fail(t.Context(), take(t, q, "w", clamav...).Hold, "no", worker("w")); err != nil || final {
				t.Fatal(final, err)
			}
		}
		if n := value[int](t, db, "SELECT stops FROM jobs"); n != i+1 {
			t.Errorf("%d stops, want %d", n, i+1)
		}
	}
	state(t, db, sub, workflow.Inspecting)
	if !stop(t, q, db, sub) {
		t.Error("not over after the third time")
	}
	if n := value[int](t, db, "SELECT stops FROM jobs"); n != 3 {
		t.Errorf("%d stops at the end", n)
	}
	state(t, db, sub, workflow.InspectionFailed)
	if got := value[string](t, db, "SELECT reason FROM audit_events WHERE submission_id = $1 AND new_state = 'INSPECTION_FAILED'", sub); got != "The scanner stopped while it scanned this file." {
		t.Errorf("the reason is %q", got)
	}
	if failed != 2 {
		t.Errorf("%d attempts reported, want the failed one and the last one", failed)
	}
}

func TestScannedAlone(t *testing.T) {
	q, db := setup(t)
	hit := stored(t, db, clamav...)
	stop(t, q, db, hit)
	other := person(t, db, "usr_2")
	storedBy(t, db, other, "second")
	normal := take(t, q, "w1", both...) // before the pause of the other file has ended, and for another scanner
	exec(t, db, "UPDATE jobs SET run_after = now()")
	next := storedBy(t, db, other, clamav...)
	nothing := func(when, name string) {
		t.Helper()
		if j, err := q.TakeScan(t.Context(), both, worker(name)); !errors.Is(err, ErrEmpty) {
			t.Errorf("%s: %s took %+v, %v", when, name, j, err)
		}
	}
	nothing("while it is busy", "w1")
	if _, err := finish(t.Context(), db, normal.Hold); err != nil {
		t.Fatal(err)
	}
	alone := take(t, q, "w1", both...)
	if alone.Submission != hit {
		t.Fatalf("took %s, want %s", alone.Submission, hit)
	}
	nothing("while it scans a file alone", "w1")
	if j := take(t, q, "w2", both...); j.Submission != next {
		t.Errorf("another worker took %s, want %s", j.Submission, next)
	}
	// A worker that was restarted does not know the job any more. That ends with the hold.
	last := storedBy(t, db, other, clamav...)
	later(t, db, cfg.Hold)
	if j := take(t, q, "w1", both...); j.Submission != last {
		t.Errorf("after the hold, it took %s, want %s", j.Submission, last)
	}
	expire(t, q, 2)
	if n := value[int](t, db, "SELECT stops FROM jobs WHERE id = $1", alone.Job); n != 1 {
		t.Errorf("no answer in time: %d stops", n)
	}
}

// Both questions of a worker with two places come at the same time. One of the files has to be scanned alone.
func TestAloneAtTheSameTime(t *testing.T) {
	q, db := setup(t)
	for i := range 30 {
		hit, normal := stored(t, db, clamav...), storedBy(t, db, person(t, db, fmt.Sprintf("usr_a%d", i)), clamav...)
		exec(t, db, "UPDATE jobs SET stops = 1 WHERE submission_id = $1", hit)
		var got [2]string
		var asking sync.WaitGroup
		for n := range got {
			asking.Go(func() {
				j, err := q.TakeScan(t.Context(), clamav, worker("w1"))
				if err != nil && !errors.Is(err, ErrEmpty) {
					t.Error(err)
				}
				got[n] = j.Submission
			})
		}
		asking.Wait()
		if got[0] != "" && got[1] != "" {
			t.Fatalf("round %d: both files at once, %s and %s", i, hit, normal)
		}
		exec(t, db, "UPDATE jobs SET status = 'cancelled'")
		exec(t, db, "UPDATE scan_attempts SET ended_at = clock_timestamp(), outcome = 'cancelled' WHERE ended_at IS NULL") // as Move does
	}
}

// Whoever scans such a file again gets one try, 20 minutes after the last stop at the earliest.
func TestRetryAfterStops(t *testing.T) {
	q, db := setup(t)
	sub := stored(t, db, clamav...)
	stop(t, q, db, sub)
	stop(t, q, db, sub)
	again := func() {
		t.Helper()
		in(t, db, func(tx pgx.Tx) error {
			if err := move(t, tx, sub, workflow.Quarantined, user); err != nil {
				return err
			}
			return AddScans(t.Context(), tx, sub, []string{"second", "clamav"}) // the other scanner has not stopped
		})
		exec(t, db, "UPDATE jobs SET status = 'cancelled' WHERE scanner = 'second' AND status = 'waiting' AND stops = 0 AND run_after <= clock_timestamp()")
	}
	for i := range 3 {
		if !stop(t, q, db, sub) {
			t.Fatalf("not over, retry %d", i)
		}
		state(t, db, sub, workflow.InspectionFailed)
		again()
		if s := seconds(t, db, sub); s < 1190 || s > 1200 {
			t.Errorf("retry %d starts in %.0f s", i+1, s)
		}
	}
	// A scan that has worked ends this.
	exec(t, db, "UPDATE jobs SET run_after = now()")
	if _, err := finish(t.Context(), db, take(t, q, "w", clamav...).Hold); err != nil {
		t.Fatal(err)
	}
	exec(t, db, "UPDATE submissions SET state = 'INSPECTION_FAILED'")
	dbtest.AsOwner(t, db, "UPDATE jobs SET created_at = now() + interval '1 minute' WHERE stops = 3") // the clock has stepped back since
	again()
	if n := value[int](t, db, "SELECT stops FROM jobs WHERE scanner = 'clamav' ORDER BY seq DESC LIMIT 1"); n != 0 || seconds(t, db, sub) > 0 {
		t.Errorf("after a scan that has worked: %d stops", n)
	}
}

func TestManyFilesThatStopTheScanner(t *testing.T) {
	q, db := setup(t)
	bad := func() {
		t.Helper()
		sub := stored(t, db, clamav...)
		exec(t, db, "UPDATE jobs SET stops = 2, later = false WHERE submission_id = $1", sub)
		if !stop(t, q, db, sub) {
			t.Fatal("not over")
		}
	}
	waits := func(sub string) bool {
		t.Helper()
		return value[bool](t, db, "SELECT later FROM jobs WHERE submission_id = $1", sub)
	}
	bad()
	bad()
	// Another one was only in the scanner at the same time: alone, its scan has worked.
	innocent := stored(t, db, clamav...)
	stop(t, q, db, innocent)
	exec(t, db, "UPDATE jobs SET status = 'finished' WHERE submission_id = $1", innocent)
	// The same file again is no other file.
	exec(t, db, "INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, stops, taken_at) SELECT 'job_again', submission_id, uploader, kind, scanner, status, stops, taken_at FROM jobs LIMIT 1")
	if sub := stored(t, db, clamav...); waits(sub) {
		t.Error("postponed after two files")
	}
	exec(t, db, "UPDATE jobs SET status = 'cancelled' WHERE status = 'waiting'")
	bad()
	mine, theirs := stored(t, db, clamav...), storedBy(t, db, person(t, db, "usr_2"), clamav...)
	if !waits(mine) || waits(theirs) {
		t.Errorf("after three files: %v, of another uploader: %v", waits(mine), waits(theirs))
	}
	in(t, db, func(tx pgx.Tx) error {
		if err := Postpone(t.Context(), tx, theirs); err != nil {
			return err
		}
		if hurried, err := Hurry(t.Context(), tx, theirs); err != nil || !hurried {
			t.Errorf("hurry a file of another uploader: %v, %v", hurried, err)
		}
		if hurried, err := Hurry(t.Context(), tx, mine); err != nil || hurried {
			t.Errorf("hurry: %v, %v", hurried, err)
		}
		return nil
	})
	later(t, db, 24*time.Hour)
	in(t, db, func(tx pgx.Tx) error {
		if hurried, err := Hurry(t.Context(), tx, mine); err != nil || !hurried {
			t.Errorf("hurry a day later: %v, %v", hurried, err)
		}
		return nil
	})
	if sub := stored(t, db, clamav...); waits(sub) {
		t.Error("still postponed a day later")
	}
}

// Whoever cancels a file at the right moment does not hide that it has stopped the scanner.
func TestStopOfACancelledScan(t *testing.T) {
	q, db := setup(t)
	stops := func(sub string) string {
		t.Helper()
		return value[string](t, db, "SELECT status || ' ' || stops FROM jobs WHERE submission_id = $1", sub)
	}
	cancel := func(sub string) {
		t.Helper()
		in(t, db, func(tx pgx.Tx) error { return move(t, tx, sub, workflow.Cancelled, user) })
	}
	stopped := func(h Hold) {
		t.Helper()
		if _, final, err := q.Stopped(t.Context(), h, worker(h.Holder)); !errors.Is(err, ErrNotHeld) || final {
			t.Errorf("a stop after the end: %v, %v", final, err)
		}
	}
	postponed := func() bool {
		t.Helper()
		sub := stored(t, db, clamav...)
		is := value[bool](t, db, "SELECT later FROM jobs WHERE submission_id = $1", sub)
		cancel(sub)
		return is
	}

	during := stored(t, db, clamav...)
	hold := take(t, q, "w", clamav...).Hold
	cancel(during)
	stopped(Hold{hold.Job, "other", hold.Attempt})
	stopped(Hold{hold.Job, hold.Holder, hold.Attempt + 1})
	if got := stops(during); got != "cancelled 0" {
		t.Errorf("a stop of somebody else: %s", got)
	}
	stopped(hold)
	if got := stops(during); got != "cancelled 1" {
		t.Errorf("cancelled during the scan: %s", got)
	}
	for range 5 {
		stopped(hold)
	}
	if got := stops(during); got != "cancelled 3" {
		t.Errorf("the same report again and again: %s", got)
	}

	finished := stored(t, db, clamav...)
	hold = take(t, q, "w", clamav...).Hold
	if _, err := finish(t.Context(), db, hold); err != nil {
		t.Fatal(err)
	}
	stopped(hold)
	if got := stops(finished); got != "finished 0" {
		t.Errorf("after the result: %s", got)
	}

	after := stored(t, db, clamav...)
	stop(t, q, db, after)
	if postponed() {
		t.Error("postponed after one cancelled file and one that was not alone")
	}
	cancel(after)
	if postponed() {
		t.Error("postponed after two files")
	}
	last := stored(t, db, clamav...)
	waiting := stored(t, db, clamav...)
	hold = take(t, q, "w", clamav...).Hold
	cancel(last)
	stopped(hold)
	if !postponed() || !value[bool](t, db, "SELECT later FROM jobs WHERE submission_id = $1", waiting) {
		t.Error("not postponed after three cancelled files")
	}
}

// The files that wait already are postponed too. This does not wait for one that somebody else changes.
func TestPostponeWaitingFiles(t *testing.T) {
	q, db := setup(t)
	bad := []string{stored(t, db, clamav...), stored(t, db, clamav...), stored(t, db, clamav...)}
	mine, locked := stored(t, db, both...), stored(t, db, clamav...)
	theirs := storedBy(t, db, person(t, db, "usr_2"), clamav...)
	second := func(sub string) {
		t.Helper()
		exec(t, db, "UPDATE jobs SET stops = 1, later = false WHERE submission_id = $1", sub)
		exec(t, db, "UPDATE jobs SET run_after = now() + interval '1 hour' WHERE submission_id NOT IN ($1, $2)", sub, locked)
		if stop(t, q, db, sub) {
			t.Fatal("over after the second time")
		}
	}
	waits := func() string {
		t.Helper()
		return value[string](t, db, "SELECT string_agg(CASE submission_id WHEN $1 THEN 'mine' WHEN $2 THEN 'locked' ELSE 'theirs' END, ' ' ORDER BY seq) FROM jobs WHERE later AND submission_id IN ($1, $2, $3)", mine, locked, theirs)
	}
	second(bad[0])
	second(bad[1])
	if n := value[int](t, db, "SELECT count(*) FROM jobs WHERE later"); n != 0 {
		t.Errorf("%d scans are postponed after two files", n)
	}
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // ends the lock
	if _, err := tx.Exec(t.Context(), "SELECT FROM jobs WHERE submission_id = $1 FOR UPDATE", locked); err != nil {
		t.Fatal(err)
	}
	second(bad[2])
	if got := waits(); got != "mine mine" {
		t.Errorf("postponed: %s", got)
	}
}

// One uploader with many such files would stop the scanner in each gap between the files of the others.
func TestPauseAfterManyStops(t *testing.T) {
	q, db := setup(t)
	bad := []string{stored(t, db, clamav...), stored(t, db, clamav...), stored(t, db, clamav...), stored(t, db, clamav...)}
	good, long := stored(t, db, clamav...), stored(t, db, clamav...)
	theirs := storedBy(t, db, person(t, db, "usr_2"), clamav...)
	exec(t, db, "UPDATE jobs SET run_after = now() + interval '1 hour' WHERE submission_id = $1", long)
	second := func(sub string) {
		t.Helper()
		exec(t, db, "UPDATE jobs SET stops = 1, later = false WHERE submission_id = $1", sub)
		exec(t, db, "UPDATE jobs SET run_after = now() + interval '30 seconds' WHERE submission_id = $1", theirs) // it would come first
		stop(t, q, db, sub)
	}
	pause := func(when, sub string, from, to float64) {
		t.Helper()
		if s := seconds(t, db, sub); s < from || s > to {
			t.Errorf("%s: %.0f s, want %.0f to %.0f", when, s, from, to)
		}
	}
	second(bad[0])
	second(bad[1])
	pause("after two files", good, -60, 0)
	second(bad[2])
	pause("after three files", good, 890, 900)
	pause("the file itself", bad[2], 890, 900)
	pause("a file that has to wait for longer", long, 3500, 3600)
	pause("a file of another uploader", theirs, 0, 30)

	// It goes on after the pause, and each further stop begins a new one.
	exec(t, db, "UPDATE jobs SET run_after = run_after - interval '10 minutes'")
	second(bad[3])
	pause("after the next stop", good, 890, 900)
	exec(t, db, "UPDATE jobs SET status = 'cancelled' WHERE submission_id = ANY ($1)", append(bad, theirs))
	empty(t, q, clamav...)
	exec(t, db, "UPDATE jobs SET run_after = run_after - interval '15 minutes'")
	if j := take(t, q, "w", clamav...); j.Submission != good {
		t.Errorf("after the pause: took %s, want %s", j.Submission, good)
	}
}

// Somebody who keeps uploading does not get around the pause.
func TestNewFilesInThePause(t *testing.T) {
	q, db := setup(t)
	pause := func(when, sub string, from, to float64) {
		t.Helper()
		if s := seconds(t, db, sub); s < from || s > to {
			t.Errorf("%s: %.0f s, want %.0f to %.0f", when, s, from, to)
		}
	}
	bad := func() (sub string) {
		t.Helper()
		sub = stored(t, db, clamav...)
		exec(t, db, "UPDATE jobs SET stops = 2 WHERE submission_id = $1", sub)
		if !stop(t, q, db, sub) {
			t.Fatal("not over")
		}
		return sub
	}
	bad()
	bad()
	pause("below the limit", stored(t, db, clamav...), -60, 0)
	exec(t, db, "UPDATE jobs SET status = 'cancelled' WHERE status = 'waiting'")
	last := bad()
	pause("a new file", stored(t, db, clamav...), 890, 900)
	theirs := storedBy(t, db, person(t, db, "usr_2"), clamav...)
	pause("of another uploader", theirs, -60, 0)
	exec(t, db, "UPDATE jobs SET status = 'cancelled' WHERE submission_id = $1", theirs)
	exec(t, db, "UPDATE jobs SET taken_at = taken_at - interval '10 minutes'")
	pause("the rest of the pause", stored(t, db, clamav...), 290, 300)

	// The file itself has a longer pause, and the later time counts. After it, the one for all files can still be there.
	again := func(sub string) {
		t.Helper()
		in(t, db, func(tx pgx.Tx) error {
			if err := move(t, tx, sub, workflow.Quarantined, user); err != nil {
				return err
			}
			return AddScans(t.Context(), tx, sub, clamav)
		})
	}
	again(last)
	pause("a retry", last, 1190, 1200)
	if !stop(t, q, db, last) {
		t.Fatal("the retry is not over")
	}
	exec(t, db, "UPDATE jobs SET run_after = now() + interval '1 minute' WHERE submission_id = $1", last)
	again(last)
	pause("a retry with less left", last, 890, 900)

	release := releasing(t, db)
	pause("a release", release, -60, 0)
	if j, err := q.TakeRelease(t.Context(), "central-1"); err != nil || j.Submission != release {
		t.Errorf("a release during the pause: %+v, %v", j, err)
	}

	// After the pause. No other scan begins one: one of a file that has worked alone, one that failed for another reason, or
	// one of another uploader that has stopped the scanner.
	exec(t, db, "UPDATE jobs SET taken_at = taken_at - interval '15 minutes'")
	exec(t, db, "UPDATE jobs SET stops = 1, taken_at = now() WHERE submission_id = $1", theirs)
	exec(t, db, "UPDATE jobs SET status = 'failed', taken_at = now() WHERE id = (SELECT id FROM jobs WHERE status = 'waiting' AND kind = 'scan' AND stops = 0 ORDER BY seq LIMIT 1)")
	exec(t, db, "UPDATE jobs SET status = 'finished', stops = 1, taken_at = now() WHERE id = (SELECT id FROM jobs WHERE status = 'waiting' AND kind = 'scan' ORDER BY seq LIMIT 1)")
	pause("after the pause", stored(t, db, clamav...), -60, 0)
}

// Others upload all the time, so the turn never comes to a file that has to be alone at the moment when a worker is free.
func TestAloneComesFirstAfterAWhile(t *testing.T) {
	q, db := setup(t)
	hit := stored(t, db, clamav...)
	stop(t, q, db, hit)
	other := person(t, db, "usr_2")
	exec(t, db, "INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, taken_at) SELECT 'job_last', submission_id, uploader, kind, scanner, 'finished', now() FROM jobs") // the turn of the other one
	due := func(ago string) {
		t.Helper()
		exec(t, db, "UPDATE jobs SET run_after = now() - $2::interval WHERE submission_id = $1 AND status = 'waiting'", hit, ago)
	}
	nothing := func(when string) {
		t.Helper()
		if j, err := q.TakeScan(t.Context(), clamav, worker("w1")); !errors.Is(err, ErrEmpty) {
			t.Errorf("%s: took %+v, %v", when, j, err)
		}
	}
	due("4 minutes")
	first := storedBy(t, db, other, clamav...)
	busy := take(t, q, "w1", clamav...)
	if busy.Submission != first {
		t.Fatalf("took %s before its time, want %s", busy.Submission, first)
	}
	exec(t, db, "UPDATE jobs SET taken_at = now() WHERE id = 'job_last'")
	third := person(t, db, "usr_3")
	waiting := storedBy(t, db, third, clamav...)
	due("6 minutes")
	if j, err := q.TakeScan(t.Context(), []string{"second"}, worker("w2")); !errors.Is(err, ErrEmpty) {
		t.Errorf("a worker with another scanner: %+v, %v", j, err)
	}
	nothing("while it is busy")
	exec(t, db, "UPDATE jobs SET later = true WHERE submission_id = $1", hit)
	if j := take(t, q, "w1", clamav...); j.Submission != waiting {
		t.Errorf("took %s, want the one that is not postponed", j.Submission)
	} else if _, err := finish(t.Context(), db, j.Hold); err != nil {
		t.Fatal(err)
	}
	exec(t, db, "UPDATE jobs SET later = false")
	if _, err := finish(t.Context(), db, busy.Hold); err != nil {
		t.Fatal(err)
	}
	storedBy(t, db, person(t, db, "usr_4"), clamav...)
	if j := take(t, q, "w1", clamav...); j.Submission != hit {
		t.Errorf("took %s, want %s", j.Submission, hit)
	}
	nothing("while it scans the file")
}

// It does not matter why the last scan has ended.
func TestStopsStayAfterOtherEnds(t *testing.T) {
	for stops, want := range map[int]int{0: 0, 1: 1, 2: 2, 3: 2} {
		q, db := setup(t)
		sub := stored(t, db, both...)
		exec(t, db, "UPDATE jobs SET stops = $1, run_after = now() + interval '9 minutes' WHERE scanner = 'clamav'", stops)
		if err := q.GiveUp(t.Context(), take(t, q, "w", "second").Hold, "no", worker("w")); err != nil {
			t.Fatal(err)
		}
		state(t, db, sub, workflow.InspectionFailed)
		in(t, db, func(tx pgx.Tx) error {
			if err := move(t, tx, sub, workflow.Quarantined, user); err != nil {
				return err
			}
			return AddScans(t.Context(), tx, sub, []string{"second", "clamav"})
		})
		if got := value[int](t, db, "SELECT stops FROM jobs WHERE scanner = 'clamav' ORDER BY seq DESC LIMIT 1"); got != want {
			t.Errorf("after %d stops: %d", stops, got)
		}
		if s := seconds(t, db, sub); stops > 0 && (s < 530 || s > 540) || stops == 0 && s > 0 {
			t.Errorf("after %d stops: starts in %.0f s", stops, s)
		}
		if n := value[int](t, db, "SELECT stops FROM jobs WHERE scanner = 'second' ORDER BY seq DESC LIMIT 1"); n != 0 {
			t.Errorf("the other scanner: %d stops", n)
		}
	}
}

// Scans after a change of the policy come after all others, whoever uploaded the files, and take turns among themselves.
func TestPostponedScans(t *testing.T) {
	q, db := setup(t)
	other := audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_2", Source: "i"}, CorrelationID: "c"}
	exec(t, db, "INSERT INTO users (id, issuer, subject, name) VALUES ('usr_2', 'i', 'two', 'Two')")
	postpone := func(sub string) {
		t.Helper()
		in(t, db, func(tx pgx.Tx) error { return Postpone(t.Context(), tx, sub) })
	}
	old := []string{stored(t, db, clamav...), stored(t, db, clamav...), storedBy(t, db, other, clamav...), stored(t, db, both...)}
	for _, sub := range old {
		postpone(sub)
	}
	fresh := []string{stored(t, db, clamav...), storedBy(t, db, other, clamav...), stored(t, db, clamav...)}
	in(t, db, func(tx pgx.Tx) error {
		if hurried, err := Hurry(t.Context(), tx, old[3]); err != nil || !hurried {
			t.Errorf("hurry: %v, %v", hurried, err)
		}
		if hurried, err := Hurry(t.Context(), tx, fresh[0]); err != nil || hurried {
			t.Errorf("hurry a file that was not postponed: %v, %v", hurried, err)
		}
		return nil
	})
	var got []string
	for range 7 {
		j := take(t, q, "w1", clamav...)
		got = append(got, j.Submission)
		if _, err := finish(t.Context(), db, j.Hold); err != nil {
			t.Fatal(err)
		}
	}
	empty(t, q, clamav...)
	if at := func(sub string) int { return slices.Index(got, sub) }; at(old[0]) < 4 || at(old[1]) < 4 || at(old[2]) < 4 || at(old[3]) > 3 {
		t.Errorf("order %v, postponed %v", got, old[:3])
	} else if got[5] != old[2] && got[4] != old[2] {
		t.Errorf("no turns among the postponed ones: %v, want %s before the second of the other uploader", got, old[2])
	}

	// An attempt that is interrupted stays postponed.
	sub := stored(t, db, clamav...)
	postpone(sub)
	if err := q.Return(t.Context(), take(t, q, "w1", clamav...).Hold, worker("w1")); err != nil {
		t.Fatal(err)
	}
	next := stored(t, db, clamav...)
	if j := take(t, q, "w1", clamav...); j.Submission != next {
		t.Errorf("took %s, want the new file %s", j.Submission, next)
	}
}
