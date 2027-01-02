// Package queue hands out the work on submissions: scans and release copies. A job is saved together with the change
// that needs it, and survives the end of any process.
package queue

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/workflow"
)

// Kinds of job.
const (
	Scan    = "scan"
	Release = "release"
)

const (
	expireInterval = 15 * time.Second
	forgetInterval = time.Hour
	maxForget      = 10_000 // attempts that are deleted in one step
	maxReturns     = 10     // for each job. Something that always stops in the middle must not go on forever.

	// A scanner that stops ends the scans of all files that it has. So the first time, nobody knows which file was the reason,
	// and each of them is scanned alone the next time. Only then it counts.
	maxStops   = 3
	retryPause = 20 * time.Minute // from the last stop to the first scan after a retry
	tooMany    = 3                // files of one uploader within a day that have stopped the scanner, see stopsTooOften
	stopPause  = 15 * time.Minute // for all waiting files of such an uploader, after each further stop
	maxAlone   = 5 * time.Minute  // a file that is scanned alone waits for its turn for this long. Then it is the next one.
)

var (
	// ErrEmpty means that there is no job to take now.
	ErrEmpty = errors.New("no job is waiting")
	// ErrNotHeld means that the job was given to somebody else, is over, or was cancelled. The work is void.
	ErrNotHeld = errors.New("the job is not held any more")
)

// Config says how long and how often a job is tried.
type Config struct {
	Hold        time.Duration // how long a job belongs to its holder without an extension
	MaxScanTime time.Duration // for one attempt, however often it is extended
	Attempts    int
	Pause       time.Duration // after the first failed attempt; four times as long after each further one, up to an hour
	// KeepAttempts is how long the record of a scan attempt stays after its end.
	KeepAttempts time.Duration
	// Failed is called for each attempt that has failed, for the metrics. The scanner is empty for a release. It can be nil.
	Failed func(kind, scanner string)
}

// Queue is the queue in the database.
type Queue struct {
	db  *pgxpool.Pool
	cfg Config
}

// New returns the queue.
func New(db *pgxpool.Pool, cfg Config) *Queue { return &Queue{db, cfg} }

// HoldTime is how long a job belongs to its holder without an extension.
func (q *Queue) HoldTime() time.Duration { return q.cfg.Hold }

// Hold is the right to work on a job. A later attempt is another hold, even by the same holder.
type Hold struct {
	Job     string
	Holder  string
	Attempt int
}

// Job is a job that was taken.
type Job struct {
	Hold
	Submission string
	Scanner    string // empty for a release
	Until      time.Time
}

// AddScans adds one job per scanner. It goes into the transaction that moves the submission to Quarantined.
func AddScans(ctx context.Context, tx pgx.Tx, submission string, scanners []string) error {
	for _, s := range scanners {
		if err := add(ctx, tx, submission, Scan, s, ""); err != nil {
			return err
		}
	}
	return nil
}

// Postpone lets the scans of a submission wait until no other scan is waiting. After a change of the policy, thousands of
// files can need a scan at once, and nobody waits for them as for a new upload.
func Postpone(ctx context.Context, tx pgx.Tx, submission string) error {
	_, err := postpone(ctx, tx, submission, true)
	return err
}

// Hurry ends that, because somebody waits for the file now. It reports whether there was anything to end. If too many files
// of the uploader have stopped the scanner, the scans stay behind those of the others.
func Hurry(ctx context.Context, tx pgx.Tx, submission string) (bool, error) {
	return postpone(ctx, tx, submission, false)
}

func postpone(ctx context.Context, tx pgx.Tx, submission string, later bool) (bool, error) {
	tag, err := tx.Exec(ctx, "UPDATE jobs SET later = $2 WHERE submission_id = $1 AND kind = 'scan' AND status IN ('waiting', 'running') AND later <> $2 AND ($2 OR NOT "+
		stopsTooOften("jobs.uploader")+")", submission, later)
	if err != nil {
		return false, fmt.Errorf("change the order of scans: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// Unneeded is the SQL condition for a waiting scan for a scanner that is not in the parameter. Running ones end on their own.
func Unneeded(required string) string {
	return "kind = 'scan' AND status = 'waiting' AND scanner <> ALL (" + required + ")"
}

// Drop cancels the scans of a submission that are Unneeded. It reports whether that ended its last open job, and whether
// a scan was postponed. The caller has locked the submission.
func Drop(ctx context.Context, tx pgx.Tx, submission string, required []string) (last, postponed bool, err error) {
	var dropped int
	err = tx.QueryRow(ctx, "WITH dropped AS (UPDATE jobs SET status = 'cancelled' WHERE submission_id = $1 AND "+Unneeded("$2")+" RETURNING later) SELECT count(*), coalesce(bool_or(later), false) FROM dropped", submission, required).Scan(&dropped, &postponed)
	if err == nil && dropped > 0 {
		err = tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM jobs WHERE submission_id = $1 AND status IN ('waiting', 'running'))", submission).Scan(&last)
	}
	if err != nil {
		return false, false, fmt.Errorf("cancel scans: %w", err)
	}
	return last, postponed, nil
}

// AddRelease adds the job that copies a file for an authorization. It goes into the transaction that moves the submission
// to Releasing.
func AddRelease(ctx context.Context, tx pgx.Tx, submission, authorization string) error {
	return add(ctx, tx, submission, Release, "", authorization)
}

// stopsTooOften is the SQL condition for an uploader with many files that stop the scanner. A file counts if it was alone
// when that happened, or if it was cancelled before anybody could know. The column needs the name of its table, or it is
// the one of the subquery.
func stopsTooOften(uploader string) string {
	return fmt.Sprintf("(SELECT count(DISTINCT o.submission_id) >= %d FROM jobs o WHERE o.uploader = %s AND (o.stops > 1 OR o.stops > 0 AND o.status = 'cancelled') AND o.taken_at > now() - interval '1 day')", tooMany, uploader)
}

// add adds a job. Unless the last scan of the file by this scanner has worked, the new one keeps its stops and the rest of
// its pause: each stop costs the other files minutes. After maxStops, it has a single try. If stopsTooOften, a scan also
// waits for the rest of stopPause: otherwise somebody who keeps uploading would get around it. The time of the stop is not
// stored, so the pause begins when that scan began.
func add(ctx context.Context, tx pgx.Tx, submission, kind, scanner, authorization string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO jobs (id, submission_id, uploader, kind, scanner, authorization_id, stops, run_after, later)
		SELECT $1, $2, s.uploader, $3, nullif($4, ''), nullif($5, ''), least(coalesce(last.stops, 0), $6), greatest(now(), last.pause_end, others.pause_end), often.often
		FROM (SELECT (SELECT uploader FROM submissions WHERE id = $2)) s (uploader)
		CROSS JOIN LATERAL (SELECT $3 = 'scan' AND `+stopsTooOften("s.uploader")+`) often (often)
		LEFT JOIN LATERAL (
			SELECT max(taken_at) + $7::interval AS pause_end FROM jobs WHERE uploader = s.uploader AND stops > 0 AND status <> 'finished') others ON often.often
		LEFT JOIN (
			SELECT stops, run_after AS pause_end, status FROM jobs WHERE submission_id = $2 AND kind = 'scan' AND scanner = $4 AND kind = $3
			ORDER BY seq DESC LIMIT 1) last ON last.stops > 0 AND last.status <> 'finished'`, id.New("job"), submission, kind, scanner, authorization, maxStops-1, stopPause)
	if err != nil {
		return fmt.Errorf("add %s job: %w", kind, err)
	}
	return nil
}

// TakeScan gives a waiting scan for one of the scanners to a worker. Uploaders take turns, so that nobody can block the
// others with many files. A scan that was postponed comes after all others. A file that was in the scanner when it stopped
// is scanned alone: only a worker without other scans gets it, and no other one until it has ended. If it does not get its
// turn within maxAlone, it comes before all others. The first scan of a submission moves it to Inspecting. The error is ErrEmpty if there is nothing to do.
func (q *Queue) TakeScan(ctx context.Context, scanners []string, worker audit.Source) (Job, error) {
	return q.take(ctx, Scan, scanners, worker.Actor.ID, worker)
}

// TakeRelease gives the oldest waiting release to holder, a name of this process that no other process has.
func (q *Queue) TakeRelease(ctx context.Context, holder string) (Job, error) {
	return q.take(ctx, Release, nil, holder, audit.Source{})
}

// turns lists who can get the next scan, with one row for each scanner, among the scans that are postponed ($2) or the
// others. First comes the uploader with the fewest running scans, then the one whose last scan started longest ago, then
// the one with the oldest file. Only the scanners in $1 count. An uploader whose files all pause is left out. The
// recursion reads one row for each uploader and not all of their waiting jobs.
const turns = `
	WITH RECURSIVE waiting AS (
		SELECT scanner, (SELECT min(uploader) FROM jobs j WHERE status = 'waiting' AND kind = 'scan' AND j.scanner = s.scanner AND later = $2) AS uploader
		FROM unnest($1::text[]) s (scanner)
		UNION ALL
		SELECT scanner, (SELECT min(uploader) FROM jobs j WHERE status = 'waiting' AND kind = 'scan' AND j.scanner = w.scanner AND later = $2 AND j.uploader > w.uploader)
		FROM waiting w WHERE uploader IS NOT NULL
	)
	SELECT w.scanner, w.uploader FROM waiting w
	CROSS JOIN LATERAL (
		SELECT created_at, id FROM jobs WHERE status = 'waiting' AND kind = 'scan' AND scanner = w.scanner AND later = $2 AND uploader = w.uploader
			AND run_after <= clock_timestamp()
		ORDER BY created_at, id LIMIT 1) oldest
	LEFT JOIN (
		SELECT uploader, count(*) FILTER (WHERE scanner = ANY ($1)) AS n FROM jobs WHERE status = 'running'
		GROUP BY uploader) running USING (uploader)
	ORDER BY coalesce(running.n, 0), (
		SELECT max(last.taken_at) FROM unnest($1::text[]) s CROSS JOIN LATERAL (
			SELECT taken_at FROM jobs WHERE kind = 'scan' AND scanner = s AND uploader = w.uploader AND taken_at IS NOT NULL
			ORDER BY taken_at DESC LIMIT 1) last
		) NULLS FIRST, oldest.created_at, oldest.id`

// lockNext finds the next job and locks it and its submission. The error is ErrEmpty if there is none.
//
// Both rows are locked without waiting. Everybody else locks the submission first and then its jobs, so waiting here for
// the submission could end in a deadlock. Two workers that ask at the same time do not see the scan of each other, so
// both can get one of the same uploader.
func lockNext(ctx context.Context, tx pgx.Tx, kind string, scanners []string, holder string, j *Job) (state workflow.State, err error) {
	var alone bool
	lock := func(condition string, args ...any) error {
		return tx.QueryRow(ctx, `
			SELECT j.id, s.id, s.state, j.stops > 0 FROM jobs j JOIN submissions s ON s.id = j.submission_id
			WHERE j.status = 'waiting' AND j.run_after <= clock_timestamp() AND `+condition+`
			ORDER BY j.created_at, j.id LIMIT 1 FOR UPDATE SKIP LOCKED`, args...).Scan(&j.Job, &j.Submission, &state, &alone)
	}
	if kind == Release {
		err = lock("j.kind = 'release'")
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrEmpty
		}
		return state, err
	}
	// Two questions of the same worker wait for each other here. Otherwise neither would see what the other one takes.
	if _, err := tx.Exec(ctx, "SELECT FROM components WHERE id = $1 FOR NO KEY UPDATE", holder); err != nil {
		return "", err
	}
	var busy, busyAlone bool
	err = tx.QueryRow(ctx, "SELECT count(*) > 0, coalesce(bool_or(stops > 0), false) FROM jobs WHERE status = 'running' AND kind = 'scan' AND holder = $1 AND held_until > clock_timestamp()", holder).
		Scan(&busy, &busyAlone)
	if err != nil {
		return "", err
	}
	if busyAlone {
		return "", ErrEmpty
	}
	// A busy worker cannot take a file that has to be alone, and the turn can go to somebody else until it is free. So after
	// a while, there are no turns any more.
	err = lock("j.kind = 'scan' AND j.scanner = ANY ($1) AND j.stops > 0 AND NOT j.later AND j.run_after < clock_timestamp() - $2::interval", scanners, maxAlone)
	if err == nil && busy {
		return "", ErrEmpty
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return state, err
	}
	type turn struct{ Scanner, Uploader string }
	for _, later := range []bool{false, true} {
		rows, _ := tx.Query(ctx, turns, scanners, later)
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[turn])
		if err != nil {
			return "", err
		}
		for _, t := range all {
			err = lock("j.kind = 'scan' AND j.scanner = $1 AND j.uploader = $2 AND j.later = $3", t.Scanner, t.Uploader, later)
			if err == nil && alone && busy {
				return "", ErrEmpty // and nothing else, or this worker would never be free for it
			}
			if !errors.Is(err, pgx.ErrNoRows) { // otherwise all of these are locked or were just taken
				return state, err
			}
		}
	}
	return "", ErrEmpty
}

func (q *Queue) take(ctx context.Context, kind string, scanners []string, holder string, by audit.Source) (Job, error) {
	if holder == "" {
		return Job{}, errors.New("take job: no holder")
	}
	j := Job{Hold: Hold{Holder: holder}}
	err := pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
		state, err := lockNext(ctx, tx, kind, scanners, holder, &j)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			WITH taken AS (
				UPDATE jobs SET status = 'running', attempts = attempts + 1, holder = $2, taken_at = t,
					held_until = t + CASE kind WHEN 'scan' THEN least($3::interval, $4) ELSE $3 END
				FROM clock_timestamp() t WHERE id = $1
				RETURNING id, kind, attempts, holder, taken_at, scanner, held_until
			), attempt AS (
				INSERT INTO scan_attempts (job_id, attempt, worker, started_at) SELECT id, attempts, holder, taken_at FROM taken WHERE kind = 'scan'
			)
			SELECT attempts, coalesce(scanner, ''), held_until FROM taken`, j.Job, holder, q.cfg.Hold, q.cfg.MaxScanTime).
			Scan(&j.Attempt, &j.Scanner, &j.Until)
		if err != nil {
			return err
		}
		if state == workflow.Quarantined {
			return workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: j.Submission, To: workflow.Inspecting})
		}
		return nil
	})
	if errors.Is(err, ErrEmpty) {
		return Job{}, err
	}
	if err != nil {
		return Job{}, fmt.Errorf("take %s job: %w", kind, err)
	}
	return j, nil
}

// held is the condition for everything a holder does. $1 to $3 are the hold.
const held = "id = $1 AND holder = $2 AND attempts = $3 AND status = 'running' AND held_until > clock_timestamp()"

// endAttempt is for a WITH query, after one named done that changes the job. It ends the attempt of a scan, unless it has
// ended before.
const endAttempt = `, attempt AS (
	UPDATE scan_attempts a SET ended_at = clock_timestamp(), outcome = %s, error = %s FROM done
	WHERE a.job_id = done.id AND a.attempt = done.attempts AND a.ended_at IS NULL
)`

// Extend keeps a job for another while and returns until when. A scan cannot be extended beyond its longest time.
func (q *Queue) Extend(ctx context.Context, h Hold) (until time.Time, err error) {
	err = q.db.QueryRow(ctx, `
		UPDATE jobs SET held_until = CASE kind WHEN 'scan' THEN least(clock_timestamp() + $4::interval, taken_at + $5::interval)
			ELSE clock_timestamp() + $4 END
		WHERE `+held+" RETURNING held_until", h.Job, h.Holder, h.Attempt, q.cfg.Hold, q.cfg.MaxScanTime).Scan(&until)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrNotHeld
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("extend job: %w", err)
	}
	return until, nil
}

// lock waits for the submission of a job, so that its jobs end one after the other. Without it, two that end at the
// same time would both see the other one still running.
func lock(ctx context.Context, tx pgx.Tx, job string) (submission string, err error) {
	err = tx.QueryRow(ctx, "SELECT id FROM submissions WHERE id = (SELECT submission_id FROM jobs WHERE id = $1) FOR UPDATE", job).Scan(&submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotHeld
	}
	return submission, err
}

// Held says whether the worker still holds the job and is still registered.
func (q *Queue) Held(ctx context.Context, h Hold) (is bool, err error) {
	err = q.db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM jobs WHERE "+held+") AND EXISTS (SELECT FROM components WHERE id = $2 AND removed_at IS NULL)",
		h.Job, h.Holder, h.Attempt).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("check job: %w", err)
	}
	return is, nil
}

// Object is the stored file that a job is about.
type Object struct {
	Key    string
	Digest string
	Bytes  int64
}

// Object returns the file of a job, for its holder only.
func (q *Queue) Object(ctx context.Context, h Hold) (o Object, err error) {
	err = q.db.QueryRow(ctx, "SELECT storage_key, digest, bytes FROM objects WHERE submission_id = (SELECT submission_id FROM jobs WHERE "+held+")",
		h.Job, h.Holder, h.Attempt).Scan(&o.Key, &o.Digest, &o.Bytes)
	if errors.Is(err, pgx.ErrNoRows) {
		return Object{}, ErrNotHeld
	}
	if err != nil {
		return Object{}, fmt.Errorf("read job: %w", err)
	}
	return o, nil
}

// Finish ends a job that has worked. Its result goes into the same transaction. The last scan of a submission moves it
// to Evaluating, and last is true. After a release, the caller moves it.
func Finish(ctx context.Context, tx pgx.Tx, h Hold, by audit.Source) (last bool, err error) {
	submission, err := lock(ctx, tx, h.Job)
	if err != nil {
		return false, fmt.Errorf("finish job: %w", err)
	}
	var kind string
	err = tx.QueryRow(ctx, "WITH done AS (UPDATE jobs SET status = 'finished', error = NULL WHERE "+held+" RETURNING id, attempts, kind)"+
		fmt.Sprintf(endAttempt, "'finished'", "NULL")+" SELECT kind FROM done", h.Job, h.Holder, h.Attempt).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotHeld
	}
	if err != nil {
		return false, fmt.Errorf("finish job: %w", err)
	}
	if kind == Release {
		return true, nil
	}
	err = tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM jobs WHERE submission_id = $1 AND status IN ('waiting', 'running'))", submission).Scan(&last)
	if err != nil {
		return false, fmt.Errorf("finish job: %w", err)
	}
	if last {
		err = workflow.Move(ctx, tx, workflow.Step{Source: system(by.CorrelationID), Submission: submission, To: workflow.Evaluating})
	}
	return last, err
}

// Fail ends an attempt that has not worked. The job is tried again after a pause. After the last attempt, the
// submission moves to InspectionFailed or ReleaseFailed, and final is true. message says what went wrong.
func (q *Queue) Fail(ctx context.Context, h Hold, message string, by audit.Source) (final bool, err error) {
	err = pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
		if _, err := lock(ctx, tx, h.Job); err != nil {
			return err
		}
		final, err = q.fail(ctx, tx, held, []any{h.Job, h.Holder, h.Attempt}, q.cfg.Attempts, "failed", message, "", by.CorrelationID)
		return err
	})
	if errors.Is(err, ErrNotHeld) {
		return false, ErrNotHeld
	}
	if err != nil {
		return false, fmt.Errorf("fail job: %w", err)
	}
	return final, nil
}

// GiveUp ends a job that no further attempt can finish. The submission moves as after the last attempt, and message is
// the reason that people see.
func (q *Queue) GiveUp(ctx context.Context, h Hold, message string, by audit.Source) error {
	err := pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
		if _, err := lock(ctx, tx, h.Job); err != nil {
			return err
		}
		_, err := q.fail(ctx, tx, held, []any{h.Job, h.Holder, h.Attempt}, 1, "failed", message, message, by.CorrelationID)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotHeld) {
		return fmt.Errorf("give up job: %w", err)
	}
	return err
}

// StopReleases ends all releases whose file is not copied yet, also those that a server works on now. Their submissions
// move to ReleaseFailed for this reason. It returns how many there were.
func StopReleases(ctx context.Context, tx pgx.Tx, reason, correlationID string) (int, error) {
	fail := func(err error) (int, error) { return 0, fmt.Errorf("stop releases: %w", err) }
	rows, err := tx.Query(ctx, "SELECT id FROM submissions WHERE state = $1 ORDER BY id FOR UPDATE", workflow.Releasing)
	if err != nil {
		return fail(err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE jobs SET status = 'failed', error = $2 WHERE submission_id = ANY ($1) AND kind = 'release' AND status IN ('waiting', 'running')", all, reason); err != nil {
		return fail(err)
	}
	for _, submission := range all {
		if err := workflow.Move(ctx, tx, workflow.Step{Source: system(correlationID), Submission: submission, To: workflow.ReleaseFailed, Reason: reason}); err != nil {
			return fail(err)
		}
	}
	return len(all), nil
}

// Return gives a job back that was interrupted, for example because the holder is stopped. The attempt does not count.
// After maxReturns, it is a failed attempt.
//
// The first time, somebody else can take the job at once. Then there is a random pause: if one file ends the scanner, the
// others should not be scanned together with it each time.
func (q *Queue) Return(ctx context.Context, h Hold, by audit.Source) error {
	err := pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
		if _, err := lock(ctx, tx, h.Job); err != nil {
			return err
		}
		args := []any{h.Job, h.Holder, h.Attempt}
		done, err := tx.Exec(ctx, `
			WITH done AS (
				UPDATE jobs SET status = 'waiting', returned = returned + 1, run_after = clock_timestamp() + random() * returned * interval '1 minute'
				WHERE `+held+` AND returned < $4 RETURNING id, attempts)`+fmt.Sprintf(endAttempt, "'returned'", "NULL")+" SELECT FROM done", append(args, maxReturns)...)
		if err != nil || done.RowsAffected() > 0 {
			return err
		}
		_, err = q.fail(ctx, tx, held, args, q.cfg.Attempts, "failed", "It was interrupted too often.", "", by.CorrelationID)
		return err
	})
	if err != nil && !errors.Is(err, ErrNotHeld) {
		return fmt.Errorf("return job: %w", err)
	}
	return err
}

// Stopped ends an attempt because the scanner has stopped when it had the file. It is no failed attempt: the file is
// scanned again, alone. If the scanner also stops then, the pause is longer, and after maxStops the submission moves to
// InspectionFailed and final is true. If the scan was cancelled in the meantime, the stop is recorded too, and the error is
// ErrNotHeld.
func (q *Queue) Stopped(ctx context.Context, h Hold, by audit.Source) (submission string, final bool, err error) {
	var cancelled bool
	err = pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
		if submission, err = lock(ctx, tx, h.Job); err != nil {
			return err
		}
		args := []any{h.Job, h.Holder, h.Attempt}
		err := tx.QueryRow(ctx, `
			WITH done AS (
				UPDATE jobs SET status = CASE status WHEN 'running' THEN 'waiting' ELSE status END, returned = returned + 1, stops = stops + 1, error = 'The scanner stopped during the scan.',
					run_after = clock_timestamp() + (0.75 + random() / 2) * CASE stops WHEN 0 THEN interval '1 minute' ELSE '5 minutes' END
				WHERE `+held+` AND stops < $4 OR id = $1 AND holder = $2 AND attempts = $3 AND status = 'cancelled' AND stops < $4 + 1
				RETURNING id, attempts, status, error)`+fmt.Sprintf(endAttempt, "'returned'", "done.error")+" SELECT status = 'cancelled' FROM done", append(args, maxStops-1)...).Scan(&cancelled)
		if err == nil {
			return postponeOthers(ctx, tx, h.Job)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		const reason = "The scanner stopped while it scanned this file."
		if final, err = q.fail(ctx, tx, held, args, 1, "failed", reason, reason, by.CorrelationID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE jobs SET stops = $2, run_after = clock_timestamp() + $3::interval WHERE id = $1", h.Job, maxStops, retryPause) // see add
		if err != nil {
			return err
		}
		return postponeOthers(ctx, tx, h.Job)
	})
	if err == nil && cancelled {
		err = ErrNotHeld
	}
	if err != nil && !errors.Is(err, ErrNotHeld) {
		return "", false, fmt.Errorf("end job after the scanner has stopped: %w", err)
	}
	return submission, final, err
}

// postponeOthers lets the waiting scans of the uploader of a job wait for stopPause and then for those of everybody else, if
// stopsTooOften. Without the pause, each gap between the files of the others would be enough for the next stop. The
// submissions of these scans are not locked here, so it does not wait for scans that somebody else changes: that could end
// in a deadlock.
func postponeOthers(ctx context.Context, tx pgx.Tx, job string) error {
	var uploader string
	err := tx.QueryRow(ctx, "SELECT uploader FROM jobs WHERE id = $1 AND "+stopsTooOften("jobs.uploader"), job).Scan(&uploader)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		UPDATE jobs SET later = true, run_after = greatest(run_after, clock_timestamp() + $2::interval)
		WHERE id IN (SELECT id FROM jobs WHERE uploader = $1 AND kind = 'scan' AND status = 'waiting' FOR UPDATE SKIP LOCKED)`, uploader, stopPause)
	return err
}

// fail needs locks on the job and its submission. The condition says which job, with up to three args. The job ends after
// this many attempts. outcome says how this one ended. reason is why the submission failed then; empty: the usual one.
func (q *Queue) fail(ctx context.Context, tx pgx.Tx, condition string, args []any, attempts int, outcome, message, reason, correlationID string) (final bool, err error) {
	var submission, kind, scanner string
	n := len(args)
	err = tx.QueryRow(ctx, fmt.Sprintf(`
		WITH done AS (
			UPDATE jobs SET error = $%[1]d, status = CASE WHEN attempts - returned >= $%[2]d THEN 'failed' ELSE 'waiting' END,
				run_after = clock_timestamp() + least($%[3]d::interval * 4 ^ (attempts - returned - 1), '1 hour')
			WHERE %[5]s RETURNING id, attempts, submission_id, kind, coalesce(scanner, '') AS scanner, status = 'failed' AS final
		)`+fmt.Sprintf(endAttempt, "$%[4]d", "$%[1]d")+` SELECT submission_id, kind, scanner, final FROM done`, n+1, n+2, n+3, n+4, condition),
		append(args, message, attempts, q.cfg.Pause, outcome)...).Scan(&submission, &kind, &scanner, &final)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotHeld
	}
	if err != nil {
		return false, err
	}
	if q.cfg.Failed != nil {
		q.cfg.Failed(kind, scanner) // before the end of the transaction. If that fails, the attempt counts twice.
	}
	if !final {
		return false, nil
	}
	step := workflow.Step{Source: system(correlationID), Submission: submission, To: workflow.InspectionFailed, Reason: scanner + " could not scan the file."}
	if kind == Release {
		step.To, step.Reason = workflow.ReleaseFailed, "The file could not be copied for the release."
	}
	if reason != "" {
		step.Reason = reason
	}
	return true, workflow.Move(ctx, tx, step)
}

// Expire ends the attempts whose holder has not extended them in time, and returns how many there were.
func (q *Queue) Expire(ctx context.Context) (n int, err error) {
	for {
		err := pgx.BeginFunc(ctx, q.db, func(tx pgx.Tx) error {
			var job string // one that is locked is just being extended or ended, or it is there next time
			err := tx.QueryRow(ctx, `
				SELECT j.id FROM jobs j JOIN submissions s ON s.id = j.submission_id
				WHERE j.status = 'running' AND j.held_until <= clock_timestamp()
				ORDER BY j.held_until LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&job)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrEmpty
			}
			if err != nil {
				return err
			}
			_, err = q.fail(ctx, tx, "id = $1", []any{job}, q.cfg.Attempts, "lost", "There was no answer in time.", "", rand.Text())
			return err
		})
		if errors.Is(err, ErrEmpty) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("expire jobs: %w", err)
		}
		n++
	}
}

// Forget deletes the attempts that ended longer than KeepAttempts ago, and returns how many there were. It also deletes those that
// look as if they still run, but whose job is over or in another attempt: a server of version 0.1 that still ran after the update
// has ended them, and nobody knows when.
func (q *Queue) Forget(ctx context.Context) (n int, err error) {
	tag, err := q.db.Exec(ctx, `
		DELETE FROM scan_attempts a USING jobs j
		WHERE a.ended_at IS NULL AND j.id = a.job_id AND (j.status <> 'running' OR j.attempts <> a.attempt)`)
	if err != nil {
		return 0, fmt.Errorf("delete scan attempts without an end: %w", err)
	}
	n = int(tag.RowsAffected())
	for {
		tag, err := q.db.Exec(ctx, `
			DELETE FROM scan_attempts WHERE (job_id, attempt) IN (
				SELECT job_id, attempt FROM scan_attempts WHERE ended_at < clock_timestamp() - $1::interval ORDER BY ended_at LIMIT $2)`, q.cfg.KeepAttempts, maxForget)
		if err != nil {
			return n, fmt.Errorf("delete old scan attempts: %w", err)
		}
		n += int(tag.RowsAffected())
		if tag.RowsAffected() < maxForget {
			return n, nil
		}
	}
}

// Run calls Expire and Forget until ctx ends.
func (q *Queue) Run(ctx context.Context, log *slog.Logger) {
	var forgotten time.Time
	for tick := time.NewTicker(expireInterval); ; {
		if time.Since(forgotten) >= forgetInterval {
			forgotten = time.Now()
			if _, err := q.Forget(ctx); err != nil && ctx.Err() == nil {
				log.Error("cannot delete old scan attempts", "error", err)
			}
		}
		n, err := q.Expire(ctx)
		if n > 0 {
			log.Warn("jobs were not finished in time and are tried again or have failed", "jobs", n)
		}
		if err != nil && ctx.Err() == nil {
			log.Error("cannot look for lost jobs", "error", err)
		}
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
	}
}

func system(correlationID string) audit.Source {
	return audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID}
}
