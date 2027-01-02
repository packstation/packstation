package inspection

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/database"
)

// WorkerScan is one attempt at a scan in the list of a worker.
type WorkerScan struct {
	Inspection string `json:"inspection_id"`
	Scanner    string `json:"scanner"`
	Attempt
	Timeout    *time.Time `json:"timeout_at"` // nil after the end
	Bytes      int64      `json:"bytes"`
	Verdict    *string    `json:"verdict"`    // nil without a result, or if the caller cannot see the file
	Submission *File      `json:"submission"` // nil if the caller cannot see it
}

// attemptStates are the conditions for the lists of a worker, as in the indexes.
var attemptStates = map[string]string{"running": "a.ended_at IS NULL", "ended": "a.ended_at IS NOT NULL", "failed": "a.outcome IN ('failed', 'lost')"}

// IsAttemptState reports whether a worker has a list with this name.
func IsAttemptState(s string) bool { return attemptStates[s] != "" }

// AttemptPosition is where a page of the list ended.
type AttemptPosition struct {
	Time    time.Time `json:"t"`
	ID      string    `json:"id"`
	Attempt int       `json:"n"`
}

// Position returns where a page that ends with this attempt stops.
func (s WorkerScan) Position() AttemptPosition {
	return AttemptPosition{s.StartedAt, s.Inspection, s.Attempt.Attempt}
}

// ListOfWorker returns the attempts of a worker, newest first. For a state, see IsAttemptState. longest is the time for one scan. An
// attempt at a file that user cannot see stays in the list, without the file and the result.
func ListOfWorker(ctx context.Context, db *pgxpool.Pool, user access.User, worker, state string, longest time.Duration, after *AttemptPosition, limit int) ([]WorkerScan, error) {
	args := pgx.NamedArgs{"worker": worker, "longest": longest, "limit": limit}
	where := "a.worker = @worker AND " + attemptStates[state]
	if after != nil {
		where += " AND (a.started_at, a.job_id, a.attempt) < (@time, @id, @attempt)"
		args["time"], args["id"], args["attempt"] = after.Time, after.ID, after.Attempt
	}
	const order = " ORDER BY a.started_at DESC, a.job_id DESC, a.attempt DESC"
	rows, err := db.Query(ctx, `
		SELECT a.job_id, j.scanner, a.attempt, a.started_at, a.ended_at, a.outcome, a.error, CASE WHEN a.ended_at IS NULL THEN a.started_at + @longest::interval END,
			coalesce(o.bytes, 0), v.verdict, s.id, s.filename, `+access.PersonColumns("u")+`
		FROM (SELECT * FROM scan_attempts a WHERE `+where+order+` LIMIT @limit) a JOIN jobs j ON j.id = a.job_id
			LEFT JOIN objects o ON o.submission_id = j.submission_id
			LEFT JOIN submissions s ON s.id = j.submission_id AND `+user.Where(args, access.SubmissionsReadOwn, access.SubmissionsRead)+`
			LEFT JOIN users u ON u.id = s.uploader
			LEFT JOIN evidence v ON v.job_id = j.id AND a.outcome = 'finished' AND s.id IS NOT NULL`+order, database.OwnPlan, args)
	if err != nil {
		return nil, fmt.Errorf("list the scans of a worker: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s WorkerScan, err error) {
		var file, filename, uploader, name, source, username *string
		err = row.Scan(&s.Inspection, &s.Scanner, &s.Attempt.Attempt, &s.StartedAt, &s.EndedAt, &s.Outcome, &s.Error, &s.Timeout,
			&s.Bytes, &s.Verdict, &file, &filename, &uploader, &name, &source, &username)
		if file != nil {
			s.Submission = &File{*file, *filename, access.NewPerson(uploader, name, source, username)}
		}
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("list the scans of a worker: %w", err)
	}
	return all, nil
}
