package inspection

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/submission"
)

// Inspection is one scan by one scanner, with its result if it has finished.
type Inspection struct {
	ID            string     `json:"id"`
	Scanner       string     `json:"scanner"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	History       []Attempt  `json:"history"`
	Error         *string    `json:"error"` // of the last failed attempt
	Evidence      *Evidence  `json:"evidence"`
	CreatedAt     time.Time  `json:"created_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`  // nil if it does not have to wait
	Worker        **Worker   `json:"worker,omitempty"` // that scans the file, or did so last. Left out if the caller is only the uploader, null if there was none.
}

// Attempt is one attempt at a scan. It is deleted some time after its end, unlike the scan.
type Attempt struct {
	Attempt   int        `json:"attempt"`
	Worker    *Worker    `json:"worker,omitempty"` // left out if the caller is only the uploader
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at"`
	Outcome   *string    `json:"outcome"` // finished, failed, returned, lost or cancelled; nil while it runs
	Error     *string    `json:"error"`
}

// Worker is the worker of a scan, for those who may read the file.
type Worker struct {
	ID      string `json:"id,omitempty"` // only for those who manage workers
	Name    string `json:"name"`
	Removed bool   `json:"removed"` // a new worker can have the same name
}

// workerColumns are for newWorker, with the components as w.
const workerColumns = "w.id, w.name, w.removed_at IS NOT NULL"

func newWorker(user access.User, id, name *string, removed bool) *Worker {
	if id == nil {
		return nil
	}
	w := &Worker{Name: *name, Removed: removed}
	if user.Can(access.ComponentsManage) {
		w.ID = *id
	}
	return w
}

// Evidence is the result of a scan, as it is stored.
type Evidence struct {
	ID               string            `json:"id"`
	Verdict          string            `json:"verdict"`
	Findings         []Finding         `json:"findings"`
	CoverageGaps     []string          `json:"coverage_gaps"`
	Digest           submission.Digest `json:"digest"`
	Bytes            int64             `json:"bytes"`
	AdapterVersion   string            `json:"adapter_version"`
	EngineVersion    *string           `json:"engine_version"`
	SignatureVersion *string           `json:"signature_version"`
	SignatureTime    *time.Time        `json:"signature_time"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
}

// evidenceColumns are for the fields of an Evidence, with the evidence as v and its job as j.
const evidenceColumns = `coalesce(v.id, ''), coalesce(v.verdict, ''), v.findings, v.coverage_gaps, coalesce(v.digest, ''), coalesce(v.bytes, 0),
	coalesce(v.adapter_version, ''), v.engine_version, v.signature_version, v.signature_time, coalesce(v.started_at, j.created_at), coalesce(v.finished_at, j.created_at)`

func (e *Evidence) fields() []any {
	return []any{&e.ID, &e.Verdict, &e.Findings, &e.CoverageGaps, &e.Digest.Value, &e.Bytes,
		&e.AdapterVersion, &e.EngineVersion, &e.SignatureVersion, &e.SignatureTime, &e.StartedAt, &e.FinishedAt}
}

// Position is where a page of the list ended.
type Position struct {
	Time time.Time `json:"t"`
	ID   string    `json:"id"`
}

// Position returns where a page that ends with this scan stops.
func (i Inspection) Position() Position { return Position{i.CreatedAt, i.ID} }

// List returns the scans of a submission, newest first. Whether user can see the file is checked before.
func List(ctx context.Context, db *pgxpool.Pool, user access.User, file access.File, id string, after *Position, limit int) ([]Inspection, error) {
	args := pgx.NamedArgs{"submission": id, "limit": limit}
	args["worker"] = user.CanOn(file, access.SubmissionsRead) // not Can: outside their limit, a releaser is only the uploader
	args["worker_id"] = user.Can(access.ComponentsManage)
	page := ""
	if after != nil {
		page = "AND (j.created_at, j.id) < (@time, @id)"
		args["time"], args["id"] = after.Time, after.ID
	}
	rows, err := db.Query(ctx, `
		SELECT j.id, j.scanner, j.status, j.attempts - j.returned, j.error, j.created_at, CASE WHEN j.status = 'waiting' AND j.run_after > clock_timestamp() THEN j.run_after END,
			coalesce((
				SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('worker', CASE WHEN @worker THEN
						jsonb_build_object('id', CASE WHEN @worker_id THEN w.id END, 'name', w.name, 'removed', w.removed_at IS NOT NULL) END))
					|| jsonb_build_object('attempt', a.attempt, 'started_at', a.started_at, 'ended_at', a.ended_at, 'outcome', a.outcome, 'error', a.error) ORDER BY a.attempt)
				FROM scan_attempts a JOIN components w ON w.id = a.worker WHERE a.job_id = j.id), '[]'),
			`+workerColumns+", "+evidenceColumns+`
		FROM jobs j LEFT JOIN evidence v ON v.job_id = j.id LEFT JOIN components w ON w.id = j.holder AND @worker
		WHERE j.submission_id = @submission AND j.kind = 'scan' `+page+`
		ORDER BY j.created_at DESC, j.id DESC LIMIT @limit`, args)
	if err != nil {
		return nil, fmt.Errorf("read scans: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (i Inspection, err error) {
		var worker, name *string
		var removed bool
		e := Evidence{Digest: submission.Digest{Algorithm: "sha256"}}
		err = row.Scan(append([]any{&i.ID, &i.Scanner, &i.Status, &i.Attempts, &i.Error, &i.CreatedAt, &i.NextAttemptAt, &i.History, &worker, &name, &removed}, e.fields()...)...)
		if e.ID != "" {
			i.Evidence = &e
		}
		if args["worker"] == true {
			w := newWorker(user, worker, name, removed)
			i.Worker = &w
		}
		return i, err
	})
	if err != nil {
		return nil, fmt.Errorf("read scans: %w", err)
	}
	return all, nil
}

// Result is a finished scan in the list for all files.
type Result struct {
	ID         string   `json:"id"`
	Scanner    string   `json:"scanner"`
	Submission File     `json:"submission"`
	Worker     *Worker  `json:"worker"` // nil if it is not known
	Evidence   Evidence `json:"evidence"`
}

// File is the file of a Result.
type File struct {
	ID       string         `json:"id"`
	Filename string         `json:"filename"`
	Uploader *access.Person `json:"uploader"`
}

// Position returns where a page that ends with this result stops.
func (r Result) Position() Position { return Position{r.Evidence.FinishedAt, r.ID} }

// Filter selects results. Empty fields do not matter, but without Since the list can take very long, see ListResults.
type Filter struct {
	Verdict, Scanner string
	Since            time.Time // the scan ended at this time or later
	Until            time.Time // and before this one
}

// ListResults returns the results for all files that user can read, newest first. Own uploads that they can only see as the
// uploader are not among them. If a limit matches many files, but none with a new scan, it reads all newer results of the others.
func ListResults(ctx context.Context, db *pgxpool.Pool, user access.User, f Filter, after *Position, limit int) ([]Result, error) {
	args := pgx.NamedArgs{"limit": limit}
	from, _, err := user.From(ctx, db, args, access.SubmissionsRead)
	if err != nil {
		return nil, fmt.Errorf("list results: %w", err)
	}
	where := user.Where(args, access.SubmissionsRead) + " AND j.kind = 'scan'" // the index with the scanner only has scans
	add := func(condition, name string, value any) { where, args[name] = where+" AND "+condition, value }
	if f.Verdict != "" {
		add("v.verdict = @verdict", "verdict", f.Verdict)
	}
	if f.Scanner != "" {
		add("j.scanner = @scanner", "scanner", f.Scanner)
	}
	if !f.Since.IsZero() {
		add("v.finished_at >= @since", "since", f.Since)
	}
	if !f.Until.IsZero() {
		add("v.finished_at < @until", "until", f.Until)
	}
	if after != nil {
		add("(v.finished_at, v.job_id) < (@time, @id)", "time", after.Time)
		args["id"] = after.ID
	}
	const order = " ORDER BY v.finished_at DESC, v.job_id DESC"
	rows, err := db.Query(ctx, `
		SELECT j.id, j.scanner, s.id, s.filename, `+access.PersonColumns("u")+", "+workerColumns+", "+evidenceColumns+`
		FROM (SELECT v.job_id FROM `+from+` JOIN jobs j ON j.submission_id = s.id JOIN evidence v ON v.job_id = j.id
				WHERE `+where+order+` LIMIT @limit) page
			JOIN evidence v ON v.job_id = page.job_id JOIN jobs j ON j.id = v.job_id JOIN submissions s ON s.id = j.submission_id
			JOIN users u ON u.id = s.uploader LEFT JOIN components w ON w.id = j.holder`+order, database.OwnPlan, args)
	if err != nil {
		return nil, fmt.Errorf("list results: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r Result, err error) {
		var uploader, uploaderName, source, username, worker, name *string
		var removed bool
		r.Evidence.Digest.Algorithm = "sha256"
		err = row.Scan(append([]any{&r.ID, &r.Scanner, &r.Submission.ID, &r.Submission.Filename, &uploader, &uploaderName, &source, &username, &worker, &name, &removed}, r.Evidence.fields()...)...)
		r.Submission.Uploader, r.Worker = access.NewPerson(uploader, uploaderName, source, username), newWorker(user, worker, name, removed)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("list results: %w", err)
	}
	return all, nil
}
