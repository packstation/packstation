package inspection

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/submission"
)

// Inspection is one scan by one scanner, with its result if it has finished.
type Inspection struct {
	ID            string     `json:"id"`
	Scanner       string     `json:"scanner"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	Error         *string    `json:"error"` // of the last failed attempt
	Evidence      *Evidence  `json:"evidence"`
	CreatedAt     time.Time  `json:"created_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at"` // nil if it does not have to wait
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

// Position is where a page of the list ended.
type Position struct {
	Time time.Time `json:"t"`
	ID   string    `json:"id"`
}

// Position returns where a page that ends with this scan stops.
func (i Inspection) Position() Position { return Position{i.CreatedAt, i.ID} }

// List returns the scans of a submission, newest first. Whether the caller can see it is checked before.
func List(ctx context.Context, db *pgxpool.Pool, id string, after *Position, limit int) ([]Inspection, error) {
	args := pgx.NamedArgs{"submission": id, "limit": limit}
	page := ""
	if after != nil {
		page = "AND (j.created_at, j.id) < (@time, @id)"
		args["time"], args["id"] = after.Time, after.ID
	}
	rows, err := db.Query(ctx, `
		SELECT j.id, j.scanner, j.status, j.attempts - j.returned, j.error, j.created_at, CASE WHEN j.status = 'waiting' AND j.run_after > clock_timestamp() THEN j.run_after END,
			v.id, coalesce(v.verdict, ''), v.findings, v.coverage_gaps, coalesce(v.digest, ''), coalesce(v.bytes, 0), coalesce(v.adapter_version, ''),
			v.engine_version, v.signature_version, v.signature_time, coalesce(v.started_at, j.created_at), coalesce(v.finished_at, j.created_at)
		FROM jobs j LEFT JOIN evidence v ON v.job_id = j.id
		WHERE j.submission_id = @submission AND j.kind = 'scan' `+page+`
		ORDER BY j.created_at DESC, j.id DESC LIMIT @limit`, args)
	if err != nil {
		return nil, fmt.Errorf("read scans: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (i Inspection, err error) {
		var evidence *string
		e := Evidence{Digest: submission.Digest{Algorithm: "sha256"}}
		err = row.Scan(&i.ID, &i.Scanner, &i.Status, &i.Attempts, &i.Error, &i.CreatedAt, &i.NextAttemptAt,
			&evidence, &e.Verdict, &e.Findings, &e.CoverageGaps, &e.Digest.Value, &e.Bytes, &e.AdapterVersion,
			&e.EngineVersion, &e.SignatureVersion, &e.SignatureTime, &e.StartedAt, &e.FinishedAt)
		if evidence != nil {
			e.ID, i.Evidence = *evidence, &e
		}
		return i, err
	})
	if err != nil {
		return nil, fmt.Errorf("read scans: %w", err)
	}
	return all, nil
}
