// Package inspection takes the results of scans and applies the policy to them.
package inspection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/id"
	"github.com/podcd/packstation/internal/policy"
	"github.com/podcd/packstation/internal/queue"
	"github.com/podcd/packstation/internal/workflow"
)

// ErrOtherFile means that a result is not about the bytes that are stored.
var ErrOtherFile = errors.New("the result is about another file")

// Finding is something that a scanner found.
type Finding struct {
	Code    string `json:"code"`    // the name that the scanner gives to it
	Summary string `json:"summary"` // for people; can be empty
}

// Report is the result of a scan, as a worker sends it. It does not say when the scan was: the clock of a worker can
// be wrong, and the age of a result decides about a release.
type Report struct {
	Verdict          string
	Findings         []Finding
	CoverageGaps     []string // what the scanner did not look at
	Digest           string   // of the bytes that the scanner got
	Bytes            int64
	AdapterVersion   string
	EngineVersion    string
	SignatureVersion string
	SignatureTime    *time.Time
}

// Inspections stores results.
type Inspections struct {
	DB    *pgxpool.Pool
	Queue *queue.Queue
}

// Submit stores the result of the job that the worker holds. The last one of a submission also applies the policy, in
// the same transaction, so a submission never waits for that. The error is queue.ErrNotHeld if the worker does not hold
// the job any more. After ErrOtherFile the attempt has failed.
func (i *Inspections) Submit(ctx context.Context, h queue.Hold, r Report, by audit.Source) error {
	err := pgx.BeginFunc(ctx, i.DB, func(tx pgx.Tx) error {
		last, err := queue.Finish(ctx, tx, h, by)
		if err != nil {
			return err
		}
		var submission, scanner string
		var same bool
		err = tx.QueryRow(ctx, `
			SELECT j.submission_id, j.scanner, o.digest = $2 AND o.bytes = $3
			FROM jobs j JOIN objects o ON o.submission_id = j.submission_id WHERE j.id = $1`, h.Job, r.Digest, r.Bytes).Scan(&submission, &scanner, &same)
		if err != nil {
			return fmt.Errorf("store result: %w", err)
		}
		if !same {
			return ErrOtherFile
		}
		evidence := id.New("evd")
		var at time.Time
		err = tx.QueryRow(ctx, `
			INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, engine_version,
				signature_version, signature_time, started_at, finished_at)
			SELECT $1, j.id, $3, $4, $5, $6, $7, $8, nullif($9, ''), nullif($10, ''), $11, j.taken_at, clock_timestamp() FROM jobs j WHERE j.id = $2
			RETURNING finished_at`,
			evidence, h.Job, r.Verdict, append([]Finding{}, r.Findings...), append([]string{}, r.CoverageGaps...), r.Digest, r.Bytes,
			r.AdapterVersion, r.EngineVersion, r.SignatureVersion, r.SignatureTime).Scan(&at)
		if err != nil {
			return fmt.Errorf("store result: %w", err)
		}
		details := map[string]any{"job_id": h.Job, "evidence_id": evidence, "scanner": scanner, "verdict": r.Verdict}
		if len(r.Findings) > 0 {
			details["findings"] = codes(r.Findings)
		}
		err = audit.Record(ctx, tx, audit.Event{
			Source: by, Time: at, Action: "submission.scan", Result: audit.OK, SubmissionID: submission, Digest: r.Digest, Details: details,
		})
		if err != nil || !last {
			return err
		}
		return Evaluate(ctx, tx, submission, by.CorrelationID)
	})
	if !errors.Is(err, ErrOtherFile) {
		return err
	}
	if _, failed := i.Queue.Fail(ctx, h, "The result was about another file.", by); failed != nil {
		return failed
	}
	return err
}

// Damaged rejects a submission because the content of its stored file has changed. Nothing can be released from it.
func (i *Inspections) Damaged(ctx context.Context, h queue.Hold, correlationID string) error {
	return pgx.BeginFunc(ctx, i.DB, func(tx pgx.Tx) error {
		submission, err := queue.Held(ctx, tx, h)
		if err != nil {
			return err
		}
		return workflow.Move(ctx, tx, workflow.Step{
			Source:     audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID},
			Submission: submission, To: workflow.Rejected, Reason: "The stored file is damaged.",
		})
	})
}

func codes(findings []Finding) (all []string) {
	for _, f := range findings {
		all = append(all, f.Code)
	}
	return all
}

// Evaluate applies the policy in force to a submission in the state Evaluating, and moves it to where the outcome
// says. Every result of the submission counts, also those of earlier inspections: a new scan never hides an old finding.
func Evaluate(ctx context.Context, tx pgx.Tx, submission, correlationID string) error {
	fail := func(err error) error { return fmt.Errorf("evaluate submission: %w", err) }
	in := policy.Input{}
	var digest string
	var repeated bool // the last evaluation already asked for another scan
	err := tx.QueryRow(ctx, `
		SELECT s.uploader, s.uploader_groups, s.requested_audience, s.requested_destinations, o.digest, clock_timestamp(),
			coalesce((SELECT outcome = 'INDETERMINATE' FROM evaluations WHERE submission_id = s.id AND NOT for_release ORDER BY evaluated_at DESC, id DESC LIMIT 1), false)
		FROM submissions s JOIN objects o ON o.submission_id = s.id WHERE s.id = $1 FOR UPDATE OF s`, submission).
		Scan(&in.Uploader, &in.UploaderGroups, &in.Audience, &in.Destinations, &digest, &in.At, &repeated)
	if err != nil {
		return fail(err)
	}
	inForce, err := policy.Current(ctx, tx)
	if err != nil {
		return fail(err)
	}
	p, err := policy.Parse(inForce.Document)
	if err != nil {
		return fail(err)
	}
	groups := p.Groups()
	if in.Audience != nil {
		groups = slices.Concat(groups, in.Audience.Groups)
	}
	if in.Members, err = access.Members(ctx, tx, groups); err != nil {
		return fail(err)
	}
	rows, err := tx.Query(ctx, `
		SELECT v.id, j.scanner, v.verdict, v.finished_at, v.signature_time FROM evidence v JOIN jobs j ON j.id = v.job_id
		WHERE j.submission_id = $1 AND v.digest = $2 ORDER BY v.id`, submission, digest)
	if err != nil {
		return fail(err)
	}
	if in.Evidence, err = pgx.CollectRows(rows, pgx.RowToStructByPos[policy.Evidence]); err != nil {
		return fail(err)
	}

	d := p.Evaluate(in)
	evaluation := id.New("evl")
	_, err = tx.Exec(ctx, `
		INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience,
			destinations, outcome, reason_code, reason_scanner, reason_rule, valid_until, evaluated_at)
		VALUES ($1, $2, false, $3, $4, $5, $6, $7, $8, $9, $10, nullif($11, ''), nullif($12, ''), $13, $14)`,
		evaluation, submission, inForce.Number, digest, in.UploaderGroups, in.Members, in.Audience,
		in.Destinations, d.Outcome, d.Code, d.Scanner, d.Rule, d.ValidUntil, in.At)
	if err != nil {
		return fail(err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO evaluation_evidence (evaluation_id, evidence_id)
		SELECT $1, v.id FROM evidence v JOIN jobs j ON j.id = v.job_id WHERE j.submission_id = $2 AND v.digest = $3`, evaluation, submission, digest)
	if err != nil {
		return fail(err)
	}

	step := workflow.Step{
		Source:     audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID},
		Submission: submission, EvaluationID: evaluation, Reason: d.Message(),
	}
	switch {
	case d.Outcome == policy.AllowAutomatic:
		_, err = tx.Exec(ctx, "INSERT INTO authorizations (id, evaluation_id, policy_rule) VALUES ($1, $2, $3)", id.New("aut"), evaluation, d.Rule)
		if err == nil {
			err = queue.AddRelease(ctx, tx, submission)
		}
		step.To = workflow.Releasing
	case d.Outcome == policy.RequireApproval:
		step.To = workflow.PendingRelease
	case d.Outcome == policy.Deny:
		step.To = workflow.Rejected
	case d.TooOld() && !repeated:
		err = queue.AddScans(ctx, tx, submission, p.Scanners.Required)
		step.To = workflow.Quarantined
	default:
		step.To = workflow.InspectionFailed
	}
	if err != nil {
		return fail(err)
	}
	return workflow.Move(ctx, tx, step)
}
