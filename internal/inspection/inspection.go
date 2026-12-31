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

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/workflow"
)

// ErrOtherFile means that a result is not about the bytes that are stored.
var ErrOtherFile = errors.New("the result is about another file")

// Finding is something that a scanner found.
type Finding struct {
	Code    string `json:"code"`    // the name that the scanner gives to it
	Summary string `json:"summary"` // for people; can be empty
	Type    string `json:"type"`    // what it is about, such as malware. The scanner chooses it, and nothing depends on it.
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
//
// Malware does not wait for the other scanners, because no other result can change the decision. So a submission that has
// not ended never has a malicious result.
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
		if r.Verdict == "MALICIOUS" {
			if err := workflow.Refuse(ctx, tx, r.Digest); err != nil {
				return err
			}
		}
		details := map[string]any{"job_id": h.Job, "evidence_id": evidence, "scanner": scanner, "verdict": r.Verdict}
		if len(r.Findings) > 0 {
			details["findings"], details["finding_types"] = few(r.Findings)
		}
		err = audit.Record(ctx, tx, audit.Event{
			Source: by, Time: at, Action: "submission.scan", Result: audit.OK, SubmissionID: submission, Digest: r.Digest, Details: details,
		})
		malware := r.Verdict == "MALICIOUS"
		if err != nil || !last && !malware {
			return err
		}
		if !last { // this cancels the other scans
			step := workflow.Step{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: by.CorrelationID}, Submission: submission, To: workflow.Evaluating}
			if err := workflow.Move(ctx, tx, step); err != nil {
				return err
			}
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

// maxNamed is how many findings the audit event of a scan names, and how many types. All of them are in the evidence.
const maxNamed = 5

// few returns the names of the first findings, and each type once, also those of the other findings.
func few(findings []Finding) (codes, types []string) {
	for i, f := range findings {
		if i < maxNamed {
			codes = append(codes, f.Code)
		}
		if len(types) < maxNamed && !slices.Contains(types, f.Type) {
			types = append(types, f.Type)
		}
	}
	return codes, types
}

// Request is whom somebody wants to release a file to.
type Request struct {
	Audience     *workflow.Audience
	Destinations []string
}

// Evaluation is a decision of the policy that was stored, with what it was made from.
type Evaluation struct {
	policy.Decision
	ID            string
	PolicyVersion int
	Settings      int // of the policy, see policy.Version
	Policy        *policy.Policy
	Input         policy.Input
}

// Judge applies the policy in force to a submission and stores the evaluation. Every result of the submission counts,
// also those of earlier inspections: a new scan never hides an old finding.
//
// Without a request, it is about what the uploader has asked for, and becomes the current evaluation.
func Judge(ctx context.Context, tx pgx.Tx, submission string, r *Request) (Evaluation, error) {
	fail := func(err error) (Evaluation, error) {
		return Evaluation{}, fmt.Errorf("evaluate submission: %w", err)
	}
	in := policy.Input{}
	var digest string
	err := tx.QueryRow(ctx, `
		SELECT s.uploader, s.uploader_groups, s.uploader_groups_unknown, `+access.UnknownSources+`, `+access.Prefixes+`, `+access.SeveralSources+`, s.requested_audience, s.requested_destinations, o.digest, clock_timestamp()
		FROM submissions s JOIN objects o ON o.submission_id = s.id JOIN users w ON w.id = s.uploader WHERE s.id = $1 FOR UPDATE OF s`, submission).
		Scan(&in.Uploader, &in.UploaderGroups, &in.UploaderGroupsUnknown, &in.UploaderSources, &in.Prefixes, &in.SeveralSources, &in.Audience, &in.Destinations, &digest, &in.At)
	if err != nil {
		return fail(err)
	}
	if r != nil {
		in.Audience, in.Destinations = r.Audience, r.Destinations
	}
	inForce, err := policy.InForce(ctx, tx)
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
	if in.UnknownGroups, err = access.UnknownGroups(ctx, tx, p.Groups()); err != nil {
		return fail(err)
	}
	if in.Members, err = access.Members(ctx, tx, groups); err != nil {
		return fail(err)
	}
	rows, err := tx.Query(ctx, `
		SELECT v.id, j.scanner, v.verdict, v.finished_at, v.signature_time, cardinality(v.coverage_gaps) > 0 FROM evidence v JOIN jobs j ON j.id = v.job_id
		WHERE j.submission_id = $1 AND v.digest = $2 ORDER BY v.id`, submission, digest)
	if err != nil {
		return fail(err)
	}
	if in.Evidence, err = pgx.CollectRows(rows, pgx.RowToStructByPos[policy.Evidence]); err != nil {
		return fail(err)
	}

	e := Evaluation{Decision: p.Evaluate(in), ID: id.New("evl"), PolicyVersion: inForce.Number, Settings: inForce.Settings, Policy: p, Input: in}
	_, err = tx.Exec(ctx, `
		INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, uploader_groups_unknown, group_members, audience,
			destinations, outcome, reason_code, reason_scanner, reason_rule, valid_until, evaluated_at, expire_after, max_expire_after)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, nullif($13, ''), nullif($14, ''), $15, $16, $17, nullif($18, 0))`,
		e.ID, submission, r != nil, inForce.Number, digest, in.UploaderGroups, in.UploaderGroupsUnknown, in.Members, in.Audience,
		in.Destinations, e.Outcome, e.Code, e.Scanner, e.Rule, e.ValidUntil, in.At, int64(p.ExpireAfter.Seconds()), int64(p.MaxExpireAfter.Seconds()))
	if err != nil {
		return fail(err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO evaluation_evidence (evaluation_id, evidence_id)
		SELECT $1, v.id FROM evidence v JOIN jobs j ON j.id = v.job_id WHERE j.submission_id = $2 AND v.digest = $3`, e.ID, submission, digest)
	if err != nil {
		return fail(err)
	}
	return e, nil
}

// Evaluate judges a submission in the state Evaluating, and moves it to where the outcome says.
func Evaluate(ctx context.Context, tx pgx.Tx, submission, correlationID string) error {
	fail := func(err error) error { return fmt.Errorf("evaluate submission: %w", err) }
	var h policy.History
	var requested *time.Time
	e, err := Judge(ctx, tx, submission, nil)
	if err != nil {
		return err
	}
	err = tx.QueryRow(ctx, "SELECT s.requested_expires_at, "+policy.ReadHistory+", "+policy.Rounds("s.id", "$2", "$3")+" FROM submissions s WHERE s.id = $1", submission, e.ID, e.Settings).
		Scan(&requested, &h.Refused, &h.Restored, &h.Released, &h.Decided, &h.Away, &h.Late, &h.Rounds)
	if err != nil {
		return fail(err)
	}
	step := e.step(submission, correlationID)
	next, reason := e.Next(h)
	if reason != "" {
		step.Reason = reason
	}
	switch next {
	case policy.Release:
		_, end, err := Authorize(ctx, tx, submission, Authorization{Evaluation: e.ID, Rule: e.Rule, ExpireAfter: e.Policy.ExpireAfter, NotAfter: requested})
		if err != nil {
			return fail(err)
		}
		step.To, step.Details = workflow.Releasing, map[string]any{"expires_at": end}
	case policy.Wait:
		step.To = workflow.PendingRelease
	case policy.Reject:
		step.To = workflow.Rejected
	case policy.ScanAgain:
		return e.Rescan(ctx, tx, submission, h.Rounds, correlationID)
	default:
		step.To = workflow.InspectionFailed
	}
	return workflow.Move(ctx, tx, step)
}

func (e Evaluation) step(submission, correlationID string) workflow.Step {
	return workflow.Step{
		Source:     audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID},
		Submission: submission, EvaluationID: e.ID, Reason: e.Message(),
	}
}

// Rescan sends a submission back to quarantine, because this evaluation found a result that cannot be used. The other
// results stay, so not every scanner scans the file again, see policy.Rescan.
func (e Evaluation) Rescan(ctx context.Context, tx pgx.Tx, submission string, rounds int, correlationID string) error {
	if err := queue.AddScans(ctx, tx, submission, e.Policy.Rescan(e.Decision, rounds)); err != nil {
		return err
	}
	step := e.step(submission, correlationID)
	step.To = workflow.Quarantined
	return workflow.Move(ctx, tx, step)
}

// Authorization is the permission to release a file, given by a person or by a rule of the policy.
type Authorization struct {
	Evaluation  string // of the audience and destinations
	Releaser    string // user ID; empty: a rule
	Rule        string
	OwnUpload   bool // of the releaser
	NotByGroup  bool // a group in the audience does not count for the releaser
	Reason      string
	Declared    *compliance.Declaration // the answers of the releaser; nil: a rule
	ExpiresAt   *time.Time
	ExpireAfter time.Duration // from now on, if there is no ExpiresAt
	NotAfter    *time.Time    // the latest end, whatever the other two say; nil: they count
}

// Authorize stores the permission and adds the job that copies the file. It goes into the transaction that moves the
// submission to Releasing. The end is the one of the release.
func Authorize(ctx context.Context, tx pgx.Tx, submission string, a Authorization) (authorization string, end time.Time, err error) {
	authorization = id.New("aut")
	var form *int
	answers := map[string]any{}
	if d := a.Declared; d != nil {
		form, answers = &d.Form.Number, d.Values
	}
	err = tx.QueryRow(ctx, `
		INSERT INTO authorizations (id, evaluation_id, releaser, policy_rule, own_upload, reason, form_version, answers, expires_at, created_at, not_by_group)
		SELECT $1, $2, nullif($3, ''), nullif($4, ''), $5, nullif($6, ''), $9, $10, least(coalesce($7, t + make_interval(secs => $8)), $12), t, $11 FROM clock_timestamp() t
		RETURNING expires_at`,
		authorization, a.Evaluation, a.Releaser, a.Rule, a.OwnUpload, a.Reason, a.ExpiresAt, a.ExpireAfter.Seconds(), form, answers, a.NotByGroup, a.NotAfter).Scan(&end)
	if err != nil {
		return "", end, fmt.Errorf("authorize release: %w", err)
	}
	return authorization, end.UTC(), queue.AddRelease(ctx, tx, submission, authorization)
}
