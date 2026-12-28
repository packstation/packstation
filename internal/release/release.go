// Package release lets files out of quarantine: it authorizes a release, and copies the file to the release store.
package release

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// Releases are all releases of an instance.
type Releases struct {
	DB         *pgxpool.Pool
	Queue      *queue.Queue
	Quarantine storage.Store // only to read
	Store      storage.Store // the released files; no other code writes to it
	KeepEnded  time.Duration // how long the bytes stay in both stores after a release was revoked or has expired
	Log        *slog.Logger
}

// Why a file is not released. After one of these, nothing has changed.
var (
	// ErrOwnUpload means that the releaser has uploaded the file and lacks submissions:release-own.
	ErrOwnUpload = errors.New("the file is an own upload of the releaser")
	// ErrReason, ErrOwnReason and ErrScanReason mean that the releaser has to say why. The form for approvers can turn off only
	// the first one.
	ErrReason     = errors.New("the release needs a reason")
	ErrOwnReason  = errors.New("the release of an own upload needs a reason")
	ErrScanReason = errors.New("the release of a file that is not clean needs a reason")
)

// ErrOutdated means that the releaser has to look again: there is a newer evaluation, or the file is evaluated or scanned
// again because of this attempt.
var ErrOutdated = errors.New("the evaluation is outdated")

// ErrRemoved means that the file has already left quarantine, so it cannot be released again.
var ErrRemoved = errors.New("the file was removed from quarantine")

// ErrOtherRelease means that the request does not name the newest release of the file. The evaluation stays the same during a
// release, so without this name, a request from before the release could release the file a second time.
var ErrOtherRelease = errors.New("the request does not follow the newest release")

// DeniedError means that the policy does not allow the audience or the destinations.
type DeniedError struct {
	Rule    string            // empty: no rule matched, and the policy denies by default
	Blocked workflow.Audience // the parts that are denied on their own; empty: only the combination is
}

func (e *DeniedError) Error() string { return "the policy denies the release" }

// Request is what a releaser decides.
type Request struct {
	Evaluation   string  // the one they have looked at
	After        *string // the ID of the newest release; an expired file needs it
	Audience     workflow.Audience
	Destinations []string
	ExpiresAt    *time.Time // nil: after the time in the policy
	Reason       string
	Form         string         // the version of the form for approvers that was filled in, or empty
	Answers      map[string]any // to that form, by field ID
}

// Started is a release whose copy has begun.
type Started struct {
	Submission    string         `json:"submission_id"`
	Authorization string         `json:"authorization_id"`
	State         workflow.State `json:"state"`
}

// Release authorizes the release of a submission and starts the copy.
//
// refused is ErrOutdated or a *DeniedError. What the transaction has done by then belongs to the refusal, so it has to be
// committed. After err, it has to be rolled back. err can be access.ErrNotPermitted, workflow.ErrNotAllowed, a
// *submission.AudienceError, ErrRemoved, ErrOtherRelease, one of compliance.Form.Declare or one of the first errors above.
// ErrReason and a *compliance.InvalidError can come together.
func (m *Releases) Release(ctx context.Context, tx pgx.Tx, user access.User, id string, r Request, by audit.Source) (s Started, refused, err error) {
	user, file, err := access.LockFile(ctx, tx, user, id)
	switch {
	case err != nil:
		return s, nil, err
	case !user.CanOn(file, access.SubmissionsRelease):
		return s, nil, access.ErrNotPermitted
	case !user.CanRelease(file):
		return s, nil, ErrOwnUpload
	}
	own := user.OwnUpload(file)
	if own && r.Reason == "" {
		return s, nil, ErrOwnReason
	}
	if err := submission.Known(ctx, tx, &r.Audience); err != nil {
		return s, nil, err
	}
	state, err := m.Current(ctx, tx, id, by.CorrelationID)
	if err != nil {
		return s, nil, err
	}
	if state != workflow.PendingRelease && state != workflow.Expired {
		return s, nil, workflow.ErrNotAllowed
	}
	if _, newest, err := workflow.ReleaseEvent(ctx, tx, id); err != nil {
		return s, nil, err
	} else if r.After == nil && state == workflow.Expired || r.After != nil && (*r.After == "" || *r.After != newest) {
		return s, nil, ErrOtherRelease
	}
	var seen string
	var version int
	err = tx.QueryRow(ctx, "SELECT id, policy_version FROM "+policy.CurrentEvaluation("$1")+" e", id).Scan(&seen, &version)
	if err != nil {
		return s, nil, fmt.Errorf("release: %w", err)
	}
	if seen != r.Evaluation {
		return s, ErrOutdated, nil
	}
	form, err := compliance.Current(ctx, tx, compliance.Approval)
	if err != nil {
		return s, nil, err
	}
	declared, err := form.Declare(r.Form, r.Answers)
	if form.ReasonRequired && r.Reason == "" && !errors.Is(err, compliance.ErrOutdated) {
		err = errors.Join(ErrReason, err)
	}
	if err != nil {
		return s, nil, err
	}

	e, err := inspection.Judge(ctx, tx, id, &inspection.Request{Audience: &r.Audience, Destinations: r.Destinations})
	if err != nil {
		return s, nil, err
	}
	details := map[string]any{"audience": r.Audience, "destinations": r.Destinations, "own_upload": own}
	switch {
	case e.PolicyVersion != version:
		return s, ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	case e.TooOld():
		return s, ErrOutdated, e.Rescan(ctx, tx, id, by.CorrelationID)
	case e.Outcome == policy.Deny && e.AboutRequest():
		if e.Rule != "" {
			details["rule"] = e.Rule
		}
		action, before, err := workflow.ReleaseEvent(ctx, tx, id)
		if err == nil {
			err = audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.Refused, SubmissionID: id, ReleaseID: before, EvaluationID: e.ID, Details: details})
		}
		return s, &DeniedError{e.Rule, e.Policy.Blocked(e.Input)}, err
	case e.Outcome == policy.Deny || e.Outcome == policy.Indeterminate:
		// Not because of the request, so the current evaluation cannot be right any more.
		return s, ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	case e.NeedsReason() && r.Reason == "":
		return s, nil, ErrScanReason
	}

	s = Started{Submission: id, State: workflow.Releasing}
	s.Authorization, details["expires_at"], err = inspection.Authorize(ctx, tx, id, inspection.Authorization{
		Evaluation: e.ID, Releaser: user.ID, OwnUpload: own, Reason: r.Reason, Declared: declared, ExpiresAt: r.ExpiresAt, ExpireAfter: e.Policy.ExpireAfter,
	})
	if err != nil {
		return s, nil, err
	}
	return s, nil, workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Releasing, EvaluationID: e.ID, Reason: r.Reason, Details: details, Declared: declared})
}

// Current returns the state of a submission that the caller has locked. If the time of its release is over, it records that
// first. The error is ErrRemoved if the release has expired and the file cannot be released again any more. That depends on
// the time only, and not on when the cleanup has run.
func (m *Releases) Current(ctx context.Context, tx pgx.Tx, id, correlationID string) (state workflow.State, err error) {
	var over string
	err = tx.QueryRow(ctx, `
		SELECT r.id FROM releases r JOIN authorizations z ON z.id = r.authorization_id
		WHERE r.submission_id = $1 AND r.status IN ('active', 'paused') AND z.expires_at <= clock_timestamp()`, id).Scan(&over)
	if err == nil {
		err = m.expire(ctx, tx, over, correlationID)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("end release: %w", err)
	}
	var removed bool
	err = tx.QueryRow(ctx, `
		SELECT s.state, o.removed_at IS NOT NULL OR s.state_changed_at <= clock_timestamp() - make_interval(secs => $2)
		FROM submissions s LEFT JOIN objects o ON o.submission_id = s.id WHERE s.id = $1`, id, m.KeepEnded.Seconds()).Scan(&state, &removed)
	if err != nil {
		return "", fmt.Errorf("read submission: %w", err)
	}
	if state == workflow.Expired && removed {
		return "", ErrRemoved
	}
	return state, nil
}

// again evaluates a submission that waits, or whose release has failed or expired, once more.
func again(ctx context.Context, tx pgx.Tx, id, correlationID string) error {
	system := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID}
	if err := workflow.Move(ctx, tx, workflow.Step{Source: system, Submission: id, To: workflow.Evaluating}); err != nil {
		return err
	}
	return inspection.Evaluate(ctx, tx, id, correlationID)
}

// ended selects the released files that nobody can download any more, and markEnded records that one of them is removed.
const (
	ended     = "SELECT id, storage_key FROM releases WHERE " + old + "$1)"
	markEnded = "UPDATE releases SET removed_at = clock_timestamp() WHERE id = $2 AND " + old + "$1)"
	old       = "status IN ('revoked', 'expired') AND removed_at IS NULL AND status_changed_at < clock_timestamp() - make_interval(secs => "
)

// copying is true while files are copied. The clock of a store can be wrong, so that a new copy looks like an old one.
const copying = "EXISTS (SELECT FROM jobs WHERE kind = 'release' AND status = 'running')"

// orphans selects what storage.RemoveOrphans needs to know about released files. It is read after the files were listed,
// so each of them that is still being copied has a running job.
const orphans = "SELECT key, r.id IS NOT NULL FROM unnest($1::text[]) key LEFT JOIN releases r ON r.storage_key = key WHERE r.id IS NULL AND NOT " + copying + " OR r.removed_at IS NOT NULL"

// Clean removes the bytes of releases that have ended, and what failed copies have left behind. While other files are
// copied, it leaves the second part for the next time.
func (m *Releases) Clean(ctx context.Context) error {
	over, err1 := storage.RemoveOld(ctx, m.DB, m.Store, "the release store", m.KeepEnded, ended, markEnded)
	lost, err2 := storage.RemoveOrphans(ctx, m.DB, m.Store, m.Log, "the release store", orphans)
	var busy bool
	var unfinished int
	err3 := m.DB.QueryRow(ctx, "SELECT "+copying).Scan(&busy)
	if err3 == nil && !busy {
		unfinished, err3 = m.Store.RemoveUnfinished(ctx, time.Now().Add(-storage.OrphanAge))
	}
	if over+lost+unfinished > 0 {
		m.Log.Info("release store cleaned", "ended_releases", over, "without_a_record", lost, "incomplete_copies", unfinished)
	}
	return errors.Join(err1, err2, err3)
}

// Retry copies a file again after the copy has failed, with the same authorization. If that does not hold any more,
// refused is ErrOutdated, as for Release. The caller has locked the submission and checked the rights.
func (m *Releases) Retry(ctx context.Context, tx pgx.Tx, id string, by audit.Source) (refused, err error) {
	state, err := m.Current(ctx, tx, id, by.CorrelationID)
	if err != nil {
		return nil, err
	}
	if state != workflow.ReleaseFailed {
		return nil, workflow.ErrNotAllowed
	}
	var r inspection.Request
	var authorization, evaluation string
	var version int
	var byRule, over bool
	err = tx.QueryRow(ctx, `
		SELECT a.id, v.id, v.policy_version, v.audience, v.destinations, a.policy_rule IS NOT NULL, a.expires_at <= clock_timestamp()
		FROM jobs j JOIN authorizations a ON a.id = j.authorization_id JOIN evaluations v ON v.id = a.evaluation_id
		WHERE j.submission_id = $1 ORDER BY j.seq DESC LIMIT 1`, id).
		Scan(&authorization, &evaluation, &version, &r.Audience, &r.Destinations, &byRule, &over)
	if err != nil {
		return nil, fmt.Errorf("retry release: %w", err)
	}
	if over {
		return ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	}
	e, err := inspection.Judge(ctx, tx, id, &r)
	switch {
	case err != nil:
		return nil, err
	case e.PolicyVersion == version && e.TooOld():
		return ErrOutdated, e.Rescan(ctx, tx, id, by.CorrelationID)
	case e.PolicyVersion != version || e.Outcome != policy.AllowAutomatic && (byRule || e.Outcome != policy.RequireApproval):
		return ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	}
	if err := queue.AddRelease(ctx, tx, id, authorization); err != nil {
		return nil, err
	}
	return nil, workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Releasing, EvaluationID: evaluation})
}
