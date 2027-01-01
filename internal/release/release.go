// Package release lets files out of quarantine: it authorizes a release, and copies the file to the release store.
package release

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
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
	// KeepMalware is how long the bytes of an ended release stay after a new scan has found malware in the file.
	KeepMalware time.Duration
	Log         *slog.Logger

	Cleaned    func()            // is called each time that Clean has worked. It can be nil.
	Downloaded func(bytes int64) // is called for each complete download, for the metrics. It can be nil.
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

// SelfError means that the policy does not let releasers name themselves, and the audience does.
type SelfError struct {
	Users    []string // IDs, also of other accounts of the releaser
	Uploader bool     // whether the uploader is one of them, and the audience has the uploader
}

func (e *SelfError) Error() string { return "the audience names the releaser" }

// toSelf returns a *SelfError if the audience names the releaser as a user and the policy does not allow that. Groups do not
// count here, see inspection.Authorization. Whoever may release an own upload can also have it, but not if the file only could
// be theirs.
func toSelf(ctx context.Context, db querier, p *policy.Policy, releaser access.User, file access.File, a workflow.Audience) error {
	if p.ReleaseToSelf || releaser.WhyOwn(file).Certain() {
		return nil
	}
	users, uploader := slices.Clone(a.Users), file.Uploader
	if a.Uploader && !slices.Contains(users, uploader) {
		users = append(users, uploader)
	}
	same, err := releaser.Among(ctx, db, users)
	if err != nil || len(same) == 0 {
		return err
	}
	return &SelfError{same, a.Uploader && slices.Contains(same, uploader)}
}

// EndError means that the release would last longer than the policy allows.
type EndError struct{ Limit time.Duration }

func (e *EndError) Error() string {
	return "the release would last longer than " + policy.Period(e.Limit)
}

// DeniedError means that the policy does not allow the audience or the destination.
type DeniedError struct {
	Rule    string            // empty: no rule matched, and the policy denies by default
	Blocked workflow.Audience // the parts that are denied on their own; empty: only the combination is
}

func (e *DeniedError) Error() string { return "the policy denies the release" }

// Request is what a releaser decides.
type Request struct {
	Evaluation  string  // the one they have looked at
	After       *string // the ID of the newest release; an expired file needs it
	Audience    workflow.Audience
	Destination string
	ExpiresAt   *time.Time // nil: after the time in the policy
	Reason      string
	Form        string         // the version of the form for approvers that was filled in, or empty
	Answers     map[string]any // to that form, by field ID
}

// Started is a release whose copy has begun.
type Started struct {
	Submission    string         `json:"submission_id"`
	Authorization string         `json:"authorization_id"`
	State         workflow.State `json:"state"`
}

// Release authorizes the release of a submission and starts the copy.
//
// refused is ErrOutdated, a *DeniedError or a *SelfError. What the transaction has done by then belongs to the refusal, so it has to be
// committed. After err, it has to be rolled back. err can be access.ErrNotPermitted, workflow.ErrNotAllowed, a
// *submission.AudienceError, ErrRemoved, ErrOtherRelease, one of compliance.Form.Declare or one of the first errors above.
// ErrReason and a *compliance.InvalidError can come together, and so can ErrScanReason and an *EndError.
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
	why := user.WhyOwn(file)
	own := why != ""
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
		if hurried, err := queue.Hurry(ctx, tx, id); err != nil || hurried {
			return s, ErrOutdated, err
		}
		return s, nil, workflow.ErrNotAllowed
	}
	if _, newest, err := workflow.ReleaseEvent(ctx, tx, id); err != nil {
		return s, nil, err
	} else if r.After == nil && state == workflow.Expired || r.After != nil && (*r.After == "" || *r.After != newest) {
		return s, nil, ErrOtherRelease
	}
	var seen string
	var settings int
	err = tx.QueryRow(ctx, "SELECT id, "+policy.Settings("e.policy_version")+" FROM "+policy.CurrentEvaluation("$1")+" e", id).Scan(&seen, &settings)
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

	e, err := inspection.Judge(ctx, tx, id, &inspection.Request{Audience: &r.Audience, Destinations: []string{r.Destination}})
	if err != nil {
		return s, nil, err
	}
	details := map[string]any{"audience": r.Audience, "destination": r.Destination, "own_upload": own}
	if own {
		details["own_upload_reason"] = why
	}
	switch {
	case e.Settings != settings:
		return s, ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	case e.TooOld():
		return s, ErrOutdated, e.Rescan(ctx, tx, id, 0, by.CorrelationID)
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
	}
	err = toSelf(ctx, tx, e.Policy, user, file, r.Audience)
	if self := (*SelfError)(nil); errors.As(err, &self) {
		details["release_to_self"] = self.Users
		action, before, err := workflow.ReleaseEvent(ctx, tx, id)
		if err == nil {
			err = audit.Record(ctx, tx, audit.Event{Source: by, Action: action, Result: audit.Refused, SubmissionID: id, ReleaseID: before, EvaluationID: e.ID, Details: details})
		}
		return s, self, err
	}
	if err != nil {
		return s, nil, err
	}
	if e.NeedsReason() && r.Reason == "" {
		err = ErrScanReason
	}
	if r.ExpiresAt != nil && !e.Policy.Permits(e.Input.At, *r.ExpiresAt) {
		err = errors.Join(err, &EndError{e.Policy.MaxExpireAfter})
	}
	if err != nil {
		return s, nil, err
	}

	s = Started{Submission: id, State: workflow.Releasing}
	s.Authorization, details["expires_at"], err = inspection.Authorize(ctx, tx, id, inspection.Authorization{
		Evaluation: e.ID, Releaser: user.ID, OwnUpload: own, NotByGroup: !why.Certain() && !e.Policy.ReleaserInGroupCanDownload, Reason: r.Reason, Declared: declared, ExpiresAt: r.ExpiresAt, ExpireAfter: e.Policy.ExpireAfter,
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
		SELECT id FROM releases WHERE submission_id = $1 AND status IN ('active', 'paused') AND expires_at <= clock_timestamp()`, id).Scan(&over)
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

// again evaluates a submission that waits, or whose release has failed or expired, once more. If it waits as before, the
// time of its state stays: otherwise a policy that changes every week would keep a file for ever that nobody decides on.
func again(ctx context.Context, tx pgx.Tx, id, correlationID string) error {
	fail := func(err error) error { return fmt.Errorf("evaluate again: %w", err) }
	var before workflow.State
	var since time.Time
	if err := tx.QueryRow(ctx, "SELECT state, state_changed_at FROM submissions WHERE id = $1 FOR UPDATE", id).Scan(&before, &since); err != nil {
		return fail(err)
	}
	system := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID}
	if err := workflow.Move(ctx, tx, workflow.Step{Source: system, Submission: id, To: workflow.Evaluating}); err != nil {
		return err
	}
	if err := inspection.Evaluate(ctx, tx, id, correlationID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE submissions SET state_changed_at = $3 WHERE id = $1 AND state = $2", id, before, since); err != nil {
		return fail(err)
	}
	return nil
}

// ApplyPolicy evaluates the files that wait for a release and were not evaluated with the policy in force yet. Before that,
// it ends the wait for scanners that the policy does not require any more. It returns how many files it evaluated.
func (m *Releases) ApplyPolicy(ctx context.Context) (int, error) {
	freed, err1 := m.dropScans(ctx)
	evaluated, err2 := m.each(ctx, "SELECT s.id FROM submissions s WHERE "+policy.WhereOutdated+" ORDER BY s.created_at, s.id", nil, func(tx pgx.Tx, id string) (still bool, err error) {
		if err := tx.QueryRow(ctx, "SELECT "+policy.WhereOutdated+" FROM submissions s WHERE s.id = $1", id).Scan(&still); err != nil || !still {
			return false, err
		}
		if err := again(ctx, tx, id, rand.Text()); err != nil {
			return false, err
		}
		return true, queue.Postpone(ctx, tx, id)
	})
	return freed + evaluated, errors.Join(err1, err2)
}

// dropScans cancels the waiting scans that the policy in force does not require. Otherwise a file would wait for ever for a
// scanner that no worker has, also after the policy was corrected. A file without open scans is evaluated.
func (m *Releases) dropScans(ctx context.Context) (int, error) {
	required := func(v policy.Version, err error) ([]string, error) {
		if err != nil {
			return nil, err
		}
		p, err := policy.Parse(v.Document)
		if err != nil {
			return nil, err
		}
		return p.Scanners(), nil
	}
	now, err := required(policy.Current(ctx, m.DB))
	if err != nil {
		return 0, err
	}
	return m.each(ctx, "SELECT DISTINCT submission_id FROM jobs WHERE "+queue.Unneeded("$1"), []any{now}, func(tx pgx.Tx, id string) (bool, error) {
		now, err := required(policy.InForce(ctx, tx))
		if err != nil {
			return false, err
		}
		last, postponed, err := queue.Drop(ctx, tx, id, now)
		if err != nil || !last {
			return false, err
		}
		correlationID := rand.Text()
		system := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID}
		if err := workflow.Move(ctx, tx, workflow.Step{Source: system, Submission: id, To: workflow.Evaluating}); err != nil {
			return false, err
		}
		if err := inspection.Evaluate(ctx, tx, id, correlationID); err != nil || !postponed {
			return true, err
		}
		return true, queue.Postpone(ctx, tx, id)
	})
}

// each calls work for the submissions that the query finds, each locked and in its own transaction. It returns how many
// were done. work checks again, because the submission can have changed since the query. An error does not stop the others.
func (m *Releases) each(ctx context.Context, query string, args []any, work func(tx pgx.Tx, id string) (done bool, err error)) (n int, err error) {
	rows, _ := m.DB.Query(ctx, query, args...)
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("apply policy: %w", err)
	}
	for _, id := range all {
		if ctx.Err() != nil {
			break
		}
		var done bool
		one := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) (err error) {
			if _, err := tx.Exec(ctx, "SELECT FROM submissions WHERE id = $1 FOR UPDATE", id); err != nil {
				return err
			}
			done, err = work(tx, id)
			return err
		})
		if one != nil {
			err = fmt.Errorf("apply policy to %s: %w", id, one)
		} else if done {
			n++
		}
	}
	return n, err
}

// followPolicy calls ApplyPolicy soon after a save. It also does so once a minute, because the copy of a file can fail that
// was authorized before the save.
func (m *Releases) followPolicy(ctx context.Context) {
	var applied int
	var at time.Time
	submission.Every(ctx, pollPolicy, m.Log, "cannot evaluate all files with the new policy", func(ctx context.Context) error {
		v, err := policy.Current(ctx, m.DB)
		if err != nil || v.Number == applied && time.Since(at) < applyInterval {
			return err
		}
		n, err := m.ApplyPolicy(ctx)
		applied, at = v.Number, time.Now()
		if n > 0 {
			m.Log.Info("files were evaluated with the new policy", "policy_version", v.Name(), "files", n)
		}
		return err
	})
}

// ended selects the released files that nobody can download any more, and markEnded records that one of them is removed.
const (
	ended     = "SELECT id, storage_key FROM releases WHERE " + old + "$1)"
	markEnded = "UPDATE releases SET removed_at = clock_timestamp() WHERE id = $2 AND " + old + "$1)"
	old       = "status IN ('revoked', 'expired') AND removed_at IS NULL AND status_changed_at < clock_timestamp() - make_interval(secs => "
)

// malware selects the released files in which a scanner has found malware since: an expired file can be scanned again.
// markMalware records that one of them is removed. Such a submission never gets another release.
var (
	malware = `
	SELECT r.id, r.storage_key FROM releases r JOIN submissions s ON s.id = r.submission_id
	WHERE r.removed_at IS NULL AND ` + policy.WhereMalware + ` AND s.state_changed_at < clock_timestamp() - make_interval(secs => $1)
		AND NOT EXISTS (SELECT FROM releases a WHERE a.submission_id = s.id AND a.status IN ('active', 'paused'))`
	markMalware = "UPDATE releases SET removed_at = clock_timestamp() WHERE id = (SELECT id FROM (" + malware + ") m WHERE id = $2)"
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
	bad, err2 := storage.RemoveOld(ctx, m.DB, m.Store, "the release store", m.KeepMalware, malware, markMalware)
	lost, err3 := storage.RemoveOrphans(ctx, m.DB, m.Store, m.Log, "the release store", orphans)
	var busy bool
	var unfinished int
	err4 := m.DB.QueryRow(ctx, "SELECT "+copying).Scan(&busy)
	if err4 == nil && !busy {
		unfinished, err4 = m.Store.RemoveUnfinished(ctx, time.Now().Add(-storage.OrphanAge))
	}
	if over+bad+lost+unfinished > 0 {
		m.Log.Info("release store cleaned", "ended_releases", over, "malware", bad, "without_a_record", lost, "incomplete_copies", unfinished)
	}
	err := errors.Join(err1, err2, err3, err4)
	if err == nil && m.Cleaned != nil {
		m.Cleaned()
	}
	return err
}

// Retry copies a file again after the copy has failed, with the same authorization. If that does not hold any more,
// refused is ErrOutdated, as for Release. That is always so for a file from before a restore: the release can have been
// revoked after the backup. It is also so if the releaser is blocked now, see access.Inactive, and for the release by a rule
// if the uploader is away, see access.Away, or if the same content was refused since then. The caller has locked the
// submission and checked the rights.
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
	var settings int
	var byRule, over bool
	err = tx.QueryRow(ctx, `
		SELECT a.id, v.id, `+policy.Settings("v.policy_version")+`, v.audience, v.destinations, a.policy_rule IS NOT NULL, a.expires_at <= clock_timestamp() OR s.before_restore
			OR EXISTS (SELECT FROM users r WHERE r.id = a.releaser AND `+access.Inactive+`) OR a.policy_rule IS NOT NULL AND (`+access.Away+` OR `+policy.Refused+`)
		FROM jobs j JOIN authorizations a ON a.id = j.authorization_id JOIN evaluations v ON v.id = a.evaluation_id JOIN submissions s ON s.id = j.submission_id
		WHERE j.submission_id = $1 ORDER BY j.seq DESC LIMIT 1`, id).
		Scan(&authorization, &evaluation, &settings, &r.Audience, &r.Destinations, &byRule, &over)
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
	case e.Settings == settings && e.TooOld():
		return ErrOutdated, e.Rescan(ctx, tx, id, 0, by.CorrelationID)
	case e.Settings != settings || e.Outcome != policy.AllowAutomatic && (byRule || e.Outcome != policy.RequireApproval):
		return ErrOutdated, again(ctx, tx, id, by.CorrelationID)
	}
	if err := queue.AddRelease(ctx, tx, id, authorization); err != nil {
		return nil, err
	}
	return nil, workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Releasing, EvaluationID: evaluation})
}
