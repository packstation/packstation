// Package workflow moves a submission from one state to the next. No other code changes the state.
package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/id"
)

// State is where a submission is on its way.
type State string

// The states. Rejected, Cancelled and Revoked are final. Expired is final once the bytes have left quarantine.
const (
	Receiving        State = "RECEIVING"
	Quarantined      State = "QUARANTINED"
	Inspecting       State = "INSPECTING"
	InspectionFailed State = "INSPECTION_FAILED"
	Evaluating       State = "EVALUATING"
	PendingRelease   State = "PENDING_RELEASE"
	Releasing        State = "RELEASING"
	ReleaseFailed    State = "RELEASE_FAILED"
	Released         State = "RELEASED"
	Rejected         State = "REJECTED"
	Cancelled        State = "CANCELLED"
	Revoked          State = "REVOKED"
	Expired          State = "EXPIRED"
)

// States lists all of them, in the order of the way.
var States = []State{
	Receiving, Quarantined, Inspecting, InspectionFailed, Evaluating, PendingRelease, Releasing, ReleaseFailed, Released,
	Rejected, Cancelled, Revoked, Expired,
}

// Open are the states in WhereOpen. Few files have one of them, because none can wait forever.
var Open = States[:slices.Index(States, Released)]

// ReasonHidden reports whether the reason for this state is only for users who can read all submissions of the uploader. The
// reason of a release can say something about a scan result or about other people, and the one for waiting something about the
// file of somebody else.
func (s State) ReasonHidden() bool { return s == PendingRelease || s == Releasing || s == Released }

// The events of a release by a person, also of a refused one. The second is for a file that was released before.
const (
	releaseFirst = "submission.release"
	releaseAgain = "submission.release_again"
)

// WhereOpen is a condition for submissions that somebody or something still has to work on. An index has the same one.
const WhereOpen = "state NOT IN ('RELEASED', 'REJECTED', 'CANCELLED', 'REVOKED', 'EXPIRED')"

// WhereAvailable is a condition for submissions that are open or released.
const WhereAvailable = "s.state NOT IN ('REJECTED', 'CANCELLED', 'REVOKED', 'EXPIRED')"

var (
	// ErrNotFound means there is no such submission.
	ErrNotFound = errors.New("submission not found")
	// ErrNotAllowed means the submission cannot go from its state to the wanted one, or not by this actor.
	ErrNotAllowed = errors.New("change of state not allowed")
)

// transitions lists every change of state: from, to, who makes it, and its name in the audit trail. Anything else
// is refused. Permissions and conditions, such as the outcome of an evaluation, are checked by the caller.
var transitions = []struct {
	from, to State
	by       string // type of actor; policy acts as the system
	action   string
}{
	{Receiving, Quarantined, audit.System, "submission.store"},
	{Receiving, Cancelled, audit.System, "submission.cancel"}, // not uploaded in time
	{Quarantined, Inspecting, audit.Worker, "submission.inspect"},
	{Quarantined, Evaluating, audit.System, "submission.evaluate"}, // the policy does not require the missing scans any more
	{Inspecting, Evaluating, audit.System, "submission.evaluate"},
	{Inspecting, InspectionFailed, audit.System, "submission.fail_inspection"},
	{InspectionFailed, Quarantined, audit.User, "submission.retry"},
	{InspectionFailed, Rejected, audit.User, "submission.reject"},

	{Evaluating, PendingRelease, audit.System, "submission.hold"},
	{Evaluating, Releasing, audit.System, "submission.release"},
	{Evaluating, Rejected, audit.System, "submission.reject"},
	{Evaluating, Quarantined, audit.System, "submission.inspect_again"},
	{Evaluating, InspectionFailed, audit.System, "submission.fail_inspection"},

	{PendingRelease, Releasing, audit.User, releaseFirst},
	{PendingRelease, Rejected, audit.User, "submission.reject"},
	{PendingRelease, Evaluating, audit.System, "submission.evaluate"},       // policy changed
	{PendingRelease, Quarantined, audit.System, "submission.inspect_again"}, // evidence too old

	{Releasing, Released, audit.System, "release.create"},
	{Releasing, ReleaseFailed, audit.System, "submission.fail_release"},
	{Releasing, Rejected, audit.User, "submission.reject"}, // ends the copy, see Move
	{ReleaseFailed, Releasing, audit.User, "submission.retry"},
	{ReleaseFailed, Rejected, audit.User, "submission.reject"},
	{ReleaseFailed, Evaluating, audit.System, "submission.evaluate"},       // policy changed, or the release would have ended
	{ReleaseFailed, Quarantined, audit.System, "submission.inspect_again"}, // evidence too old

	{Released, Revoked, audit.User, "release.revoke"},
	{Released, Revoked, audit.Operator, "release.revoke"},
	{Released, Expired, audit.System, "release.expire"},

	{Expired, Releasing, audit.User, releaseAgain},
	{Expired, Quarantined, audit.User, "submission.retry"},
	{Expired, Rejected, audit.User, "submission.reject"},             // so that nobody releases it again
	{Expired, Evaluating, audit.System, "submission.evaluate"},       // policy changed
	{Expired, Quarantined, audit.System, "submission.inspect_again"}, // evidence too old

	{Receiving, Cancelled, audit.User, "submission.cancel"},
	{Quarantined, Cancelled, audit.User, "submission.cancel"},
	{Inspecting, Cancelled, audit.User, "submission.cancel"},
	{InspectionFailed, Cancelled, audit.User, "submission.cancel"},
	{PendingRelease, Cancelled, audit.User, "submission.cancel"},

	// waited for too long
	{Quarantined, Cancelled, audit.System, "submission.cancel"},
	{Inspecting, Cancelled, audit.System, "submission.cancel"}, // a scanner that is still missing
	{InspectionFailed, Cancelled, audit.System, "submission.cancel"},
	{PendingRelease, Cancelled, audit.System, "submission.cancel"},
	{ReleaseFailed, Cancelled, audit.System, "submission.cancel"},
}

func action(from, to State, by string) (string, bool) {
	for _, t := range transitions {
		if t.from == from && t.to == to && t.by == by {
			return t.action, true
		}
	}
	return "", false
}

// Audience is who can download a file.
type Audience struct {
	Uploader bool     `json:"uploader"`
	Users    []string `json:"users"`
	Groups   []string `json:"groups"`
}

// Submission is what an uploader asks for.
type Submission struct {
	Source         audit.Source // the uploader
	UploaderGroups []string     // all groups of the uploader now
	GroupsUnknown  bool         // the token did not name those of the identity provider
	Filename       string
	FileDate       *time.Time
	Audience       *Audience // nil if none was requested
	Destinations   []string
	ExpiresAt      *time.Time              // until when the uploader needs the release; nil: they did not say
	Declared       *compliance.Declaration // nil: nothing was asked
}

// Create adds a submission in the state Receiving and records it. It returns the ID.
func Create(ctx context.Context, tx pgx.Tx, s Submission) (string, error) {
	sub := id.New("sub")
	var at time.Time
	var end *time.Time
	form, values := 1, map[string]any{} // the first form asks nothing
	var declared any
	if d := s.Declared; d != nil {
		form, values, declared = d.Form.Number, d.Values, d.Form.Show(d.Values)
	}
	err := tx.QueryRow(ctx, `
		INSERT INTO submissions (id, uploader, uploader_groups, uploader_groups_unknown, filename, file_modified_at, requested_audience, requested_destinations,
			state, created_at, state_changed_at, responsible_groups, responsible_users, form_version, answers, requested_expires_at)
		SELECT $1, $2, coalesce($3::text[], '{}'), $8, $4, $12, $5, $6, $7, t, t, coalesce(a.responsible_groups, '{}'), coalesce(a.responsible_users, '{}'), $9, $10, $11
		FROM clock_timestamp() t LEFT JOIN service_accounts a ON a.user_id = $2
		RETURNING created_at, requested_expires_at`,
		sub, s.Source.Actor.ID, s.UploaderGroups, s.Filename, s.Audience, s.Destinations, Receiving, s.GroupsUnknown, form, values, s.ExpiresAt, s.FileDate).Scan(&at, &end)
	if err != nil {
		return "", fmt.Errorf("create submission: %w", err)
	}
	var details map[string]any
	if end != nil {
		details = map[string]any{"requested_expires_at": end.UTC()}
	}
	return sub, audit.Record(ctx, tx, audit.Event{
		Source: s.Source, Time: at, Action: "submission.create", Result: audit.OK, SubmissionID: sub, NewState: string(Receiving), Compliance: declared, Details: details,
	})
}

// ReleaseEvent returns how the audit trail calls a release of this submission by a person now, and the ID of the release
// before it, if there was one.
func ReleaseEvent(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, submission string) (action, before string, err error) {
	err = db.QueryRow(ctx, "SELECT id FROM releases WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", submission).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) {
		return releaseFirst, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("find earlier release: %w", err)
	}
	return releaseAgain, before, nil
}

// Step is one change of state.
type Step struct {
	Source       audit.Source
	Submission   string
	To           State
	Reason       string                  // shown to everyone who can read the submission, so it must not name a policy rule; see ReasonHidden
	EvaluationID string                  // the evaluation that decided, if one did
	Details      map[string]any          // what else the audit trail has to say
	Declared     *compliance.Declaration // what the releaser answered; nil: nobody was asked
}

// Move changes the state of a submission and records it. Jobs that are open and no longer needed are cancelled. Everything that belongs to the change, such as new jobs or
// the release, goes into the same transaction and comes first.
func Move(ctx context.Context, tx pgx.Tx, s Step) error {
	// The lock makes a second change wait until this transaction ends. It then sees the new state.
	var from State
	err := tx.QueryRow(ctx, "SELECT state FROM submissions WHERE id = $1 FOR UPDATE", s.Submission).Scan(&from)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("move submission: %w", err)
	}
	name, ok := action(from, s.To, s.Source.Actor.Type)
	if !ok {
		return fmt.Errorf("%w: from %s to %s by %s", ErrNotAllowed, from, s.To, s.Source.Actor.Type)
	}

	e := audit.Event{
		Source: s.Source, Action: name, Result: audit.OK, SubmissionID: s.Submission, OldState: string(from),
		NewState: string(s.To), EvaluationID: s.EvaluationID, Reason: s.Reason, Details: s.Details,
	}
	err = tx.QueryRow(ctx, `
		UPDATE submissions SET state = $2, state_reason = nullif($3, ''), state_changed_at = clock_timestamp()
		WHERE id = $1
		RETURNING state_changed_at,
			coalesce((SELECT digest FROM objects WHERE submission_id = $1), ''),
			coalesce((SELECT id FROM releases WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1), '')`,
		s.Submission, s.To, s.Reason).Scan(&e.Time, &e.Digest, &e.ReleaseID)
	if err != nil {
		return fmt.Errorf("move submission: %w", err)
	}
	if d := s.Declared; d != nil && len(d.Form.Fields) > 0 {
		e.Compliance = d.Form.Show(d.Values)
	}
	switch {
	case s.To == Released || s.To == Revoked || s.To == Expired: // about this release
	case s.To == Releasing && s.Source.Actor.Type == audit.User && from != ReleaseFailed:
		if e.Action, e.ReleaseID, err = ReleaseEvent(ctx, tx, s.Submission); err != nil {
			return err
		}
	default:
		e.ReleaseID = ""
	}
	// Jobs belong to these states. In any other one, whoever still works on one must not be able to finish it.
	if s.To != Quarantined && s.To != Inspecting && s.To != Releasing {
		_, err := tx.Exec(ctx, `
			WITH cancelled AS (UPDATE jobs SET status = 'cancelled' WHERE submission_id = $1 AND status IN ('waiting', 'running') RETURNING id, attempts)
			UPDATE scan_attempts a SET ended_at = clock_timestamp(), outcome = 'cancelled' FROM cancelled c
			WHERE a.job_id = c.id AND a.attempt = c.attempts AND a.ended_at IS NULL`, s.Submission)
		if err != nil {
			return fmt.Errorf("cancel jobs: %w", err)
		}
	}
	if e.Digest != "" && (s.To == Revoked || s.To == Rejected && s.Source.Actor.Type != audit.System) { // the policy can reject because of the audience
		if err := Refuse(ctx, tx, e.Digest); err != nil {
			return err
		}
	}
	return audit.Record(ctx, tx, e)
}

// Refuse notes that no rule may release this content again, in any submission.
func Refuse(ctx context.Context, tx pgx.Tx, digest string) error {
	if _, err := tx.Exec(ctx, "INSERT INTO refused_contents (digest) VALUES ($1) ON CONFLICT DO NOTHING", digest); err != nil {
		return fmt.Errorf("note refused content: %w", err)
	}
	return nil
}
