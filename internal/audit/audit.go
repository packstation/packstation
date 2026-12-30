// Package audit records who did what. An event is saved together with the change it describes, and cannot be
// changed or deleted afterwards.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/packstation/packstation/internal/id"
)

// Types of actor.
const (
	User       = "user"
	Worker     = "worker"
	Substation = "substation"
	System     = "system"
	Operator   = "operator" // a command on the host
)

// Results of an action.
const (
	OK      = "ok"
	Refused = "refused" // not allowed
	Failed  = "failed"  // allowed, but it did not work
)

// Actor is who did something. ID and Name are empty for the system.
type Actor struct {
	Type     string
	ID       string
	Name     string // as it was at the time
	Username string // of a user, as it was at the time. Empty: not known.
	// Source is where a user signed in, required for them and empty for all others. Two users can have the same name.
	Source string
}

// Source is who did something, and where the request came from.
type Source struct {
	Actor         Actor
	CorrelationID string // required
	IP            string // empty if there was no request
	ClientID      string // the application the token was issued to
}

// Event is one entry of the audit trail. A field that does not apply is empty. It must never contain a token, a
// key or file contents.
type Event struct {
	Source
	ID           string    // set by Record
	Time         time.Time // set by Record if zero
	Action       string    // such as submission.release
	Result       string
	SubmissionID string
	ReleaseID    string // always together with SubmissionID
	Filename     string // looked up when the event is read, Record ignores it
	Digest       string // SHA-256
	OldState     string
	NewState     string
	EvaluationID string
	Details      map[string]any // what else the action was about, such as the role and group of a grant
	Reason       string
	Compliance   any // the answers of the uploader for a new submission, or of the releaser for a release. The event keeps them with the questions.

	seq   int64
	shown bool     // read for the API, which also names the users in Details
	users []Person // see named
}

// Position returns where a page that ends with this event stops.
func (e Event) Position() Position { return Position{e.Time, e.seq} }

// Person is a user that the details of an event name with an ID, with the name they have now.
type Person struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Source   string  `json:"source"`
	Username *string `json:"username"`
}

// MarshalJSON writes the event as the API and the export show it. The export has no names that are looked up, because
// they can change.
func (e Event) MarshalJSON() ([]byte, error) {
	type actor struct {
		Type     string  `json:"type"`
		ID       *string `json:"id"`
		Name     *string `json:"name"`
		Username *string `json:"username"`
		Source   *string `json:"source"`
	}
	type digest struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	}
	var d *digest
	if e.Digest != "" {
		d = &digest{"sha256", e.Digest}
	}
	type exported struct {
		ID            string         `json:"id"`
		Time          time.Time      `json:"time"`
		Actor         actor          `json:"actor"`
		Action        string         `json:"action"`
		Result        string         `json:"result"`
		SubmissionID  *string        `json:"submission_id"`
		ReleaseID     *string        `json:"release_id"`
		Filename      *string        `json:"filename"`
		Digest        *digest        `json:"digest"`
		OldState      *string        `json:"old_state"`
		NewState      *string        `json:"new_state"`
		EvaluationID  *string        `json:"evaluation_id"`
		Compliance    any            `json:"compliance"`
		Details       map[string]any `json:"details"`
		Reason        *string        `json:"reason"`
		CorrelationID string         `json:"correlation_id"`
		SourceIP      *string        `json:"source_ip"`
		ClientID      *string        `json:"client_id"`
	}
	event := exported{
		ID: e.ID, Time: e.Time.UTC(), Actor: actor{e.Actor.Type, null(e.Actor.ID), null(e.Actor.Name), null(e.Actor.Username), null(e.Actor.Source)},
		Action: e.Action, Result: e.Result, SubmissionID: null(e.SubmissionID), ReleaseID: null(e.ReleaseID),
		Filename: null(e.Filename), Digest: d, OldState: null(e.OldState), NewState: null(e.NewState),
		EvaluationID: null(e.EvaluationID), Compliance: e.Compliance, Details: e.Details, Reason: null(e.Reason),
		CorrelationID: e.CorrelationID, SourceIP: null(e.IP), ClientID: null(e.ClientID),
	}
	if !e.shown {
		return json.Marshal(event)
	}
	return json.Marshal(struct {
		exported
		About *Person  `json:"about"`
		Users []Person `json:"users"`
	}{event, e.about(), e.users})
}

func null(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// columns selects an event e for targets.
const columns = `e.seq, e.id, e.time, e.actor_type, coalesce(e.actor_id, ''), coalesce(e.actor_name, ''), coalesce(e.actor_username, ''), coalesce(e.actor_source, ''), e.action, e.result,
	coalesce(e.submission_id, ''), coalesce(e.release_id, ''),
	coalesce((SELECT filename FROM submissions WHERE id = e.submission_id), ''),
	coalesce(e.digest, ''), coalesce(e.old_state, ''), coalesce(e.new_state, ''), coalesce(e.evaluation_id, ''),
	e.details, coalesce(e.reason, ''), e.correlation_id, coalesce(e.source_ip, ''), coalesce(e.client_id, ''), e.compliance`

func (e *Event) targets() []any {
	return []any{
		&e.seq, &e.ID, &e.Time, &e.Actor.Type, &e.Actor.ID, &e.Actor.Name, &e.Actor.Username, &e.Actor.Source, &e.Action, &e.Result, &e.SubmissionID, &e.ReleaseID,
		&e.Filename, &e.Digest, &e.OldState, &e.NewState, &e.EvaluationID, &e.Details, &e.Reason, &e.CorrelationID,
		&e.IP, &e.ClientID, &e.Compliance,
	}
}

// Change makes a change and records its event in one transaction: both are saved or neither is. For the state of
// a submission use the workflow package, which records its own events.
func Change(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, change func(pgx.Tx) (Event, error)) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		e, err := change(tx)
		if err != nil {
			return err
		}
		return Record(ctx, tx, e)
	})
}

// Record saves an event. Give it the transaction of the change; a refused attempt changes nothing and can be
// recorded on its own.
func Record(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, e Event) error {
	var at *time.Time
	if !e.Time.IsZero() {
		at = &e.Time
	}
	var details any // stays NULL without details
	if e.Details != nil {
		details = e.Details
	}
	_, err := db.Exec(ctx, `
		WITH event AS (
			INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, actor_source, action, result, submission_id,
				release_id, digest, old_state, new_state, evaluation_id, details, reason, correlation_id, source_ip, client_id, compliance, actor_username)
			VALUES ($1, coalesce($2, clock_timestamp()), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
			RETURNING seq
		)
		INSERT INTO audit_export SELECT seq FROM event`,
		id.New("evt"), at, e.Actor.Type, null(e.Actor.ID), null(e.Actor.Name), null(e.Actor.Source), e.Action, e.Result, null(e.SubmissionID),
		null(e.ReleaseID), null(e.Digest), null(e.OldState), null(e.NewState), null(e.EvaluationID), details, null(e.Reason),
		e.CorrelationID, null(e.IP), null(e.ClientID), e.Compliance, null(e.Actor.Username))
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}
