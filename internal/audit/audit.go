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

	"github.com/podcd/packstation/internal/id"
)

// Types of actor.
const (
	User     = "user"
	Worker   = "worker"
	Mirror   = "mirror"
	System   = "system"
	Operator = "operator" // a command on the host
)

// Results of an action.
const (
	OK      = "ok"
	Refused = "refused" // not allowed
	Failed  = "failed"  // allowed, but it did not work
)

// Actor is who did something. ID and Name are empty for the system.
type Actor struct {
	Type string
	ID   string
	Name string // as it was at the time
}

// Event is one entry of the audit trail. A field that does not apply is empty. It must never contain a token, a
// key or file contents.
type Event struct {
	ID            string    // set by Record
	Time          time.Time // set by Record if zero
	Actor         Actor
	Action        string // such as submission.release
	Result        string
	SubmissionID  string
	ReleaseID     string
	Digest        string // SHA-256
	OldState      string
	NewState      string
	EvaluationID  string
	Details       map[string]any // what else the action was about, such as the role and group of a grant
	Reason        string
	CorrelationID string // required
}

// MarshalJSON writes the event as the API and the export show it.
func (e Event) MarshalJSON() ([]byte, error) {
	type actor struct {
		Type string  `json:"type"`
		ID   *string `json:"id"`
		Name *string `json:"name"`
	}
	type digest struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	}
	var d *digest
	if e.Digest != "" {
		d = &digest{"sha256", e.Digest}
	}
	return json.Marshal(struct {
		ID            string         `json:"id"`
		Time          time.Time      `json:"time"`
		Actor         actor          `json:"actor"`
		Action        string         `json:"action"`
		Result        string         `json:"result"`
		SubmissionID  *string        `json:"submission_id"`
		ReleaseID     *string        `json:"release_id"`
		Digest        *digest        `json:"digest"`
		OldState      *string        `json:"old_state"`
		NewState      *string        `json:"new_state"`
		EvaluationID  *string        `json:"evaluation_id"`
		Details       map[string]any `json:"details"`
		Reason        *string        `json:"reason"`
		CorrelationID string         `json:"correlation_id"`
	}{
		e.ID, e.Time.UTC(), actor{e.Actor.Type, null(e.Actor.ID), null(e.Actor.Name)}, e.Action, e.Result,
		null(e.SubmissionID), null(e.ReleaseID), d, null(e.OldState), null(e.NewState), null(e.EvaluationID),
		e.Details, null(e.Reason), e.CorrelationID,
	})
}

func null(s string) *string {
	if s == "" {
		return nil
	}
	return &s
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
			INSERT INTO audit_events (id, time, actor_type, actor_id, actor_name, action, result, submission_id,
				release_id, digest, old_state, new_state, evaluation_id, details, reason, correlation_id)
			VALUES ($1, coalesce($2, clock_timestamp()), $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
			RETURNING seq
		)
		INSERT INTO audit_export SELECT seq FROM event`,
		id.New("evt"), at, e.Actor.Type, null(e.Actor.ID), null(e.Actor.Name), e.Action, e.Result, null(e.SubmissionID),
		null(e.ReleaseID), null(e.Digest), null(e.OldState), null(e.NewState), null(e.EvaluationID), details, null(e.Reason), e.CorrelationID)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}
