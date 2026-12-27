package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	batch      = 500
	pause      = time.Second
	retryPause = 10 * time.Second
)

// Export writes every event to w as a line of JSON until ctx ends. It continues where the last run stopped. After
// a crash it can write an event again, with the same ID.
//
// If nobody reads the other end of w, a write waits, and so does the end of ctx. The events stay in the database.
func Export(ctx context.Context, db *pgxpool.Pool, w io.Writer, log *slog.Logger) {
	for ctx.Err() == nil {
		wait := pause
		n, err := exportBatch(ctx, db, w)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Error("audit events are not exported, trying again", "error", err)
			wait = retryPause
		case n == batch:
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func exportBatch(ctx context.Context, db *pgxpool.Pool, w io.Writer) (n int, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// The rows come back if the transaction fails, so an event leaves the list only after it was written.
		rows, err := tx.Query(ctx, `
			WITH due AS (
				DELETE FROM audit_export WHERE seq IN (SELECT seq FROM audit_export ORDER BY seq LIMIT $1) RETURNING seq
			)
			SELECT id, time, actor_type, coalesce(actor_id, ''), coalesce(actor_name, ''), action, result,
				coalesce(submission_id, ''), coalesce(release_id, ''), coalesce(digest, ''), coalesce(old_state, ''),
				coalesce(new_state, ''), coalesce(evaluation_id, ''), details, coalesce(reason, ''), correlation_id
			FROM audit_events JOIN due USING (seq) ORDER BY seq`, batch)
		if err != nil {
			return err
		}
		var lines bytes.Buffer
		enc := json.NewEncoder(&lines)
		var e Event
		_, err = pgx.ForEachRow(rows, []any{
			&e.ID, &e.Time, &e.Actor.Type, &e.Actor.ID, &e.Actor.Name, &e.Action, &e.Result, &e.SubmissionID, &e.ReleaseID,
			&e.Digest, &e.OldState, &e.NewState, &e.EvaluationID, &e.Details, &e.Reason, &e.CorrelationID,
		}, func() error {
			n++
			return enc.Encode(e)
		})
		if err != nil || n == 0 {
			return err
		}
		if _, err := w.Write(lines.Bytes()); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		return nil
	})
	return n, err
}
