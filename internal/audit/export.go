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
		rows, err := tx.Query(ctx, "DELETE FROM audit_export WHERE seq IN (SELECT seq FROM audit_export ORDER BY seq LIMIT $1) RETURNING seq", batch)
		if err != nil {
			return err
		}
		due, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || len(due) == 0 {
			return err
		}
		// Not a join with the list: PostgreSQL then reads all events, however few are due.
		rows, err = tx.Query(ctx, "SELECT "+columns+" FROM audit_events e WHERE e.seq = ANY ($1) ORDER BY e.seq", due)
		if err != nil {
			return err
		}
		var lines bytes.Buffer
		enc := json.NewEncoder(&lines)
		var e Event
		_, err = pgx.ForEachRow(rows, e.targets(), func() error {
			n++
			return enc.Encode(e)
		})
		if err != nil {
			return err
		}
		if n != len(due) { // or the others would leave the list without being written
			return fmt.Errorf("found %d of %d events", n, len(due))
		}
		if _, err := w.Write(lines.Bytes()); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		return nil
	})
	return n, err
}
