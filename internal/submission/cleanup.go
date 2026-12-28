package submission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/storage"
	"github.com/podcd/packstation/internal/workflow"
)

// CleanInterval is how often the stores are cleaned.
const CleanInterval = time.Hour

// Clean removes the bytes of finished submissions, and what failed uploads have left behind.
func (m *Submissions) Clean(ctx context.Context) error {
	finished, err1 := m.removeFinished(ctx)
	lost, err2 := storage.RemoveOrphans(ctx, m.DB, m.Store, "quarantine", orphans)
	unfinished, err3 := m.Store.RemoveUnfinished(ctx, time.Now().Add(-storage.OrphanAge))
	if finished+lost+unfinished > 0 {
		m.Log.Info("quarantine cleaned", "finished_submissions", finished, "without_a_record", lost, "incomplete_uploads", unfinished)
	}
	return errors.Join(err1, err2, err3)
}

func (m *Submissions) removeFinished(ctx context.Context) (n int, err error) {
	rows, err := m.DB.Query(ctx, `
		SELECT o.id, o.storage_key FROM objects o JOIN submissions s ON s.id = o.submission_id
		WHERE o.removed_at IS NULL AND NOT (`+workflow.WhereOpen+`) AND s.state_changed_at < clock_timestamp() - make_interval(secs => $1)`, m.KeepFinished.Seconds())
	if err != nil {
		return 0, fmt.Errorf("find finished submissions: %w", err)
	}
	old, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ ID, Key string }])
	if err != nil {
		return 0, fmt.Errorf("find finished submissions: %w", err)
	}
	var failed error
	for _, o := range old {
		// The mark comes last. After a crash in between, the bytes are removed again, which does no harm.
		err := m.Store.Delete(ctx, o.Key)
		if err == nil {
			_, err = m.DB.Exec(ctx, "UPDATE objects SET removed_at = clock_timestamp() WHERE id = $1", o.ID)
		}
		if err != nil {
			failed = fmt.Errorf("remove finished submissions: %w", err) // the others can still work
			continue
		}
		n++
	}
	return n, failed
}

// orphans selects what storage.RemoveOrphans needs to know about files in quarantine.
const orphans = `
	SELECT key, o.id IS NOT NULL FROM unnest($1::text[]) key LEFT JOIN objects o ON o.storage_key = key
	WHERE o.id IS NULL OR o.removed_at IS NOT NULL`

// Every runs work now and then regularly, until ctx ends.
func Every(ctx context.Context, interval time.Duration, log *slog.Logger, failed string, work func(context.Context) error) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := work(ctx); err != nil && ctx.Err() == nil {
			log.Error(failed, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
