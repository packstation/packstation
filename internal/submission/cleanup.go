package submission

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

// CleanInterval is how often the stores are cleaned.
const CleanInterval = time.Hour

// Clean removes the bytes of finished submissions, and what failed uploads have left behind.
func (m *Submissions) Clean(ctx context.Context) error {
	old, err1 := storage.RemoveOld(ctx, m.DB, m.Store, "quarantine", m.KeepFinished, finished, "UPDATE objects SET removed_at = clock_timestamp() WHERE id = $1")
	lost, err2 := storage.RemoveOrphans(ctx, m.DB, m.Store, m.Log, "quarantine", orphans)
	unfinished, err3 := m.Store.RemoveUnfinished(ctx, time.Now().Add(-storage.OrphanAge))
	if old+lost+unfinished > 0 {
		m.Log.Info("quarantine cleaned", "finished_submissions", old, "without_a_record", lost, "incomplete_uploads", unfinished)
	}
	return errors.Join(err1, err2, err3)
}

// finished selects the files in quarantine whose submission has ended long enough ago.
const finished = `
	SELECT o.id, o.storage_key FROM objects o JOIN submissions s ON s.id = o.submission_id
	WHERE o.removed_at IS NULL AND NOT (` + workflow.WhereOpen + `) AND s.state_changed_at < clock_timestamp() - make_interval(secs => $1)`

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
