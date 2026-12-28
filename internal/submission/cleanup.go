package submission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/database"
	"github.com/podcd/packstation/internal/workflow"
)

const (
	cleanInterval = time.Hour
	orphanAge     = 24 * time.Hour // no upload takes this long
	maxOrphans    = 100            // more of them mean that something is wrong with the database, and not with the files
)

// Clean removes the bytes of finished submissions, and what failed uploads have left behind.
func (m *Submissions) Clean(ctx context.Context) error {
	finished, err1 := m.removeFinished(ctx)
	orphans, err2 := m.removeOrphans(ctx)
	unfinished, err3 := m.Store.RemoveUnfinished(ctx, time.Now().Add(-orphanAge))
	if finished+orphans+unfinished > 0 {
		m.Log.Info("quarantine cleaned", "finished_submissions", finished, "without_a_record", orphans, "incomplete_uploads", unfinished)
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

func (m *Submissions) removeOrphans(ctx context.Context) (n int, err error) {
	// First the files and then the records, or a file that is stored in between would look like one without a record.
	var keys []string
	before := time.Now().Add(-orphanAge)
	for o, err := range m.Store.List(ctx) {
		if err != nil {
			return 0, fmt.Errorf("list quarantine: %w", err)
		}
		if o.Created.Before(before) {
			keys = append(keys, o.Key)
		}
	}
	// Bytes can come back after they were removed, for example with a backup of the storage. Those are known.
	rows, err := m.DB.Query(ctx, `
		SELECT key, o.id IS NOT NULL FROM unnest($1::text[]) key LEFT JOIN objects o ON o.storage_key = key
		WHERE o.id IS NULL OR o.removed_at IS NOT NULL`, keys)
	if err != nil {
		return 0, fmt.Errorf("find files without a record: %w", err)
	}
	var known, orphans []string
	var key string
	var is bool
	if _, err := pgx.ForEachRow(rows, []any{&key, &is}, func() error {
		if is {
			known = append(known, key)
		} else {
			orphans = append(orphans, key)
		}
		return nil
	}); err != nil {
		return 0, fmt.Errorf("find files without a record: %w", err)
	}
	// In a database from a backup, every newer file looks like one without a record.
	if err := database.Available(ctx, m.DB); err != nil {
		return 0, fmt.Errorf("remove files without a record: %w", err)
	}
	var tooMany error
	if len(orphans) > maxOrphans {
		tooMany = fmt.Errorf("%d files in quarantine have no record in the database, none of them was removed: check that database and storage belong together", len(orphans))
		orphans = nil
	}
	for _, key := range append(known, orphans...) {
		if err := m.Store.Delete(ctx, key); err != nil {
			return n, errors.Join(tooMany, fmt.Errorf("remove files without a record: %w", err))
		}
		n++
	}
	return n, tooMany
}

// every runs work now and then regularly, until ctx ends.
func every(ctx context.Context, interval time.Duration, log *slog.Logger, failed string, work func(context.Context) error) {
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
