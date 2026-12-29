package submission

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

// CleanInterval is how often the stores are cleaned.
const CleanInterval = time.Hour

// Clean removes the bytes of finished submissions, and what failed uploads have left behind.
func (m *Submissions) Clean(ctx context.Context) error {
	old, err1 := storage.RemoveOld(ctx, m.DB, m.Store, "quarantine", m.KeepFinished, finished, mark(finished))
	bad, err2 := storage.RemoveOld(ctx, m.DB, m.Store, "quarantine", m.KeepMalware, malware, mark(malware))
	lost, err3 := storage.RemoveOrphans(ctx, m.DB, m.Store, m.Log, "quarantine", orphans)
	unfinished, err4 := m.Store.RemoveUnfinished(ctx, time.Now().Add(-storage.OrphanAge))
	if old+bad+lost+unfinished > 0 {
		m.Log.Info("quarantine cleaned", "finished_submissions", old, "malware", bad, "without_a_record", lost, "incomplete_uploads", unfinished)
	}
	err := errors.Join(err1, err2, err3, err4)
	if err == nil && m.Cleaned != nil {
		m.Cleaned()
	}
	return err
}

// ended selects the files in quarantine whose submission has ended long enough ago.
const ended = `
	SELECT o.id, o.storage_key FROM objects o JOIN submissions s ON s.id = o.submission_id
	WHERE o.removed_at IS NULL AND NOT (` + workflow.WhereOpen + `) AND s.state_changed_at < clock_timestamp() - make_interval(secs => $1)`

var (
	// finished are those without malware. A release that has expired within this time is about to be recorded, and then the
	// time begins again.
	finished = ended + ` AND NOT ` + policy.WhereMalware + `
		AND NOT EXISTS (
			SELECT FROM releases r JOIN authorizations z ON z.id = r.authorization_id
			WHERE r.submission_id = s.id AND r.status IN ('active', 'paused') AND z.expires_at < s.state_changed_at + make_interval(secs => $1))`
	malware = ended + ` AND ` + policy.WhereMalware + `
		AND NOT EXISTS (SELECT FROM releases r WHERE r.submission_id = s.id AND r.status IN ('active', 'paused'))`
)

// mark records that one of the files is removed. An expired file can be released again at the same moment, so this waits for
// the lock of the submission. PostgreSQL then checks the conditions with the new state.
func mark(files string) string {
	return `
	WITH f AS (` + files + ` AND o.id = $2 FOR UPDATE OF s)
	UPDATE objects SET removed_at = clock_timestamp() WHERE id = (SELECT id FROM f)`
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
