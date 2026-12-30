package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
)

const (
	// OrphanAge is how old a file without a record has to be. No upload and no copy takes this long: uploads.timeout is at most 12h.
	OrphanAge  = 24 * time.Hour
	maxOrphans = 100 // more of them mean that something is wrong with the database, and not with the files

	// After a restore, all files from after the backup have no record. For this long they do not count as too many.
	afterRestore = 7 * 24 * time.Hour
)

// RemoveOrphans deletes files that have no record in the database. records is a query that gets keys as $1 and returns,
// for each of them that is not needed, the key and whether there is a record. Those with a record are always deleted:
// bytes can come back after they were removed, for example with a backup of the storage.
//
// Files from before the end of restore mode stay for OrphanAge after it, so that there is time to notice a mistake. The log
// says how many there are.
func RemoveOrphans(ctx context.Context, db *pgxpool.Pool, s Store, log *slog.Logger, name, records string) (n int, err error) {
	// First the files and then the records, or a file that is stored in between would look like one without a record.
	var finished *time.Time // the last restore mode
	if err := db.QueryRow(ctx, "SELECT finished_at FROM instance").Scan(&finished); err != nil {
		return 0, fmt.Errorf("find files without a record: %w", err)
	}
	var keys []string
	expected := map[string]bool{} // to have no record
	waiting := map[string]bool{}  // for the end of the first day after restore mode
	before := time.Now().Add(-OrphanAge)
	for o, err := range s.List(ctx) {
		if err != nil {
			return 0, fmt.Errorf("list %s: %w", name, err)
		}
		restored := finished != nil && o.Created.Before(*finished) && time.Since(*finished) < afterRestore
		switch {
		case restored && finished.After(before):
			waiting[o.Key] = true
		case !o.Created.Before(before):
			continue
		case restored:
			expected[o.Key] = true
		}
		keys = append(keys, o.Key)
	}
	rows, err := db.Query(ctx, records, keys)
	if err != nil {
		return 0, fmt.Errorf("find files without a record: %w", err)
	}
	var remove, orphans []string
	var key string
	var is bool
	var wait int
	if _, err := pgx.ForEachRow(rows, []any{&key, &is}, func() error {
		switch {
		case waiting[key]:
			if !is {
				wait++
			}
		case is || expected[key]:
			remove = append(remove, key)
		default:
			orphans = append(orphans, key)
		}
		return nil
	}); err != nil {
		return 0, fmt.Errorf("find files without a record: %w", err)
	}
	// In a database from a backup, every newer file looks like one without a record.
	if err := database.Available(ctx, db); err != nil {
		return 0, fmt.Errorf("remove files without a record: %w", err)
	}
	if wait > 0 {
		log.Warn("files have no record in the restored database and will be deleted: check that database and storage belong together", "store", name, "files", wait, "deleted_from", finished.Add(OrphanAge))
	}
	var tooMany error
	if len(orphans) > maxOrphans {
		tooMany = fmt.Errorf("%d files in %s have no record in the database, none of them was removed: check that database and storage belong together", len(orphans), name)
		orphans = nil
	}
	for _, key := range append(remove, orphans...) {
		if err := s.Delete(ctx, key); err != nil {
			return n, errors.Join(tooMany, fmt.Errorf("remove files without a record: %w", err))
		}
		n++
	}
	return n, tooMany
}

// RemoveOld deletes the bytes of records that need them no longer. old is a query for the IDs and keys of these records,
// with the seconds to keep them as $1, and mark a statement that records the end of the bytes for the ID $2. It changes
// nothing if the record needs the bytes again.
func RemoveOld(ctx context.Context, db *pgxpool.Pool, s Store, name string, keep time.Duration, old, mark string) (n int, err error) {
	// After a restore, a revoke or a new release can be missing.
	if err := database.Available(ctx, db); err != nil {
		return 0, fmt.Errorf("remove old files in %s: %w", name, err)
	}
	rows, err := db.Query(ctx, old, keep.Seconds())
	if err != nil {
		return 0, fmt.Errorf("find old files in %s: %w", name, err)
	}
	files, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ ID, Key string }])
	if err != nil {
		return 0, fmt.Errorf("find old files in %s: %w", name, err)
	}
	var failed error
	for _, f := range files {
		// The mark comes first, so that nothing begins to use a file that is being deleted. After a crash or an error in
		// between, RemoveOrphans deletes it.
		marked, err := db.Exec(ctx, mark, keep.Seconds(), f.ID)
		if err == nil && marked.RowsAffected() == 0 {
			continue
		}
		if err == nil {
			err = s.Delete(ctx, f.Key)
		}
		if err != nil {
			failed = fmt.Errorf("remove old files in %s: %w", name, err) // the others can still work
			continue
		}
		n++
	}
	return n, failed
}
