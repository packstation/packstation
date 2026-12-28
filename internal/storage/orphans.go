package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/database"
)

const (
	// OrphanAge is how old a file without a record has to be. No upload and no copy takes this long.
	OrphanAge  = 24 * time.Hour
	maxOrphans = 100 // more of them mean that something is wrong with the database, and not with the files
)

// RemoveOrphans deletes files that have no record in the database. records is a query that gets keys as $1 and returns,
// for each of them that is not needed, the key and whether there is a record. Those with a record are always deleted:
// bytes can come back after they were removed, for example with a backup of the storage.
func RemoveOrphans(ctx context.Context, db *pgxpool.Pool, s Store, name, records string) (n int, err error) {
	// First the files and then the records, or a file that is stored in between would look like one without a record.
	var keys []string
	before := time.Now().Add(-OrphanAge)
	for o, err := range s.List(ctx) {
		if err != nil {
			return 0, fmt.Errorf("list %s: %w", name, err)
		}
		if o.Created.Before(before) {
			keys = append(keys, o.Key)
		}
	}
	rows, err := db.Query(ctx, records, keys)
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
	if err := database.Available(ctx, db); err != nil {
		return 0, fmt.Errorf("remove files without a record: %w", err)
	}
	var tooMany error
	if len(orphans) > maxOrphans {
		tooMany = fmt.Errorf("%d files in %s have no record in the database, none of them was removed: check that database and storage belong together", len(orphans), name)
		orphans = nil
	}
	for _, key := range append(known, orphans...) {
		if err := s.Delete(ctx, key); err != nil {
			return n, errors.Join(tooMany, fmt.Errorf("remove files without a record: %w", err))
		}
		n++
	}
	return n, tooMany
}
