package database

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrRestored means that the database came from a dump, and that nobody has told Packstation yet. Old rights are in
	// force again, and files look as if they did not belong to anything.
	ErrRestored = errors.New("the database was restored from a dump or moved to another server: run packstation restored first")
	// ErrRestoring means that restore mode is on.
	ErrRestoring = errors.New("restore mode is on")
)

// Identity selects what the table instance has to say about this database: the PostgreSQL server, the database and the
// table. A restore changes at least one of them, and a restart or a standby that takes over changes none.
const Identity = "system_identifier, (SELECT oid FROM pg_database WHERE datname = current_database()), 'instance'::regclass::oid FROM pg_control_system()"

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Available returns ErrRestored or ErrRestoring if only an admin may work with the database now. With any other error,
// that is not known.
func Available(ctx context.Context, db querier) error {
	var same, restoring bool
	err := db.QueryRow(ctx, "SELECT (cluster_id, database_id, table_id) = (SELECT "+Identity+"), restoring FROM instance").Scan(&same, &restoring)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && !same: // without a row, the restore is still running
		return ErrRestored
	case notSetUp(err):
		return errNotSetUp
	case err != nil:
		return fmt.Errorf("check for a restore: %w", err)
	case restoring:
		return ErrRestoring
	}
	return nil
}

func checkIdentity(ctx context.Context, conn *pgx.Conn) error {
	if err := Available(ctx, conn); !errors.Is(err, ErrRestoring) {
		return err
	}
	return nil
}
