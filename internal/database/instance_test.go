package database_test

import (
	"errors"
	"testing"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func TestRestoredDatabase(t *testing.T) {
	server, owner := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	restore := dbtest.Backup(t, server)
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := database.Available(t.Context(), db); err != nil {
		t.Errorf("before: %v", err)
	}
	restore()

	// Only the connections break. The pool opens new ones, and none of them is to the restored database.
	for range 20 {
		if err = db.Ping(t.Context()); errors.Is(err, database.ErrRestored) {
			break
		}
	}
	if !errors.Is(err, database.ErrRestored) {
		t.Errorf("the open pool: %v", err)
	}
	if _, err := database.Open(t.Context(), server); !errors.Is(err, database.ErrRestored) {
		t.Errorf("a new pool: %v", err)
	}
	// The migration works. In a Compose file it runs before anybody can do something about the restore.
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Error(err)
	}
	restored, err := database.OpenRestored(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := database.Available(t.Context(), restored); !errors.Is(err, database.ErrRestored) {
		t.Errorf("the restored database: %v", err)
	}
}

// pg_restore --clean makes the tables again while the connections stay open.
func TestRestoredTables(t *testing.T) {
	server, owner := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn := connect(t, owner)
	exec := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE copy (LIKE instance INCLUDING ALL)")
	exec("GRANT SELECT ON copy TO PUBLIC")
	exec("ALTER TABLE instance RENAME TO before")
	exec("ALTER TABLE copy RENAME TO instance")
	if err := database.Available(t.Context(), db); !errors.Is(err, database.ErrRestored) {
		t.Errorf("without a row: %v", err)
	}
	exec("INSERT INTO instance (cluster_id, database_id, table_id) SELECT cluster_id, database_id, table_id FROM before")
	if err := database.Available(t.Context(), db); !errors.Is(err, database.ErrRestored) {
		t.Errorf("with the values from the dump: %v", err)
	}
	exec("UPDATE instance SET table_id = 'instance'::regclass, restored_at = now()")
	if err := database.Available(t.Context(), db); !errors.Is(err, database.ErrRestoring) {
		t.Errorf("with the right values and in restore mode: %v", err)
	}
	exec("DROP TABLE instance")
	wantError(t, database.Available(t.Context(), db), "run packstation migrate")
}
