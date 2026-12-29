// Package dbtest gives a test a database of its own.
package dbtest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/id"
)

// New returns a connection as the user the server runs with, to a new database with the current schema. It is a copy of a
// prepared one, because to create all tables takes several times as long. The databases of New have the same two users.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	admin := os.Getenv("PACKSTATION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip(ErrNoServer)
	}
	from, err := prepared()
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ToLower(id.New("packstation_test"))
	if err := exec(t.Context(), admin, "CREATE DATABASE "+name+" TEMPLATE "+from+" OWNER "+from+"_owner"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := exec(context.WithoutCancel(t.Context()), admin, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	// Otherwise the copy counts as a restored database. The key is a random one in each database.
	err = exec(t.Context(), as(admin, from+"_owner", name), `UPDATE instance SET database_id = (SELECT oid FROM pg_database WHERE datname = current_database()),
		known_key = sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()))`)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), as(admin, from, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

// prepared returns the name of the database that New copies, which is also the name of its user. It stays on the server for
// the next tests, one for each version of the schema.
var prepared = sync.OnceValues(func() (string, error) {
	admin := os.Getenv("PACKSTATION_TEST_DATABASE_URL")
	schema, err := database.Schema()
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("packstation_test_schema_%.8x", sha256.Sum256([]byte(schema)))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close(ctx) }()                                          // also releases the lock
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(7225_8473)"); err != nil { // the tests of several packages run at the same time
		return "", err
	}
	var ready bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1 AND datistemplate)", name).Scan(&ready); err != nil || ready {
		return name, err
	}
	for _, s := range []string{ // what a run that was stopped has left
		"DROP DATABASE IF EXISTS " + name + " WITH (FORCE)", "DROP ROLE IF EXISTS " + name, "DROP ROLE IF EXISTS " + name + "_owner",
	} {
		if _, err := conn.Exec(ctx, s); err != nil {
			return "", err
		}
	}
	if err := create(ctx, admin, name); err != nil {
		return "", err
	}
	if _, _, err := database.Migrate(ctx, as(admin, name+"_owner", name), as(admin, name, name)); err != nil {
		return "", err
	}
	_, err = conn.Exec(ctx, "ALTER DATABASE "+name+" IS_TEMPLATE true ALLOW_CONNECTIONS false")
	return name, err
})

// as returns the URL of a database for one of its users.
func as(admin, user, name string) string {
	u, _ := url.Parse(admin) // it has worked for exec
	u.User, u.Path = url.UserPassword(user, "test"), name
	return u.String()
}

// create makes an empty database and its two users.
func create(ctx context.Context, admin, name string) error {
	return exec(ctx, admin, "CREATE ROLE "+name+"_owner LOGIN PASSWORD 'test'", "CREATE ROLE "+name+" LOGIN PASSWORD 'test'",
		"CREATE DATABASE "+name+" OWNER "+name+"_owner")
}

// AsOwner runs a statement in a database of New as its owner, who can do what the server cannot.
func AsOwner(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	cfg := db.Config().ConnConfig
	cfg.User += "_owner"
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// Empty makes a new database and returns the URLs for the user the server runs with and for its owner. It uses the
// server that `make test-db` starts, or any other one whose superuser is in PACKSTATION_TEST_DATABASE_URL.
func Empty(t *testing.T) (server, owner string) {
	t.Helper()
	server, owner, drop, err := Create(t.Context())
	if errors.Is(err, ErrNoServer) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Error(err)
		}
	})
	return server, owner
}

// Backup copies the database of a URL from Empty, and returns what puts the copy in its place. Both end all connections to
// it. The restored database has the same address and another identity, as after pg_restore.
func Backup(t *testing.T, server string) (restore func()) {
	t.Helper()
	admin := os.Getenv("PACKSTATION_TEST_DATABASE_URL")
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(u.Path, "/")
	backup := name + "_backup"
	run := func(statements ...string) {
		t.Helper()
		alone := []string{"ALTER DATABASE " + name + " ALLOW_CONNECTIONS false", "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = '" + name + "'"}
		if err := exec(context.WithoutCancel(t.Context()), admin, append(alone, statements...)...); err != nil {
			t.Fatal(err)
		}
	}
	run("CREATE DATABASE "+backup+" TEMPLATE "+name+" OWNER "+name+"_owner", "ALTER DATABASE "+name+" ALLOW_CONNECTIONS true")
	t.Cleanup(func() {
		if err := exec(context.WithoutCancel(t.Context()), admin, "DROP DATABASE IF EXISTS "+backup+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	return func() {
		t.Helper()
		// A connection that began just before they were turned off is not in the list yet. FORCE ends it too.
		run("DROP DATABASE "+name+" WITH (FORCE)", "ALTER DATABASE "+backup+" RENAME TO "+name)
	}
}

// ErrNoServer means that no server is set for the tests.
var ErrNoServer = errors.New("PACKSTATION_TEST_DATABASE_URL is not set; run make test-db")

// Create is Empty for code without a *testing.T. drop removes the database and its users.
func Create(ctx context.Context) (server, owner string, drop func() error, err error) {
	admin := os.Getenv("PACKSTATION_TEST_DATABASE_URL")
	if admin == "" {
		return "", "", nil, ErrNoServer
	}
	name := strings.ToLower(id.New("packstation_test"))
	if err := create(ctx, admin, name); err != nil {
		return "", "", nil, err
	}
	drop = func() error { // also after the test has ended
		return exec(context.Background(), admin, "DROP DATABASE "+name+" WITH (FORCE)", "DROP ROLE "+name, "DROP ROLE "+name+"_owner")
	}
	return as(admin, name, name), as(admin, name+"_owner", name), drop, nil
}

func exec(ctx context.Context, url string, statements ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, s := range statements {
		if _, err := conn.Exec(ctx, s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}
