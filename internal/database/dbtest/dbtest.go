// Package dbtest gives a test a database of its own.
package dbtest

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/database"
	"github.com/podcd/packstation/internal/id"
)

// New returns a connection as the user the server runs with, to a new database with the current schema.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	server, owner := Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

// Empty makes a new database and returns the URLs for the user the server runs with and for its owner. It uses the
// server that `make test-db` starts, or any other one whose superuser is in PACKSTATION_TEST_DATABASE_URL.
func Empty(t *testing.T) (server, owner string) {
	t.Helper()
	admin := os.Getenv("PACKSTATION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("PACKSTATION_TEST_DATABASE_URL is not set; run make test-db")
	}
	name := strings.ToLower(id.New("packstation_test"))
	exec(t, admin, "CREATE ROLE "+name+"_owner LOGIN PASSWORD 'test'", "CREATE ROLE "+name+" LOGIN PASSWORD 'test'",
		"CREATE DATABASE "+name+" OWNER "+name+"_owner")
	t.Cleanup(func() {
		exec(t, admin, "DROP DATABASE "+name+" WITH (FORCE)", "DROP ROLE "+name, "DROP ROLE "+name+"_owner")
	})
	as := func(user string) string {
		u, err := url.Parse(admin)
		if err != nil {
			t.Fatal(err)
		}
		u.User, u.Path = url.UserPassword(user, "test"), name
		return u.String()
	}
	return as(name), as(name + "_owner")
}

func exec(t *testing.T, url string, statements ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // also runs after the test has ended
	defer cancel()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, s := range statements {
		if _, err := conn.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}
