// Package database connects to PostgreSQL and keeps its schema up to date.
package database

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Migrations run in the order of their names and are never edited after a release.
//
//go:embed migrations/*.sql
var files embed.FS

//go:embed grants.sql
var grants string

// migrateLock is the advisory lock that lets only one migration run at a time. The number has no meaning.
const migrateLock = 7225_8472

// statementTimeout ends a statement of the server that runs for too long, so that a few requests cannot keep the
// database busy.
const statementTimeout = "10s"

// maxConns is how many connections a pool has, unless the URL sets pool_max_conns. pgx would take the number of CPUs,
// and on a small host a few slow requests could then keep everybody waiting.
const maxConns = 16

// connectTimeout ends an attempt to connect to an address that does not answer, for example of a database that is gone,
// unless the URL sets connect_timeout. pgx would wait for 2 minutes, and in Migrate for as long as the network does.
var connectTimeout = 10 * time.Second // changed only in tests

// OwnPlan is the first argument of a query with optional filters: db.Query(ctx, sql, database.OwnPlan, args). Without it,
// PostgreSQL can use one plan for all values from the sixth execution of a query on, and a search for a rare value then
// reads the whole table. A short query for an ID doesn't need it, and is faster without.
const OwnPlan = pgx.QueryExecModeCacheDescribe

// oldest is the first version of PostgreSQL that works. With an older one, Packstation would start and some requests would fail.
var oldest = 16

// supported refuses a version of PostgreSQL that is too old.
func supported(ctx context.Context, db querier) error {
	var version int
	if err := db.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version); err != nil {
		return fmt.Errorf("read the version of PostgreSQL: %w", err)
	}
	if major := version / 10000; major < oldest {
		return fmt.Errorf("this is PostgreSQL %d, but Packstation needs PostgreSQL %d or newer", major, oldest)
	}
	return nil
}

// Open connects as the user the server runs with. It fails if the schema is not the one this version needs, or if
// the user could change audit events. The error is ErrRestored if the database came from a dump, also for a connection
// that the pool opens later: when somebody replaces the database, all connections break.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	return open(ctx, url, checkIdentity)
}

// OpenRestored is Open for packstation restored, which also works on a database from a dump.
func OpenRestored(ctx context.Context, url string) (*pgxpool.Pool, error) {
	return open(ctx, url, func(context.Context, *pgx.Conn) error { return nil })
}

func limitConnect(cfg *pgx.ConnConfig) {
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = connectTimeout
	}
}

func open(ctx context.Context, url string, accept func(context.Context, *pgx.Conn) error) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if conn, err := pgx.ParseConfig(url); err == nil && conn.RuntimeParams["pool_max_conns"] == "" {
		cfg.MaxConns = maxConns
	}
	limitConnect(cfg.ConnConfig)
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return markedConn{conn}, nil
	}
	if _, set := cfg.ConnConfig.RuntimeParams["statement_timeout"]; !set {
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = statementTimeout
	}
	if _, set := cfg.ConnConfig.RuntimeParams["jit"]; !set {
		cfg.ConnConfig.RuntimeParams["jit"] = "off" // to compile a query takes much longer than any of ours runs
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		// Times in answers and in events are in UTC, whatever the time zone of the host is.
		conn.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC}})
		if err := supported(ctx, conn); err != nil {
			return err
		}
		return accept(ctx, conn)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := check(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return pool, nil
}

// Reserve returns another pool for the same database with at most conns connections. Whoever uses it cannot take one
// from the users of the first pool.
func Reserve(ctx context.Context, pool *pgxpool.Pool, conns int32) (*pgxpool.Pool, error) {
	cfg := pool.Config()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = conns, 0, 0
	reserved, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return reserved, nil
}

var errNotSetUp = errors.New("not set up for this user, run packstation migrate")

func notSetUp(err error) bool {
	pg := (*pgconn.PgError)(nil)
	return errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42501") // no such table, or no rights on it
}

func check(ctx context.Context, pool *pgxpool.Pool) error {
	want, err := migrations()
	if err != nil {
		return err
	}
	var have int
	err = pool.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&have)
	if notSetUp(err) {
		return errNotSetUp
	}
	if err != nil {
		return err
	}
	if have < len(want) {
		return fmt.Errorf("schema version %d is too old, this version needs %d: run packstation migrate", have, len(want))
	}
	if have > len(want) {
		return fmt.Errorf("schema version %d is newer than this version of packstation knows (%d)", have, len(want))
	}

	var canChange bool
	err = pool.QueryRow(ctx, `
		SELECT has_any_column_privilege(oid, 'UPDATE') OR has_table_privilege(oid, 'DELETE, TRUNCATE')
		    OR pg_has_role(relowner, 'MEMBER')
		FROM pg_class WHERE oid = 'audit_events'::regclass`).Scan(&canChange)
	if err != nil {
		return err
	}
	if canChange {
		return errors.New("this user can change audit events, use one that is neither a superuser nor the user for migrations")
	}
	return nil
}

// Migrate brings the schema up to date and gives the user of serverURL, the one the server runs with, the rights
// it needs. url connects as another user, who owns the database. It returns the schema version before and after.
func Migrate(ctx context.Context, url, serverURL string) (from, to int, err error) {
	server, err := pgx.ParseConfig(serverURL)
	if err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	user := server.User
	todo, err := migrations()
	if err != nil {
		return 0, 0, err
	}
	owner, err := pgx.ParseConfig(url)
	if err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	limitConnect(owner)
	conn, err := pgx.ConnectConfig(ctx, owner)
	if err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }() // also releases the lock
	if conn.Config().User == user {
		return 0, 0, errors.New("database: the server and the migrations need different users")
	}
	if err := supported(ctx, conn); err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrateLock); err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	if err := conn.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&from); err != nil {
		return 0, 0, fmt.Errorf("database: %w", err)
	}
	if from > len(todo) {
		return from, from, fmt.Errorf("database: schema version %d is newer than this version of packstation knows (%d)", from, len(todo))
	}
	for to = from; to < len(todo); to++ {
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, todo[to]); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", to+1)
			return err
		})
		if err != nil {
			return from, to, fmt.Errorf("database: migration %d: %w", to+1, err)
		}
	}
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, strings.ReplaceAll(grants, "{{user}}", pgx.Identifier{user}.Sanitize()))
		return err
	})
	if err != nil {
		return from, to, fmt.Errorf("database: rights of %q: %w", user, err)
	}
	return from, to, nil
}

// Schema returns all the SQL that Migrate runs. The tests prepare one database for each version of it, see dbtest.
func Schema() (string, error) {
	all, err := migrations()
	return strings.Join(append(all, grants), "\n"), err
}

// migrations returns the SQL of every migration. The first one is version 1.
func migrations() ([]string, error) {
	names, err := fs.Glob(files, "migrations/*.sql") // sorted
	if err != nil {
		return nil, err
	}
	all := make([]string, len(names))
	for i, name := range names {
		if !strings.HasPrefix(name, fmt.Sprintf("migrations/%04d_", i+1)) {
			return nil, fmt.Errorf("%s: want number %04d", name, i+1)
		}
		data, err := files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		all[i] = string(data)
	}
	return all, nil
}

// Contains returns the pattern that finds text anywhere with LIKE or ILIKE.
func Contains(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(text) + "%"
}

// connError marks a network error from a PostgreSQL connection so Unavailable can tell it apart from the same errors
// coming from a client, storage or a scanner.
type connError struct{ err error }

func (e *connError) Error() string { return e.err.Error() }
func (e *connError) Unwrap() error { return e.err }

type markedConn struct{ net.Conn }

func (c markedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, markConnError(err)
}

func (c markedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, markConnError(err)
}

func markConnError(err error) error {
	if err == nil {
		return nil
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return err // pgconn uses timeouts to tell a canceled context from a dead connection, and crypto/tls checks net.Error directly
	}
	if errors.Is(err, io.EOF) {
		// Wrap as io.ErrUnexpectedEOF so neither crypto/tls nor pgproto3 replaces it with a bare sentinel.
		return &connError{io.ErrUnexpectedEOF}
	}
	return &connError{err}
}

// Unavailable reports whether err means the database could not be reached, ran out of resources or time, or lost its
// connection. A canceled context is not treated as an unavailable database.
//
// If the server ends a TLS session with an orderly close_notify alert, crypto/tls returns a bare io.EOF without reading
// again from the wrapped connection; Unavailable returns false for that error so it cannot be confused with an EOF from
// a client, storage or a scanner.
func Unavailable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, pgconn.ErrConnClosed) || pgconn.Timeout(err) {
		return true
	}
	var broken *connError
	var connect *pgconn.ConnectError
	var pg *pgconn.PgError
	return errors.As(err, &broken) || errors.As(err, &connect) ||
		errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "57") || strings.HasPrefix(pg.Code, "53") || strings.HasPrefix(pg.Code, "08"))
}
