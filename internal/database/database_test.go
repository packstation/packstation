package database_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func connect(t *testing.T, url string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	return conn
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("got error %v, want one that mentions %q", err, text)
	}
}

func TestConnections(t *testing.T) {
	server, owner := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	for parameter, want := range map[string]int32{"": 16, "pool_max_conns=3&pool_min_conns=2": 3} {
		u, err := url.Parse(server)
		if err != nil {
			t.Fatal(err)
		}
		if u.RawQuery != "" && parameter != "" {
			parameter = "&" + parameter
		}
		u.RawQuery += parameter
		db, err := database.Open(t.Context(), u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if got := db.Config().MaxConns; got != want {
			t.Errorf("%q: %d connections, not %d", parameter, got, want)
		}
		reserved, err := database.Reserve(t.Context(), db, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer reserved.Close()
		held, err := reserved.Acquire(t.Context()) // the only one
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if err := reserved.Ping(ctx); err == nil {
			t.Errorf("%q: the reserved pool has more than one connection", parameter)
		}
		cancel()
		var limit string
		if err := held.QueryRow(t.Context(), "SHOW statement_timeout").Scan(&limit); err != nil || limit != "10s" {
			t.Errorf("%q: the time limit is %q, %v", parameter, limit, err)
		}
		held.Release()
		if err := db.Ping(t.Context()); err != nil {
			t.Error(err)
		}
	}
}

func TestMigrate(t *testing.T) {
	server, owner := dbtest.Empty(t)
	_, err := database.Open(t.Context(), server)
	wantError(t, err, "run packstation migrate")

	// Two at the same time, as with two containers that start together.
	errs := make(chan error, 2)
	for range 2 {
		go func() { _, _, err := database.Migrate(t.Context(), owner, server); errs <- err }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	from, to, err := database.Migrate(t.Context(), owner, server)
	if err != nil || from != to || to == 0 {
		t.Errorf("again: from %d to %d, %v", from, to, err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	conn := connect(t, owner)
	if _, err := conn.Exec(t.Context(), "INSERT INTO schema_migrations (version) VALUES (9999)"); err != nil {
		t.Fatal(err)
	}
	_, err = database.Open(t.Context(), server)
	wantError(t, err, "newer")
	_, _, err = database.Migrate(t.Context(), owner, server)
	wantError(t, err, "newer")

	if _, err := conn.Exec(t.Context(), "DELETE FROM schema_migrations WHERE version >= $1", to); err != nil {
		t.Fatal(err)
	}
	_, err = database.Open(t.Context(), server)
	wantError(t, err, "too old")
}

// A scan that runs during the update to version 3 gets its record, and no other job does.
func TestMigrateRunningScan(t *testing.T) {
	server, owner := dbtest.Empty(t)
	all, err := database.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	conn := connect(t, owner)
	for _, sql := range []string{
		"CREATE TABLE schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())", all[0], all[1],
		"INSERT INTO schema_migrations (version) VALUES (1), (2)",
		"INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'https://idp', 'ada')",
		"INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'scan-1', '{clamav}', now())",
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT 'sub_' || n, 'usr_1', '{}', 'f', '{central}', now(), 'INSPECTING', now() FROM generate_series(1, 4) n`,
		"INSERT INTO policy_versions (version, document) VALUES (1, '')",
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			VALUES ('evl_1', 'sub_4', false, 1, repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400)`,
		"INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_1', 'evl_1', 'r', now() + interval '1 day')",
		`INSERT INTO jobs (id, submission_id, uploader, kind, scanner, authorization_id, status, attempts, holder, taken_at, held_until) VALUES
			('running', 'sub_1', 'usr_1', 'scan', 'clamav', NULL, 'running', 2, 'cmp_1', '2026-12-31 10:00Z', now()),
			('waiting', 'sub_2', 'usr_1', 'scan', 'clamav', NULL, 'waiting', 1, 'cmp_1', now(), NULL),
			('finished', 'sub_3', 'usr_1', 'scan', 'clamav', NULL, 'finished', 1, 'cmp_1', now(), now()),
			('release', 'sub_4', 'usr_1', 'release', NULL, 'aut_1', 'running', 1, 'main-1', now(), now())`,
	} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if from, to, err := database.Migrate(t.Context(), owner, server); err != nil || from != 2 || to != len(all) {
		t.Fatalf("from %d to %d, %v", from, to, err)
	}
	var got string
	err = conn.QueryRow(t.Context(), `SELECT string_agg(concat_ws(' ', job_id, attempt, worker, started_at = '2026-12-31 10:00Z', ended_at IS NULL), ', ') FROM scan_attempts`).Scan(&got)
	if want := "running 2 cmp_1 t t"; err != nil || got != want {
		t.Errorf("recorded %q, %v, want %q", got, err, want)
	}
}

// Nothing may work with a version of PostgreSQL that is too old, and a migration must not begin.
func TestOldPostgreSQL(t *testing.T) {
	server, owner := dbtest.Empty(t)
	conn := connect(t, owner)
	var have int
	if err := conn.QueryRow(t.Context(), "SELECT split_part(current_setting('server_version'), '.', 1)::int").Scan(&have); err != nil {
		t.Fatal(err)
	}
	defer func(n int) { *database.Oldest = n }(*database.Oldest)
	try := func(want string) {
		t.Helper()
		_, _, migrate := database.Migrate(t.Context(), owner, server)
		_, open := database.Open(t.Context(), server)
		_, restored := database.OpenRestored(t.Context(), server)
		for name, err := range map[string]error{"migrate": migrate, "open": open, "open after a restore": restored} {
			if err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("%s: got error %v, want %q", name, err, want)
			}
		}
	}
	*database.Oldest = have + 1
	want := fmt.Sprintf("this is PostgreSQL %d, but Packstation needs PostgreSQL %d or newer", have, have+1)
	try(want) // before the first migration
	var tables int
	if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").Scan(&tables); err != nil || tables != 0 {
		t.Errorf("the migration has made %d tables, %v", tables, err)
	}
	*database.Oldest = have
	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatalf("with the oldest version that works: %v", err)
	}
	db, err := database.Open(t.Context(), server)
	if err != nil {
		t.Fatalf("with the oldest version that works: %v", err)
	}
	db.Close()
	*database.Oldest = have + 1
	try(want)
}

func TestTheServerCannotRunAsTheOwner(t *testing.T) {
	server, owner := dbtest.Empty(t)
	_, _, err := database.Migrate(t.Context(), owner, owner)
	wantError(t, err, "different users")

	if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
		t.Fatal(err)
	}
	_, err = database.Open(t.Context(), owner)
	wantError(t, err, "can change audit events")

	conn := connect(t, owner)
	for _, right := range []string{"UPDATE", "UPDATE (reason)", "DELETE", "TRUNCATE"} {
		user := pgx.Identifier{conn.Config().Database}.Sanitize() // the server's user is named like the database
		if _, err := conn.Exec(t.Context(), "GRANT "+right+" ON audit_events TO "+user); err != nil {
			t.Fatal(err)
		}
		_, err := database.Open(t.Context(), server)
		wantError(t, err, "can change audit events")

		// The next migration takes back what somebody added by hand.
		if _, _, err := database.Migrate(t.Context(), owner, server); err != nil {
			t.Fatal(err)
		}
		db, err := database.Open(t.Context(), server)
		if err != nil {
			t.Fatalf("after %s was taken back: %v", right, err)
		}
		db.Close()
	}
}

// What the server can do to each table. A record that never changes has no UPDATE and no DELETE. A new table must be
// added here, so nobody forgets to think about it.
func TestRightsOfTheServer(t *testing.T) {
	want := map[string]string{
		"schema_migrations":      "SELECT",
		"instance":               "SELECT UPDATE(cluster_id,database_id,finished_at,restored_at,several_sources,table_id)",
		"sources":                "SELECT INSERT UPDATE(claim,configured_name,everyone,former_prefix,issuer,moved_at,prefix,separate,since,successor) DELETE",
		"users":                  "SELECT INSERT UPDATE(blocked_at,blocked_by,blocked_for,email,issuer,moved_at,name,token_at,token_groups,used_at,username)",
		"groups":                 "SELECT INSERT UPDATE(added,deleted_at,display_name,orphaned,seen)",
		"group_members":          "SELECT INSERT DELETE",
		"roles":                  "SELECT INSERT UPDATE(description,name,permissions,updated_at,updated_by,version) DELETE",
		"grants":                 "SELECT INSERT UPDATE(expires_at) DELETE",
		"policy_versions":        "SELECT INSERT",
		"form_versions":          "SELECT INSERT",
		"approval_form_versions": "SELECT INSERT",
		"local_users":            "SELECT INSERT UPDATE(password,secret,setup_expires_at,setup_hash,setup_secret,setups,used_step)",
		"user_addresses":         "SELECT INSERT",
		"refused_contents":       "SELECT INSERT",
		"directory_attempts":     "SELECT INSERT UPDATE(allowed,quiet,strangers,until,used)",
		"search_accounts":        "SELECT INSERT UPDATE(hash_byte,quiet,refused_at,salt)",
		"directory_users":        "SELECT INSERT UPDATE(looked_at,password_changed_at,state) DELETE",
		"service_accounts":       "SELECT INSERT UPDATE(confirmed_at,description,disabled_at,move_confirmed_at,responsible_groups,responsible_users)",
		"former_responsible":     "SELECT INSERT UPDATE(removed_at)",
		"service_tokens":         "SELECT INSERT UPDATE(revoked_at,used_at,used_from)",
		"components":             "SELECT INSERT UPDATE(certificate_expires_at,certificates,joined_at,refused_at,removed_at,said,used_at,used_from)",
		"join_tokens":            "SELECT INSERT UPDATE(replaced_at,used_at)",
		"submissions":            "SELECT INSERT UPDATE(before_restore,state,state_changed_at,state_reason)",
		"objects":                "SELECT INSERT UPDATE(removed_at)",
		"jobs":                   "SELECT INSERT UPDATE(attempts,error,held_until,holder,later,returned,run_after,status,stops,taken_at)",
		"scan_attempts":          "SELECT INSERT UPDATE(ended_at,error,outcome) DELETE",
		"evidence":               "SELECT INSERT",
		"evaluations":            "SELECT INSERT",
		"evaluation_evidence":    "SELECT INSERT",
		"authorizations":         "SELECT INSERT",
		"releases":               "SELECT INSERT UPDATE(downloads,removed_at,status,status_changed_at)",
		"release_recipients":     "SELECT", // a trigger writes it
		"audit_events":           "SELECT INSERT",
		"audit_export":           "SELECT INSERT DELETE",
		"idempotency_keys":       "SELECT INSERT DELETE",
		"sessions":               "SELECT INSERT UPDATE(client_id,refresh_token,seen_at,token_at,token_expires_at,token_groups) DELETE",
	}
	rows, err := dbtest.New(t).Query(t.Context(), `
		SELECT relname::text, concat_ws(' ',
			CASE WHEN has_table_privilege(c.oid, 'SELECT') THEN 'SELECT' END,
			CASE WHEN has_table_privilege(c.oid, 'INSERT') THEN 'INSERT' END,
			CASE WHEN has_table_privilege(c.oid, 'UPDATE') THEN 'UPDATE' END,
			(SELECT 'UPDATE(' || string_agg(attname, ',' ORDER BY attname) || ')' FROM pg_attribute
				WHERE attrelid = c.oid AND attnum > 0 AND NOT attisdropped
				AND has_column_privilege(c.oid, attnum, 'UPDATE') AND NOT has_table_privilege(c.oid, 'UPDATE')),
			CASE WHEN has_table_privilege(c.oid, 'DELETE') THEN 'DELETE' END,
			CASE WHEN has_table_privilege(c.oid, 'TRUNCATE') THEN 'TRUNCATE' END)
		FROM pg_class c WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	var table, rights string
	if _, err := pgx.ForEachRow(rows, []any{&table, &rights}, func() error { got[table] = rights; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, table := range slices.Sorted(maps.Keys(got)) {
		if got[table] != want[table] {
			t.Errorf("%s: got %q, want %q", table, got[table], want[table])
		}
		delete(want, table)
	}
	for table := range want {
		t.Errorf("there is no table %s", table)
	}
}

func TestAuditEventsCannotBeChanged(t *testing.T) {
	db := dbtest.New(t)
	for _, sql := range []string{"UPDATE audit_events SET reason = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events", "DROP TABLE audit_events"} {
		_, err := db.Exec(t.Context(), sql)
		if pg := (*pgconn.PgError)(nil); !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: got %v, want a refusal", sql, err)
		}
	}
}

func TestFileModifiedAtCannotBeUpdatedByServer(t *testing.T) {
	db := dbtest.New(t)
	_, err := db.Exec(t.Context(), "UPDATE submissions SET file_modified_at = now()")
	if pg := (*pgconn.PgError)(nil); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Errorf("UPDATE submissions SET file_modified_at: got %v, want a refusal", err)
	}
}

// The address accepts connections and never answers, like the one of a database that hangs.
func TestConnectHasALimit(t *testing.T) {
	silent, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	server := "postgres://somebody@" + silent.Addr().String() + "/packstation?sslmode=disable"
	defer func(d time.Duration) { *database.ConnectTimeout = d }(*database.ConnectTimeout)

	for name, try := range map[string]struct {
		limit time.Duration
		url   string
	}{
		"without a setting":          {100 * time.Millisecond, server},
		"connect_timeout in the URL": {time.Hour, server + "&connect_timeout=1"},
	} {
		*database.ConnectTimeout = try.limit
		for command, connect := range map[string]func(context.Context) error{
			"open":    func(ctx context.Context) error { _, err := database.Open(ctx, try.url); return err },
			"migrate": func(ctx context.Context) error { _, _, err := database.Migrate(ctx, try.url, server); return err },
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			err := connect(ctx)
			if ctx.Err() != nil {
				t.Errorf("%s, %s: it waited longer than its limit", command, name)
			}
			cancel()
			wantError(t, err, silent.Addr().String())
		}
	}
}

func TestStatementsHaveALimit(t *testing.T) {
	var limit string
	if err := dbtest.New(t).QueryRow(t.Context(), "SHOW statement_timeout").Scan(&limit); err != nil || limit != "10s" {
		t.Errorf("got %q, %v", limit, err)
	}
}

func TestStatementsAreNotCompiled(t *testing.T) {
	var jit string
	if err := dbtest.New(t).QueryRow(t.Context(), "SHOW jit").Scan(&jit); err != nil || jit != "off" {
		t.Errorf("got %q, %v", jit, err)
	}
}

func TestOwnPlan(t *testing.T) {
	cfg := dbtest.New(t).Config()
	cfg.MaxConns = 1 // PostgreSQL counts the executions for each connection
	db, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// A query that was ended must not break the next ones on its connection.
	sleep := func(ctx context.Context, seconds float64) error {
		_, err := db.Exec(ctx, "SELECT pg_sleep($1)", database.OwnPlan, seconds)
		return err
	}
	if _, err := db.Exec(t.Context(), "SET statement_timeout = '200ms'"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := sleep(t.Context(), 5); err == nil {
			t.Error("no error from the time limit of the database")
		}
		if err := sleep(t.Context(), 0); err != nil {
			t.Error("after the time limit: ", err)
		}
	}
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := sleep(short, 0.15); err == nil {
		t.Error("no error from a request that has ended")
	}
	for range 8 {
		if err := sleep(t.Context(), 0); err != nil {
			t.Error("after a request that has ended: ", err)
		}
	}
	var named int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM pg_prepared_statements WHERE statement LIKE 'SELECT pg_sleep%'").Scan(&named); err != nil || named != 0 {
		t.Errorf("%d named statements, want none: %v", named, err)
	}
}

func TestErrorsDoNotShowThePassword(t *testing.T) {
	for _, url := range []string{"postgres://u:geheim@127.0.0.1:1/db", "postgres://u:geheim@127.0.0.1:port/db", "host=127.0.0.1 port=x password=geheim"} {
		_, open := database.Open(t.Context(), url)
		_, _, migrate := database.Migrate(t.Context(), url, "postgres://other@127.0.0.1/db")
		_, _, server := database.Migrate(t.Context(), "postgres://other@127.0.0.1:1/db", url)
		for _, err := range []error{open, migrate, server} {
			if err == nil || strings.Contains(err.Error(), "geheim") {
				t.Errorf("%s: got %v", url, err)
			}
		}
	}
}
