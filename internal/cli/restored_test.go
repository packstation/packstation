package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/database/dbtest"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The database of a running instance is replaced with its backup. Then with the commands an operator uses.
func TestRestored(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("PACKSTATION_QUARANTINE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_RELEASE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://127.0.0.1:1")
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	addr := freeAddress(t)
	t.Setenv("PACKSTATION_LISTEN", addr)
	t.Setenv("PACKSTATION_UPLOADS_KEEP_WAITING", "1ms")
	must := func(want string, args ...string) {
		t.Helper()
		if out, err := run(t, args...); err != nil || !strings.Contains(out, want) {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if out, err := run(t, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	exec := func(sql string) {
		t.Helper()
		conn, err := pgx.Connect(t.Context(), owner)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	must("schema version", "migrate")
	must("are admins now", "init", "--admin-group", "admins")
	refused("was not moved", "restored", "--moved")
	restore := dbtest.Backup(t, server)

	serving := func() (logs *lockedBuffer, stop func()) {
		ctx, end := context.WithCancel(t.Context())
		logs = &lockedBuffer{}
		root := newRootCommand()
		root.SetOut(&bytes.Buffer{})
		root.SetErr(logs)
		root.SetArgs([]string{"serve"})
		done := make(chan error, 1)
		go func() { done <- root.ExecuteContext(ctx) }()
		return logs, func() {
			t.Helper()
			end()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	says := func(logs *lockedBuffer, want string) {
		t.Helper()
		for range 200 {
			if strings.Contains(logs.String(), want) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("the log does not say %q:\n%s", want, logs)
	}
	const ready = "/readyz"
	logs, stop := serving()
	waitFor(t, "http://"+addr+ready, http.StatusNoContent)
	restore()
	waitFor(t, "http://"+addr+ready, http.StatusServiceUnavailable)
	waitFor(t, "http://"+addr+"/healthz", http.StatusNoContent)
	says(logs, "are paused")
	stop()

	refused("run packstation restored first", "serve")
	refused("run packstation restored first", "block-user", "ada")
	answered := func(in io.Reader) (string, error) {
		var out bytes.Buffer
		root := newRootCommand()
		root.SetIn(in)
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{"restored"})
		err := root.ExecuteContext(t.Context())
		return out.String(), err
	}
	open, w, err := os.Pipe() // nobody writes to it or closes it
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = open.Close(), w.Close() }()
	closed, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	for name, in := range map[string]io.Reader{
		"no input": null, "closed": closed, "a pipe that stays open": open,
		"empty": strings.NewReader(""), "an empty line": strings.NewReader("\n"), "no": strings.NewReader("n\n"), "something else": strings.NewReader("yellow\n"),
	} {
		if out, err := answered(in); err == nil || !strings.Contains(err.Error(), "--yes") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	refused("run packstation restored first", "serve")
	must("restore mode is on\nended: 0 sessions, 0 join tokens, 0 setup codes, 0 unfinished releases\npaused: 0 releases, until a releaser confirms them; 0 of them have expired already\nlook at exported audit events since: 2", "restored", "--yes")
	must("policy: policy-1001 is now policy-2001\ncompliance form: form-1001 is now form-2001\napproval form: approval-1001 is now approval-2001\n", "restored", "--yes") // twice does no harm
	if out, err := answered(strings.NewReader("y\n")); err != nil || !strings.Contains(out, "  \"group admins\"\n") {
		t.Errorf("answered with yes: %v\n%s", err, out)
	}
	refused("no user", "block-user", "ada") // the other commands work again

	// An upload that ran out of time, a file that waited for too long and a copy of a released file wait until restore mode is over, without a restart.
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'i', 'ada')",
		"INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_1', 'usr_1', '{}', 'f', '{central}', now() - interval '3 days', 'RECEIVING', now() - interval '3 days')",
		"INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_2', 'usr_1', '{}', 'f', '{central}', now(), 'RELEASING', now())",
		"INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_3', 'usr_1', '{}', 'f', '{central}', now(), 'PENDING_RELEASE', now())",
		"INSERT INTO objects (id, submission_id, storage_key, digest, bytes) VALUES ('obj_2', 'sub_2', repeat('a', 32), repeat('a', 64), 1)",
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_2', 'sub_2', false, max(version), repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM policy_versions`,
		"INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_2', 'evl_2', 'r', now() + interval '1 day')",
		"INSERT INTO jobs (id, submission_id, uploader, kind, authorization_id) VALUES ('job_2', 'sub_2', 'usr_1', 'release', 'aut_2')",
	} {
		exec(sql)
	}
	logs, stop = serving()
	defer stop()
	waitFor(t, "http://"+addr+ready, http.StatusNoContent) // or a reverse proxy would keep the admin out
	says(logs, "are paused")
	time.Sleep(time.Second) // work that is not paused begins at once
	if strings.Contains(logs.String(), "cancelled") {
		t.Errorf("an upload was cancelled in restore mode:\n%s", logs)
	}
	const copied = "cannot copy a file to the release store" // there are no bytes to copy
	if strings.Contains(logs.String(), copied) {
		t.Errorf("a file was copied in restore mode:\n%s", logs)
	}
	exec("UPDATE instance SET finished_at = now()")
	says(logs, "restore mode is over")
	says(logs, "not complete in time")
	says(logs, "waited for too long")
	says(logs, copied)
}

// Many active releases take longer than a statement of the server may, and longer than other commands. Here, a lock on one of
// them takes the time.
func TestRestoredTakesLong(t *testing.T) {
	server, owner := dbtest.Empty(t)
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("statement_timeout", "2000")
	u.RawQuery = q.Encode()
	t.Setenv("PACKSTATION_DATABASE_URL", u.String())
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	defer func(before time.Duration) { startTimeout = before }(startTimeout)
	for _, args := range [][]string{{"migrate"}, {"init", "--admin-user", "jane"}} {
		if out, err := run(t, args...); err != nil {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
	}
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if _, err := conn.Exec(t.Context(), `
		INSERT INTO users (id, issuer, subject) VALUES ('usr_1', 'i', 'ada');
		INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('sub_1', 'usr_1', '{}', 'f', '{central}', now(), 'RELEASED', now());
		INSERT INTO objects (id, submission_id, storage_key, digest, bytes) VALUES ('obj_1', 'sub_1', repeat('a', 32), repeat('a', 64), 1);
		INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_1', 'sub_1', false, max(version), repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM policy_versions;
		INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_1', 'evl_1', 'r', now() + interval '1 day');
		INSERT INTO releases (id, submission_id, authorization_id, storage_key, expires_at) SELECT 'rel_1', 'sub_1', id, repeat('b', 32), expires_at FROM authorizations`); err != nil {
		t.Fatal(err)
	}

	startTimeout = 5 * time.Second
	lock, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.Exec(t.Context(), "SELECT FROM releases FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() { out, err := run(t, "restored", "--yes"); done <- result{out, err} }()
	select {
	case r := <-done:
		t.Fatalf("it did not wait for the release, after %v: %v\n%s", time.Since(begun), r.err, r.out)
	case <-time.After(startTimeout + time.Second):
	}
	if err := lock.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || !strings.Contains(r.out, "paused: 1 releases") {
		t.Errorf("%v\n%s", r.err, r.out)
	}
}

func TestMovedDatabase(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	if out, err := run(t, "migrate"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dbtest.Backup(t, server)()
	if _, err := run(t, "init", "--admin-user", "jane"); err == nil || !strings.Contains(err.Error(), "restored first") {
		t.Errorf("before: %v", err)
	}
	if out, err := run(t, "restored", "--moved"); err != nil || !strings.Contains(out, "at its new place") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err := run(t, "init", "--admin-user", "jane"); err != nil {
		t.Errorf("after: %v", err)
	}
}
