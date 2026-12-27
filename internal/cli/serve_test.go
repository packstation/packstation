package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/config"
	"github.com/podcd/packstation/internal/database/dbtest"
)

func freeAddress(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func status(t *testing.T, url string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func waitFor(t *testing.T, url string, want int) {
	t.Helper()
	got := 0
	for range 100 {
		if got = status(t, url); got == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s answers %d, want %d", url, got, want)
}

// From an empty database to a running instance, with the commands an operator uses.
func TestMigrateAndServe(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	quarantine, release := t.TempDir(), t.TempDir()
	t.Setenv("PACKSTATION_QUARANTINE_PATH", quarantine)
	t.Setenv("PACKSTATION_RELEASE_PATH", release)
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://127.0.0.1:1") // down, which does not stop the server
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	addr := freeAddress(t)
	t.Setenv("PACKSTATION_LISTEN", addr)

	if out, err := run(t, "serve"); err == nil || !strings.Contains(err.Error(), "run packstation migrate") {
		t.Fatalf("serve on an empty database: %v\n%s", err, out)
	}
	if out, err := run(t, "migrate"); err != nil || !strings.HasPrefix(out, "schema version ") {
		t.Fatalf("migrate: %v\n%s", err, out)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var events, logs bytes.Buffer
	root := newRootCommand()
	root.SetOut(&events)
	root.SetErr(&logs)
	root.SetArgs([]string{"serve"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	waitFor(t, "http://"+addr+"/readyz", http.StatusNoContent)

	// An audit event reaches the output.
	conn, err := pgx.Connect(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	if err := audit.Record(t.Context(), conn, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}, Action: "test.run", Result: audit.OK}); err != nil {
		t.Fatal(err)
	}
	for left := 1; left > 0; time.Sleep(20 * time.Millisecond) {
		if err := conn.QueryRow(t.Context(), "SELECT count(*) FROM audit_export").Scan(&left); err != nil {
			t.Fatal(err)
		}
	}

	// A lost disk makes it not ready, but it stays alive.
	if err := os.RemoveAll(filepath.Join(release, "objects")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "http://"+addr+"/readyz", http.StatusServiceUnavailable)
	waitFor(t, "http://"+addr+"/healthz", http.StatusNoContent)

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server did not stop")
	}
	var e struct{ Action string }
	if err := json.Unmarshal(events.Bytes(), &e); err != nil || e.Action != "test.run" {
		t.Errorf("exported %q, %v", events.String(), err)
	}
	if !strings.Contains(logs.String(), `msg="not ready" error="release: `) {
		t.Errorf("the log does not name the part that failed:\n%s", logs.String())
	}
}

func TestOpenStoreChecksVersioning(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		answer  string
		wantErr string
		wantLog string
	}{
		{"off", http.StatusOK, `<VersioningConfiguration/>`, "", ""},
		{"on", http.StatusOK, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, "turn it off", ""},
		{"no answer", http.StatusForbidden, `<Error><Code>AccessDenied</Code></Error>`, "", "level=WARN"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("versioning") {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.answer)
			}
		}))
		var logs bytes.Buffer
		cfg := config.Store{S3: config.S3{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "b", AllowHTTP: true}}
		_, err := openStore(t.Context(), "quarantine", cfg, slog.New(slog.NewTextHandler(&logs, nil)))
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.wantErr)
		}
		if (logs.Len() == 0) != (tt.wantLog == "") || !strings.Contains(logs.String(), tt.wantLog) {
			t.Errorf("%s: logged %q, want %q", tt.name, logs.String(), tt.wantLog)
		}
		srv.Close()
	}
}

func TestHostCommands(t *testing.T) {
	server, owner := dbtest.Empty(t)
	t.Setenv("PACKSTATION_DATABASE_URL", server)
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", owner)
	t.Setenv("SUDO_USER", "kim")
	conn, err := pgx.Connect(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	for _, tt := range []struct {
		args string
		want string // in the output or in the error
		ok   bool
	}{
		{"init --admin-group admins", "run packstation migrate", false},
		{"migrate", "schema version", true},
		{"init", "admin-group", false},
		{"init --admin-group admins", "admins now", true},
		{"init --admin-group others", "already is an admin", false},
		{"!DELETE FROM grants", "", true},
		{"init --admin-group admins", "admins now", true}, // nobody was an admin any more; the policy stays
		{"grant --role releaser --group staff --for 2h", "granted releaser to staff", true},
		{"grant --role releaser --group staff", "already granted", false},
		{"grant --role boss --group staff", "no role", false},
		{"grant --role auditor", "group user", false},
		{"grant --role auditor --group g --user u", "group user", false},
		{"grant --role auditor --user usr_X", "no such user", false},
		{"grant --role auditor --group x --for -1h", "longer than 0", false},
		{"grant --role auditor --group x --for 0s", "longer than 0", false},
		{"block-user ada", "no user", false},
		{"!INSERT INTO users (id, issuer, subject, name, email) VALUES ('usr_1', 'i', 'ada', E'Ada\\x1b[2J', 'a@x'), ('usr_2', 'i', 'eve', 'Eve', 'a@x')", "", true},
		{"block-user a@x", `usr_2 name="Eve" subject="eve" email="a@x"`, false},
		{"block-user ada", `blocked usr_1 name="Ada\x1b[2J" subject="ada" email="a@x"`, true},
		{"unblock-user usr_1", "unblocked usr_1", true},
	} {
		if sql, ok := strings.CutPrefix(tt.args, "!"); ok {
			if _, err := conn.Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
			continue
		}
		out, err := run(t, strings.Fields(tt.args)...)
		if err != nil {
			out += err.Error()
		}
		if (err == nil) != tt.ok || !strings.Contains(out, tt.want) {
			t.Errorf("%s: got %q, want %q and success %v", tt.args, out, tt.want, tt.ok)
		}
	}
	var events string
	err = conn.QueryRow(t.Context(), "SELECT string_agg(concat_ws(' ', actor_type, actor_name, action), ', ' ORDER BY seq) FROM audit_events").Scan(&events)
	if want := "operator kim grant.create, operator kim policy.save, operator kim grant.create, operator kim grant.create, operator kim user.block, operator kim user.unblock"; err != nil || events != want {
		t.Errorf("recorded %q, %v, want %q", events, err, want)
	}
}
