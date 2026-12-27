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
	if err := audit.Record(t.Context(), conn, audit.Event{Actor: audit.Actor{Type: audit.Operator}, Action: "test.run", Result: audit.OK, CorrelationID: "c"}); err != nil {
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
