package cli

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/config"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := newRootCommand()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func TestVersion(t *testing.T) {
	out, err := run(t, "version")
	if err != nil || !strings.HasPrefix(out, "packstation "+Version) {
		t.Fatalf("got %q, %v", out, err)
	}
}

// A typing mistake must not look like a success.
func TestUnknownCommand(t *testing.T) {
	for _, args := range [][]string{{"nonsense"}, {"ca", "nonsense"}} {
		if out, err := run(t, args...); err == nil || !strings.Contains(err.Error(), `unknown command "nonsense"`) {
			t.Errorf("%q: got %q, %v", args, out, err)
		}
	}
	if out, err := run(t, "ca"); err != nil || !strings.Contains(out, "packstation ca [command]") {
		t.Errorf("ca: got %q, %v", out, err)
	}
}

func TestMigrateNeedsBothURLs(t *testing.T) {
	t.Setenv("PACKSTATION_DATABASE_URL", "postgres://packstation@127.0.0.1:1/p")
	if _, err := run(t, "migrate"); err == nil || !strings.Contains(err.Error(), "migrationUrl") {
		t.Fatalf("got %v", err)
	}
}

// All commands that connect refuse a database on another host if the URL does not say how to protect the connection.
func TestDatabaseNeedsSSLMode(t *testing.T) {
	const remote, here = "postgres://u:geheim@db.example.org/p", "postgres://u:geheim@127.0.0.1:1/p" //nolint:gosec // only for this test
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PACKSTATION_QUARANTINE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_RELEASE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://127.0.0.1:1")
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	for _, tt := range []struct{ command, url, migrationURL, want string }{
		{"serve", remote, "", "database.url: the database is on another host"},
		{"migrate", remote, here, "database.url: the database is on another host"},
		{"migrate", here, remote, "database.migrationUrl: the database is on another host"},
		{"block-user usr_x", remote, "", "database.url: the database is on another host"},
		{"serve", here, "", "database: "},
		{"migrate", here, here, "database: "},
	} {
		t.Setenv("PACKSTATION_DATABASE_URL", tt.url)
		t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL", tt.migrationURL)
		out, err := run(t, strings.Fields(tt.command)...)
		if err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s with %q and %q: %v, want %q", tt.command, tt.url, tt.migrationURL, err, tt.want)
		} else if strings.Contains(out+err.Error(), "geheim") {
			t.Errorf("%s shows the password: %v\n%s", tt.command, err, out)
		}
	}
}

func TestServeWarnsAboutTheDatabase(t *testing.T) {
	file := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(file, []byte("postgres://o:geheim@db.example.org/p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PACKSTATION_QUARANTINE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_RELEASE_PATH", t.TempDir())
	t.Setenv("PACKSTATION_OIDC_ISSUER", "https://127.0.0.1:1")
	t.Setenv("PACKSTATION_OIDC_API_AUDIENCES", "packstation")
	t.Setenv("PACKSTATION_DATABASE_URL", "postgres://u:geheim@db.invalid/p?sslmode=disable")
	t.Setenv("PACKSTATION_DATABASE_MIGRATION_URL_FILE", file)
	proxy := filepath.Join(t.TempDir(), "proxy")
	if err := os.WriteFile(proxy, []byte("http://scan:geheim@proxy.invalid:3128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTPS_PROXY", "http://scan:geheim@shell.invalid:3128")
	t.Setenv("HTTPS_PROXY_FILE", proxy)
	out, err := run(t, "serve")
	if err == nil {
		t.Fatal("serve started without a database")
	}
	for _, want := range []string{"the connection to the database can be unencrypted", "the server can see the password of the database owner", "HTTPS_PROXY is ignored, HTTPS_PROXY_FILE is set"} {
		if !strings.Contains(out, want) {
			t.Errorf("no warning %q in\n%s", want, out)
		}
	}
	if strings.Contains(out+err.Error(), "geheim") {
		t.Errorf("the output shows a password: %v\n%s", err, out)
	}
}

func TestServeRefusesMissingConfig(t *testing.T) {
	if _, err := run(t, "serve", "--config", t.TempDir()+"/missing.yaml"); err == nil {
		t.Fatal("serve started without the configuration file it was given")
	}
}

// The gate reads the address of Central Packstation, and nothing else.
func TestGateSettings(t *testing.T) {
	t.Setenv("PACKSTATION_CONFIG", "/does/not/exist")
	for _, url := range []string{"", "http://central:9443"} {
		t.Setenv("PACKSTATION_CENTRAL_URL", url)
		if _, err := run(t, "gate"); err == nil || !strings.HasPrefix(err.Error(), "PACKSTATION_CENTRAL_URL: ") {
			t.Errorf("%q: %v", url, err)
		}
	}
}

func TestWorkerSettings(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*config.Worker)
		want   string
	}{
		"nothing set":   {func(w *config.Worker) { *w = config.Worker{} }, "worker: url, dir and clamav must be set"},
		"wrong scanner": {func(w *config.Worker) { w.ClamAV = "clamav:3310" }, "worker.clamav: must be like"},
		"own scanner": {func(w *config.Worker) {
			w.ClamAV, w.Scanners = "", []config.Scanner{{Name: "acme", URL: "http://s:8000"}}
		}, "there is no join token"},
		"its address": {func(w *config.Worker) { w.ClamAV, w.Scanners = "", []config.Scanner{{Name: "acme", URL: "s:8000"}} }, "worker.scanners: the url must be like"},
		"its name": {func(w *config.Worker) {
			w.ClamAV, w.Scanners = "", []config.Scanner{{Name: "Acme", URL: "http://s:8000"}}
		}, "worker.scanners: the name "},
		"named clamav": {func(w *config.Worker) {
			w.ClamAV, w.Scanners = "", []config.Scanner{{Name: "clamav", URL: "http://s:8000"}}
		}, "worker.scanners: the name "},
		"wrong URL": {func(w *config.Worker) { w.URL = "http://packstation:9443" }, "must look like https://"},
		"no token":  {func(*config.Worker) {}, "there is no join token"},
	} {
		c := config.Config{Worker: config.Worker{URL: "https://127.0.0.1:1", Dir: t.TempDir(), ClamAV: "tcp://127.0.0.1:1", Parallel: 1}}
		tt.change(&c.Worker)
		if err := work(t.Context(), c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
