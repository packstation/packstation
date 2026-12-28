package cli

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/podcd/packstation/internal/config"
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

func TestMigrateNeedsBothURLs(t *testing.T) {
	t.Setenv("PACKSTATION_DATABASE_URL", "postgres://packstation@127.0.0.1:1/p")
	if _, err := run(t, "migrate"); err == nil || !strings.Contains(err.Error(), "migrationUrl") {
		t.Fatalf("got %v", err)
	}
}

func TestServeRefusesMissingConfig(t *testing.T) {
	if _, err := run(t, "serve", "--config", t.TempDir()+"/missing.yaml"); err == nil {
		t.Fatal("serve started without the configuration file it was given")
	}
}

func TestWorkerSettings(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*config.Worker)
		want   string
	}{
		"nothing set":   {func(w *config.Worker) { *w = config.Worker{} }, "worker: url, dir and clamav must be set"},
		"wrong scanner": {func(w *config.Worker) { w.ClamAV = "clamav:3310" }, "worker.clamav: must be like"},
		"wrong URL":     {func(w *config.Worker) { w.URL = "http://packstation:9443" }, "must look like https://"},
		"no token":      {func(*config.Worker) {}, "there is no join token"},
	} {
		c := config.Config{Worker: config.Worker{URL: "https://127.0.0.1:1", Dir: t.TempDir(), ClamAV: "tcp://127.0.0.1:1", Parallel: 1, MaxScanTime: time.Minute}}
		tt.change(&c.Worker)
		if err := work(t.Context(), c, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
