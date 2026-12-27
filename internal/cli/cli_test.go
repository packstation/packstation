package cli

import (
	"bytes"
	"strings"
	"testing"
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
