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

func TestServeRefusesMissingConfig(t *testing.T) {
	if _, err := run(t, "serve", "--config", t.TempDir()+"/missing.yaml"); err == nil {
		t.Fatal("serve started without the configuration file it was given")
	}
}
