package filesystem

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/storagetest"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStore(t *testing.T) {
	storagetest.Run(t, func(t *testing.T) storage.Store { return open(t, t.TempDir()) })
}

func TestCreateLosesARace(t *testing.T) { storagetest.RunRace(t, open(t, t.TempDir())) }

func TestOnlyTheOwnerCanReadObjects(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // a volume can be mounted like this
		t.Fatal(err)
	}
	s := open(t, dir)
	if err := s.Create(t.Context(), storage.NewKey(), bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		info, err := d.Info()
		if err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %s", path, info.Mode())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRefusesADirectoryOthersCanUse(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, objects), 0o755); err != nil { //nolint:gosec // what the test is about
		t.Fatal(err)
	}
	if _, err := New(dir); err == nil {
		t.Fatal("opened a store that others can read")
	}
}

func TestRemoveUnfinishedKeepsUploadsInProgress(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	old, running := filepath.Join(dir, partial, "old"), filepath.Join(dir, partial, "running")
	for _, name := range []string{old, running} {
		if err := os.WriteFile(name, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	twoDaysAgo := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, twoDaysAgo, twoDaysAgo); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RemoveUnfinished(t.Context(), time.Now().Add(-24*time.Hour)); n != 1 || err != nil {
		t.Fatalf("removed %d, %v; want 1", n, err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("the old one is still there")
	}
	if _, err := os.Stat(running); err != nil {
		t.Error("the running one is gone")
	}
}

func TestListLeavesOutOtherFiles(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if err := os.WriteFile(filepath.Join(dir, objects, "lost+found.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for o, err := range s.List(t.Context()) {
		t.Errorf("listed %q, %v", o.Key, err)
	}
}

func TestCheckFindsAMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if err := os.RemoveAll(filepath.Join(dir, "objects")); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(t.Context()); err == nil {
		t.Error("the check passed without the directory")
	}
}

func TestFree(t *testing.T) {
	dir := t.TempDir()
	free, err := open(t, dir).Free()
	if err != nil {
		t.Fatal(err)
	}
	// df asks the same question in its own way. Other programs write to the disk too, so allow a difference.
	out, err := exec.CommandContext(t.Context(), "df", "-P", "-k", dir).Output() // #nosec G204 -- a directory of this test
	if err != nil {
		t.Skip("no df:", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	want, err := strconv.ParseInt(strings.Fields(lines[len(lines)-1])[3], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if diff := free - want*1024; diff < -1<<30 || diff > 1<<30 {
		t.Errorf("%d bytes free, df says %d", free, want*1024)
	}
}
