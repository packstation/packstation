package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The page about the architecture is for people who have never seen this code. What it names has to be there.
func TestArchitecturePage(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page := read("../../docs/architecture.md")
	packages, err := filepath.Glob("../*")
	if err != nil || len(packages) == 0 {
		t.Fatal(packages, err)
	}
	_, table, _ := strings.Cut(page, "\n## Packages\n")
	table, _, _ = strings.Cut(table, "\n## ")
	for _, p := range packages {
		if name := filepath.Base(p); !strings.Contains(table, "["+name+"](../internal/"+name+")") {
			t.Errorf("the table of the packages has no %s", name)
		}
	}

	var tests strings.Builder
	for _, pattern := range []string{"../*/*_test.go", "../../test/*/*_test.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			tests.WriteString(read(f))
		}
	}
	for _, m := range regexp.MustCompile("`(Test[A-Z][A-Za-z]+)`").FindAllStringSubmatch(page, -1) {
		if !strings.Contains(tests.String(), "\nfunc "+m[1]+"(") {
			t.Errorf("there is no test %s", m[1])
		}
	}
	// The build of the site checks links between the pages, but not these.
	for path, text := range map[string]string{"../../docs": page, "../..": read("../../AGENTS.md")} {
		for _, m := range regexp.MustCompile(`\]\(([^):#]+)[)#]`).FindAllStringSubmatch(text, -1) {
			if _, err := os.Stat(filepath.Join(path, m[1])); err != nil {
				t.Error(err)
			}
		}
	}
}
