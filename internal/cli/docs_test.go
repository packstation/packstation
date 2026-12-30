package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The pages about the architecture and the development are for people who have never seen this code. What they name has to be there.
func TestPagesForDevelopers(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile(path) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	architecture, development := read("../../docs/architecture.md"), read("../../docs/development.md")
	packages, err := filepath.Glob("../*")
	if err != nil || len(packages) == 0 {
		t.Fatal(packages, err)
	}
	_, table, _ := strings.Cut(development, "\n## Packages\n")
	table, _, _ = strings.Cut(table, "\n## ")
	for _, p := range packages {
		if name := filepath.Base(p); !strings.Contains(table, "["+name+"](../internal/"+name+")") {
			t.Errorf("the table of the packages has no %s", name)
		}
	}

	links := regexp.MustCompile("\\[`(Test[A-Z][A-Za-z]+)`\\]\\(([^)]+)\\)").FindAllStringSubmatch(development, -1)
	if named := strings.Count(development, "`Test"); named == 0 || len(links) != named {
		t.Errorf("%d of %d tests in the rules have a link", len(links), named)
	}
	for _, m := range links {
		if !strings.Contains(read(filepath.Join("../../docs", m[2])), "\nfunc "+m[1]+"(") {
			t.Errorf("%s has no test %s", m[2], m[1])
		}
	}
	// The build of the site checks links between the pages, but not these.
	for path, text := range map[string]string{"../../docs": architecture + development, "../..": read("../../AGENTS.md")} {
		for _, m := range regexp.MustCompile(`\]\(([^):#]+)[)#]`).FindAllStringSubmatch(text, -1) {
			if _, err := os.Stat(filepath.Join(path, m[1])); err != nil {
				t.Error(err)
			}
		}
	}
}
