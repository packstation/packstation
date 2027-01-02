package yamlline

import (
	"errors"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCorrect(t *testing.T) {
	const start = "scanners:\n  clamav:\n    suspicious: deny\n    unknown: review\n"
	const list = "rules:\n  - name: a\n    action: deny\n"
	for document, want := range map[string]string{
		start + "   maxResultAge: 3d\ndefault: review\n":      "yaml: line 5: did not find expected key",
		start + "   maxResultAge: 3d":                         "yaml: line 5: did not find expected key",
		start + "\n# text\n   second:\n      unknown: deny\n": "yaml: line 7: did not find expected key",
		start + "    maxResultAge 3d\ndefault: review\n":      "yaml: line 5: could not find expected ':'",
		start + "\tmaxResultAge: 3d\n":                        "yaml: line 5: found a tab character that violates indentation",
		list + "  name: b\n":                                  "yaml: line 4: did not find expected '-' indicator",
		list + "  'name'\ndefault: review\n":                  "yaml: line 4: could not find expected ':'",
		list + "}\ndefault: review\n":                         "yaml: line 4: did not find expected key",
		"a: [x,\n    y]\nb: |\n  [\n  {\n c: d\n":             "yaml: line 6: did not find expected key",
		"a: b\nc: {d: [x, y}}\ne: f\n":                        "yaml: line 2: did not find expected ',' or ']'",
		"a: b\nc: [\n  x,\n  y}\nd: e\n":                      "yaml: line 4: did not find expected ',' or ']'",
		"a: b\nc: [\n  'x' 'y',\n  z]\n":                      "yaml: line 3: did not find expected ',' or ']'",
		"a: b\nc: 'd' e\nf: g\n":                              "yaml: line 2: did not find expected key",
		"a: b: c\n":                                           "yaml: line 1: mapping values are not allowed in this context",
		// The mistake is that something is missing at the end.
		"a: b\nc: [x, y\n\n":     "yaml: line 2: did not find expected ',' or ']'",
		"\n\na: b\nc: [":         "yaml: line 4: did not find expected node content",
		"a: b\nc: \"x\nd: e\n":   "yaml: line 2: found unexpected end of stream",
		"a: b\nc: *x\nd: e\n":    "yaml: line 2: unknown anchor 'x' referenced",
		"a: b\n  \nc: d\na: e\n": "", // no mistake of this kind
	} {
		for _, document := range []string{document, strings.ReplaceAll(document, "\n", "\r\n")} {
			got := ""
			if err := Correct([]byte(document), yaml.Unmarshal([]byte(document), new(yaml.Node))); err != nil {
				got = err.Error()
			}
			if got != want {
				t.Errorf("%q: %s, want %s", document, got, want)
			}
		}
	}
	for size, want := range map[int]string{longest: "line 3", longest + 1: "line 2"} { // a longer one has the line of the library
		document := "a:\n  b: c\n d: e\n"
		document += strings.Repeat("#", size-len(document))
		if got := Correct([]byte(document), yaml.Unmarshal([]byte(document), new(yaml.Node))); got == nil || !strings.Contains(got.Error(), want+":") {
			t.Errorf("%d bytes: %v, want %s", size, got, want)
		}
	}
	err := yaml.Unmarshal([]byte("a: b\nc: d\n"), new(map[string]int))
	if got := Correct([]byte("a: b\nc: d\n"), err); !errors.Is(got, err) {
		t.Errorf("the error of a type is now %v", got)
	}
}
