// Package yamlline names the line of a mistake in a YAML document.
package yamlline

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

const longest = 100_000 // bytes of a document

var numbered = regexp.MustCompile(`^yaml: (?:line \d+: )?`)

// Correct returns an error of yaml.Unmarshal or Decode with the line where the library stopped.
// For a wrong indentation or a bracket, the library itself names a line before the block that has the mistake.
// The errors in a yaml.TypeError have the right line already.
func Correct(document []byte, err error) error {
	if wrong := (*yaml.TypeError)(nil); err == nil || errors.As(err, &wrong) {
		return err
	}
	if len(document) > longest { // it is read up to 20 times, and one wrong request must not keep a processor busy for seconds
		return err
	}
	lines := bytes.SplitAfter(document, []byte("\n"))
	line := 1 + sort.Search(len(lines), func(i int) bool { return wrongUpTo(bytes.Join(lines[:i+1], nil)) })
	if line > len(lines) { // it is wrong only because it ends there
		if !strings.Contains(err.Error(), "did not find expected") {
			return err // it names the start of a text without its last quote, or has no line
		}
		line = 1 + bytes.Count(bytes.TrimRight(document, " \t\r\n"), []byte("\n"))
	}
	return fmt.Errorf("yaml: line %d: %s", line, numbered.ReplaceAllString(err.Error(), ""))
}

// wrongUpTo reports whether nothing that follows can make the start of a document right.
// The library reads ahead by two parts, which the commas are. The open quote makes it read to the end, unless there was a mistake before.
func wrongUpTo(start []byte) bool {
	r := &watched{Reader: io.MultiReader(bytes.NewReader(start), strings.NewReader("\n#\n, ,    '"))}
	return yaml.NewDecoder(r).Decode(new(yaml.Node)) != nil && !r.ended
}

type watched struct {
	io.Reader
	ended bool
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Reader.Read(p)
	w.ended = w.ended || err != nil
	return n, err
}
