package ui

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// A form that saves several things says exactly what is saved after a request in the middle has failed.
func TestSaveAll(t *testing.T) {
	broken, there := &refusal{Status: 503, Code: "unavailable", Message: "The database does not answer."}, &refusal{Status: 409, Code: "already_exists"}
	for name, tt := range map[string]struct {
		answers []error
		want    several
		err     error
		sent    int
	}{
		"all":              {[]error{nil, nil, nil}, several{Saved: names{"A", "B", "C"}}, nil, 3},
		"the first fails":  {[]error{broken, nil, nil}, several{Left: names{"A", "B", "C"}, Why: broken.Message}, broken, 1},
		"the second fails": {[]error{nil, broken, nil}, several{Saved: names{"A"}, Left: names{"B", "C"}, Why: broken.Message}, broken, 2},
		"the last fails":   {[]error{nil, nil, broken}, several{Saved: names{"A", "B"}, Left: names{"C"}, Why: broken.Message}, broken, 3},
		"one is there":     {[]error{there, nil, nil}, several{Saved: names{"B", "C"}, Had: names{"A"}, There: []bool{true}}, nil, 3},
		"all are there":    {[]error{there, there, there}, several{Had: names{"A", "B", "C"}, There: []bool{true, true, true}}, nil, 3},
		"there, then not":  {[]error{nil, there, broken}, several{Saved: names{"A"}, Had: names{"B"}, Left: names{"C"}, There: []bool{false, true}, Why: broken.Message}, broken, 3},
		"no answer":        {[]error{nil, io.EOF, nil}, several{Saved: names{"A"}, Left: names{"B", "C"}, Why: "This did not work"}, io.EOF, 2},
	} {
		sent := 0
		var parts []part
		for i, answer := range tt.answers {
			parts = append(parts, part{Name: string(rune('A' + i)), Send: func() error { sent++; return answer }})
		}
		got, err := saveAll(parts)
		if !slices.Equal(got.Saved, tt.want.Saved) || !slices.Equal(got.Had, tt.want.Had) || !slices.Equal(got.Left, tt.want.Left) || got.Why != tt.want.Why {
			t.Errorf("%s: %+v", name, got)
		}
		for i := range parts {
			if want := i < len(tt.want.There) && tt.want.There[i]; got.There[i] != want {
				t.Errorf("%s: %d was there already: %t", name, i, got.There[i])
			}
		}
		if !errors.Is(err, tt.err) || sent != tt.sent {
			t.Errorf("%s: %v after %d requests", name, err, sent)
		}
	}
}

func TestSeveralOnThePage(t *testing.T) {
	pages := (&ui{Options: Options{Zone: time.UTC}}).parse()
	draw := func(name string, data any) string {
		t.Helper()
		var page bytes.Buffer
		if err := pages["grant"].ExecuteTemplate(&page, name, data); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(tags.ReplaceAllString(page.String(), " ")), " ")
	}
	page := draw("partly", several{Saved: names{"A <b>", "B", "C"}, Had: names{"D"}, Left: names{"E", "F"}, Why: "No answer."})
	has(t, "partly", page, "Only a part is saved Saved A &lt;b&gt;, B and C Already there D Not saved E and F No answer.")
	hasNot(t, "only what there is", draw("partly", several{Saved: names{"A"}, Left: names{"B"}}), "Already there")
	has(t, "all", draw("all-saved", &allSaved{What: "Assigned", New: names{"A", "B"}, Had: names{"C"}, Gone: names{"D"}}), "Assigned: A and B Revoked: D Already there, not changed: C")
	has(t, "nothing new", draw("all-saved", &allSaved{What: "Assigned", Had: names{"C"}}), "Already there, not changed: C")
	hasNot(t, "nothing new", draw("all-saved", &allSaved{What: "Assigned", Had: names{"C"}}), "Assigned", "Revoked")
	has(t, "only revoked", draw("all-saved", &allSaved{What: "Assigned", Had: names{"C"}, Gone: names{"D"}}), "Revoked: D Already there, not changed: C")
	if got := draw("all-saved", (*allSaved)(nil)); got != "" {
		t.Errorf("nothing was saved: %q", got)
	}
}
