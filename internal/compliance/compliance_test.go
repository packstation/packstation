package compliance

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func problems(p []Problem) string {
	var all []string
	for _, one := range p {
		all = append(all, one.Field)
	}
	return strings.Join(all, " ")
}

func TestCheckForm(t *testing.T) {
	text := func(id string) Field { return Field{ID: id, Label: "L", Type: Text} }
	with := func(change func(*Field)) []Field {
		f := Field{ID: "a", Label: "L", Type: Choice, Choices: []string{"x", "y"}}
		change(&f)
		return []Field{text("first"), f}
	}
	long := func(n int) string { return strings.Repeat("\u00e4", n) }
	for name, tt := range map[string]struct {
		fields []Field
		want   string
	}{
		"empty":             {nil, ""},
		"good":              {with(func(*Field) {}), ""},
		"longest":           {with(func(f *Field) { f.ID, f.Label, f.Help = "a"+strings.Repeat("_", 62), long(200), new(long(1000)) }), ""},
		"help with lines":   {with(func(f *Field) { f.Help = new("one\ntwo") }), ""},
		"joiners":           {with(func(f *Field) { f.Label = "\u0645\u06cc\u200c\u062e" }), ""},
		"the same ID":       {[]Field{text("a"), text("b"), text("a")}, "fields[2].id"},
		"ID with a capital": {with(func(f *Field) { f.ID = "A" }), "fields[1].id"},
		"ID too long":       {with(func(f *Field) { f.ID = "a" + strings.Repeat("_", 63) }), "fields[1].id"},
		"ID with a line":    {with(func(f *Field) { f.ID = "a\n" }), "fields[1].id"},
		"no label":          {with(func(f *Field) { f.Label = "" }), "fields[1].label"},
		"unseen label":      {with(func(f *Field) { f.Label = "\u3164" }), "fields[1].label"},
		"unseen choice":     {with(func(f *Field) { f.Choices = []string{"x", "\u2800"} }), "fields[1].choices[1]"},
		"blank label":       {with(func(f *Field) { f.Label = "\u00a0" }), "fields[1].label"},
		"label too long":    {with(func(f *Field) { f.Label = long(201) }), "fields[1].label"},
		"label with a line": {with(func(f *Field) { f.Label = "a\nb" }), "fields[1].label"},
		"label turned":      {with(func(f *Field) { f.Label = "a\u202eb" }), "fields[1].label"},
		"help too long":     {with(func(f *Field) { f.Help = new(long(1001)) }), "fields[1].help"},
		"unknown type":      {with(func(f *Field) { f.Type = "file" }), "fields[1].type"},
		"no choices":        {with(func(f *Field) { f.Choices = nil }), "fields[1].choices"},
		"choices for text":  {with(func(f *Field) { f.Type = Text }), "fields[1].choices"},
		"no choice in text": {with(func(f *Field) { f.Type, f.Choices = Text, []string{} }), "fields[1].choices"},
		"the same choice":   {with(func(f *Field) { f.Choices = []string{"x", "y", "x"} }), "fields[1].choices[2]"},
		"blank choice":      {with(func(f *Field) { f.Choices = []string{"x", ""} }), "fields[1].choices[1]"},
		"choice with space": {with(func(f *Field) { f.Choices = []string{"x", "x "} }), "fields[1].choices[1]"},
		"too many choices":  {with(func(f *Field) { f.Choices = strings.Split(strings.Repeat("x,", maxChoices)+"x", ",") }), "fields[1].choices"},
		"too many fields":   {make([]Field, maxFields+1), "fields"},
		"several":           {[]Field{{ID: "a", Label: "", Type: "file"}, {ID: "", Label: "L", Type: Text}}, "fields[0].label fields[0].type fields[1].id"},
	} {
		if got := problems(check(tt.fields)); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestAnswers(t *testing.T) {
	form := Form{Kind: Upload, Number: 4, Fields: []Field{
		{ID: "class", Label: "Class", Type: Choice, Choices: []string{"Public", "Internal"}, Required: true},
		{ID: "personal", Label: "Personal?", Type: YesNo, Required: true},
		{ID: "ticket", Label: "Ticket", Type: Text},
		{ID: "until", Label: "Until", Type: Date},
		{ID: "why", Label: "Why", Type: Text, Required: true},
	}}
	for name, tt := range map[string]struct {
		id    string
		value any
		want  string
	}{
		"good":                 {"ticket", "CHG-1", ""},
		"no is an answer":      {"personal", false, ""},
		"optional, left out":   {"ticket", absent, ""},
		"optional, blank":      {"until", " \t\n", ""},
		"longest":              {"ticket", strings.Repeat("\u00e4", 2000), ""},
		"lines":                {"ticket", "a\r\n\tb", ""},
		"required, left out":   {"personal", absent, "personal"},
		"required, blank":      {"class", " ", "class"},
		"required, invisible":  {"class", "\u200d", "class"},
		"required, no picture": {"why", "\u3164\u2800", "why"},
		"required, only marks": {"why", " \u0301", "why"},
		"optional, no picture": {"ticket", "\u3164", ""},
		"yes or no, blank":     {"personal", "", "personal"},
		"no such choice":       {"class", "Secret", "class"},
		"choice in capitals":   {"class", "INTERNAL", "class"},
		"choice with a space":  {"class", "Internal ", "class"},
		"text for yes or no":   {"personal", "false", "personal"},
		"yes or no for choice": {"class", true, "class"},
		"yes or no for text":   {"ticket", true, "ticket"},
		"number":               {"ticket", 1.0, "ticket"},
		"null":                 {"ticket", nil, "ticket"},
		"list":                 {"ticket", []any{"a"}, "ticket"},
		"too long":             {"ticket", strings.Repeat("\u00e4", 2001), "ticket"},
		"turned text":          {"ticket", "a\u202eb", "ticket"},
		"no such day":          {"until", "2026-02-30", "until"},
		"day with time":        {"until", "2026-01-31T00:00:00Z", "until"},
		"day without zero":     {"until", "2026-1-31", "until"},
		"no such field":        {"colour", "blue", "colour"},
		"no such field, blank": {"colour", "", "colour"},
	} {
		values := map[string]any{"class": "Internal", "personal": true, "why": "x"}
		if tt.value == absent {
			delete(values, tt.id)
		} else {
			values[tt.id] = tt.value
		}
		before := fmt.Sprint(values)
		want := tt.want
		if want != "" {
			want = "answers." + want
		}
		if _, wrong := form.answers(values); problems(wrong) != want {
			t.Errorf("%s: %q, want %q", name, problems(wrong), want)
		}
		if fmt.Sprint(values) != before {
			t.Errorf("%s: the request was changed", name)
		}
	}

	if _, wrong := form.answers(map[string]any{"z": "", "b": "", "until": "x"}); problems(wrong) != "answers.class answers.personal answers.until answers.why answers.b answers.z" {
		t.Errorf("several: %q", problems(wrong))
	}
	kept, _ := form.answers(map[string]any{"class": "Public", "personal": false, "ticket": "  ", "until": "2026-01-31"})
	if want := map[string]any{"class": "Public", "personal": false, "until": "2026-01-31"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %v, want %v", kept, want)
	}
	if got, want := form.Show(kept), (Answers{"form-4", []Answer{
		{"class", "Class", Choice, "Public"}, {"personal", "Personal?", YesNo, false}, {"ticket", "Ticket", Text, nil}, {"until", "Until", Date, "2026-01-31"}, {"why", "Why", Text, nil},
	}}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The list of audit events has the answers of up to 200 submissions.
func TestLongAnswers(t *testing.T) {
	form := Form{Number: 1}
	values := map[string]any{}
	for i := range 6 {
		form.Fields = append(form.Fields, Field{ID: fmt.Sprint("t", i), Label: "T", Type: Text})
	}
	for i := range 5 {
		values[fmt.Sprint("t", i)] = strings.Repeat("\u00e9", 2000) // characters, not bytes
	}
	form.Fields = append(form.Fields, Field{ID: "c", Label: "C", Type: Choice, Choices: []string{"Public"}})
	values["c"] = "Public" // the officer chose the length of this one
	if _, wrong := form.answers(values); len(wrong) != 0 {
		t.Errorf("10000 characters: %v", wrong)
	}
	values["t5"] = "x"
	if _, wrong := form.answers(values); problems(wrong) != "answers" {
		t.Errorf("10001 characters: %v", wrong)
	}
}

type marker struct{}

var absent = marker{}

// Both read the same version before the other one has saved.
func TestTwoSaveTogether(t *testing.T) {
	for _, kind := range []Kind{Upload, Approval} {
		t.Run(kind.name, func(t *testing.T) { twoSaveTogether(t, kind) })
	}
}

func twoSaveTogether(t *testing.T, kind Kind) {
	t.Helper()
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 's', 'Ada')"); err != nil {
		t.Fatal(err)
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Ada", Source: "i"}, CorrelationID: "c"}
	save := func(ctx context.Context, tx pgx.Tx, label string) error {
		_, err := Save(ctx, tx, Form{Kind: kind, Fields: []Field{{ID: "a", Label: label, Type: Text}}}, kind.name+"-1", by)
		return err
	}
	second := make(chan error, 1)
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		if err := save(t.Context(), tx, "first"); err != nil {
			return err
		}
		go func() {
			second <- pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return save(t.Context(), tx, "second") })
		}()
		select {
		case err := <-second:
			t.Errorf("the second did not wait for the first: %v", err)
			second <- err
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, ErrOutdated) {
		t.Errorf("the second: %v", err)
	}
	if f, err := Current(t.Context(), db, kind); err != nil || f.Number != 2 || f.Fields[0].Label != "first" {
		t.Errorf("in force: %+v, %v", f, err)
	}
}
