// Package compliance keeps the two forms with questions, one for uploaders and one for approvers, and checks the answers.
package compliance

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/legible"
)

// Types of field.
const (
	Choice = "choice"
	YesNo  = "yes_no"
	Text   = "text"
	Date   = "date"
)

const (
	maxFields  = 50
	maxChoices = 100
	maxLabel   = 200 // characters, also of a choice
	maxHelp    = 1000
	maxText    = 2000
	maxTexts   = 10000 // of all text answers together: a list of audit events has the answers of many submissions
)

// Kind is one of the two forms. Each has its own versions.
type Kind struct {
	name     string // of a version, before its number
	table    string // of the versions
	answered string // the table with the answers
	reason   bool   // whether the form says that a reason is required
}

// The form for an upload, and the one for a release by a person.
var (
	Upload   = Kind{name: "form", table: "form_versions", answered: "submissions"}
	Approval = Kind{name: "approval", table: "approval_form_versions", answered: "authorizations", reason: true}
)

// columns are what a new version takes over from the one before it.
func (k Kind) columns() string {
	if k.reason {
		return "fields, reason_required"
	}
	return "fields"
}

// ErrOutdated means that another version of the form is in force than the one that was named.
var ErrOutdated = errors.New("another version of the form is in force")

var fieldID = regexp.MustCompile(`\A[a-z][a-z0-9_]{0,62}\z`)

// Field is one question.
type Field struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Help     *string  `json:"help"`
	Type     string   `json:"type"`
	Choices  []string `json:"choices"` // nil unless the type is Choice
	Required bool     `json:"required"`
}

// Form is a saved form. It never changes.
type Form struct {
	Kind           Kind
	Number         int
	Fields         []Field
	ReasonRequired bool // only for Approval: whether every release by a person needs a reason
	SavedAt        time.Time
	SavedBy        *access.Person // nil: the first form of a new installation, or the same form again after a restore
}

// Version is how the API and the audit trail call the form.
func (f Form) Version() string { return fmt.Sprintf("%s-%d", f.Kind.name, f.Number) }

// Problem is something wrong with a form or with answers.
type Problem struct{ Field, Message string }

// InvalidError says why a form or the answers to it are refused.
type InvalidError struct{ Problems []Problem }

func (e *InvalidError) Error() string {
	var all []string
	for _, p := range e.Problems {
		all = append(all, p.Field+": "+p.Message)
	}
	return strings.Join(all, "; ")
}

// Current returns the form in force.
func Current(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, kind Kind) (Form, error) {
	f := Form{Kind: kind}
	reason := "false"
	if kind.reason {
		reason = "f.reason_required"
	}
	var by, name, source, username *string
	err := db.QueryRow(ctx, `
		SELECT f.version, f.fields, `+reason+`, f.created_at, `+access.PersonColumns("u")+`
		FROM `+kind.table+` f LEFT JOIN users u ON u.id = f.created_by ORDER BY f.version DESC LIMIT 1`).
		Scan(&f.Number, &f.Fields, &f.ReasonRequired, &f.SavedAt, &by, &name, &source, &username)
	if err != nil {
		return Form{}, fmt.Errorf("read %s: %w", kind.table, err)
	}
	f.SavedBy = access.NewPerson(by, name, source, username)
	return f, nil
}

// Skip puts the form in force once more, under a number that is n higher, so that none in between is ever given out. It
// returns both versions.
func Skip(ctx context.Context, tx pgx.Tx, kind Kind, n int) (before, after string, err error) {
	from, to := Form{Kind: kind}, Form{Kind: kind}
	err = tx.QueryRow(ctx, `
		INSERT INTO `+kind.table+` (version, `+kind.columns()+`)
		SELECT version + $1, `+kind.columns()+` FROM `+kind.table+` ORDER BY version DESC LIMIT 1
		RETURNING version - $1, version`, n).Scan(&from.Number, &to.Number)
	if err != nil {
		return "", "", fmt.Errorf("skip %s: %w", kind.table, err)
	}
	return from.Version(), to.Version(), nil
}

// Of returns the answers that were given for a submission or an authorization, with the questions of the form they were given
// to. They are nil for a release that a rule of the policy authorized, because nobody was asked.
func Of(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, kind Kind, id string) (*Answers, error) {
	f := Form{Kind: kind}
	var values map[string]any
	err := db.QueryRow(ctx, "SELECT f.version, f.fields, a.answers FROM "+kind.answered+" a JOIN "+kind.table+" f ON f.version = a.form_version WHERE a.id = $1", id).
		Scan(&f.Number, &f.Fields, &values)
	if kind == Approval && errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // see above
	}
	if err != nil {
		return nil, fmt.Errorf("read answers of %s: %w", kind.answered, err)
	}
	all := f.Show(values)
	return &all, nil
}

// Save puts a form in force in place of the version replaces, and records it. Of next, only the kind, the fields and
// ReasonRequired count. The error is an *InvalidError or ErrOutdated.
func Save(ctx context.Context, tx pgx.Tx, next Form, replaces string, by audit.Source) (Form, error) {
	before, err := Current(ctx, tx, next.Kind)
	if err != nil {
		return Form{}, err
	}
	if before.Version() != replaces {
		return Form{}, ErrOutdated
	}
	if wrong := check(next.Fields); len(wrong) > 0 {
		return Form{}, &InvalidError{wrong}
	}
	saved := append([]Field{}, next.Fields...) // not null in the database
	for i := range saved {
		if h := saved[i].Help; h != nil && blank(*h) {
			saved[i].Help = nil
		}
	}
	// Of two saves that replace the same version, the second finds its number taken.
	columns, values, args := "version, created_by, fields", "$1, $2, $3", []any{before.Number + 1, by.Actor.ID, saved}
	if next.Kind.reason {
		columns, values, args = columns+", reason_required", values+", $4", append(args, next.ReasonRequired)
	}
	tag, err := tx.Exec(ctx, "INSERT INTO "+next.Kind.table+" ("+columns+") VALUES ("+values+") ON CONFLICT (version) DO NOTHING", args...)
	if err != nil {
		return Form{}, fmt.Errorf("save %s: %w", next.Kind.table, err)
	}
	if tag.RowsAffected() == 0 {
		return Form{}, ErrOutdated
	}
	f, err := Current(ctx, tx, next.Kind)
	if err != nil {
		return Form{}, err
	}
	details := map[string]any{"form_version": f.Version()}
	if f.Kind.reason {
		details["reason_required"] = f.ReasonRequired
	}
	return f, audit.Record(ctx, tx, audit.Event{Source: by, Action: "form.save", Result: audit.OK, Details: details})
}

func check(fields []Field) (wrong []Problem) {
	if len(fields) > maxFields {
		return []Problem{{"fields", fmt.Sprintf("A form has at most %d fields.", maxFields)}}
	}
	ids := map[string]bool{}
	for i, f := range fields {
		add := func(name, message string) {
			wrong = append(wrong, Problem{fmt.Sprintf("fields[%d].%s", i, name), message})
		}
		if !fieldID.MatchString(f.ID) {
			add("id", "Use 1 to 63 lower case letters, digits and _, starting with a letter.")
		} else if ids[f.ID] {
			add("id", "Another field has this ID.")
		}
		ids[f.ID] = true
		if !line(f.Label) {
			add("label", lineMessage)
		}
		if f.Help != nil && !readable(*f.Help, maxHelp) {
			add("help", fmt.Sprintf("Use at most %d characters, and no control characters.", maxHelp))
		}
		switch f.Type {
		case Choice:
			if len(f.Choices) == 0 || len(f.Choices) > maxChoices {
				add("choices", fmt.Sprintf("Name 1 to %d choices.", maxChoices))
				continue
			}
			for n, c := range f.Choices {
				if !line(c) {
					add(fmt.Sprintf("choices[%d]", n), lineMessage)
				} else if slices.Contains(f.Choices[:n], c) {
					add(fmt.Sprintf("choices[%d]", n), "This choice is there more than once.")
				}
			}
		case YesNo, Text, Date:
			if f.Choices != nil {
				add("choices", "Only a field of the type choice has choices.")
			}
		default:
			add("type", "Use choice, yes_no, text or date.")
		}
	}
	return wrong
}

// Declaration is what somebody answered, and to which form.
type Declaration struct {
	Form   Form
	Values map[string]any // by field ID, without the fields that were not answered
}

// Declare checks answers to the form, which is the one in force. version is the form that was filled in, or empty if the
// request does not name it. The error is ErrOutdated or an *InvalidError.
func (f Form) Declare(version string, values map[string]any) (*Declaration, error) {
	if version != "" && version != f.Version() {
		return nil, ErrOutdated
	}
	kept, wrong := f.answers(values)
	if len(wrong) > 0 {
		return nil, &InvalidError{wrong}
	}
	return &Declaration{f, kept}, nil
}

// answers returns the values that answer a field, and what is wrong with them.
func (f Form) answers(values map[string]any) (kept map[string]any, wrong []Problem) {
	kept = map[string]any{}
	add := func(id, message string) { wrong = append(wrong, Problem{"answers." + id, message}) }
	left, texts := maps.Clone(values), 0
	for _, field := range f.Fields {
		value, there := left[field.ID]
		delete(left, field.ID)
		s, isText := value.(string)
		if !there || isText && blank(s) {
			if field.Required {
				add(field.ID, "An answer is required.")
			}
			continue
		}
		message := ""
		switch field.Type {
		case Choice:
			if !isText || !slices.Contains(field.Choices, s) {
				message = "This is not one of the choices."
			}
		case YesNo:
			if _, ok := value.(bool); !ok {
				message = "Answer with true or false, not with text."
			}
		case Text:
			if !isText || !readable(s, maxText) {
				message = fmt.Sprintf("Answer with text of at most %d characters, and no control characters.", maxText)
			}
		case Date:
			if _, err := time.Parse(time.DateOnly, s); err != nil {
				message = "Answer with a date such as 2026-01-31."
			}
		}
		if message != "" {
			add(field.ID, message)
			continue
		}
		kept[field.ID] = value
		if field.Type == Text {
			texts += utf8.RuneCountInString(s)
		}
	}
	if texts > maxTexts {
		wrong = append(wrong, Problem{"answers", fmt.Sprintf("All text answers together can have at most %d characters.", maxTexts)})
	}
	for _, id := range slices.Sorted(maps.Keys(left)) {
		add(id, "The form has no such field.")
	}
	return kept, wrong
}

// Answers are the answers to a form as they are shown, with the questions.
type Answers struct {
	Version string   `json:"form_version"`
	Answers []Answer `json:"answers"`
}

// Answer is the answer to one question.
type Answer struct {
	ID    string `json:"field_id"`
	Label string `json:"label"`
	Type  string `json:"type"`
	Value any    `json:"value"` // nil: not answered
}

// Show returns every field of the form with its answer.
func (f Form) Show(values map[string]any) Answers {
	all := Answers{f.Version(), []Answer{}}
	for _, field := range f.Fields {
		all.Answers = append(all.Answers, Answer{field.ID, field.Label, field.Type, values[field.ID]})
	}
	return all
}

// The two joiners are invisible, but Persian and other languages, and many emoji, need them.
var joiners = strings.NewReplacer("\u200c", "", "\u200d", "")

func blank(s string) bool { return !legible.Some(s) }

// readable accepts text with several lines. Characters that change how the text around them is shown are refused,
// because a releaser decides by what they read.
func readable(s string, longest int) bool {
	return utf8.RuneCountInString(s) <= longest && !strings.ContainsFunc(joiners.Replace(s), func(r rune) bool {
		return !strings.ContainsRune("\n\r\t", r) && unicode.In(r, unicode.C, unicode.Zl, unicode.Zp)
	})
}

var lineMessage = fmt.Sprintf("Use 1 to %d visible characters in one line, without spaces at the start or end.", maxLabel)

func line(s string) bool {
	return !blank(s) && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\n\r\t") && readable(s, maxLabel)
}
