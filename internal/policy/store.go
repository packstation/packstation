package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/workflow"
)

// ErrOutdated means that another version is in force than the one to replace.
var ErrOutdated = errors.New("another version of the policy is in force")

// Version is a saved policy. It never changes.
type Version struct {
	Number   int
	Document string // as it was saved, comments included
	SavedAt  time.Time
	SavedBy  *access.Person // nil: the first policy of the installation, or the same one again after a restore
}

// Name is how the API and the audit trail call the version.
func (v Version) Name() string { return fmt.Sprintf("policy-%d", v.Number) }

type rower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Current returns the policy in force.
func Current(ctx context.Context, db rower) (Version, error) {
	var v Version
	var by, name, source, username *string
	err := db.QueryRow(ctx, `
		SELECT p.version, p.document, p.created_at, `+access.PersonColumns("u")+`
		FROM policy_versions p LEFT JOIN users u ON u.id = p.created_by ORDER BY p.version DESC LIMIT 1`).
		Scan(&v.Number, &v.Document, &v.SavedAt, &by, &name, &source, &username)
	if errors.Is(err, pgx.ErrNoRows) {
		return Version{}, errors.New("there is no policy: run packstation init")
	}
	if err != nil {
		return Version{}, fmt.Errorf("read policy: %w", err)
	}
	v.SavedBy = access.NewPerson(by, name, source, username)
	return v, nil
}

// Save puts a document in force in place of the version replaces, and records it. The error is an *InvalidError if
// the document is not a policy, and ErrOutdated if another version is in force. For the first policy, replaces is 0.
func Save(ctx context.Context, tx pgx.Tx, document string, replaces int, by audit.Source) (Version, error) {
	if _, err := Parse(document); err != nil {
		return Version{}, err
	}
	createdBy := ""
	if by.Actor.Type == audit.User {
		createdBy = by.Actor.ID
	}
	// A save adds the next number, so of two saves that replace the same one, the second finds its number taken.
	tag, err := tx.Exec(ctx, `
		INSERT INTO policy_versions (version, document, created_by)
		SELECT $1::integer + 1, $2, nullif($3, '') WHERE $1 = (SELECT coalesce(max(version), 0) FROM policy_versions)
		ON CONFLICT (version) DO NOTHING`, replaces, document, createdBy)
	if err != nil {
		return Version{}, fmt.Errorf("save policy: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Version{}, ErrOutdated
	}
	v, err := Current(ctx, tx)
	if err != nil {
		return Version{}, err
	}
	return v, audit.Record(ctx, tx, audit.Event{
		Source: by, Action: "policy.save", Result: audit.OK, Details: map[string]any{"policy_version": v.Name()},
	})
}

// Check is Parse for a document that is meant to be saved. It also refuses names that no group and no scanner can have:
// a rule with one would never apply, or always, and nothing would tell. Parse does not, because a saved policy has to stay
// readable when a group is gone.
func Check(ctx context.Context, db rower, document string) (*Policy, error) {
	if !utf8.ValidString(document) {
		return nil, &InvalidError{[]Problem{{Message: "The document is not UTF-8."}}}
	}
	p, err := Parse(document)
	if err != nil {
		return nil, err
	}
	var e InvalidError
	for i, s := range p.Scanners.Required {
		if !component.ValidName(s) {
			e.add(fmt.Sprintf("scanners.required[%d]", i), "The name of a scanner has 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and starts with a letter or digit.")
		}
	}
	for i, r := range p.Rules {
		for _, list := range []struct {
			field string
			names []string
		}{{"uploaderGroups", r.UploaderGroups}, {"audienceGroups", r.AudienceGroups}} {
			for j, name := range list.names {
				wrong, err := access.NameProblem(ctx, db, name)
				if err != nil {
					return nil, err
				}
				if wrong != nil {
					text := wrong.Error()
					e.add(fmt.Sprintf("rules[%d].%s[%d]", i, list.field, j), strings.ToUpper(text[:1])+text[1:]+".")
				}
			}
		}
	}
	if len(e.Problems) > 0 {
		return nil, &e
	}
	return p, nil
}

// Init saves the first policy, unless there is one already.
func Init(ctx context.Context, tx pgx.Tx, by audit.Source) error {
	if _, err := Save(ctx, tx, First, 0, by); !errors.Is(err, ErrOutdated) {
		return err
	}
	return nil
}

// Skip puts the policy in force once more, under a number that is n higher, so that none in between is ever given out. It
// returns the names of both versions, or nothing if there is no policy.
func Skip(ctx context.Context, tx pgx.Tx, n int) (before, after string, err error) {
	var from, to Version
	err = tx.QueryRow(ctx, `
		INSERT INTO policy_versions (version, document)
		SELECT version + $1, document FROM policy_versions ORDER BY version DESC LIMIT 1
		RETURNING version - $1, version`, n).Scan(&from.Number, &to.Number)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("skip policy versions: %w", err)
	}
	return from.Name(), to.Name(), nil
}

// CurrentEvaluation is the SQL for the current evaluation of a submission: the last one of the requested audience.
// Everything that needs it uses this. The time of an evaluation does not say which one is last, because a clock can step
// back.
func CurrentEvaluation(submission string) string {
	return "(SELECT * FROM evaluations WHERE submission_id = " + submission + " AND NOT for_release ORDER BY seq DESC LIMIT 1)"
}

// Preview is what would happen to the files that wait for a release.
type Preview struct {
	Outcomes  map[Outcome]int `json:"outcomes"`
	ScanAgain int             `json:"scan_again"` // of those that are Indeterminate
}

// Preview applies the policy to the files that wait for a release, at the given time. It changes nothing.
func (p *Policy) Preview(ctx context.Context, db *pgxpool.Pool, at time.Time) (*Preview, error) {
	rows, err := db.Query(ctx, "SELECT name FROM groups WHERE starts_with(name, 'local:')")
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	local, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	members, err := access.Members(ctx, db, slices.Concat(local, p.Groups()))
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	// The results are those of the current evaluation.
	rows, err = db.Query(ctx, `
		SELECT s.id, s.uploader, s.uploader_groups, s.uploader_groups_unknown, s.requested_audience, s.requested_destinations,
			v.id, j.scanner, v.verdict, v.finished_at, v.signature_time, cardinality(v.coverage_gaps) > 0, `+ReadHistory+`
		FROM submissions s
		LEFT JOIN LATERAL `+CurrentEvaluation("s.id")+` c ON true
		LEFT JOIN evaluation_evidence ee ON ee.evaluation_id = c.id
		LEFT JOIN evidence v ON v.id = ee.evidence_id
		LEFT JOIN jobs j ON j.id = v.job_id
		WHERE s.state = ANY ($1) ORDER BY s.id`, []workflow.State{workflow.PendingRelease, workflow.ReleaseFailed})
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	defer rows.Close()
	all := &Preview{Outcomes: map[Outcome]int{AllowAutomatic: 0, RequireApproval: 0, Deny: 0, Indeterminate: 0}}
	last, in, history := "", Input{}, History{}
	done := func() {
		if last == "" {
			return
		}
		d := p.Evaluate(in)
		switch next, _ := d.Next(history); next {
		case Wait:
			all.Outcomes[RequireApproval]++
		case ScanAgain:
			all.ScanAgain++
			fallthrough
		default:
			all.Outcomes[d.Outcome]++
		}
	}
	for rows.Next() {
		next := Input{At: at, Members: members}
		var submission string
		var evidence, scanner, verdict *string
		var finished, signatures *time.Time
		var gaps *bool
		var h History
		if err := rows.Scan(&submission, &next.Uploader, &next.UploaderGroups, &next.UploaderGroupsUnknown, &next.Audience, &next.Destinations,
			&evidence, &scanner, &verdict, &finished, &signatures, &gaps, &h.Restored, &h.Released, &h.Decided, &h.Repeated); err != nil {
			return nil, fmt.Errorf("preview policy: %w", err)
		}
		if submission != last {
			done()
			last, in, history = submission, next, h
		}
		if evidence != nil {
			in.Evidence = append(in.Evidence, Evidence{*evidence, *scanner, *verdict, *finished, signatures, *gaps})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	done()
	return all, nil
}
