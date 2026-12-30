package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/workflow"
)

var (
	// ErrNone means that packstation init has not run.
	ErrNone = errors.New("there is no policy: run packstation init")
	// ErrOutdated means that another version is in force than the one to replace.
	ErrOutdated = errors.New("another version of the policy is in force")
	// ErrBusy means that evaluations with the policy in force did not end in time. Nothing was saved.
	ErrBusy = errors.New("the policy is in use")
)

// policyLock is the advisory lock on the policy in force. Whoever decides with it shares the lock until the decision is
// saved, and a save needs it alone. So nothing is decided by the old policy after a save. The number has no meaning.
const policyLock = 7225_8475

// saveWait is how long a save waits for the lock. Meanwhile, new evaluations wait too.
var saveWait = "5s"

// Version is a saved policy. It never changes.
type Version struct {
	Number   int
	Settings int    // the number of the first version with the same settings: only comments or the layout differ
	Document string // as it was saved, comments included
	SavedAt  time.Time
	SavedBy  *access.Person // nil: the first policy of the installation, or the same one again after a restore
}

// Name is how the API and the audit trail call the version.
func (v Version) Name() string { return fmt.Sprintf("policy-%d", v.Number) }

// Reader is a connection to the database, a pool or a transaction.
type Reader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// InForce returns the policy in force, and no other one comes into force before the transaction ends. A lock on a
// submission comes first.
func InForce(ctx context.Context, tx pgx.Tx) (Version, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", policyLock); err != nil {
		return Version{}, fmt.Errorf("lock policy: %w", err)
	}
	return Current(ctx, tx)
}

// Current returns the policy in force at this moment.
func Current(ctx context.Context, db Reader) (Version, error) {
	var v Version
	var by, name, source, username *string
	err := db.QueryRow(ctx, `
		SELECT p.version, coalesce(p.same_as, p.version), p.document, p.created_at, `+access.PersonColumns("u")+`
		FROM policy_versions p LEFT JOIN users u ON u.id = p.created_by ORDER BY p.version DESC LIMIT 1`).
		Scan(&v.Number, &v.Settings, &v.Document, &v.SavedAt, &by, &name, &source, &username)
	if errors.Is(err, pgx.ErrNoRows) {
		return Version{}, ErrNone
	}
	if err != nil {
		return Version{}, fmt.Errorf("read policy: %w", err)
	}
	v.SavedBy = access.NewPerson(by, name, source, username)
	return v, nil
}

// Save puts a document in force in place of the version replaces, and records it. If this document is in force already,
// nothing changes, whatever replaces says: the answer to an earlier request can have been lost. The error is an
// *InvalidError if Check refuses the document, ErrOutdated if another version is in force, or ErrBusy.
//
// It does not evaluate the files that wait, see WhereOutdated.
func Save(ctx context.Context, tx pgx.Tx, document string, replaces int, by audit.Source) (Version, error) {
	_, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+saveWait+"'")
	if err == nil {
		_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", policyLock)
	}
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.Code == "55P03" { // lock_not_available
		return Version{}, ErrBusy
	}
	if err == nil {
		_, err = tx.Exec(ctx, "SET LOCAL lock_timeout TO DEFAULT")
	}
	if err != nil {
		return Version{}, fmt.Errorf("lock policy: %w", err)
	}
	p, err := Check(ctx, tx, document)
	if err != nil {
		return Version{}, err
	}
	now, err := Current(ctx, tx)
	if err != nil || now.Document == document {
		return now, err
	}
	var sameAs *int
	if before, err := Parse(now.Document); err == nil && reflect.DeepEqual(before, p) {
		sameAs = &now.Settings
	}
	return add(ctx, tx, document, replaces, sameAs, by)
}

func add(ctx context.Context, tx pgx.Tx, document string, replaces int, sameAs *int, by audit.Source) (Version, error) {
	createdBy := ""
	if by.Actor.Type == audit.User {
		createdBy = by.Actor.ID
	}
	// A save adds the next number, so of two saves that replace the same one, the second finds its number taken.
	tag, err := tx.Exec(ctx, `
		INSERT INTO policy_versions (version, document, created_by, same_as)
		SELECT $1::integer + 1, $2, nullif($3, ''), $4 WHERE $1 = (SELECT coalesce(max(version), 0) FROM policy_versions)
		ON CONFLICT (version) DO NOTHING`, replaces, document, createdBy, sameAs)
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

// Check is Parse for a document that is meant to be saved. It also refuses names that no group, no scanner and no
// destination can have: a rule with one would never apply, or always, and nothing would tell. Parse does not, because a
// saved policy has to stay readable when a group or a destination is gone.
func Check(ctx context.Context, db Reader, document string) (*Policy, error) {
	if !utf8.ValidString(document) {
		return nil, &InvalidError{[]Problem{{Message: "The document is not UTF-8."}}}
	}
	p, err := Parse(document)
	if err != nil {
		return nil, err
	}
	var e InvalidError
	for _, s := range p.Scanners() {
		if !component.ValidName(s) {
			e.add("scanners."+s, "The name of a scanner has 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and starts with a letter or digit.")
		}
	}
	for i, r := range p.Rules {
		for j, name := range r.Destinations {
			if name != access.Central {
				e.add(fmt.Sprintf("rules[%d].to.destinations[%d]", i, j), "There is no such destination.")
			}
		}
		for _, list := range []struct {
			field string
			names []string
		}{{"from.groups", r.UploaderGroups}, {"to.groups", r.AudienceGroups}} {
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
	if _, err := add(ctx, tx, First, 0, nil, by); !errors.Is(err, ErrOutdated) {
		return err
	}
	return nil
}

// Skip puts the policy in force once more, under a number that is n higher, so that none in between is ever given out. It
// returns the names of both versions, or nothing if there is no policy. The new one counts as other settings, so every file
// that waits is evaluated again, and an ID of an evaluation from before a restore does not release it: a decision that
// came after the backup, such as a reject, can be lost.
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

// Rounds is the SQL for how many evaluations in a row before this one were INDETERMINATE with these settings, see History.
func Rounds(submission, evaluation, settings string) string {
	return "(SELECT count(*) FROM (SELECT bool_and(outcome = 'INDETERMINATE' AND " + Settings("policy_version") + " = " + settings + ") OVER (ORDER BY seq DESC) AS still FROM evaluations WHERE submission_id = " +
		submission + " AND NOT for_release AND id <> " + evaluation + ") before WHERE still)"
}

// WhereMalware is the SQL condition for a submission s that has ended because a scanner found malware, and not because a
// person rejected it. That evaluation is always the last one. PostgreSQL can begin with these few files: they have an index.
var WhereMalware = "(s.state = '" + string(workflow.Rejected) + "' AND EXISTS (SELECT FROM evaluations e WHERE e.submission_id = s.id AND e.reason_code = '" + malicious + "' AND NOT e.for_release))"

// Settings is the SQL for the number of the first version with the same settings as this one.
func Settings(version string) string {
	return "(SELECT coalesce(same_as, version) FROM policy_versions WHERE version = " + version + ")"
}

// WhereOutdated is the SQL condition for a submission s that waits for a release and was not evaluated with the settings in
// force yet. Until then, nobody can release it, see release.Release.
var WhereOutdated = "s.state IN ('" + string(workflow.PendingRelease) + "', '" + string(workflow.ReleaseFailed) + "') AND (SELECT " + Settings("e.policy_version") +
	" FROM " + CurrentEvaluation("s.id") + " e) <> " + Settings("(SELECT max(version) FROM policy_versions)")

// Progress says how many files the policy in force has not reached yet.
type Progress struct {
	Evaluate int `json:"files_to_evaluate"`
	// It needs new results of them. This also counts new files of somebody whose files stop the scanner: their scans come after
	// the others too, and with a free worker nobody waits for long.
	Scan int `json:"files_to_scan"`
}

// ReadProgress returns the progress after the last save.
func ReadProgress(ctx context.Context, db Reader) (p Progress, err error) {
	err = db.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM submissions s WHERE `+WhereOutdated+`),
			(SELECT count(DISTINCT submission_id) FROM jobs WHERE later AND status IN ('waiting', 'running'))`).Scan(&p.Evaluate, &p.Scan)
	if err != nil {
		return p, fmt.Errorf("read progress of the policy: %w", err)
	}
	return p, nil
}

// WithoutWorker returns the required scanners that no registered worker has. Files wait for them.
func (p *Policy) WithoutWorker(ctx context.Context, db Reader) (missing []string, err error) {
	err = db.QueryRow(ctx, `
		SELECT ARRAY(SELECT scanner FROM unnest($1::text[]) WITH ORDINALITY r (scanner, n)
			WHERE NOT EXISTS (SELECT FROM components WHERE removed_at IS NULL AND scanner = ANY (scanners)) ORDER BY n)`, p.Scanners()).Scan(&missing)
	if err != nil {
		return nil, fmt.Errorf("find scanners without a worker: %w", err)
	}
	return missing, nil
}

// NoMalwareScanner reports whether nobody may be looking for malware: no required scanner has shown that it finds any, and one has
// shown that it does not, or a rule releases files without a person.
func (p *Policy) NoMalwareScanner(ctx context.Context, db interface {
	Reader
	component.Reader
},
) (bool, error) {
	workers, err := component.All(ctx, db)
	if err != nil {
		return false, err
	}
	var now time.Time
	if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return false, fmt.Errorf("read the time: %w", err)
	}
	missing := p.Automatic()
	for _, name := range p.Scanners() {
		if finds := findsMalware(name, workers, now); finds != nil {
			if *finds {
				return false, nil
			}
			missing = true
		}
	}
	return missing, nil
}

// findsMalware says what the workers in contact have said about a scanner, or all workers if none of them is. Any of them can get a
// file, so one no is a no. Nil: nobody has said anything yet.
func findsMalware(scanner string, workers []component.Component, now time.Time) (finds *bool) {
	workers = slices.DeleteFunc(slices.Clone(workers), func(w component.Component) bool { return !slices.Contains(w.Scanners, scanner) })
	if slices.ContainsFunc(workers, func(w component.Component) bool { return w.Heard(now) }) {
		workers = slices.DeleteFunc(workers, func(w component.Component) bool { return !w.Heard(now) })
	}
	for _, w := range workers {
		if said := w.Said[scanner].Malware; said != nil && (finds == nil || *finds) {
			finds = said
		}
	}
	return finds
}

// Preview is what would happen to the files that wait for a release.
type Preview struct {
	Outcomes      map[Outcome]int `json:"outcomes"`
	ScanAgain     int             `json:"scan_again"`     // of those that are Indeterminate
	UnknownGroups []RuleGroup     `json:"unknown_groups"` // see Policy.UnknownGroups
}

// RuleGroup is such a group in a rule.
type RuleGroup struct {
	Rule string `json:"rule"`
	access.UnknownGroup
}

// UnknownGroups returns the groups of deny rules that stop all automatic releases, see access.UnknownGroups.
func (p *Policy) UnknownGroups(ctx context.Context, db *pgxpool.Pool) ([]RuleGroup, error) {
	unknown, err := access.UnknownGroups(ctx, db, p.Groups())
	if err != nil {
		return nil, err
	}
	return p.denied(unknown), nil
}

// denied returns the unknown groups that a deny rule names.
func (p *Policy) denied(unknown []access.UnknownGroup) []RuleGroup {
	all := []RuleGroup{}
	for _, r := range p.Rules {
		for _, u := range unknown {
			if r.Action == deny && r.names(u.Group) {
				all = append(all, RuleGroup{r.Name, u})
			}
		}
	}
	return all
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
	unknownGroups, err := access.UnknownGroups(ctx, db, p.Groups())
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	// The results are those of the current evaluation.
	rows, err = db.Query(ctx, `
		SELECT s.id, s.uploader, s.uploader_groups, s.uploader_groups_unknown, `+access.UnknownSources+`, `+access.Prefixes+`, `+access.SeveralSources+`, s.requested_audience, s.requested_destinations,
			v.id, j.scanner, v.verdict, v.finished_at, v.signature_time, cardinality(v.coverage_gaps) > 0, `+ReadHistory+`
		FROM submissions s JOIN users w ON w.id = s.uploader
		LEFT JOIN LATERAL `+CurrentEvaluation("s.id")+` c ON true
		LEFT JOIN evaluation_evidence ee ON ee.evaluation_id = c.id
		LEFT JOIN evidence v ON v.id = ee.evidence_id
		LEFT JOIN jobs j ON j.id = v.job_id
		WHERE s.state = ANY ($1) ORDER BY s.id`, []workflow.State{workflow.PendingRelease, workflow.ReleaseFailed})
	if err != nil {
		return nil, fmt.Errorf("preview policy: %w", err)
	}
	defer rows.Close()
	all := &Preview{Outcomes: map[Outcome]int{AllowAutomatic: 0, RequireApproval: 0, Deny: 0, Indeterminate: 0}, UnknownGroups: p.denied(unknownGroups)}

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
		next := Input{At: at, Members: members, UnknownGroups: unknownGroups}
		var submission string
		var evidence, scanner, verdict *string
		var finished, signatures *time.Time
		var gaps *bool
		var h History
		if err := rows.Scan(&submission, &next.Uploader, &next.UploaderGroups, &next.UploaderGroupsUnknown, &next.UploaderSources, &next.Prefixes, &next.SeveralSources, &next.Audience, &next.Destinations,
			&evidence, &scanner, &verdict, &finished, &signatures, &gaps, &h.Refused, &h.Restored, &h.Released, &h.Decided, &h.Away); err != nil {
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
