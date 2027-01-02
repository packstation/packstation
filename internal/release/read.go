package release

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// ErrNotFound means that there is no such release for this user. ErrNotInAudience means that the user can read the release,
// but not download it. ErrInactive means that it was revoked or has expired, and ErrPaused that it waits for a confirmation
// after a restore.
var (
	ErrNotFound      = errors.New("there is no such release")
	ErrNotInAudience = errors.New("the user is not in the audience of the release")
	ErrInactive      = errors.New("the release was revoked or has expired")
	ErrPaused        = errors.New("the release waits for a confirmation")
)

// The status of a release.
const (
	Active  = "active"
	Paused  = "paused"
	Revoked = "revoked"
	Expired = "expired"
)

// Statuses are all of them.
var Statuses = []string{Active, Paused, Revoked, Expired}

// Info is a release as it is shown.
type Info struct {
	ID           string                 `json:"id"`
	Submission   string                 `json:"submission_id"`
	Status       string                 `json:"status"`
	Downloadable bool                   `json:"downloadable"`
	Confirmable  bool                   `json:"confirmable"`
	Filename     string                 `json:"filename"`
	FileDate     *time.Time             `json:"file_modified_at"`
	Digest       submission.Digest      `json:"digest"`
	Bytes        int64                  `json:"bytes"`
	ScanWarning  *string                `json:"scan_warning"` // see policy.ScanWarning
	Uploader     access.Person          `json:"uploader"`
	Destination  string                 `json:"destination"`
	ReleasedAt   time.Time              `json:"released_at"`
	ExpiresAt    time.Time              `json:"expires_at"`
	RevokedAt    *time.Time             `json:"revoked_at"`
	RevokedFor   **string               `json:"revocation_reason,omitempty"` // left out in a list, where long ones would fill the memory
	*Decision                           // nil without releases:read
	ReleasedTo   *submission.ReleasedTo `json:"released_to,omitempty"` // only for the uploader

	audience *workflow.Audience // nil if the user must not see it
	rank     int                // see Position
	all      workflow.Audience  // only for checkSelf
}

// Decision is who released a file, to whom and why.
type Decision struct {
	Audience      *submission.Audience `json:"audience"`
	Evaluation    string               `json:"evaluation_id"`
	PolicyVersion string               `json:"policy_version"`
	ReleasedBy    *access.Person       `json:"released_by"`
	PolicyRule    *string              `json:"policy_rule"`
	SelfRelease   bool                 `json:"self_release"`
	Reason        *string              `json:"reason"`
	Downloads     int64                `json:"download_count"`
	// Compliance has the answers of the releaser: left out in a list, where long answers would fill the memory, and null if a
	// rule of the policy released the file.
	Compliance **compliance.Answers `json:"compliance,omitempty"`

	authorization string
}

// Position is where a page of the list ends.
type Position struct {
	Rank int       `json:"rank,omitempty"` // only for the list of what somebody received
	Time time.Time `json:"time"`
	ID   string    `json:"id"`
}

// Position returns the position of a release in the list.
func (i Info) Position() Position { return Position{i.rank, i.ReleasedAt, i.ID} }

// The tables that all queries for releases use, and what they make of them. A release that has expired counts as such at
// once, and not only when the system has recorded it.
const (
	tables = `releases r JOIN authorizations z ON z.id = r.authorization_id JOIN evaluations v ON v.id = z.evaluation_id
		JOIN submissions s ON s.id = r.submission_id JOIN objects o ON o.submission_id = s.id`
	status  = "CASE WHEN r.status IN ('active', 'paused') AND r.expires_at <= clock_timestamp() THEN 'expired' ELSE r.status END"
	endTime = "CASE WHEN r.status = 'revoked' THEN r.status_changed_at ELSE r.expires_at END" // in the future if it has not
	here    = "'" + access.Central + "' = ANY (v.destinations)"
)

// inAudience is the condition for users who can download a release while it is active. No role has a part in it, and neither
// has another account of the same person, except that a group may not count for the releaser. For a list, recipients has the
// same rule.
func inAudience(user access.User, args pgx.NamedArgs) string {
	args["audience_user"], args["audience_groups"] = user.ID, append([]string{}, user.Groups...) // not null
	return `(v.audience->'uploader' = 'true' AND s.uploader = @audience_user OR v.audience->'users' ? @audience_user OR v.audience->'groups' ?| @audience_groups AND (NOT z.not_by_group OR ` + user.IsNot("z.releaser", args) + `))`
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Filter selects releases.
type Filter struct {
	Submission   string // its releases
	Filename     string // a part of it
	Statuses     []string
	Downloadable bool
	Received     bool  // with the user in the audience, also those that have ended
	Current      *bool // whether it has not ended, or not long ago: see submission.CurrentTime
	Releasable   bool  // of files that the user may release
}

// parts is the table of recipients in parts, without what is stored as expired. live: has not ended yet. shown: the status
// that a user sees. rank: see Position.
const parts = `(VALUES ('active', true, 'active', 0), ('paused', true, 'paused', 1), ('active', false, 'expired', 2), ('paused', false, 'expired', 2),
	('revoked', false, 'revoked', 2)) part (status, live, shown, rank)`

// recipients is a query for one page of the releases that somebody received, from the table that is only for this. It has the
// ID and the rank of each one: what can be downloaded comes first, and what has ended last. A person can have received very
// many, so it reads only the first ones of each recipient and part, in the order of an index. The time is the same for all
// parts, so that a release that expires now is in one of them only.
func (f Filter) recipients(user access.User, args pgx.NamedArgs) string {
	who := []string{"user:" + user.ID}
	for _, g := range user.Groups {
		who = append(who, "group:"+g)
	}
	args["recipients"], args["statuses"] = who, f.Statuses
	where := " AND (c.not_for IS NULL OR " + user.IsNot("c.not_for", args) + ")"
	if f.Downloadable {
		where += " AND c.status = 'active' AND c.ends_at > statement_timestamp() AND c.destination = '" + access.Central + "'"
	}
	if f.Filename != "" {
		args["filename"] = database.Contains(f.Filename)
		where += " AND c.filename ILIKE @filename"
	}
	if f.Current != nil {
		args["current_time"] = submission.CurrentTime.Seconds()
		is := map[bool]string{true: ">", false: "<="}[*f.Current]
		where += " AND c.ends_at " + is + " statement_timestamp() - make_interval(secs => @current_time)"
	}
	if f.Submission != "" {
		args["submission"] = f.Submission
		where += " AND (c.released_at, c.release_id) IN (SELECT released_at, id FROM releases WHERE submission_id = @submission)"
	}
	if f.Releasable {
		where += " AND EXISTS (SELECT FROM releases r JOIN submissions s ON s.id = r.submission_id WHERE r.id = c.release_id AND " + user.WhereReleasable(args) + ")"
	}
	const order = " ORDER BY c.released_at DESC, c.release_id DESC LIMIT @limit"
	next := func(rank string) string { // after the position, as a range of the index
		return " AND (c.released_at, c.release_id) < (CASE WHEN " + rank + " = @after_rank THEN @after_time::timestamptz ELSE 'infinity' END, @after_id)"
	}
	status := func(shown string) string {
		if len(f.Statuses) == 0 {
			return ""
		}
		return " AND " + shown + " = ANY (@statuses)"
	}
	var all string
	if f.Current != nil && *f.Current && !f.Downloadable {
		// Few of all releases are current, and an index has them by the time of their end.
		all = `SELECT c.* FROM (SELECT c.release_id, c.released_at, CASE WHEN c.status IN ('active', 'paused') AND c.ends_at <= statement_timestamp() THEN 'expired' ELSE c.status END AS shown
				FROM release_recipients c WHERE c.recipient = ANY (@recipients)` + where + `) c`
		all = "SELECT c.release_id, c.released_at, CASE c.shown WHEN 'active' THEN 0 WHEN 'paused' THEN 1 ELSE 2 END AS rank FROM (" + all + ") c WHERE true" + status("c.shown")
		all = "SELECT c.* FROM (" + all + ") c WHERE c.rank >= @after_rank" + next("c.rank")
	} else {
		all = `SELECT c.release_id, c.released_at, part.rank FROM unnest(@recipients::text[]) who CROSS JOIN ` + parts + ` CROSS JOIN LATERAL (
				SELECT c.release_id, c.released_at FROM release_recipients c WHERE c.recipient = who AND c.status <> 'expired' AND c.status = part.status
				AND (c.status <> 'revoked' AND c.ends_at > statement_timestamp()) = part.live` + where + next("part.rank") + order + `) c
			WHERE part.rank >= @after_rank` + status("part.shown") + `
			UNION ALL SELECT c.release_id, c.released_at, 2 FROM unnest(@recipients::text[]) who CROSS JOIN LATERAL (
				SELECT c.release_id, c.released_at FROM release_recipients c WHERE c.recipient = who AND c.status = 'expired'` + where + next("2") + order + `) c
			WHERE true` + status("'expired'")
	}
	return "SELECT c.release_id, c.rank FROM (SELECT DISTINCT * FROM (" + all + ") c) c ORDER BY c.rank, c.released_at DESC, c.release_id DESC LIMIT @limit"
}

// from is the part of a query that finds the releases r that user can download, and those that they can read with
// releases:read. The rights are in a query of their own that asks for one release at a time. In a join, PostgreSQL would
// expect the wrong number of releases, and read millions of files and authorizations for one page. args needs a limit and a
// position, see position. order is for a page, and empty to count.
func (f Filter) from(ctx context.Context, db querier, user access.User, args pgx.NamedArgs, order string) (string, error) {
	files, few := "", false
	if f.Submission == "" {
		var err error
		right := access.ReleasesRead
		if f.Releasable {
			right = access.SubmissionsRelease
		}
		if files, few, err = user.From(ctx, db, args, right); err != nil {
			return "", err
		}
	}
	file, joined, where := " FROM submissions s WHERE s.id = r.submission_id", "", "true"
	if f.Filename != "" {
		args["filename"] = database.Contains(f.Filename)
		file, joined, where = "", " JOIN submissions s ON s.id = r.submission_id", "s.filename ILIKE @filename"
	}
	rights := "(" + user.Where(args, access.ReleasesRead) + " OR " + shown(Active) + ` AND EXISTS (SELECT FROM authorizations z JOIN evaluations v ON v.id = z.evaluation_id
		WHERE z.id = r.authorization_id AND ` + here + " AND " + inAudience(user, args) + "))"
	if f.Releasable {
		rights += " AND " + user.WhereReleasable(args)
	}
	if f.Submission != "" {
		args["submission"] = f.Submission
		where += " AND r.submission_id = @submission"
	}
	if len(f.Statuses) > 0 {
		where += " AND " + shown(f.Statuses...)
	}
	if f.Current != nil {
		args["current"], args["current_time"] = *f.Current, submission.CurrentTime.Seconds()
		where += " AND (" + endTime + " > statement_timestamp() - make_interval(secs => @current_time)) = @current"
	}
	if !few && joined == "" {
		// The status and the order come first, and the rights for one release after another until the page is full. In one
		// query, PostgreSQL expects to check the rights also of all releases with another status on the way. To avoid that, it
		// checks those of every active release, and sorts them.
		return "(SELECT * FROM releases r WHERE " + where + order + ") r WHERE (SELECT " + rights + file + ")", nil
	}
	if !few {
		return "releases r" + joined + " WHERE " + where + " AND (SELECT " + rights + file + ")", nil
	}
	// Start from the few files.
	inside := "(SELECT r.id, r.released_at FROM " + files + " CROSS JOIN LATERAL (SELECT * FROM releases r WHERE r.submission_id = s.id OFFSET 0) r WHERE " + where
	if f.Releasable {
		return inside + " AND " + rights + ") r WHERE true", nil
	}
	// What the user received from others can be outside the limit. It is in the table for that.
	received := f
	received.Downloadable = true
	return inside + `
		UNION SELECT r.id, r.released_at FROM (` + received.recipients(user, args) + ") c JOIN releases r ON r.id = c.release_id) r WHERE true", nil
}

// shown is the condition for releases with one of these statuses, as in status. It has constants and no CASE, so that
// PostgreSQL can use the partial indexes and knows how many there are.
func shown(statuses ...string) string {
	const over = "r.expires_at <= statement_timestamp()"
	any := []string{"false"}
	for _, s := range statuses {
		switch s {
		case Active, Paused:
			// Nearly all with this status have not ended. PostgreSQL would take the two for independent, expect a few releases
			// and read all of them. It has no estimate for coalesce.
			any = append(any, "r.status = '"+s+"' AND coalesce(NOT "+over+", false)")
		case Revoked:
			any = append(any, "r.status = 'revoked'")
		case Expired: // also without a record of it
			any = append(any, "r.status = 'expired'", "r.status IN ('active', 'paused') AND "+over)
		}
	}
	return "(" + strings.Join(any, " OR ") + ")"
}

// Count returns how many releases List would return in all.
func (m *Releases) Count(ctx context.Context, user access.User, f Filter) (n int64, err error) {
	args := position(nil)
	args["limit"] = nil
	from, err := f.from(ctx, m.DB, user, args, "")
	if err != nil {
		return 0, fmt.Errorf("count releases: %w", err)
	}
	if err := m.DB.QueryRow(ctx, "SELECT count(*) FROM "+from, database.OwnPlan, args).Scan(&n); err != nil {
		return 0, fmt.Errorf("count releases: %w", err)
	}
	return n, nil
}

// List returns these releases, newest first. With Received, those that can be downloaded come before all others, and paused
// ones before those that have ended. after is nil for the first page.
func (m *Releases) List(ctx context.Context, user access.User, f Filter, after *Position, limit int) ([]Info, error) {
	if !f.Received && !user.Can(access.ReleasesRead) {
		f.Downloadable = true
	}
	if f.Received || f.Downloadable {
		return m.received(ctx, user, f, after, limit)
	}
	args := position(after)
	args["limit"] = limit
	const order = " ORDER BY r.released_at DESC, r.id DESC"
	from, err := f.from(ctx, m.DB, user, args, order)
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	sql := "SELECT r.id, 0 FROM " + from
	if after != nil {
		sql += " AND (r.released_at, r.id) < (@after_time, @after_id)"
	}
	return m.page(ctx, user, sql+order+" LIMIT @limit", args, readable)
}

// received is List for what somebody received.
func (m *Releases) received(ctx context.Context, user access.User, f Filter, after *Position, limit int) ([]Info, error) {
	args := position(after)
	args["limit"] = limit
	return m.page(ctx, user, f.recipients(user, args), args, inAudience)
}

// position returns the values for the position where the page before ended, nil for the first page.
func position(after *Position) pgx.NamedArgs {
	if after == nil {
		return pgx.NamedArgs{"after_rank": -1, "after_time": nil, "after_id": ""}
	}
	return pgx.NamedArgs{"after_rank": after.Rank, "after_time": after.Time, "after_id": after.ID}
}

// readable is the condition for the releases that Read returns to user.
func readable(user access.User, args pgx.NamedArgs) string {
	return "(" + inAudience(user, args) + " OR " + user.Where(args, access.ReleasesRead) + ")"
}

// page reads the releases that sql finds, with their ranks and in its order. It is a query of its own, because PostgreSQL
// expects the columns with a check of rights to cost so much that it doesn't look for a fast way to find the releases.
// allowed is checked again for each one.
func (m *Releases) page(ctx context.Context, user access.User, sql string, args pgx.NamedArgs, allowed func(access.User, pgx.NamedArgs) string) ([]Info, error) {
	rows, err := m.DB.Query(ctx, sql, database.OwnPlan, args)
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	var ids []string
	ranks := map[string]int{}
	var id string
	var rank int
	if _, err := pgx.ForEachRow(rows, []any{&id, &rank}, func() error { ids, ranks[id] = append(ids, id), rank; return nil }); err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return m.read(ctx, user, ids, ranks, allowed)
}

// read reads these releases, in this order. The status is not checked again: a page without one that has ended in between
// would look like the last page.
func (m *Releases) read(ctx context.Context, user access.User, ids []string, ranks map[string]int, allowed func(access.User, pgx.NamedArgs) string) ([]Info, error) {
	args := pgx.NamedArgs{"ids": ids}
	all, err := read(ctx, m.DB, user, pgx.QueryExecModeCacheStatement, args, "r.id = ANY (@ids) AND "+allowed(user, args))
	if err != nil {
		return nil, err
	}
	for i := range all {
		all[i].rank = ranks[all[i].ID]
	}
	slices.SortFunc(all, func(a, b Info) int { return cmp.Compare(slices.Index(ids, a.ID), slices.Index(ids, b.ID)) })
	return all, nil
}

// Read returns a release for its audience and for users with releases:read, whatever its status is.
func (m *Releases) Read(ctx context.Context, db querier, user access.User, id string) (Info, error) {
	args := pgx.NamedArgs{"id": id}
	all, err := read(ctx, db, user, pgx.QueryExecModeCacheStatement, args, "r.id = @id AND "+readable(user, args))
	if err != nil {
		return Info{}, err
	}
	if len(all) == 0 {
		return Info{}, ErrNotFound
	}
	var why *string // a submission whose release was revoked never leaves that state
	if all[0].RevokedAt != nil {
		if err := db.QueryRow(ctx, "SELECT state_reason FROM submissions WHERE id = $1", all[0].Submission).Scan(&why); err != nil {
			return Info{}, fmt.Errorf("read release: %w", err)
		}
	}
	all[0].RevokedFor = &why
	if d := all[0].Decision; d != nil {
		answers, err := compliance.Of(ctx, db, compliance.Approval, d.authorization)
		if err != nil {
			return Info{}, err
		}
		d.Compliance = &answers
	}
	return all[0], nil
}

func read(ctx context.Context, db querier, user access.User, mode pgx.QueryExecMode, args pgx.NamedArgs, condition string) ([]Info, error) {
	rows, err := db.Query(ctx, `
		SELECT r.id, s.id, `+status+`, `+here+" AND "+inAudience(user, args)+`, `+status+" = 'paused' AND "+user.WhereReleasable(args)+`, s.filename, s.file_modified_at, o.digest, o.bytes, `+policy.ScanWarning+`, `+access.PersonColumns("u")+`,
			v.destinations[1], r.released_at, r.expires_at, CASE WHEN r.status = 'revoked' THEN r.status_changed_at END, `+user.Where(args, access.ReleasesRead)+`,
			v.audience, v.id, v.policy_version, `+access.PersonColumns("p")+`, z.policy_rule, z.own_upload, z.reason, r.downloads, z.id
		FROM `+tables+` JOIN users u ON u.id = s.uploader LEFT JOIN users p ON p.id = z.releaser WHERE `+condition, mode, args)
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Info, error) { return scan(row, user) })
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	if err := checkSelf(ctx, db, user, all); err != nil {
		return nil, err
	}
	var to []*workflow.Audience
	for _, i := range all {
		to = append(to, i.audience)
	}
	named, err := submission.Named(ctx, db, to)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Decision != nil {
			all[i].Audience = named[i]
		}
		if all[i].Uploader.ID == user.ID {
			all[i].ReleasedTo = named[i].For(user.ID)
		}
	}
	return all, nil
}

// checkSelf corrects Confirmable: Confirm refuses a release that names the user. Only paused releases need more queries, and there
// are some only after a restore.
func checkSelf(ctx context.Context, db querier, user access.User, all []Info) error {
	var p *policy.Policy
	for n := range all {
		i := &all[n]
		if !i.Confirmable {
			continue
		}
		if p == nil {
			var err error
			if p, err = policy.Readable(ctx, db); err != nil {
				return err
			}
		}
		file, err := access.ReadFile(ctx, db, i.Submission)
		if err != nil {
			return err
		}
		err = toSelf(ctx, db, p, user, file, i.all)
		if err != nil && !errors.As(err, new(*SelfError)) {
			return err
		}
		i.Confirmable = err == nil
	}
	return nil
}

func scan(row pgx.CollectableRow, user access.User) (i Info, err error) {
	var member, full bool
	var uploader, releaser [4]*string
	var audience workflow.Audience
	var d Decision
	var version int
	err = row.Scan(&i.ID, &i.Submission, &i.Status, &member, &i.Confirmable, &i.Filename, &i.FileDate, &i.Digest.Value, &i.Bytes, &i.ScanWarning, &uploader[0], &uploader[1], &uploader[2], &uploader[3],
		&i.Destination, &i.ReleasedAt, &i.ExpiresAt, &i.RevokedAt, &full,
		&audience, &d.Evaluation, &version, &releaser[0], &releaser[1], &releaser[2], &releaser[3], &d.PolicyRule, &d.SelfRelease, &d.Reason, &d.Downloads, &d.authorization)
	if err != nil {
		return i, err
	}
	i.Digest.Algorithm = "sha256"
	i.Downloadable = member && i.Status == Active
	i.Uploader = *access.NewPerson(uploader[0], uploader[1], uploader[2], uploader[3])
	if full {
		d.PolicyVersion, d.ReleasedBy = fmt.Sprintf("policy-%d", version), access.NewPerson(releaser[0], releaser[1], releaser[2], releaser[3])
		i.Decision = &d
	}
	i.all = audience
	if full || i.Uploader.ID == user.ID {
		i.audience = &audience
	}
	return i, nil
}

// Content is what a download sends.
type Content struct {
	Submission string
	Key        string
	Filename   string
	Digest     string
	Bytes      int64
}

// Content returns what a download of user sends. The error is ErrNotFound, ErrNotInAudience, ErrInactive or ErrPaused if they cannot
// download it, and then the submission is there if the release exists.
func (m *Releases) Content(ctx context.Context, db querier, user access.User, id string) (c Content, err error) {
	args := pgx.NamedArgs{"id": id}
	sql := "SELECT s.id, r.storage_key, s.filename, o.digest, o.bytes, " + inAudience(user, args) + " AND " + here + ", " + user.Where(args, access.ReleasesRead) + ", " +
		status + " FROM " + tables + " WHERE r.id = @id"
	rows, err := db.Query(ctx, sql, args)
	if err != nil {
		return c, fmt.Errorf("read release: %w", err)
	}
	var member, reader bool
	var now string
	n := 0
	_, err = pgx.ForEachRow(rows, []any{&c.Submission, &c.Key, &c.Filename, &c.Digest, &c.Bytes, &member, &reader, &now}, func() error { n++; return nil })
	switch {
	case err != nil:
		return c, fmt.Errorf("read release: %w", err)
	case n == 0 || !member && !reader:
		return c, ErrNotFound
	case now == Revoked || now == Expired:
		return c, ErrInactive
	case !member:
		return c, ErrNotInAudience
	case now != Active:
		return c, ErrPaused
	}
	return c, nil
}
