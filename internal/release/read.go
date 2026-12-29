package release

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/compliance"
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
	Digest       submission.Digest      `json:"digest"`
	Bytes        int64                  `json:"bytes"`
	Uploader     access.Person          `json:"uploader"`
	Destinations []Destination          `json:"destinations"`
	ReleasedAt   time.Time              `json:"released_at"`
	ExpiresAt    time.Time              `json:"expires_at"`
	*Decision                           // nil without releases:read
	ReleasedTo   *submission.ReleasedTo `json:"released_to,omitempty"` // only for the uploader

	audience *workflow.Audience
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

// Destination is a place where a release can be downloaded.
type Destination struct {
	Name        string     `json:"name"`
	AvailableAt *time.Time `json:"available_at"`
	RemovedAt   *time.Time `json:"removed_at"`
}

// Position is where a page of the list ends.
type Position struct {
	Time time.Time `json:"time"`
	ID   string    `json:"id"`
}

// Position returns the position of a release in the list.
func (i Info) Position() Position { return Position{i.ReleasedAt, i.ID} }

// The tables that all queries for releases use, and what they make of them. A release that has expired counts as such at
// once, and not only when the system has recorded it.
const (
	tables = `releases r JOIN authorizations z ON z.id = r.authorization_id JOIN evaluations v ON v.id = z.evaluation_id
		JOIN submissions s ON s.id = r.submission_id JOIN objects o ON o.submission_id = s.id`
	status = "CASE WHEN r.status IN ('active', 'paused') AND z.expires_at <= clock_timestamp() THEN 'expired' ELSE r.status END"
	here   = "'" + access.Central + "' = ANY (v.destinations)"
)

// inAudience is the condition for users who can download a release while it is active. No role has a part in it, and neither
// has another account of the same person.
func inAudience(user access.User, args pgx.NamedArgs) string {
	args["audience_user"], args["audience_groups"] = user.ID, append([]string{}, user.Groups...) // not null
	return `(v.audience->'uploader' = 'true' AND s.uploader = @audience_user OR v.audience->'users' ? @audience_user OR v.audience->'groups' ?| @audience_groups)`
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Filter selects releases.
type Filter struct {
	Submission   string // its releases
	Statuses     []string
	Downloadable bool
	Releasable   bool // of files that the user may release
}

// where is the condition for the releases that user can download, and those that they can read with releases:read.
func (f Filter) where(user access.User, args pgx.NamedArgs) string {
	where := "(" + status + " = 'active' AND " + here + " AND " + inAudience(user, args)
	if f.Downloadable {
		where += ")"
	} else {
		where += " OR " + user.Where(args, access.ReleasesRead) + ")"
	}
	if f.Submission != "" {
		args["submission"] = f.Submission
		where += " AND r.submission_id = @submission"
	}
	if len(f.Statuses) > 0 {
		args["statuses"] = f.Statuses
		where += " AND " + status + " = ANY (@statuses) AND " + stored(f.Statuses)
	}
	if f.Releasable {
		where += " AND " + user.WhereReleasable(args)
	}
	return where
}

// stored is a condition for the column alone, because no index helps with the time in status. It has constants, so that the
// planner knows that the partial index for releases that have not ended fits.
func stored(statuses []string) string {
	if slices.Contains(statuses, Expired) { // one can have expired without a record of it
		statuses = append([]string{Active, Paused}, statuses...)
	}
	var known []string
	for _, s := range Statuses {
		if slices.Contains(statuses, s) {
			known = append(known, "'"+s+"'")
		}
	}
	if known == nil {
		return "false"
	}
	return "r.status IN (" + strings.Join(known, ", ") + ")"
}

// Count returns how many releases List would return in all.
func (m *Releases) Count(ctx context.Context, user access.User, f Filter) (n int64, err error) {
	args := pgx.NamedArgs{}
	if err := m.DB.QueryRow(ctx, "SELECT count(*) FROM "+tables+" WHERE "+f.where(user, args), args).Scan(&n); err != nil {
		return 0, fmt.Errorf("count releases: %w", err)
	}
	return n, nil
}

// List returns these releases, newest first. after is nil for the first page.
func (m *Releases) List(ctx context.Context, user access.User, f Filter, after *Position, limit int) ([]Info, error) {
	args := pgx.NamedArgs{"limit": limit}
	where := f.where(user, args)
	if after != nil {
		args["after_time"], args["after_id"] = after.Time, after.ID
		where += " AND (r.released_at, r.id) < (@after_time, @after_id)"
	}
	return read(ctx, m.DB, user, args, where+" ORDER BY r.released_at DESC, r.id DESC LIMIT @limit")
}

// Read returns a release for its audience and for users with releases:read, whatever its status is.
func (m *Releases) Read(ctx context.Context, db querier, user access.User, id string) (Info, error) {
	args := pgx.NamedArgs{"id": id}
	all, err := read(ctx, db, user, args, "r.id = @id AND ("+inAudience(user, args)+" OR "+user.Where(args, access.ReleasesRead)+")")
	if err != nil {
		return Info{}, err
	}
	if len(all) == 0 {
		return Info{}, ErrNotFound
	}
	if d := all[0].Decision; d != nil {
		answers, err := compliance.Of(ctx, db, compliance.Approval, d.authorization)
		if err != nil {
			return Info{}, err
		}
		d.Compliance = &answers
	}
	return all[0], nil
}

func read(ctx context.Context, db querier, user access.User, args pgx.NamedArgs, condition string) ([]Info, error) {
	rows, err := db.Query(ctx, `
		SELECT r.id, s.id, `+status+`, r.status_changed_at, `+here+" AND "+inAudience(user, args)+`, `+status+" = 'paused' AND "+user.WhereReleasable(args)+`, s.filename, o.digest, o.bytes, `+access.PersonColumns("u")+`,
			v.destinations, r.released_at, z.expires_at, `+user.Where(args, access.ReleasesRead)+`,
			v.audience, v.id, v.policy_version, `+access.PersonColumns("p")+`, z.policy_rule, z.own_upload, z.reason, r.downloads, z.id
		FROM `+tables+` JOIN users u ON u.id = s.uploader LEFT JOIN users p ON p.id = z.releaser WHERE `+condition, args)
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Info, error) { return scan(row, user) })
	if err != nil {
		return nil, fmt.Errorf("read releases: %w", err)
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

func scan(row pgx.CollectableRow, user access.User) (i Info, err error) {
	var changed time.Time
	var member, full bool
	var uploader, releaser [4]*string
	var destinations []string
	var audience workflow.Audience
	var d Decision
	var version int
	err = row.Scan(&i.ID, &i.Submission, &i.Status, &changed, &member, &i.Confirmable, &i.Filename, &i.Digest.Value, &i.Bytes, &uploader[0], &uploader[1], &uploader[2], &uploader[3],
		&destinations, &i.ReleasedAt, &i.ExpiresAt, &full,
		&audience, &d.Evaluation, &version, &releaser[0], &releaser[1], &releaser[2], &releaser[3], &d.PolicyRule, &d.SelfRelease, &d.Reason, &d.Downloads, &d.authorization)
	if err != nil {
		return i, err
	}
	i.Digest.Algorithm = "sha256"
	i.Downloadable = member && i.Status == Active
	i.Uploader = *access.NewPerson(uploader[0], uploader[1], uploader[2], uploader[3])
	var removed *time.Time
	switch i.Status {
	case Revoked:
		removed = &changed
	case Expired:
		removed = &i.ExpiresAt
	}
	for _, name := range destinations { // there is only this instance so far
		i.Destinations = append(i.Destinations, Destination{name, &i.ReleasedAt, removed})
	}
	if full {
		d.PolicyVersion, d.ReleasedBy = fmt.Sprintf("policy-%d", version), access.NewPerson(releaser[0], releaser[1], releaser[2], releaser[3])
		i.Decision = &d
	}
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
