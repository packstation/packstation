// Package submission creates, shows and cancels submissions.
package submission

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

const (
	// MaxAudience is how many users, and how many groups, can be named.
	MaxAudience = 100
	// CurrentTime is how long after its end a submission or a release is still current.
	CurrentTime   = 30 * 24 * time.Hour
	sweepInterval = time.Minute
)

// ErrNotFound means there is no such submission, or the caller must not know about it.
var ErrNotFound = errors.New("submission not found")

// LimitError means that the user has too many open submissions, or too many bytes in quarantine.
type LimitError struct {
	Name      string // open_submissions or quarantine_bytes
	Max, Used int64
}

func (e *LimitError) Error() string { return fmt.Sprintf("%s: %d of %d", e.Name, e.Used, e.Max) }

// AudienceError names a user or group in a request that does not exist.
type AudienceError struct {
	Kind  string // users or groups
	Value string
}

func (e *AudienceError) Error() string {
	return fmt.Sprintf("%q in audience.%s does not exist", e.Value, e.Kind)
}

// Submissions are all submissions of an instance.
type Submissions struct {
	DB    *pgxpool.Pool
	Store storage.Store // the quarantine
	Log   *slog.Logger

	MaxBytes   int64 // of one file
	MaxOpen    int64 // submissions of one user that have not ended
	MaxRunning int64 // uploads at the same time
	// MaxRunningPerUser is for one user. A user can cancel a submission and begin the next, so MaxOpen is not enough.
	MaxRunningPerUser int64
	MaxUserBytes      int64         // in quarantine, of one user
	MaxTotalBytes     int64         // in quarantine; 0: no limit
	Timeout           time.Duration // how long after its creation the bytes of a submission have to be complete
	KeepFinished      time.Duration // how long the bytes stay after a submission has ended, and can be released again after a release has expired
	KeepMalware       time.Duration // the same for a file that was rejected because of malware; 0: until the next cleanup
	KeepWaiting       time.Duration // how long a submission can wait until it is cancelled; 0: for ever
	// Free returns how much space the disk has. It is nil if nobody knows.
	Free         func() (int64, error)
	MinFreeBytes int64 // that uploads leave on the disk

	Cleaned  func()            // is called each time that Clean has worked. It can be nil.
	Received func(bytes int64) // is called for each complete upload, for the metrics. It can be nil.

	space space
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Submission is what one caller sees of a submission.
type Submission struct {
	ID             string              `json:"id"`
	State          workflow.State      `json:"state"`
	StateReason    *string             `json:"state_reason"`
	Filename       string              `json:"filename"`
	FileDate       *time.Time          `json:"file_modified_at"`
	Uploader       Contact             `json:"uploader"`
	UploaderGroups []access.Group      `json:"uploader_groups"`
	Object         *Object             `json:"object"`
	Audience       *Audience           `json:"requested_audience"`
	Destinations   []string            `json:"requested_destinations"`
	ExpiresAt      *time.Time          `json:"requested_expires_at"` // null if the uploader did not say it
	Compliance     *compliance.Answers `json:"compliance,omitempty"` // left out in a list, where long answers would fill the memory
	Upload         *Upload             `json:"upload"`
	Evaluation     *Evaluation         `json:"evaluation"`
	// Authorization is left out if the caller must not see it, and null unless a release is in progress or has failed.
	Authorization **Authorization `json:"authorization,omitempty"`
	OwnUpload     *bool           `json:"own_upload,omitempty"`        // left out if the caller cannot release the file
	OwnReason     *access.Own     `json:"own_upload_reason,omitempty"` // left out if it is not
	// RefusedBefore says that the same content was refused in another submission. It is left out if the caller cannot release the
	// file, if this submission was refused too, and for an own upload: nobody can find out with a copy what happened to the file of
	// somebody else.
	RefusedBefore *bool `json:"refused_before,omitempty"`
	// What the caller can do with a release of the file by them: name themselves as a user, and download it as a member of a group.
	// Both are left out with OwnUpload.
	ReleaseToSelf  *bool        `json:"release_to_self,omitempty"`
	ReleaseByGroup *bool        `json:"releaser_in_group_can_download,omitempty"`
	ReleaseID      *string      `json:"release_id"`
	ReleasedTo     **ReleasedTo `json:"released_to,omitempty"` // of the newest release. Left out if the caller is not the uploader, null without a release.
	ReleaseAgain   *time.Time   `json:"release_again_until"`
	CreatedAt      time.Time    `json:"created_at"`
	StateChangedAt time.Time    `json:"state_changed_at"`
	CancelledAfter *time.Time   `json:"cancelled_after"`            // null if it does not wait
	Missing        *[]string    `json:"missing_scanners,omitempty"` // left out in a list

	groups   []string
	audience *workflow.Audience
	released *workflow.Audience // only for the uploader
	exempt   bool               // the caller can release this file to themselves, whatever the policy says
}

// Contact is a user with their email address, for those who may see it.
type Contact struct {
	access.Person
	Email **string `json:"email,omitempty"` // left out if the caller must not see it, null if there is none
}

// Object describes the bytes of a submission.
type Object struct {
	ID     string `json:"id"`
	Digest Digest `json:"digest"`
	Bytes  int64  `json:"bytes"`
	// DeletedAt is when the bytes were deleted from quarantine. A release has a copy of its own.
	DeletedAt *time.Time `json:"deleted_at"`
}

// Digest is a checksum with its algorithm.
type Digest struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Audience is who can download a file, with the names to show.
type Audience struct {
	Uploader bool           `json:"uploader"`
	Users    []Contact      `json:"users"` // the email addresses are only in the requested audience of a single submission
	Groups   []access.Group `json:"groups"`
}

// ReleasedTo is what an uploader sees of an Audience. It only counts users: the uploader may not have named them.
type ReleasedTo struct {
	Uploader    bool           `json:"uploader"`
	Groups      []access.Group `json:"groups"`
	OtherPeople int            `json:"other_people"`
}

// For returns what the uploader sees. nil stays nil.
func (a *Audience) For(uploader string) *ReleasedTo {
	if a == nil {
		return nil
	}
	to := &ReleasedTo{Uploader: a.Uploader, Groups: a.Groups}
	for _, u := range a.Users {
		if u.ID == uploader {
			to.Uploader = true
		} else {
			to.OtherPeople++
		}
	}
	return to
}

// Evaluation is what the policy said about a submission.
type Evaluation struct {
	ID            string         `json:"id"`
	Outcome       policy.Outcome `json:"outcome"`
	Reason        Reason         `json:"reason"`
	PolicyVersion string         `json:"policy_version,omitempty"` // left out if the caller must not see it
	Evidence      []string       `json:"evidence_ids"`
	Audience      *Audience      `json:"audience"`
	Destinations  []string       `json:"destinations"`
	EvaluatedAt   time.Time      `json:"evaluated_at"`
	ValidUntil    *time.Time     `json:"valid_until"`
	ExpireAfter   *int64         `json:"default_expires_after,omitempty"` // seconds; left out if the caller must not see it
	// MaxExpireAfter is null if the policy has no limit, and also left out if the caller must not see it.
	MaxExpireAfter **int64 `json:"max_expires_after,omitempty"`

	audience *workflow.Audience
}

// Authorization is what a release in progress, or a failed one, uses.
type Authorization struct {
	ID          string     `json:"id"`
	Audience    *Audience  `json:"audience"`
	Destination *string    `json:"destination"`
	ExpiresAt   *time.Time `json:"expires_at"`
	// Compliance has the answers of the releaser: left out in a list, and null if a rule of the policy released the file.
	Compliance **compliance.Answers `json:"compliance,omitempty"`

	audience *workflow.Audience
}

// Reason is what decided an evaluation.
type Reason struct {
	Code    string   `json:"code"`
	Scanner *string  `json:"scanner"`
	Rule    **string `json:"rule,omitempty"` // left out if the caller must not see it, null if no rule decided
	Message string   `json:"message"`
}

// Upload says where the bytes go.
type Upload struct {
	Path      string    `json:"path"`
	MaxBytes  int64     `json:"max_bytes"`
	ExpiresAt time.Time `json:"expires_at"`
}

// New is a submission to create.
type New struct {
	Filename     string
	FileDate     *time.Time
	Audience     *workflow.Audience // nil: none was requested
	Destinations []string
	ExpiresAt    *time.Time     // until when the uploader needs the release; nil: they did not say
	Form         string         // the version of the compliance form that was filled in, or empty
	Answers      map[string]any // to the form, by field ID
}

// Create adds a submission of user and records it. The error can be a *LimitError, an *AudienceError or one of
// compliance.Form.Declare.
func (m *Submissions) Create(ctx context.Context, tx pgx.Tx, user access.User, n New, by audit.Source) (Submission, error) {
	// One at a time for each user, or many at once would all be the last one within the limit.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "submissions of "+user.ID); err != nil {
		return Submission{}, fmt.Errorf("create submission: %w", err)
	}
	var open int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM submissions WHERE uploader = $1 AND "+workflow.WhereOpen, user.ID).Scan(&open); err != nil {
		return Submission{}, fmt.Errorf("create submission: %w", err)
	}
	if open >= m.MaxOpen {
		return Submission{}, &LimitError{"open_submissions", m.MaxOpen, open}
	}
	if n.Audience != nil {
		if err := Known(ctx, tx, n.Audience); err != nil {
			return Submission{}, err
		}
	}
	form, err := compliance.Current(ctx, tx, compliance.Upload)
	if err != nil {
		return Submission{}, err
	}
	declared, err := form.Declare(n.Form, n.Answers)
	if err != nil {
		return Submission{}, err
	}
	id, err := workflow.Create(ctx, tx, workflow.Submission{
		Source: by, UploaderGroups: user.Groups, GroupsUnknown: user.GroupsUnknown(), Filename: n.Filename, FileDate: n.FileDate, Audience: n.Audience, Destinations: n.Destinations, ExpiresAt: n.ExpiresAt, Declared: declared,
	})
	if err != nil {
		return Submission{}, err
	}
	return m.Read(ctx, tx, user, id)
}

// Known returns an *AudienceError if a user or a group in the audience does not exist. Until the end of the transaction,
// none of the groups can be deleted.
func Known(ctx context.Context, tx pgx.Tx, a *workflow.Audience) error {
	for _, named := range []struct {
		kind, sql string
		values    []string
	}{
		{"users", "SELECT id FROM users WHERE id = ANY ($1)", a.Users},
		{"groups", "SELECT name FROM groups WHERE name = ANY ($1) AND deleted_at IS NULL FOR KEY SHARE", a.Groups},
	} {
		rows, err := tx.Query(ctx, named.sql, named.values)
		if err != nil {
			return fmt.Errorf("check audience: %w", err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("check audience: %w", err)
		}
		for _, value := range named.values {
			if !slices.Contains(found, value) {
				return &AudienceError{named.kind, value}
			}
		}
	}
	return nil
}

// Read returns a submission as user sees it, or ErrNotFound.
func (m *Submissions) Read(ctx context.Context, db querier, user access.User, id string) (Submission, error) {
	args := pgx.NamedArgs{"id": id}
	all, err := m.read(ctx, db, user, args, "s.id = @id")
	if err != nil {
		return Submission{}, err
	}
	if len(all) == 0 {
		return Submission{}, ErrNotFound
	}
	if all[0].Compliance, err = compliance.Of(ctx, db, compliance.Upload, id); err != nil {
		return Submission{}, err
	}
	if z := all[0].Authorization; z != nil && *z != nil {
		answers, err := compliance.Of(ctx, db, compliance.Approval, (*z).ID)
		if err != nil {
			return Submission{}, err
		}
		(*z).Compliance = &answers
	}
	// Whoever releases the file has to know who was asked for, also if two people have the same name.
	if s := all[0]; s.Audience != nil && s.OwnUpload != nil { // own_upload is there for those who can release it
		if err := addEmails(ctx, db, s.Audience.Users); err != nil {
			return Submission{}, err
		}
	}
	missing, err := policy.MissingScanners(ctx, db, id)
	if err != nil {
		return Submission{}, err
	}
	all[0].Missing = &missing
	return all[0], nil
}

// Filter says which submissions to list. An empty field does not limit them.
type Filter struct {
	IDs           []string
	States        []string
	Uploader      string // user ID
	Filename      string // part of the name
	Digest        string
	UploaderGroup string
	UploadedBy    string // part of the name of the uploader or of one of their groups
	Destination   string
	Releasable    bool
	IncludeOwn    bool  // with Releasable: also those left out only because they count as own uploads, and all uploads of the user
	Current       *bool // whether it has not ended, or not long ago: see CurrentTime
	OldestFirst   bool
}

// Position is where a page ended.
type Position struct {
	Time time.Time `json:"t"`
	ID   string    `json:"id"`
}

// Position returns where a page that ends with this submission stops.
func (s Submission) Position() Position { return Position{s.CreatedAt, s.ID} }

// inside returns the permissions of which one covers every file in a list.
func inside(releasable bool) []access.Permission {
	if releasable {
		return []access.Permission{access.SubmissionsRelease}
	}
	return []access.Permission{access.SubmissionsReadOwn, access.SubmissionsRead}
}

// onlyOpen reports whether a list has only open files. There are few of them, and they have an index of their own.
func onlyOpen(states []string) bool {
	return len(states) > 0 && !slices.ContainsFunc(states, func(s string) bool { return !slices.Contains(workflow.Open, workflow.State(s)) })
}

// List returns submissions that user can see. after is nil for the first page.
func (m *Submissions) List(ctx context.Context, user access.User, f Filter, after *Position, limit int) ([]Submission, error) {
	args := pgx.NamedArgs{"limit": limit}
	from := "submissions s"
	// An index finds a page of these without the other files of a team. For a filename, it would have to read all open files.
	if f.Uploader != user.ID && f.Digest == "" && (f.Filename != "" || !onlyOpen(f.States)) {
		var err error
		if from, _, err = user.From(ctx, m.DB, args, inside(f.Releasable)...); err != nil {
			return nil, fmt.Errorf("list submissions: %w", err)
		}
	}
	join, where := "", []string{"true"}
	add := func(condition, name string, value any) { where, args[name] = append(where, condition), value }
	if len(f.IDs) > 0 {
		add("s.id = ANY (@ids)", "ids", f.IDs)
	}
	if len(f.States) > 0 {
		add("s.state = ANY (@states)", "states", f.States)
	}
	if f.Uploader != "" {
		add("s.uploader = @uploader", "uploader", f.Uploader)
	}
	if f.Filename != "" {
		add("s.filename ILIKE @filename", "filename", database.Contains(f.Filename))
	}
	if f.Digest != "" {
		join = " JOIN objects o ON o.submission_id = s.id"
		add("o.digest = @digest", "digest", f.Digest)
	}
	if f.UploaderGroup != "" {
		add("@uploader_group = ANY (s.uploader_groups)", "uploader_group", f.UploaderGroup)
	}
	if f.UploadedBy != "" {
		where = append(where, access.WhereUploadedBy(args, f.UploadedBy))
	}
	if f.Destination != "" {
		add("@destination = ANY (s.requested_destinations)", "destination", f.Destination)
	}
	if f.Current != nil {
		args["current_time"] = CurrentTime.Seconds()
		add("("+workflow.WhereAvailable+" OR s.state_changed_at > clock_timestamp() - make_interval(secs => @current_time)) = @current", "current", *f.Current)
	}
	// One list for each condition. An index has the order of each, but not of files that fit one or the other.
	rights := []string{user.Where(args, access.SubmissionsReadOwn, access.SubmissionsRead)}
	if f.Uploader == user.ID && user.CanOn(access.File{Uploader: user.ID}, access.SubmissionsReadOwn) {
		rights[0] = "true" // the filter says the same. The groups in a limit are not in the index, so it would have to read each file.
	}
	switch {
	case f.Releasable && f.IncludeOwn:
		rights = []string{rights[0] + " AND " + user.Where(args, access.SubmissionsRelease), user.Where(args, access.SubmissionsReadOwn)}
	case f.Releasable:
		rights[0] += " AND " + user.WhereReleasable(args)
	}
	order, next := "DESC", "<"
	if f.OldestFirst {
		order, next = "ASC", ">"
	}
	if after != nil {
		args["after_time"], args["after_id"] = after.Time, after.ID
		where = append(where, "(s.created_at, s.id) "+next+" (@after_time, @after_id)")
	}
	// Only the IDs. With all columns, PostgreSQL expects the checks of rights to cost so much that it joins the other tables
	// without their indexes, and compares each submission with every object.
	page := " ORDER BY s.created_at " + order + ", s.id " + order + " LIMIT @limit"
	for i, right := range rights {
		if i > 0 {
			from = "submissions s" // own files, also outside the limit
		}
		rights[i] = "(SELECT s.id, s.created_at FROM " + from + join + " WHERE " + right + " AND " + strings.Join(where, " AND ") + page + ")"
	}
	rows, err := m.DB.Query(ctx, "SELECT s.id FROM ("+strings.Join(rights, " UNION ")+") s"+page, database.OwnPlan, args)
	if err != nil {
		return nil, fmt.Errorf("list submissions: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list submissions: %w", err)
	}
	// The filters are not checked again: a page without a submission that has changed in between would look like the last page.
	all, err := m.read(ctx, m.DB, user, pgx.NamedArgs{"ids": ids}, "s.id = ANY (@ids)")
	slices.SortFunc(all, func(a, b Submission) int { return cmp.Compare(slices.Index(ids, a.ID), slices.Index(ids, b.ID)) })
	return all, err
}

// Count returns how many submissions user can see in each of these open states, or in all open ones without any. Closed states
// are left out: a large site has few open files and an index for them, but for a limit it would have to read every closed file.
// For releasable and includeOwn see Filter. It counts up to most in each state, and returns the states that have more. 0: all.
func (m *Submissions) Count(ctx context.Context, user access.User, states []string, releasable, includeOwn bool, most int) (counts map[workflow.State]int64, more []workflow.State, err error) {
	args := pgx.NamedArgs{"limit": nil}
	if most > 0 {
		args["limit"] = most + 1
	}
	where := user.Where(args, access.SubmissionsReadOwn, access.SubmissionsRead)
	switch {
	case releasable && includeOwn:
		where += " AND " + user.Where(args, access.SubmissionsRelease, access.SubmissionsReadOwn)
	case releasable:
		where += " AND " + user.WhereReleasableJoined(args)
	}
	// One query for each state, with its name. In one for a list of states, PostgreSQL does not know how rare each is, and
	// reads the whole table for a state without files.
	var each []string
	for i, s := range workflow.Open {
		if len(states) == 0 || slices.Contains(states, string(s)) {
			name := "state" + strconv.Itoa(i)
			args[name] = string(s)
			each = append(each, "SELECT @"+name+"::text, count(*) FROM (SELECT FROM submissions s"+access.JoinAccount+"WHERE s.state = @"+name+" AND "+where+" LIMIT @limit) s")
		}
	}
	rows, err := m.DB.Query(ctx, strings.Join(each, " UNION ALL "), database.OwnPlan, args)
	if err != nil {
		return nil, nil, fmt.Errorf("count submissions: %w", err)
	}
	counts, more = map[workflow.State]int64{}, []workflow.State{}
	var state workflow.State
	var n int64
	_, err = pgx.ForEachRow(rows, []any{&state, &n}, func() error {
		if most > 0 && n > int64(most) {
			n, more = int64(most), append(more, state)
		}
		counts[state] = n
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("count submissions: %w", err)
	}
	return counts, more, nil
}

// read returns the submissions that fit a condition and that user can see.
func (m *Submissions) read(ctx context.Context, db querier, user access.User, args pgx.NamedArgs, condition string) ([]Submission, error) {
	args["keep"] = m.KeepFinished.Seconds()
	args["keep_waiting"] = m.KeepWaiting.Seconds()
	args["me"] = user.ID
	refused := "false"
	if user.Can(access.SubmissionsRelease) {
		refused = "EXISTS (SELECT FROM refused_contents WHERE digest = o.digest)"
	}
	rows, err := db.Query(ctx, `
		SELECT s.id, s.state, s.state_reason, s.filename, s.file_modified_at, s.uploader_groups, s.requested_audience, s.requested_destinations, s.requested_expires_at, s.created_at, s.state_changed_at, `+waitsUntil+`,
			`+access.PersonColumns("u")+`, u.email, `+user.Where(args, access.SubmissionsRead)+`, o.id, coalesce(o.digest, ''), coalesce(o.bytes, 0), o.removed_at, r.id,
			(SELECT e.audience FROM authorizations a JOIN evaluations e ON e.id = a.evaluation_id WHERE a.id = r.authorization_id AND s.uploader = @me),
			CASE WHEN s.state = 'EXPIRED' AND o.removed_at IS NULL AND s.state_changed_at > clock_timestamp() - make_interval(secs => @keep) THEN s.state_changed_at + make_interval(secs => @keep) END,
			v.id, v.outcome, v.reason_code, v.reason_scanner, v.reason_rule, v.policy_version, v.audience, v.destinations, v.evaluated_at, v.valid_until, v.expire_after, v.max_expire_after,
			ARRAY(SELECT evidence_id FROM evaluation_evidence WHERE evaluation_id = v.id ORDER BY evidence_id), `+access.ResponsibleColumns+`,
			z.id, z.audience, z.destination, z.expires_at, `+refused+`
		FROM submissions s JOIN users u ON u.id = s.uploader`+access.JoinAccount+`LEFT JOIN objects o ON o.submission_id = s.id LEFT JOIN LATERAL (SELECT id, authorization_id FROM releases WHERE submission_id = s.id ORDER BY seq DESC LIMIT 1) r ON true
			LEFT JOIN LATERAL `+policy.CurrentEvaluation("s.id")+` v ON true
			LEFT JOIN LATERAL (
				SELECT a.id, e.audience, e.destinations[1] AS destination, a.expires_at
				FROM jobs j JOIN authorizations a ON a.id = j.authorization_id JOIN evaluations e ON e.id = a.evaluation_id
				WHERE s.state IN ('RELEASING', 'RELEASE_FAILED') AND j.submission_id = s.id ORDER BY j.seq DESC LIMIT 1
			) z ON true
		WHERE `+user.Where(args, access.SubmissionsReadOwn, access.SubmissionsRead)+" AND "+condition, args)
	if err != nil {
		return nil, fmt.Errorf("read submissions: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Submission, error) { return m.scan(row, user) })
	if err != nil {
		return nil, fmt.Errorf("read submissions: %w", err)
	}
	if err := addSelf(ctx, db, all); err != nil {
		return nil, err
	}
	return all, addNames(ctx, db, all)
}

// addSelf fills in what the policy in force lets the caller do with files that they can release.
func addSelf(ctx context.Context, db querier, all []Submission) error {
	if !slices.ContainsFunc(all, func(s Submission) bool { return s.OwnUpload != nil }) {
		return nil
	}
	p, err := policy.Readable(ctx, db)
	if err != nil {
		return err
	}
	for i := range all {
		if s := &all[i]; s.OwnUpload != nil {
			s.ReleaseToSelf, s.ReleaseByGroup = new(s.exempt || p.ReleaseToSelf), new(s.exempt || p.ReleaserInGroupCanDownload)
		}
	}
	return nil
}

func (m *Submissions) scan(row pgx.CollectableRow, user access.User) (Submission, error) {
	var s Submission
	var person [4]*string
	var email, object *string
	var digest string
	var bytes int64
	var deleted *time.Time
	var full, refused bool
	var v Evaluation
	var evaluation, outcome, code, rule *string // null without an evaluation
	var version *int
	var longest *int64
	var at *time.Time
	var file access.File
	var authorization *string
	var z Authorization
	err := row.Scan(&s.ID, &s.State, &s.StateReason, &s.Filename, &s.FileDate, &s.groups, &s.audience, &s.Destinations, &s.ExpiresAt, &s.CreatedAt, &s.StateChangedAt, &s.CancelledAfter,
		&person[0], &person[1], &person[2], &person[3], &email, &full, &object, &digest, &bytes, &deleted, &s.ReleaseID, &s.released, &s.ReleaseAgain,
		&evaluation, &outcome, &code, &v.Reason.Scanner, &rule, &version, &v.audience, &v.Destinations, &at, &v.ValidUntil, &v.ExpireAfter, &longest, &v.Evidence, &file.ResponsibleGroups, &file.ResponsibleUsers, &file.ResponsibleSources, &file.SourceAway, &file.Unconfirmed, &file.Origins,
		&authorization, &z.audience, &z.Destination, &z.ExpiresAt, &refused)
	if err != nil {
		return s, err
	}
	s.Uploader.Person = *access.NewPerson(person[0], person[1], person[2], person[3])
	if full {
		s.Uploader.Email = &email
		used := (*Authorization)(nil)
		if authorization != nil {
			z.ID, used = *authorization, &z
		}
		s.Authorization = &used
	} else if s.State.ReasonHidden() {
		s.StateReason = nil
	}
	if s.Uploader.ID == user.ID {
		s.ReleasedTo = new(*ReleasedTo)
	}
	file.Uploader, file.UploaderGroups, file.CreatedAt = s.Uploader.ID, s.groups, s.CreatedAt
	if user.CanOn(file, access.SubmissionsRelease) {
		why := user.WhyOwn(file)
		s.OwnUpload = new(why != "")
		s.exempt = why.Certain() && user.CanOn(file, access.SubmissionsReleaseOwn)
		if why != "" {
			s.OwnReason = &why
		} else if s.State != workflow.Rejected && s.State != workflow.Revoked {
			s.RefusedBefore = &refused
		}
	}
	if object != nil {
		s.Object = &Object{*object, Digest{"sha256", digest}, bytes, deleted}
	}
	if evaluation != nil {
		v.ID, v.Outcome, v.Reason.Code, v.EvaluatedAt = *evaluation, policy.Outcome(*outcome), *code, *at
		d := policy.Decision{Outcome: v.Outcome, Code: v.Reason.Code}
		if v.Reason.Scanner != nil {
			d.Scanner = *v.Reason.Scanner
		}
		v.Reason.Message = d.Message()
		if full {
			v.Reason.Rule, v.PolicyVersion = &rule, fmt.Sprintf("policy-%d", *version)
			v.MaxExpireAfter = &longest
		} else {
			v.ExpireAfter = nil
		}
		s.Evaluation = &v
	}
	if s.State == workflow.Receiving {
		s.Upload = &Upload{"/api/v1/submissions/" + s.ID + "/content", m.MaxBytes, s.CreatedAt.Add(m.Timeout)}
	}
	return s, nil
}

// addNames fills in the groups and people. It looks each of them up once for all submissions.
func addNames(ctx context.Context, db querier, all []Submission) error {
	var groups []string
	var audiences []*workflow.Audience
	for _, s := range all {
		groups, audiences = append(groups, s.groups...), append(audiences, s.audiences()...)
	}
	n, err := lookUp(ctx, db, groups, audiences)
	if err != nil {
		return err
	}
	for i := range all {
		s := &all[i]
		s.UploaderGroups = pick(s.groups, n.groups)
		s.Audience = n.audience(s.audience)
		if s.ReleasedTo != nil {
			*s.ReleasedTo = n.audience(s.released).For(s.Uploader.ID)
		}
		if s.Evaluation != nil {
			s.Evaluation.Audience = n.audience(s.Evaluation.audience)
		}
		if s.Authorization != nil && *s.Authorization != nil {
			(*s.Authorization).Audience = n.audience((*s.Authorization).audience)
		}
	}
	return nil
}

// Named returns audiences with the names to show, in the same order. nil stays nil.
func Named(ctx context.Context, db querier, all []*workflow.Audience) ([]*Audience, error) {
	n, err := lookUp(ctx, db, nil, all)
	if err != nil {
		return nil, err
	}
	named := make([]*Audience, len(all))
	for i, a := range all {
		named[i] = n.audience(a)
	}
	return named, nil
}

func addEmails(ctx context.Context, db querier, users []Contact) error {
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	emails, err := access.Emails(ctx, db, ids)
	for i := range users {
		users[i].Email = new(emails[users[i].ID])
	}
	return err
}

type names struct {
	groups map[string]access.Group
	people map[string]Contact
}

func lookUp(ctx context.Context, db querier, groups []string, audiences []*workflow.Audience) (names, error) {
	n := names{map[string]access.Group{}, map[string]Contact{}}
	var ids []string
	groups = slices.Clone(groups)
	for _, a := range audiences {
		if a != nil {
			groups, ids = append(groups, a.Groups...), append(ids, a.Users...)
		}
	}
	unique := func(s []string) []string { slices.Sort(s); return slices.Compact(s) }
	if len(groups) > 0 {
		found, err := access.Groups(ctx, db, unique(groups))
		if err != nil {
			return n, err
		}
		for _, g := range found {
			n.groups[g.Name] = g
		}
	}
	if len(ids) > 0 {
		found, err := access.People(ctx, db, unique(ids))
		if err != nil {
			return n, err
		}
		for _, p := range found {
			n.people[p.ID] = Contact{Person: p}
		}
	}
	return n, nil
}

func (n names) audience(a *workflow.Audience) *Audience {
	if a == nil {
		return nil
	}
	return &Audience{a.Uploader, pick(a.Users, n.people), pick(a.Groups, n.groups)}
}

func (s Submission) audiences() []*workflow.Audience {
	all := []*workflow.Audience{s.audience, s.released}
	if s.Evaluation != nil {
		all = append(all, s.Evaluation.audience)
	}
	if s.Authorization != nil && *s.Authorization != nil {
		all = append(all, (*s.Authorization).audience)
	}
	return all
}

func pick[T any](keys []string, from map[string]T) []T {
	picked := []T{} // not null in JSON
	for _, k := range keys {
		if v, ok := from[k]; ok {
			picked = append(picked, v)
		}
	}
	return picked
}

// Cancel ends a submission. Whether user may do this is checked by the caller. The error can be workflow.ErrNotAllowed.
func (m *Submissions) Cancel(ctx context.Context, tx pgx.Tx, user access.User, id string, by audit.Source) (Submission, error) {
	if err := workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Cancelled}); err != nil {
		return Submission{}, err
	}
	return m.Read(ctx, tx, user, id)
}

// Reject ends a submission that waits for a person, whose release is being copied, or whose release has expired. Whether user may do this is checked by the caller. The error can be
// workflow.ErrNotAllowed.
func (m *Submissions) Reject(ctx context.Context, tx pgx.Tx, user access.User, id, reason string, by audit.Source) (Submission, error) {
	if err := workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Rejected, Reason: reason}); err != nil {
		return Submission{}, err
	}
	return m.Read(ctx, tx, user, id)
}

// Retry scans a file again after its inspection has failed or its release has expired. The old results stay, and still count.
// If its scan was postponed, it comes sooner. Whether user may do this is checked by the caller. The error can be workflow.ErrNotAllowed.
func (m *Submissions) Retry(ctx context.Context, tx pgx.Tx, user access.User, id string, by audit.Source) (Submission, error) {
	hurried, err := queue.Hurry(ctx, tx, id)
	if err != nil {
		return Submission{}, err
	}
	if hurried {
		if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "submission.retry", Result: audit.OK, SubmissionID: id}); err != nil {
			return Submission{}, err
		}
		return m.Read(ctx, tx, user, id)
	}
	if err := workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Quarantined}); err != nil {
		return Submission{}, err
	}
	if err := addScans(ctx, tx, id); err != nil {
		return Submission{}, err
	}
	return m.Read(ctx, tx, user, id)
}

// StateChange is one step on the way of a submission.
type StateChange struct {
	From   *workflow.State `json:"from"`
	To     workflow.State  `json:"to"`
	At     time.Time       `json:"at"`
	By     string          `json:"by"`             // person, policy or system
	User   **access.Person `json:"user,omitempty"` // left out if the caller must not see it, null if it was no person
	Reason *string         `json:"reason"`

	seq int64
}

// HistoryPosition is where a page of the history ended.
type HistoryPosition struct {
	Seq int64 `json:"s"`
}

// Position returns where a page that ends with this change stops.
func (c StateChange) Position() HistoryPosition { return HistoryPosition{c.seq} }

// History returns the changes of state, newest first. full says whether the caller sees who made them, and why a file was
// released.
func (m *Submissions) History(ctx context.Context, id string, full bool, after *HistoryPosition, limit int) ([]StateChange, error) {
	var before *int64
	if after != nil {
		before = &after.Seq
	}
	rows, err := m.DB.Query(ctx, `
		SELECT e.seq, e.old_state, e.new_state, e.time,
			CASE WHEN e.actor_type IN ('user', 'operator') THEN 'person' WHEN e.evaluation_id IS NOT NULL THEN 'policy' ELSE 'system' END, e.reason, `+access.PersonColumns("u")+`
		FROM audit_events e LEFT JOIN users u ON e.actor_type = 'user' AND u.id = e.actor_id
		WHERE e.submission_id = $1 AND e.new_state IS NOT NULL AND e.result = 'ok' AND ($2::bigint IS NULL OR e.seq < $2)
		ORDER BY e.seq DESC LIMIT $3`, id, before, limit)
	if err != nil {
		return nil, fmt.Errorf("read history: %w", err)
	}
	changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c StateChange, err error) {
		var p [4]*string
		err = row.Scan(&c.seq, &c.From, &c.To, &c.At, &c.By, &c.Reason, &p[0], &p[1], &p[2], &p[3])
		if full {
			who := access.NewPerson(p[0], p[1], p[2], p[3])
			c.User = &who
		} else if c.To.ReasonHidden() {
			c.Reason = nil
		}
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read history: %w", err)
	}
	return changes, nil
}

// CancelLate cancels submissions whose bytes were not complete in time, and returns how many there were.
func (m *Submissions) CancelLate(ctx context.Context) (n int, err error) {
	errNone := errors.New("none left")
	for {
		var id string
		err := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
			// One that is locked is just being stored or cancelled, or it is there next time
			err := tx.QueryRow(ctx, `
				SELECT id FROM submissions WHERE state = 'RECEIVING' AND created_at <= clock_timestamp() - make_interval(secs => $1)
				LIMIT 1 FOR UPDATE SKIP LOCKED`, m.Timeout.Seconds()).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNone
			}
			if err != nil {
				return err
			}
			by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
			return workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Cancelled, Reason: "The upload was not complete in time."})
		})
		if errors.Is(err, errNone) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("cancel late uploads: %w", err)
		}
		m.Stop(id)
		n++
	}
}

// Run cancels late uploads and submissions that wait for too long, and cleans the quarantine, until ctx ends.
func (m *Submissions) Run(ctx context.Context) {
	var all sync.WaitGroup
	all.Go(func() {
		Every(ctx, sweepInterval, m.Log, "cannot cancel late uploads", func(ctx context.Context) error {
			n, err := m.CancelLate(ctx)
			if n > 0 {
				m.Log.Info("submissions cancelled, their uploads were not complete in time", "submissions", n)
			}
			return err
		})
	})
	all.Go(func() {
		Every(ctx, sweepInterval, m.Log, "cannot cancel submissions that wait for too long", func(ctx context.Context) error {
			n, err := m.CancelWaiting(ctx)
			if n > 0 {
				m.Log.Info("submissions cancelled, they waited for too long", "submissions", n)
			}
			return err
		})
	})
	all.Go(func() { Every(ctx, CleanInterval, m.Log, "cannot clean the quarantine", m.Clean) })
	all.Wait()
}
