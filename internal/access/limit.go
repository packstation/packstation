package access

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database"
)

var (
	// ErrLimitRole means that a role other than releaser was limited.
	ErrLimitRole = errors.New("only the releaser role can be limited to certain uploads")
	// ErrLimitEmpty means that a limit names no group and no user.
	ErrLimitEmpty = errors.New("a limit needs at least one group or user")
	// ErrNoFile means that there is no submission with this ID.
	ErrNoFile = errors.New("there is no such submission")
)

// Limit names whose uploads a releaser can work on: those of these users, and of everyone who was in one of these
// groups at the time of the upload.
type Limit struct {
	Groups []string `json:"groups"`
	Users  []string `json:"users"` // IDs
}

// LimitError is what is wrong with one entry of a limit. Field is its path, such as groups[0].
type LimitError struct {
	Field string
	Err   error
}

func (e *LimitError) Error() string { return "limit: " + e.Field + ": " + e.Err.Error() }
func (e *LimitError) Unwrap() error { return e.Err }

// check needs both locks. A limit is only for the releaser role.
func (l *Limit) check(ctx context.Context, tx pgx.Tx, role string) error {
	if l == nil {
		return nil
	}
	if role != "releaser" {
		return ErrLimitRole
	}
	if len(l.Groups)+len(l.Users) == 0 {
		return ErrLimitEmpty
	}
	return l.known(ctx, tx)
}

// known needs the lock for groups. It fails if a user or a group of Packstation does not exist, and registers the other
// groups that are new.
func (l *Limit) known(ctx context.Context, tx pgx.Tx) error {
	for i, g := range l.Groups {
		if err := nameGroup(ctx, tx, g); err != nil {
			return &LimitError{fmt.Sprintf("groups[%d]", i), err}
		}
	}
	for i, u := range l.Users {
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM users WHERE id = $1)", u).Scan(&known); err != nil {
			return err
		}
		if !known {
			return &LimitError{fmt.Sprintf("users[%d]", i), ErrUnknownUser}
		}
	}
	return nil
}

// columns returns the limit as it is stored: in one order and without duplicates, so that equal limits are equal. Both
// are nil without a limit.
func (l *Limit) columns() (groups, users []string) {
	if l == nil {
		return nil, nil
	}
	set := func(names []string) []string {
		sorted := append([]string{}, names...)
		slices.Sort(sorted)
		return slices.Compact(sorted)
	}
	return set(l.Groups), set(l.Users)
}

// nameGroup needs the lock. It fails if a grant cannot name this group, and registers it if it is new.
func nameGroup(ctx context.Context, tx pgx.Tx, name string) error {
	if n := utf8.RuneCountInString(name); n == 0 || n > auth.MaxLength { // no token can name such a group
		return fmt.Errorf("a group name has 1 to %d characters", auth.MaxLength)
	}
	if err := knownIfLocal(ctx, tx, name); err != nil {
		return err
	}
	if _, err := insertGroup(ctx, tx, name, "", false); err != nil && !errors.Is(err, ErrGroupExists) {
		return err
	}
	return nil
}

// Uploads is a limit as it is shown.
type Uploads struct {
	Groups []Group  `json:"groups"`
	Users  []Person `json:"users"`
}

// selectUploads reads the Uploads that two arrays name, or null if there is no limit.
const selectUploads = `CASE WHEN %[1]s IS NOT NULL THEN jsonb_build_object(
	'groups', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'display_name', display_name) ORDER BY name), '[]') FROM groups WHERE name = ANY (%[1]s)),
	'users', (SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id', id, 'name', name, 'source', issuer, 'username', CASE WHEN issuer = 'local' THEN subject END)) ORDER BY name, id), '[]') FROM users WHERE id = ANY (%[2]s))) END`

func (u *Uploads) setKinds() {
	if u == nil {
		return
	}
	for i := range u.Groups {
		u.Groups[i].Kind = kind(u.Groups[i].Name)
	}
}

// scope is for which files a user has a permission. The zero value is for none.
type scope struct {
	all    bool    // through a grant without a limit
	limits []Limit // otherwise one for each grant. They are never merged: only one grant as a whole gives a right.
}

// with returns the scope after one more grant with this permission. Without a limit, both lists are nil.
func (s scope) with(p Permission, groups, users []string) scope {
	limit := Limit{groups, users}
	switch {
	case s.all, slices.ContainsFunc(s.limits, limit.equal):
		return s
	case groups == nil && users == nil, slices.Contains(unlimited, p):
		return scope{all: true}
	}
	return scope{limits: append(slices.Clip(s.limits), limit)}
}

func (s scope) covers(f File) bool {
	return s.all || slices.ContainsFunc(s.limits, func(l Limit) bool {
		return slices.Contains(l.Users, f.Uploader) || slices.ContainsFunc(f.UploaderGroups, func(g string) bool { return slices.Contains(l.Groups, g) })
	})
}

// equal is for limits as they are stored, see columns.
func (l Limit) equal(other Limit) bool {
	return slices.Equal(l.Groups, other.Groups) && slices.Equal(l.Users, other.Users)
}

// unlimited are the permissions that a limit does not change: it is about the files of others. All that are not here can be
// limited, a new one too.
var unlimited = []Permission{
	SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn, AuditRead, AccessManage, PolicyManage, PolicyAutomaticRelease, ComponentsManage, FormsManage,
}

func own(p Permission) bool { return p == SubmissionsReadOwn || p == SubmissionsCancelOwn }

// ShownLimit is a limit of a user as it is shown, with the permissions it is for.
type ShownLimit struct {
	Permissions []Permission `json:"permissions"`
	Uploads     Uploads      `json:"uploads_from"`
}

// ShowLimits returns the limits of the user. A permission in none of them is for all files. With several, one is enough.
func (u User) ShowLimits(ctx context.Context, db querier) ([]ShownLimit, error) {
	shown := []ShownLimit{}
	var limits []Limit
	var all Limit
	for _, p := range u.Permissions {
		for _, l := range u.scopes[p].limits {
			i := slices.IndexFunc(limits, l.equal)
			if i < 0 {
				i, limits, shown = len(limits), append(limits, l), append(shown, ShownLimit{})
				all.Groups, all.Users = append(all.Groups, l.Groups...), append(all.Users, l.Users...)
			}
			shown[i].Permissions = append(shown[i].Permissions, p)
		}
	}
	if len(limits) == 0 {
		return shown, nil
	}
	groups, users := all.columns()
	rows, err := db.Query(ctx, "SELECT "+fmt.Sprintf(selectUploads, "$1::text[]", "$2::text[]"), groups, users)
	if err != nil {
		return nil, fmt.Errorf("read the limits of a user: %w", err)
	}
	names, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[Uploads])
	if err != nil {
		return nil, fmt.Errorf("read the limits of a user: %w", err)
	}
	names.setKinds()
	for i, l := range limits {
		shown[i].Uploads = Uploads{
			slices.DeleteFunc(slices.Clone(names.Groups), func(g Group) bool { return !slices.Contains(l.Groups, g.Name) }),
			slices.DeleteFunc(slices.Clone(names.Users), func(p Person) bool { return !slices.Contains(l.Users, p.ID) }),
		}
	}
	return shown, nil
}

// File is what the rights for a file depend on.
type File struct {
	Uploader       string   // user ID
	UploaderGroups []string // at the time of the upload
	// Who is responsible for a service account that uploaded the file: at the time of the upload, or now.
	ResponsibleGroups, ResponsibleUsers []string
	ResponsibleSources                  []string // prefixes of the providers that these groups are from
	SourceAway, Unconfirmed             bool     // see Away
	Origins                             []string // of these people, see origins. Empty if only one source is in use.
	CreatedAt                           time.Time
}

// ResponsibleColumns selects the ResponsibleGroups, ResponsibleUsers, ResponsibleSources, SourceAway, Unconfirmed and Origins of a File, for a submission s with JoinAccount.
var ResponsibleColumns = "s.responsible_groups || " + ofAccount("responsible_groups") + ", s.responsible_users || " + ofAccount("responsible_users") + ", " +
	"ARRAY(SELECT " + sourceOf("g") + directoryGroups + "), " + sourceAway + ", " + unconfirmed + ", " + origins

// directoryGroups selects from the responsible groups g of a submission s that are not groups of Packstation.
var directoryGroups = " FROM unnest(s.responsible_groups || " + ofAccount("responsible_groups") + ") g WHERE NOT starts_with(g, 'local:')"

// ReadFile returns what the rights for a submission depend on.
func ReadFile(ctx context.Context, db querier, submission string) (File, error) {
	rows, err := db.Query(ctx, `
		SELECT s.uploader, s.uploader_groups, `+ResponsibleColumns+`, s.created_at
		FROM submissions s`+JoinAccount+`WHERE s.id = $1`, submission)
	if err != nil {
		return File{}, fmt.Errorf("read submission: %w", err)
	}
	f, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[File])
	if errors.Is(err, pgx.ErrNoRows) {
		return File{}, ErrNoFile
	}
	if err != nil {
		return File{}, fmt.Errorf("read submission: %w", err)
	}
	return f, nil
}

// Refresh reads the groups and the permissions of a user again. After a lock, they are the ones of this moment.
func (u User) Refresh(ctx context.Context, tx pgx.Tx) (User, error) {
	err := u.readRights(ctx, tx)
	return u, err
}

// Later checks the sign-in again for something that goes on long after the request. An expired token of a service account is
// ErrBlocked. The groups of the identity provider become those of the newest token, if both name any. Refresh has to
// follow.
func (u User) Later(ctx context.Context, tx pgx.Tx) (User, error) {
	if u.token != "" {
		var expired bool
		if err := tx.QueryRow(ctx, "SELECT expires_at <= clock_timestamp() FROM service_tokens WHERE id = $1", u.token).Scan(&expired); err != nil {
			return u, fmt.Errorf("check token: %w", err)
		}
		if expired {
			return u, ErrBlocked
		}
	}
	if u.Directory == nil {
		return u, nil
	}
	var newest []string
	if err := tx.QueryRow(ctx, "SELECT token_groups FROM users WHERE id = $1", u.ID).Scan(&newest); err != nil {
		return u, fmt.Errorf("read groups: %w", err)
	}
	if newest != nil {
		u.Directory = newest
	}
	return u, nil
}

// LockFile locks a submission for the rest of the transaction, and then reads again what the rights for it depend on: the
// file and the user. Until then, somebody else could have changed both.
func LockFile(ctx context.Context, tx pgx.Tx, u User, submission string) (User, File, error) {
	if _, err := tx.Exec(ctx, "SELECT FROM submissions WHERE id = $1 FOR UPDATE", submission); err != nil {
		return u, File{}, fmt.Errorf("lock submission: %w", err)
	}
	if err := u.readRights(ctx, tx); err != nil {
		return u, File{}, err
	}
	f, err := ReadFile(ctx, tx, submission)
	return u, f, err
}

// OwnUpload reports whether a release needs submissions:release-own: the user has uploaded the file, also with another
// account of theirs or one with the same email address, or is responsible for the service account that did. If a token did
// not name the groups, a group that it could have named counts too: otherwise leaving out the claim would be a way around
// the rule. A file from a source that is not in use counts for everybody, and every file for a user whose own account there
// is not in use. It is only known for a user with SubmissionsRelease.
func (u User) OwnUpload(f File) bool { return u.WhyOwn(f) != "" }

// Own is why a file counts as an own upload. More reasons can follow.
type Own string

// The reasons, or empty if it does not count.
const (
	OwnAccount    Own = "account"                       // the user uploaded it, also through another account or a service account
	OwnAddress    Own = "same_address"                  // an account with the same email address did, see otherAccounts
	OwnSource     Own = "source_not_in_use"             // see Away
	OwnUnclear    Own = "service_account_not_confirmed" // see Confirm
	OwnUnknown    Own = "no_address"                    // see person
	OwnConnection Own = "connection_not_in_use"         // see unknownUntil
)

// unknownUntil is about a user whose newest connection is with an account from a source that is not in use. They can have
// another account there now, and nobody knows which one, so every file from before this time can be their own. A newer
// connection says which one it is. Without such a connection, it is the zero time. An email address is no connection: after a
// change of the provider, most people have an old account with theirs.
func (u User) unknownUntil() (until time.Time) {
	if len(u.accounts) > 0 && u.accounts[0].Away && !u.accounts[0].SameAddress {
		until = u.accounts[0].Until
	}
	return until
}

// canBeAnother reports whether one of the people of the file can be this user, with an account from another source.
func (u User) canBeAnother(f File) bool {
	return slices.ContainsFunc(append([]account{{Since: always, Until: never, origin: u.origin}}, u.accounts...), func(a account) bool {
		return a.Source != "" && a.counts(f.CreatedAt) && slices.ContainsFunc(f.Origins, func(o string) bool {
			return o[1:] != a.Source && (a.NoAddress || o[0] == '-')
		})
	})
}

// WhyOwn returns why the file counts as an upload of the user, see OwnUpload.
func (u User) WhyOwn(f File) Own {
	overlap := func(of, all []string) bool {
		return slices.ContainsFunc(of, func(s string) bool { return slices.Contains(all, s) })
	}
	own := func(id string, groups, unknown []string) bool {
		return f.Uploader == id || slices.Contains(f.ResponsibleUsers, id) || overlap(f.ResponsibleGroups, groups) || overlap(f.ResponsibleSources, unknown)
	}
	connected := func(sameAddress bool) bool {
		return slices.ContainsFunc(u.accounts, func(a account) bool {
			return a.SameAddress == sameAddress && a.counts(f.CreatedAt) && own(a.ID, a.Groups, a.Unknown)
		})
	}
	switch {
	case own(u.ID, slices.Concat(u.Groups, u.missing), u.unknown), connected(false):
		return OwnAccount
	case f.SourceAway: // before the address: nobody without the role can release it, not only this user
		return OwnSource
	case f.Unconfirmed:
		return OwnUnclear
	case connected(true):
		return OwnAddress
	case u.canBeAnother(f):
		return OwnUnknown
	case f.CreatedAt.Before(u.unknownUntil()):
		return OwnConnection
	}
	return ""
}

// CanRelease reports whether the user can release this file. An own upload needs both permissions for this file: the one
// to release it and the one for own uploads.
func (u User) CanRelease(f File) bool {
	return u.CanOn(f, SubmissionsRelease) && (u.CanOn(f, SubmissionsReleaseOwn) || !u.OwnUpload(f))
}

// WhereReleasable is CanRelease as a condition for a query on submissions s. It adds its values to args, as Where does. It
// is for lists. The counts use WhereReleasableJoined.
func (u User) WhereReleasable(args pgx.NamedArgs) string {
	return withAccount(u.WhereReleasableJoined(args))
}

// WhereReleasableJoined is the same for a query with JoinAccount. The counts use it, because it is several times as fast for
// all files. A list needs WhereReleasable: PostgreSQL expects the check to cost almost nothing after a join, and checks all
// waiting files before it returns the first 50.
func (u User) WhereReleasableJoined(args pgx.NamedArgs) string {
	where, own := u.Where(args, SubmissionsRelease), u.Where(args, SubmissionsReleaseOwn)
	if own == "true" {
		return where
	}
	others := "NOT " + away // that they are not own uploads
	if until := u.unknownUntil(); !until.IsZero() {
		args["access_unknown_until"] = until
		others += " AND s.created_at >= @access_unknown_until"
	}
	for i, p := range u.people() {
		n := strconv.Itoa(i)
		args["access_since"+n], args["access_until"+n], args["access_users"+n], args["access_groups"+n] = p.since, p.until, p.users, p.groups
		users, groups := "@access_users"+n+"::text[]", "@access_groups"+n+"::text[]"
		others += ` AND NOT (s.created_at >= @access_since` + n + ` AND s.created_at < @access_until` + n + ` AND (
			s.uploader = ANY (` + users + `) OR s.responsible_users && ` + users + ` OR s.responsible_groups && ` + groups + `
			OR ` + ofAccount("responsible_users") + ` && ` + users + ` OR ` + ofAccount("responsible_groups") + ` && ` + groups
		if len(p.unknown) > 0 {
			args["access_unknown"+n] = p.unknown
			others += " OR EXISTS (SELECT" + directoryGroups + " AND " + sourceOf("g") + " = ANY (@access_unknown" + n + "::text[]))"
		}
		if len(p.sources) > 0 {
			args["access_sources"+n], args["access_silent"+n] = p.sources, p.noAddress
			others += ` OR ` + person(fromSource+` AND (w.issuer <> ANY (@access_silent`+n+`::text[]) OR w.issuer <> ANY (@access_sources`+n+`::text[]) AND `+noAddress+`)`)
		}
		others += "))"
	}
	if own != "(false)" {
		others = "(" + own + " OR (" + others + "))"
	}
	return "(" + where + " AND " + others + ")"
}

// people is what WhyOwn asks for one account after the other, for a list: the accounts of this person with all their
// groups. Those that count for the same uploads are together, because a list compares each file with each of these.
func (u User) people() (all []people) {
	accounts := append([]account{{ID: u.ID, Groups: slices.Concat(u.Groups, u.missing), Unknown: u.unknown, Since: always, Until: never, origin: u.origin}}, u.accounts...)
	for _, a := range accounts {
		i := slices.IndexFunc(all, func(p people) bool { return p.since.Equal(a.Since) && p.until.Equal(a.Until) })
		if i < 0 {
			i, all = len(all), append(all, people{since: a.Since, until: a.Until, groups: []string{}, noAddress: []string{}}) // not null, or nothing would match
		}
		all[i].users, all[i].groups = append(all[i].users, a.ID), append(all[i].groups, a.Groups...)
		all[i].unknown = append(all[i].unknown, a.Unknown...)
		if a.Source != "" && !slices.Contains(all[i].sources, a.Source) {
			all[i].sources = append(all[i].sources, a.Source)
		}
		if a.Source != "" && a.NoAddress && !slices.Contains(all[i].noAddress, a.Source) {
			all[i].noAddress = append(all[i].noAddress, a.Source)
		}
	}
	for i := range all {
		slices.Sort(all[i].users)
		slices.Sort(all[i].groups)
		all[i].users, all[i].groups = slices.Compact(all[i].users), slices.Compact(all[i].groups)
	}
	return all
}

type people struct {
	since, until           time.Time
	users, groups, unknown []string
	sources, noAddress     []string // of the accounts, see origin
}

// CanOn reports whether the user has at least one of the permissions for this file. If not, the file does not exist for
// them. Everything about a single file asks this and not Can.
func (u User) CanOn(f File, any ...Permission) bool {
	return slices.ContainsFunc(any, func(p Permission) bool {
		return u.scopes[p].covers(f) && (!own(p) || f.Uploader == u.ID)
	})
}

// Few is how many files a list looks at one by one to find a page. It is a variable only for the tests.
var Few = 5000

// filesInside returns the files from these groups or users. isFew is false if there are more than Few, or if it had to stop
// because the files are in very many of the groups. Each user and group is a search of its own: for several in one condition,
// PostgreSQL adds up what it expects of each, and reads the whole table. With uploader = u, it does the same if there are few
// uploaders: it expects many files of each, also of one without any. For BETWEEN it always expects few. No user may be there
// twice: their files would take the place of others.
func filesInside(ctx context.Context, db querier, groups, users []string) (ids []string, isFew bool, err error) {
	found := map[string]struct{}{}
	for read, size := 0, len(groups); ; {
		some := groups[:min(size, len(groups))]
		rows, err := db.Query(ctx, `(SELECT s.id FROM unnest($1::text[]) u CROSS JOIN LATERAL (
				SELECT id FROM submissions WHERE uploader BETWEEN u AND u LIMIT $3) s LIMIT $3)
			UNION ALL (SELECT s.id FROM unnest($2::text[]) g CROSS JOIN LATERAL (
				SELECT id FROM submissions WHERE uploader_groups @> ARRAY[g] LIMIT $3) s LIMIT $3)`, database.OwnPlan, users, some, Few+1)
		if err != nil {
			return nil, false, err
		}
		more, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, false, err
		}
		for _, id := range more {
			found[id] = struct{}{}
		}
		read, users = read+len(more), nil
		if len(more) > Few && len(some) > 1 {
			size = 1 // maybe not all: files that are in several of the groups take the place of others
		} else {
			groups, size = groups[len(some):], 2*size
		}
		if len(groups) == 0 || len(found) > Few || read > 10*Few {
			return slices.Collect(maps.Keys(found)), len(groups) == 0 && len(found) <= Few, nil
		}
	}
}

// From returns the table submissions s for a query that lists files with Where or WhereReleasable for these permissions. If
// the limit of the user matches only a few files, it has only these. PostgreSQL does not know how many there are, and
// otherwise looks for them among all files, one after another in the order of the list.
func (u User) From(ctx context.Context, db querier, args pgx.NamedArgs, any ...Permission) (from string, isFew bool, err error) {
	const all = "submissions s"
	var inside Limit
	limited := false
	for _, p := range any {
		switch s := u.scopes[p]; {
		case s.all && own(p):
			inside.Users = append(inside.Users, u.ID)
		case s.all:
			return all, false, nil
		default:
			for _, l := range s.limits {
				limited, inside.Groups, inside.Users = true, append(inside.Groups, l.Groups...), append(inside.Users, l.Users...)
			}
		}
	}
	if !limited {
		return all, false, nil
	}
	groups, users := inside.columns()
	ids, isFew, err := filesInside(ctx, db, groups, users)
	if err != nil {
		return "", false, fmt.Errorf("find the files inside a limit: %w", err)
	}
	if !isFew {
		return all, false, nil
	}
	args["access_inside"] = ids
	return "(SELECT * FROM " + all + " WHERE s.id = ANY (@access_inside) OFFSET 0) s", true, nil // OFFSET: before everything else
}

// Where is CanOn as a condition for a query on submissions s. It adds its values to args. Their names start with access_,
// so that no other condition of the caller replaces them.
func (u User) Where(args pgx.NamedArgs, any ...Permission) string {
	either := []string{"false"}
	for _, p := range any {
		s := u.scopes[p]
		switch {
		case s.all && own(p):
			args["access_user"] = u.ID
			either = append(either, "s.uploader = @access_user")
		case s.all:
			return "true"
		case len(s.limits) > 0:
			n := nameLimits(args, s.limits)
			groups := "s.uploader_groups && @access_from_groups" + n
			if names, _ := args["access_from_groups"+n].([]string); len(names) > 8 {
				// The same, but && compares each group of a file with each of these. From 9 on, PostgreSQL uses a hash table here.
				groups = "EXISTS (SELECT FROM unnest(s.uploader_groups) g WHERE g = ANY (@access_from_groups" + n + "))"
			}
			either = append(either, "s.uploader = ANY (@access_from_users"+n+")", groups)
		}
	}
	return "(" + strings.Join(either, " OR ") + ")"
}

// nameLimits adds the groups and users of all these limits to args, and returns how their two names end. For uploaders
// alone, one list says the same as one condition for each limit. A query can need the limits of several permissions: equal
// lists share their names, and others never replace them.
func nameLimits(args pgx.NamedArgs, limits []Limit) string {
	var all Limit
	for _, l := range limits {
		all.Groups, all.Users = append(all.Groups, l.Groups...), append(all.Users, l.Users...)
	}
	all.Groups, all.Users = all.columns()
	for n := 0; ; n++ {
		end := ""
		if n > 0 {
			end = strconv.Itoa(n)
		}
		groups, taken := args["access_from_groups"+end].([]string)
		users, _ := args["access_from_users"+end].([]string)
		if !taken {
			args["access_from_groups"+end], args["access_from_users"+end] = all.Groups, all.Users
		}
		if !taken || all.equal(Limit{groups, users}) {
			return end
		}
	}
}
