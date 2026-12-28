package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/podcd/packstation/internal/auth"
)

var (
	// ErrLimitRole means that a role other than releaser was limited.
	ErrLimitRole = errors.New("only the releaser role can be limited to certain uploads")
	// ErrLimitEmpty means that a limit names no group and no user.
	ErrLimitEmpty = errors.New("a limit needs at least one group or user")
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

// check needs both locks. It registers the groups that are new.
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
	'users', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'source', issuer) ORDER BY name, id), '[]') FROM users WHERE id = ANY (%[2]s))) END`

func (u *Uploads) setKinds() {
	if u == nil {
		return
	}
	for i := range u.Groups {
		u.Groups[i].Kind = kind(u.Groups[i].Name)
	}
}

// ShowUploads returns whose uploads the user can work on, with names to show. It is nil if there is no limit.
func (u User) ShowUploads(ctx context.Context, db querier) (*Uploads, error) {
	groups, users := u.Uploads.columns()
	rows, err := db.Query(ctx, "SELECT "+fmt.Sprintf(selectUploads, "$1::text[]", "$2::text[]"), groups, users)
	if err != nil {
		return nil, fmt.Errorf("read the limit of a releaser: %w", err)
	}
	shown, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[*Uploads])
	if err != nil {
		return nil, fmt.Errorf("read the limit of a releaser: %w", err)
	}
	shown.setKinds()
	return shown, nil
}

// The permissions of the releaser role depend on who uploaded a file, and so do those for own uploads.
func limited(p Permission) bool { return slices.Contains(roles["releaser"], p) }

func own(p Permission) bool {
	return p == SubmissionsReadOwn || p == SubmissionsCancelOwn || p == SubmissionsReleaseOwn
}

// File is what the rights for a file depend on.
type File struct {
	Uploader       string   // user ID
	UploaderGroups []string // at the time of the upload
}

// CanOn reports whether the user has at least one of the permissions for this file. If not, the file does not exist for
// them. Everything about a single file asks this and not Can.
func (u User) CanOn(f File, any ...Permission) bool {
	return slices.ContainsFunc(any, func(p Permission) bool {
		switch {
		case !u.Can(p):
			return false
		case own(p):
			return f.Uploader == u.ID
		case limited(p) && u.Uploads != nil:
			return slices.Contains(u.Uploads.Users, f.Uploader) || slices.ContainsFunc(f.UploaderGroups, func(g string) bool { return slices.Contains(u.Uploads.Groups, g) })
		}
		return true
	})
}

// Where is CanOn as a condition for a query on submissions s. It adds its values to args.
func (u User) Where(args pgx.NamedArgs, any ...Permission) string {
	either := []string{"false"}
	for _, p := range any {
		switch {
		case !u.Can(p):
		case own(p):
			args["user"] = u.ID
			either = append(either, "s.uploader = @user")
		case limited(p) && u.Uploads != nil:
			args["from_groups"], args["from_users"] = u.Uploads.columns()
			either = append(either, "s.uploader = ANY (@from_users)", "s.uploader_groups && @from_groups")
		default:
			return "true"
		}
	}
	return "(" + strings.Join(either, " OR ") + ")"
}
