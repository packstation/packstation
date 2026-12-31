package access

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/legible"
)

var (
	// ErrNoGroup means that there is no group with this ID.
	ErrNoGroup = errors.New("there is no such group")
	// ErrGroupExists means that the group is registered already.
	ErrGroupExists = errors.New("this group already exists")
	// ErrDisplayNameTaken means that another group has this name or display name.
	ErrDisplayNameTaken = errors.New("another group has this name or display name")
	// ErrDisplayName means that a display name cannot be shown without misleading anyone.
	ErrDisplayName = errors.New("this display name cannot be used")
	// ErrIsDisplayName means that a name was given that is the display name of another group.
	ErrIsDisplayName = errors.New("this is the display name of a group, not its name in the token")
	// ErrReserved means that only Packstation itself uses such a name.
	ErrReserved = errors.New("a name that starts with local:, service: or ldap: cannot come from the identity provider")
	// ErrIsID means that an ID was given instead of a name.
	ErrIsID = errors.New("this is an ID, not the name of a group")
	// ErrLocalName means that a group of Packstation cannot have this name.
	ErrLocalName = errors.New("after local: use 1 to 64 characters from a-z, 0-9, dot, underscore and hyphen, and start with a letter or digit")
	// ErrNotAdded means that no admin has added this group of a directory.
	ErrNotAdded = errors.New("an admin has to add this group of the directory first")
	// ErrNoLocalGroup means that there is no group of Packstation with this name.
	ErrNoLocalGroup = errors.New("there is no such group of Packstation")
	// ErrNameUsed means that a deleted group had this name.
	ErrNameUsed = errors.New("a deleted group had this name, and it cannot be used again")
	// ErrEveryone means that a role was meant for the group with every user.
	ErrEveryone = errors.New("the group local:everyone can only get a role for own uploads, such as submitter")
	// ErrTooManyMembers means that the group has MaxMembers members.
	ErrTooManyMembers = errors.New("the group cannot have more members")
	// ErrNotManaged means that Packstation does not decide who is in the group, or that it cannot be changed.
	ErrNotManaged = errors.New("this group cannot be changed here")
	// ErrNested means that a group of Packstation should become a member of another one.
	ErrNested = errors.New("a group of Packstation cannot be a member")
	// ErrMemberExists means that the user or group is a member already.
	ErrMemberExists = errors.New("this is already a member")
	// ErrNoMember means that the group has no such member.
	ErrNoMember = errors.New("there is no such member")
)

// Group is a group of the identity provider or of Packstation. Only Name decides anything: for the first kind, it is the
// exact value in the token.
type Group struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	DisplayName *string `json:"display_name"`
	Kind        string  `json:"kind"`
	Seen        *bool   `json:"seen,omitempty"` // only where a group is looked for or managed: it was in a token
}

// Everyone is the group with every user, except for service accounts and the people of a provider that leaves them out.
const Everyone = "local:everyone"

// inEveryone is a condition for a user. If a provider does not say whether its people are in the group, they are only if
// there is no other one: a new provider must not get everything that was released to everyone before.
func inEveryone(user string) string {
	return "(" + user + ".issuer = '" + Local + "' OR EXISTS (SELECT FROM sources x WHERE x.issuer = " + user + ".issuer AND coalesce(x.everyone, NOT " + SeveralSources + ")))"
}

const local = "local:"

var localName = regexp.MustCompile(`^local:[a-z0-9][a-z0-9._-]{0,63}$`)

func kind(name string) string {
	if strings.HasPrefix(name, local) {
		return "packstation"
	}
	return "directory"
}

// columns of a group g for scanGroup.
const columns = "g.id, g.name, g.display_name, g.seen"

func scanGroup(row pgx.CollectableRow) (Group, error) {
	var g Group
	err := row.Scan(&g.ID, &g.Name, &g.DisplayName, &g.Seen)
	g.Kind = kind(g.Name)
	return g, err
}

// ReadGroup returns the group with this ID.
func ReadGroup(ctx context.Context, db *pgxpool.Pool, group string) (Group, error) {
	g, err := readGroup(ctx, db, group)
	if err != nil {
		return g, fmt.Errorf("read group: %w", err)
	}
	return g, nil
}

// readGroup needs the lock if the group is to be changed.
func readGroup(ctx context.Context, tx querier, group string) (Group, error) {
	rows, err := tx.Query(ctx, "SELECT "+columns+" FROM groups g WHERE g.id = $1 AND g.deleted_at IS NULL", group)
	if err != nil {
		return Group{}, err
	}
	g, err := pgx.CollectExactlyOneRow(rows, scanGroup)
	if errors.Is(err, pgx.ErrNoRows) {
		return Group{}, ErrNoGroup
	}
	return g, err
}

// knownIfLocal fails if name can only be a group of Packstation or of a directory, but there is none, or no admin has added it.
// Otherwise a role could go to a permanent ID with a typing mistake. Other groups can be named before they are known.
func knownIfLocal(ctx context.Context, tx pgx.Tx, name string) error {
	if !auth.Reserved(name) {
		return nil
	}
	var known bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM groups WHERE name = $1 AND deleted_at IS NULL AND added)", name).Scan(&known); err != nil {
		return err
	}
	switch {
	case known:
		return nil
	case strings.HasPrefix(name, "ldap:"):
		return ErrNotAdded
	}
	return ErrNoLocalGroup
}

func (g Group) label() string {
	if g.DisplayName != nil {
		return *g.DisplayName
	}
	return g.Name
}

// groupsLock is the advisory lock for everything that adds a group or a display name. Without it, two transactions
// could each miss the name that the other one adds. The number has no meaning.
const groupsLock = 7225_8474

// same compares names the way a reader does: upper and lower case and different encodings of a letter look alike.
const same = "lower(normalize(%s, NFKC)) = lower(normalize($1, NFKC))"

func lockGroups(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", groupsLock)
	return err
}

// ValidDisplayName reports whether a display name can be shown without misleading anyone.
func ValidDisplayName(s string) bool {
	return utf8.RuneCountInString(s) <= auth.MaxLength && utf8.ValidString(s) && strings.TrimSpace(s) == s && !auth.Reserved(s) && legible.All(s)
}

// checkName says whether there is a group with this name, or why there cannot be one. seen says that the name comes from a
// token.
func checkName(ctx context.Context, db rower, name string, seen, ofDirectory bool) (exists bool, err error) {
	if strings.HasPrefix(name, local) && !localName.MatchString(name) {
		return false, ErrLocalName
	}
	var deleted, isDisplayName bool
	err = db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM groups WHERE name = $1), EXISTS (SELECT FROM groups WHERE name = $1 AND deleted_at IS NOT NULL), EXISTS (SELECT FROM groups WHERE "+fmt.Sprintf(same, "display_name")+")", name).
		Scan(&exists, &deleted, &isDisplayName)
	switch {
	case err != nil:
		return false, err
	case deleted:
		return false, ErrNameUsed
	case exists:
		return true, nil
	case auth.Reserved(name) && !strings.HasPrefix(name, local) && !ofDirectory:
		return false, ErrReserved
	case !seen && id.Is(name): // it would be a group without members, and nothing would tell. In a token, it is a name.
		return false, ErrIsID
	case isDisplayName:
		return false, ErrIsDisplayName
	}
	return false, nil
}

// NameProblem says why the policy cannot name this group. wrong is one of the errors above, or nil. A group of the identity
// provider that nobody has been in yet is no problem. Nor is one of a directory, so that a new installation can save its whole
// policy at once, see UnknownGroups.
func NameProblem(ctx context.Context, db rower, name string) (wrong, err error) {
	if group, ok := strings.CutPrefix(name, "ldap:"); ok {
		if !directoryGroup.MatchString(group) {
			return ErrDirectoryGroup, nil
		}
		return nil, nil
	}
	exists, err := checkName(ctx, db, name, false, false)
	for _, known := range []error{ErrLocalName, ErrReserved, ErrNameUsed, ErrIsID, ErrIsDisplayName} {
		if errors.Is(err, known) {
			return known, nil
		}
	}
	if err == nil && !exists && strings.HasPrefix(name, local) {
		return ErrNoLocalGroup, nil
	}
	if err != nil {
		return nil, fmt.Errorf("check group: %w", err)
	}
	return nil, nil
}

// insertGroup needs the lock. displayName is empty for none. seen says that the group comes from a token.
func insertGroup(ctx context.Context, tx pgx.Tx, name, displayName string, seen bool) (Group, error) {
	return insertGroupOf(ctx, tx, name, displayName, seen, nil)
}

// insertGroupOf is insertGroup for a group that an admin adds from a directory, if directory is not nil.
func insertGroupOf(ctx context.Context, tx pgx.Tx, name, displayName string, seen bool, directory *string) (Group, error) {
	if exists, err := checkName(ctx, tx, name, seen, directory != nil); err != nil {
		return Group{}, err
	} else if exists {
		return Group{}, ErrGroupExists
	}
	g := Group{ID: id.New("grp"), Name: name, Kind: kind(name), Seen: &seen}
	if displayName != "" {
		if err := checkDisplayName(ctx, tx, displayName, g.ID); err != nil {
			return Group{}, err
		}
		g.DisplayName = &displayName
	}
	_, err := tx.Exec(ctx, "INSERT INTO groups (id, name, display_name, seen, directory) VALUES ($1, $2, $3, $4, $5)", g.ID, g.Name, g.DisplayName, seen, directory)
	return g, err
}

// checkDisplayName says why a group cannot get this display name. Every way to give it one comes through here.
func checkDisplayName(ctx context.Context, tx pgx.Tx, displayName, group string) error {
	if !ValidDisplayName(displayName) {
		return ErrDisplayName
	}
	var taken bool
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM groups WHERE id <> $2 AND ("+fmt.Sprintf(same, "name")+" OR "+fmt.Sprintf(same, "display_name")+"))",
		displayName, group).Scan(&taken)
	if err == nil && taken {
		return ErrDisplayNameTaken
	}
	return err
}

// RegisterGroup adds a group of the identity provider before one of its members has signed in, or creates a group of
// Packstation, and records it. displayName is empty for none.
func RegisterGroup(ctx context.Context, tx pgx.Tx, name, displayName string, by audit.Source) (Group, error) {
	if err := lockGroups(ctx, tx); err != nil {
		return Group{}, fmt.Errorf("register group: %w", err)
	}
	g, err := insertGroup(ctx, tx, name, displayName, strings.HasPrefix(name, local))
	if err != nil {
		return Group{}, fmt.Errorf("register group: %w", err)
	}
	return g, audit.Record(ctx, tx, audit.Event{
		Source: by, Action: "group.create", Result: audit.OK, Details: map[string]any{"group": g.Name, "display_name": g.DisplayName},
	})
}

// SetDisplayName changes how a group is shown, and records it. displayName is empty to remove it. A group keeps the name that it
// has, also if no group could get it now.
func SetDisplayName(ctx context.Context, tx pgx.Tx, group, displayName string, by audit.Source) (Group, error) {
	var g Group
	err := lockGroups(ctx, tx)
	if err == nil {
		g, err = readGroup(ctx, tx, group)
	}
	if err == nil && g.Name == Everyone {
		err = ErrNotManaged
	}
	if err == nil && displayName != "" && (g.DisplayName == nil || *g.DisplayName != displayName) {
		err = checkDisplayName(ctx, tx, displayName, g.ID)
	}
	if err == nil {
		err = g.rename(ctx, tx, displayName, by)
	}
	if err != nil {
		return Group{}, fmt.Errorf("set display name: %w", err)
	}
	return g, nil
}

func (g *Group) rename(ctx context.Context, tx pgx.Tx, displayName string, by audit.Source) error {
	before := g.DisplayName
	if g.DisplayName = nil; displayName != "" {
		g.DisplayName = &displayName
	}
	if before == nil && g.DisplayName == nil || before != nil && *before == displayName {
		return nil // nothing changes, so there is nothing to record
	}
	if _, err := tx.Exec(ctx, "UPDATE groups SET display_name = $2 WHERE id = $1", g.ID, g.DisplayName); err != nil {
		return err
	}
	return audit.Record(ctx, tx, audit.Event{
		Source: by, Action: "group.update", Result: audit.OK,
		Details: map[string]any{"group": g.Name, "display_name": g.DisplayName, "previous_display_name": before},
	})
}

// rememberGroups adds the groups of a token that are new, and marks those that were registered as seen. If a new one
// has the name that another group is displayed with, the other one loses its display name: the token cannot be refused,
// and the two must not be confused.
func rememberGroups(ctx context.Context, db *pgxpool.Pool, t auth.Token) error {
	if found, err := notSeen(ctx, db, t.Groups); err != nil || len(found) == 0 {
		return err
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return addGroupsOf(ctx, tx, t.Issuer, t.Groups) })
}

func notSeen(ctx context.Context, db querier, names []string) ([]string, error) {
	rows, err := db.Query(ctx, "SELECT unnest($1::text[]) EXCEPT SELECT name FROM groups WHERE name = ANY ($1) AND seen", names)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// CheckDirectory returns an *OtherDirectoryError if one of these groups belongs to another directory. Nobody who is in it can sign in.
func CheckDirectory(ctx context.Context, db rower, directory string, names []string) error {
	var other OtherDirectoryError
	err := db.QueryRow(ctx, "SELECT name, coalesce(directory, '') FROM groups WHERE name = ANY ($1) AND directory IS DISTINCT FROM $2 ORDER BY name LIMIT 1", names, directory).Scan(&other.Group, &other.Directory)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read the directory of groups: %w", err)
	}
	return &other
}

// addGroupsOf is rememberGroups for the groups of a source, in a transaction.
func addGroupsOf(ctx context.Context, tx pgx.Tx, source string, names []string) error {
	if found, err := notSeen(ctx, tx, names); err != nil || len(found) == 0 {
		return err
	}
	if err := lockGroups(ctx, tx); err != nil {
		return err
	}
	// Another provider may have got the groups since the token was checked. Nobody from there has been in them.
	var directory *string
	err := tx.QueryRow(ctx, "SELECT CASE WHEN directory THEN issuer END FROM sources WHERE issuer = $1 AND prefix IS NOT NULL", source).Scan(&directory)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoSource
	} else if err != nil {
		return err
	}
	added, err := notSeen(ctx, tx, names) // another request may have been faster
	if err != nil {
		return err
	}
	if directory != nil { // TakeOver has set seen back, so a group of the previous directory is always among them
		if err := CheckDirectory(ctx, tx, *directory, added); err != nil {
			return err
		}
		// All at once, because there can be hundreds. An ID is never the display name of another group, see ValidDisplayName.
		ids := make([]string, len(added))
		for i := range ids {
			ids[i] = id.New("grp")
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO groups (name, id, seen, directory, added) SELECT name, id, true, $3, false FROM unnest($1::text[], $2::text[]) n (name, id)
			ON CONFLICT (name) DO UPDATE SET seen = true, orphaned = false`, added, ids, directory)
		return err
	}
	for _, name := range added {
		registered, err := tx.Exec(ctx, "UPDATE groups SET seen = true, orphaned = false WHERE name = $1", name)
		if err != nil {
			return err
		}
		if registered.RowsAffected() > 0 {
			continue
		}
		var other Group
		err = tx.QueryRow(ctx, "SELECT id, name, display_name FROM groups WHERE "+fmt.Sprintf(same, "display_name"), name).Scan(&other.ID, &other.Name, &other.DisplayName)
		if err == nil {
			err = other.rename(ctx, tx, "", audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()})
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := insertGroup(ctx, tx, name, "", true); err != nil {
			return err
		}
	}
	return nil
}

// Groups returns the groups with these names, in the same order. Names that Packstation does not know are left out.
func Groups(ctx context.Context, db querier, names []string) ([]Group, error) {
	rows, err := db.Query(ctx, "SELECT "+columns+" FROM unnest($1::text[]) WITH ORDINALITY n (name, i) JOIN groups g USING (name) ORDER BY n.i", names)
	if err != nil {
		return nil, fmt.Errorf("read groups: %w", err)
	}
	groups, err := pgx.CollectRows(rows, scanGroup)
	for i := range groups {
		groups[i].Seen = nil
	}
	return groups, err
}

// ShownGroups is Groups without the groups of a directory that no admin has added. others is the number of these. It is only
// for a page: rights come from all groups.
func ShownGroups(ctx context.Context, db querier, names []string) (groups []Group, others int, err error) {
	rows, err := db.Query(ctx, `
		SELECT n.name FROM unnest($1::text[]) WITH ORDINALITY n (name, i)
		WHERE NOT EXISTS (SELECT FROM groups g WHERE g.name = n.name AND NOT g.added) ORDER BY n.i`, names)
	if err != nil {
		return nil, 0, fmt.Errorf("read groups: %w", err)
	}
	shown, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, 0, fmt.Errorf("read groups: %w", err)
	}
	groups, err = Groups(ctx, db, shown)
	return groups, len(names) - len(shown), err
}

// SearchGroups returns groups whose name or display name contains text, or all if text is empty. Groups of a directory that
// no admin has added are left out. They are sorted by what is displayed. after is the last one of the page before.
func SearchGroups(ctx context.Context, db *pgxpool.Pool, text string, after *Group, limit int) ([]Group, error) {
	if after == nil {
		after = &Group{}
	}
	rows, err := db.Query(ctx, `
		SELECT `+columns+` FROM groups g
		WHERE deleted_at IS NULL AND added AND (name ILIKE $1 OR display_name ILIKE $1) AND (coalesce(display_name, name), name) > ($2, $3)
		ORDER BY coalesce(display_name, name), name LIMIT $4`, database.Contains(text), after.label(), after.Name, limit)
	if err != nil {
		return nil, fmt.Errorf("search groups: %w", err)
	}
	return pgx.CollectRows(rows, scanGroup)
}
