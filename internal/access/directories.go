package access

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
)

// An LDAP directory is a source too, with its permanent ID as the issuer. The names of its groups are permanent IDs after
// the prefix. So another directory can get the prefix without a command: the old names mean nothing there.
//
// A group belongs to one directory for ever. If another one has the same group, it is a copy with the same people. Then
// Move is right and not TakeOver, which would make all of them new users.

var (
	// ErrNotSearched means that the old directory has groups that were not searched in the new one.
	ErrNotSearched = errors.New("not all groups of the previous directory were searched in the new one")
	// ErrOtherDirectory means that a group belongs to another directory, so this one is a copy of it.
	ErrOtherDirectory = errors.New("the group belongs to another directory")
	// ErrDirectory means that the command for a new provider was used for a directory.
	ErrDirectory = errors.New("a new directory replaces the previous one at the first sign-in, without this command")
)

// OtherDirectoryError is ErrOtherDirectory with the group.
type OtherDirectoryError struct{ Group, Directory string }

func (e *OtherDirectoryError) Error() string {
	return fmt.Sprintf("the group %s belongs to the directory %s", e.Group, e.Directory)
}

func (e *OtherDirectoryError) Unwrap() error { return ErrOtherDirectory }

// ReplacedError means that another directory has the groups in the database. The new one gets the prefix at the first
// sign-in, or when an admin adds one of its groups, see TakeOver. A wrong address that is corrected before leaves nothing.
type ReplacedError struct{ Previous, ID string }

func (e *ReplacedError) Error() string {
	return fmt.Sprintf("the directory was replaced: the groups in the database belong to the directory %s, and the configured one is %s", e.Previous, e.ID)
}

// resolve fills in the ID of each directory that has not answered: the one that the last start found. It leaves out
// directories that have never answered.
func resolve(all []Provider, known []*source) (resolved []Provider) {
	for _, p := range all {
		if p.Directory && p.Issuer == "" {
			for _, s := range known {
				if s.Directory && s.Prefix != nil && *s.Prefix == p.Prefix {
					p.Issuer = s.Issuer
					if s.Successor != nil {
						p.Issuer = *s.Successor
					}
				}
			}
			if p.Issuer == "" {
				continue
			}
		}
		resolved = append(resolved, p)
	}
	return resolved
}

// KnownDirectory returns the ID of the directory with a prefix that the last start found, or "" if none has ever answered.
func KnownDirectory(ctx context.Context, db rower, prefix string) (id string, err error) {
	err = db.QueryRow(ctx, "SELECT coalesce(successor, issuer) FROM sources WHERE directory AND prefix = $1", prefix).Scan(&id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("read the directory: %w", err)
	}
	return id, nil
}

// GroupsToSearch returns the names of the groups that belong to the directory that p replaces, for TakeOver. It is empty if
// p replaces none.
func GroupsToSearch(ctx context.Context, db querier, p Provider) ([]string, error) {
	rows, err := db.Query(ctx, "SELECT g.name FROM groups g JOIN sources s ON s.issuer = g.directory WHERE s.prefix = $1 AND s.successor = $2 ORDER BY 1", p.Prefix, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("read the groups of the previous directory: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// IsSuccessor reports whether p was found by the last start and has not replaced the previous directory yet, see TakeOver.
func IsSuccessor(ctx context.Context, db rower, p Provider) (is bool, err error) {
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM sources WHERE prefix = $1 AND successor = $2)", p.Prefix, p.Issuer).Scan(&is); err != nil {
		return false, fmt.Errorf("read the directory: %w", err)
	}
	return is, nil
}

// AddedGroups returns which of these groups of a directory an admin has added.
func AddedGroups(ctx context.Context, db querier, p Provider, names []string) (map[string]bool, error) {
	rows, err := db.Query(ctx, "SELECT name FROM groups WHERE name = ANY ($1) AND directory = $2 AND added", names, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("read the groups of the directory: %w", err)
	}
	added := map[string]bool{}
	var name string
	if _, err := pgx.ForEachRow(rows, []any{&name}, func() error { added[name] = true; return nil }); err != nil {
		return nil, fmt.Errorf("read the groups of the directory: %w", err)
	}
	return added, nil
}

// AddedGroup is a group of a directory that an admin has added.
type AddedGroup struct {
	ID    string
	Roles []string // that its members have now, also through a group of Packstation that it is in
}

// RolesOfGroups returns those of these groups of a directory that an admin has added, by name.
func RolesOfGroups(ctx context.Context, db querier, p Provider, names []string) (map[string]AddedGroup, error) {
	rows, err := db.Query(ctx, `
		SELECT g.name, g.id, ARRAY(SELECT DISTINCT r.role FROM grants r
			WHERE (r.group_name = g.name OR r.group_name = ANY (ARRAY(SELECT m.group_name FROM group_members m WHERE m.member_group = g.name)))
				AND (r.expires_at IS NULL OR r.expires_at > clock_timestamp()) ORDER BY 1)
		FROM groups g WHERE g.name = ANY ($1) AND g.directory = $2 AND g.added`, names, p.Issuer)
	if err != nil {
		return nil, fmt.Errorf("read the roles of groups: %w", err)
	}
	added := map[string]AddedGroup{}
	var name string
	var g AddedGroup
	if _, err := pgx.ForEachRow(rows, []any{&name, &g.ID, &g.Roles}, func() error { added[name] = g; g.Roles = nil; return nil }); err != nil {
		return nil, fmt.Errorf("read the roles of groups: %w", err)
	}
	return added, nil
}

// TakeOver gives the prefix to a directory that replaces another one, with everything that Replace does. It does nothing if
// the directory has it already. Only the directory that the last start has found can get it, so a server that still runs with
// the old one cannot take it back.
//
// searched are the names from GroupsToSearch, after the caller has looked for each of them in the new directory and has found
// none. This cannot happen here, because no transaction waits for a directory. With Active Directory, the names contain the
// ID of the domain, so nothing has to be looked for.
func TakeOver(ctx context.Context, tx pgx.Tx, p Provider, searched []string, inPolicy map[string][]string, by audit.Source) error {
	fail := func(err error) error { return fmt.Errorf("replace the directory: %w", err) }
	if err := lockGroups(ctx, tx); err != nil {
		return fail(err)
	}
	var previous string
	err := tx.QueryRow(ctx, "SELECT issuer FROM sources WHERE prefix = $1 AND successor = $2 FOR UPDATE", p.Prefix, p.Issuer).Scan(&previous)
	if errors.Is(err, pgx.ErrNoRows) {
		var done bool // another request was faster
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM sources WHERE prefix = $1 AND issuer = $2 AND claim IS NOT NULL)", p.Prefix, p.Issuer).Scan(&done); err != nil {
			return fail(err)
		} else if !done {
			return ErrNoSource
		}
		return nil
	} else if err != nil {
		return fail(err)
	}
	var left bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM groups WHERE directory = $1 AND NOT name = ANY ($2))", previous, append([]string{}, searched...)).Scan(&left); err != nil {
		return fail(err)
	} else if left {
		return ErrNotSearched
	}
	if _, err := change(ctx, tx, previous, p.Issuer, true, inPolicy, by); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE sources SET claim = $2, separate = $3, everyone = $4, configured_name = nullif($5, '') WHERE issuer = $1", p.Issuer, p.Claim, p.Separate, p.Everyone, p.Name); err != nil {
		return fail(err)
	}
	return nil
}

// AddGroup adds a group of a directory for an admin, or shows one that is known only from a sign-in, and records it. The
// caller has read the group in the directory. If p replaces another directory, TakeOver comes first. The directory gets its
// row here if it has none: the first admin group is added before the first start.
func AddGroup(ctx context.Context, tx pgx.Tx, p Provider, name, displayName string, by audit.Source) (Group, error) {
	fail := func(err error) (Group, error) { return Group{}, fmt.Errorf("add group: %w", err) }
	if err := lockGroups(ctx, tx); err != nil {
		return fail(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO sources (issuer, prefix, directory, configured_name) VALUES ($1, $2, true, nullif($3, '')) ON CONFLICT DO NOTHING", p.Issuer, p.Prefix, p.Name); err != nil {
		return fail(err)
	}
	var holds bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM sources WHERE issuer = $1 AND prefix = $2 AND directory AND successor IS NULL)", p.Issuer, p.Prefix).Scan(&holds); err != nil {
		return fail(err)
	} else if !holds {
		return fail(ErrNoSource)
	}
	var g Group
	var directory *string
	var added bool
	err := tx.QueryRow(ctx, "SELECT id, directory, added FROM groups WHERE name = $1", name).Scan(&g.ID, &directory, &added)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		g, err = insertGroupOf(ctx, tx, name, displayName, false, &p.Issuer)
	case err != nil:
	case directory == nil || *directory != p.Issuer:
		err = ErrOtherDirectory
	case added:
		err = ErrGroupExists
	default:
		if displayName != "" {
			err = checkDisplayName(ctx, tx, displayName, g.ID)
		}
		if err == nil {
			_, err = tx.Exec(ctx, "UPDATE groups SET added = true, display_name = nullif($2, '') WHERE id = $1", g.ID, displayName)
		}
		if err == nil {
			g, err = readGroup(ctx, tx, g.ID)
		}
	}
	if err != nil {
		return fail(err)
	}
	return g, audit.Record(ctx, tx, audit.Event{
		Source: by, Action: "group.create", Result: audit.OK, Details: map[string]any{"group": g.Name, "display_name": g.DisplayName},
	})
}

// PreviousGroupsError means that a service account cannot be confirmed, because groups of a directory that was replaced are
// responsible for it. Nobody can be in them.
type PreviousGroupsError struct{ Groups []string }

func (e *PreviousGroupsError) Error() string {
	return "groups of the previous directory are responsible for the service account: " + strings.Join(e.Groups, ", ")
}

// ofPrevious returns which of these groups, or of their members, belong to a directory that was replaced.
func ofPrevious(ctx context.Context, tx pgx.Tx, groups []string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT coalesce(g.display_name, g.name) FROM groups g JOIN sources d ON d.issuer = g.directory
		WHERE d.prefix IS NULL AND (g.name = ANY ($1) OR g.name IN (SELECT member_group FROM group_members WHERE group_name = ANY ($1))) ORDER BY 1`, groups)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ErrDirectoryGroup means that the name of a group of a directory is not a permanent ID.
var ErrDirectoryGroup = errors.New("a directory group needs its ID after ldap:, for example ldap:S-1-5-21-1-2-3-1104 or ldap:0f8fad5b-d9cb-469f-a165-70867728950e")

// directoryGroup is the ID that a group can have: of a domain, but not one that is the same in every domain, or a UUID.
var directoryGroup = regexp.MustCompile(`^(S-1-5-21(-(0|[1-9][0-9]{0,9})){4}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)

// UnknownGroup is a group that is not certain to match everybody that it is meant for, see UnknownGroups.
type UnknownGroup struct {
	Group  string        `json:"group"`
	Member *string       `json:"member"` // the group of a directory, if Group is one of Packstation
	Reason UnknownReason `json:"reason"`
}

// UnknownReason says what an admin can do: only a group with NotAdded can be added.
type UnknownReason string

const (
	NotAdded          UnknownReason = "unknown"            // it has no row
	PreviousDirectory UnknownReason = "previous_directory" // its directory was replaced
)

// UnknownGroups returns which of these groups are not certain to match everybody that they are meant for: a group of a
// directory that has no row, or that belongs to a directory that was replaced. A group of Packstation is there once for each
// such member. A group of an identity provider never is, because the provider cannot be asked whether its name is right.
func UnknownGroups(ctx context.Context, db querier, names []string) ([]UnknownGroup, error) {
	rows, err := db.Query(ctx, `
		SELECT DISTINCT n.named, nullif(n.name, n.named), CASE WHEN g.name IS NULL THEN $2 ELSE $3 END FROM (
			SELECT g, g FROM unnest($1::text[]) g UNION ALL
			SELECT group_name, member_group FROM group_members WHERE group_name = ANY ($1) AND member_group IS NOT NULL) n (named, name)
		LEFT JOIN groups g ON g.name = n.name LEFT JOIN sources d ON d.issuer = g.directory
		WHERE g.directory IS NOT NULL AND d.prefix IS NULL
			OR g.name IS NULL AND (starts_with(n.name, 'ldap:') OR EXISTS (SELECT FROM sources s WHERE s.directory AND s.prefix = `+sourceOf("n.name")+`))
		ORDER BY 1, 2`, names, NotAdded, PreviousDirectory)
	if err != nil {
		return nil, fmt.Errorf("look for unknown groups: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[UnknownGroup])
}
