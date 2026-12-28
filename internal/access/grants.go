package access

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/id"
)

var (
	// ErrUnknownUser means that a grant names a user who has never signed in.
	ErrUnknownUser = errors.New("there is no such user")
	// ErrGrantExists means that the same role is already granted and has not expired.
	ErrGrantExists = errors.New("this role is already granted")
	// ErrNoGrant means there is no grant with this ID.
	ErrNoGrant = errors.New("there is no such grant")
)

// Person is how a user appears in a record.
type Person struct {
	ID     string `json:"id"`
	Name   string `json:"name"`   // from the token, so it can be anything
	Source string `json:"source"` // where they sign in, for a page that tells users with the same name apart
}

// Grant gives a role to a group or to a user.
type Grant struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"`
	Group     *Group     `json:"group"`
	User      *Person    `json:"user"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *Person    `json:"created_by"` // nil: a command on the host
}

// NewGrant is a grant to add. It has a Group or a UserID, not both.
type NewGrant struct {
	Role      string
	Group     string
	UserID    string
	ExpiresAt *time.Time
}

// grantsLock is the advisory lock that lets one transaction at a time add grants. The number has no meaning.
const grantsLock = 7225_8473

const selectGrants = `
	SELECT g.id, g.role, r.id, r.name, r.display_name, u.id, u.name, u.issuer, g.expires_at, g.created_at, c.id, c.name, c.issuer
	FROM grants g LEFT JOIN groups r ON r.name = g.group_name LEFT JOIN users u ON u.id = g.user_id LEFT JOIN users c ON c.id = g.created_by`

func scanGrant(row pgx.CollectableRow) (Grant, error) {
	var g Grant
	var group, groupName, displayName, user, name, source, by, byName, bySource *string
	err := row.Scan(&g.ID, &g.Role, &group, &groupName, &displayName, &user, &name, &source, &g.ExpiresAt, &g.CreatedAt, &by, &byName, &bySource)
	if group != nil {
		g.Group = &Group{ID: *group, Name: *groupName, DisplayName: displayName, Kind: kind(*groupName)}
	}
	if user != nil {
		g.User = &Person{*user, *name, *source}
	}
	if by != nil {
		g.CreatedBy = &Person{*by, *byName, *bySource}
	}
	return g, err
}

func readGrant(ctx context.Context, tx pgx.Tx, id string) (Grant, error) {
	rows, err := tx.Query(ctx, selectGrants+" WHERE g.id = $1", id)
	if err != nil {
		return Grant{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanGrant)
}

func (g Grant) event(action string, by audit.Source) audit.Event {
	details := map[string]any{"grant_id": g.ID, "role": g.Role, "expires_at": g.ExpiresAt}
	if g.User != nil {
		details["user_id"] = g.User.ID
	} else {
		details["group"] = g.Group.Name
	}
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: details}
}

// AddGrant saves a grant and records it. A group that Packstation has not seen yet is registered.
func AddGrant(ctx context.Context, tx pgx.Tx, n NewGrant, by audit.Source) (Grant, error) {
	if !IsRole(n.Role) || (n.Group == "") == (n.UserID == "") {
		return Grant{}, errors.New("a grant needs a known role and either a group or a user")
	}
	if utf8.RuneCountInString(n.Group) > auth.MaxLength { // no token can name such a group
		return Grant{}, fmt.Errorf("a group name has at most %d characters", auth.MaxLength)
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	var known, exists bool
	err := tx.QueryRow(ctx, `
		SELECT $2 = '' OR EXISTS (SELECT FROM users WHERE id = $2),
			EXISTS (SELECT FROM grants WHERE role = $1 AND coalesce(user_id, '') = $2 AND coalesce(group_name, '') = $3
				AND (expires_at IS NULL OR expires_at > clock_timestamp()))`, n.Role, n.UserID, n.Group).Scan(&known, &exists)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	if !known {
		return Grant{}, ErrUnknownUser
	}
	if exists {
		return Grant{}, ErrGrantExists
	}
	if n.Group != "" {
		if err := lockGroups(ctx, tx); err != nil {
			return Grant{}, fmt.Errorf("add grant: %w", err)
		}
		if n.Group == Everyone && n.Role != "submitter" {
			return Grant{}, ErrEveryone
		}
		if err := knownIfLocal(ctx, tx, n.Group); err != nil {
			return Grant{}, err
		}
		if _, err := insertGroup(ctx, tx, n.Group, "", false); err != nil && !errors.Is(err, ErrGroupExists) {
			return Grant{}, fmt.Errorf("add grant: %w", err)
		}
	}
	createdBy := ""
	if by.Actor.Type == audit.User {
		createdBy = by.Actor.ID
	}
	grant := id.New("grt")
	_, err = tx.Exec(ctx, `
		INSERT INTO grants (id, role, group_name, user_id, expires_at, created_by)
		VALUES ($1, $2, nullif($3, ''), nullif($4, ''), $5, nullif($6, ''))`, grant, n.Role, n.Group, n.UserID, n.ExpiresAt, createdBy)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	g, err := readGrant(ctx, tx, grant)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	return g, audit.Record(ctx, tx, g.event("grant.create", by))
}

// ChangeEnd changes when a grant ends that AddGrant has reported as ErrGrantExists, and records it. It returns the
// grant before and after. If it already ends then, nothing is recorded.
func ChangeEnd(ctx context.Context, tx pgx.Tx, n NewGrant, by audit.Source) (before, after Grant, err error) {
	var id string
	err = tx.QueryRow(ctx, `
		SELECT id FROM grants WHERE role = $1 AND coalesce(user_id, '') = $2 AND coalesce(group_name, '') = $3
			AND (expires_at IS NULL OR expires_at > clock_timestamp()) FOR UPDATE`, n.Role, n.UserID, n.Group).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) { // removed a moment ago
		return Grant{}, Grant{}, ErrNoGrant
	}
	if err == nil {
		before, err = readGrant(ctx, tx, id)
	}
	if err == nil {
		_, err = tx.Exec(ctx, "UPDATE grants SET expires_at = $2 WHERE id = $1", id, n.ExpiresAt)
	}
	if err == nil {
		after, err = readGrant(ctx, tx, id)
	}
	if err != nil {
		return Grant{}, Grant{}, fmt.Errorf("change the end of a grant: %w", err)
	}
	if before.ExpiresAt == nil && after.ExpiresAt == nil {
		return before, after, nil
	}
	e := after.event("grant.update", by)
	e.Details["expires_at_before"] = before.ExpiresAt
	return before, after, audit.Record(ctx, tx, e)
}

// RemoveGrant deletes a grant and records it.
func RemoveGrant(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, id string, by audit.Source,
) error {
	return audit.Change(ctx, db, func(tx pgx.Tx) (audit.Event, error) {
		g, err := readGrant(ctx, tx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit.Event{}, ErrNoGrant
		}
		if err != nil {
			return audit.Event{}, fmt.Errorf("remove grant: %w", err)
		}
		tag, err := tx.Exec(ctx, "DELETE FROM grants WHERE id = $1", id)
		if err != nil {
			return audit.Event{}, fmt.Errorf("remove grant: %w", err)
		}
		if tag.RowsAffected() == 0 { // somebody else was faster
			return audit.Event{}, ErrNoGrant
		}
		return g.event("grant.delete", by), nil
	})
}

// ListGrants returns grants, newest first. after is the last one of the page before.
func ListGrants(ctx context.Context, db *pgxpool.Pool, after *Grant, limit int) ([]Grant, error) {
	var at *time.Time
	last := ""
	if after != nil {
		at, last = &after.CreatedAt, after.ID
	}
	rows, err := db.Query(ctx, selectGrants+`
		WHERE $1::timestamptz IS NULL OR (g.created_at, g.id) < ($1, $2) ORDER BY g.created_at DESC, g.id DESC LIMIT $3`, at, last, limit)
	if err != nil {
		return nil, fmt.Errorf("list grants: %w", err)
	}
	return pgx.CollectRows(rows, scanGrant)
}

// Init gives the admin role to a group. It fails if somebody can already be an admin.
func Init(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, adminGroup string, by audit.Source,
) (Grant, error) {
	var g Grant
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
			return err
		}
		var done bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM grants WHERE role = $1 AND (expires_at IS NULL OR expires_at > clock_timestamp()))", Admin).Scan(&done); err != nil {
			return err
		}
		if done {
			return errors.New("there already is an admin, use packstation grant to add another one")
		}
		var err error
		g, err = AddGrant(ctx, tx, NewGrant{Role: Admin, Group: adminGroup}, by)
		return err
	})
	return g, err
}
