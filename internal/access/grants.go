package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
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
	// Username is only for local users.
	Username *string `json:"username,omitempty"`
}

// PersonColumns lists the columns for NewPerson of a table of users.
func PersonColumns(table string) string {
	return fmt.Sprintf("%[1]s.id, %[1]s.name, %[1]s.issuer, CASE WHEN %[1]s.issuer = 'local' THEN %[1]s.subject END", table)
}

// NewPerson makes a Person from the PersonColumns, or nil if there is none.
func NewPerson(id, name, source, username *string) *Person {
	if id == nil {
		return nil
	}
	return &Person{*id, *name, *source, username}
}

// People returns the users with these IDs, in no particular order. IDs that Packstation does not know are left out.
func People(ctx context.Context, db querier, ids []string) ([]Person, error) {
	rows, err := db.Query(ctx, "SELECT "+PersonColumns("u")+" FROM users u WHERE u.id = ANY ($1)", ids)
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	people, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Person])
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	return people, nil
}

// Emails returns the email addresses of the users with these IDs. It is nil for a user without one.
func Emails(ctx context.Context, db querier, ids []string) (map[string]*string, error) {
	rows, err := db.Query(ctx, "SELECT id, email FROM users WHERE id = ANY ($1)", ids)
	if err != nil {
		return nil, fmt.Errorf("read email addresses: %w", err)
	}
	emails := map[string]*string{}
	var id string
	var email *string
	if _, err := pgx.ForEachRow(rows, []any{&id, &email}, func() error { emails[id] = email; return nil }); err != nil {
		return nil, fmt.Errorf("read email addresses: %w", err)
	}
	return emails, nil
}

// Grant gives a role to a group or to a user.
type Grant struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"` // ID
	Group     *Group     `json:"group"`
	User      *Person    `json:"user"`
	Blocked   bool       `json:"blocked"`      // the user is blocked, so this gives no rights
	Uploads   *Uploads   `json:"uploads_from"` // nil: all uploads
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy *Person    `json:"created_by"` // nil: a command on the host

	customName *string // of a custom role, for the audit events: the ID says nothing after the role was deleted
}

// NewGrant is a grant to add. It has a Group or a UserID, not both.
type NewGrant struct {
	Role        string // ID
	RoleVersion *int   // of a custom role: what the admin has seen. nil: any
	Group       string
	UserID      string
	Limit       *Limit // nil for all uploads
	ExpiresAt   *time.Time
}

// grantsLock is the advisory lock that lets one transaction at a time add grants. The number has no meaning.
const grantsLock = 7225_8473

// LockGrants takes this lock before AddGroup, if a grant for the group follows in the same transaction.
func LockGrants(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
		return fmt.Errorf("lock grants: %w", err)
	}
	return nil
}

var selectGrants = `
	SELECT g.id, g.role, cr.name, r.id, r.name, r.display_name, ` + PersonColumns("u") + `, u.blocked_at IS NOT NULL, ` + fmt.Sprintf(selectUploads, "g.from_groups", "g.from_users") + `,
		g.expires_at, g.created_at, ` + PersonColumns("c") + `
	FROM grants g LEFT JOIN roles cr ON cr.id = g.custom_role LEFT JOIN groups r ON r.name = g.group_name LEFT JOIN users u ON u.id = g.user_id LEFT JOIN users c ON c.id = g.created_by`

func scanGrant(row pgx.CollectableRow) (Grant, error) {
	var g Grant
	var group, groupName, displayName, user, name, source, username, by, byName, bySource, byUsername *string
	err := row.Scan(&g.ID, &g.Role, &g.customName, &group, &groupName, &displayName, &user, &name, &source, &username, &g.Blocked, &g.Uploads, &g.ExpiresAt, &g.CreatedAt, &by, &byName, &bySource, &byUsername)
	g.Uploads.setKinds()
	if group != nil {
		g.Group = &Group{ID: *group, Name: *groupName, DisplayName: displayName, Kind: kind(*groupName)}
	}
	g.User, g.CreatedBy = NewPerson(user, name, source, username), NewPerson(by, byName, bySource, byUsername)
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
	if g.customName != nil {
		details["role_name"] = *g.customName
	}
	if g.User != nil {
		details["user_id"] = g.User.ID
	} else {
		details["group"] = g.Group.Name
	}
	if g.Uploads != nil {
		limit := Limit{Groups: []string{}, Users: []string{}}
		for _, from := range g.Uploads.Groups {
			limit.Groups = append(limit.Groups, from.Name)
		}
		for _, from := range g.Uploads.Users {
			limit.Users = append(limit.Users, from.ID)
		}
		details["uploads_from"] = limit
	}
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: details}
}

// AddGrant saves a grant and records it. A group that Packstation has not seen yet is registered. A leftover of an extra right goes
// first, or it would have an effect again.
func AddGrant(ctx context.Context, tx pgx.Tx, n NewGrant, by audit.Source) (Grant, error) {
	if (n.Group == "") == (n.UserID == "") {
		return Grant{}, errors.New("a grant needs either a group or a user")
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	role, err := readRole(ctx, tx, n.Role)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	if n.RoleVersion != nil && (role.Version == nil || *role.Version != *n.RoleVersion) {
		return Grant{}, ErrRoleOutdated
	}
	old, err := leftovers(ctx, tx, n.Role, n.UserID, n.Group, "")
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	if err := removeAll(ctx, tx, old, by); err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	fromGroups, fromUsers := n.Limit.columns()
	var known, exists, service bool
	err = tx.QueryRow(ctx, "SELECT $2 = '' OR EXISTS (SELECT FROM users WHERE id = $2), EXISTS (SELECT FROM grants WHERE "+sameGrant+"), EXISTS (SELECT FROM service_accounts WHERE user_id = $2)",
		n.Role, n.UserID, n.Group, fromGroups, fromUsers).Scan(&known, &exists, &service)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	if !known {
		return Grant{}, ErrUnknownUser
	}
	if service && IsExtraRight(n.Role) {
		return Grant{}, ErrServiceRole
	}
	if exists {
		return Grant{}, ErrGrantExists
	}
	if err := lockGroups(ctx, tx); err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	if n.Group == Everyone && !forEveryone(role.Permissions) {
		return Grant{}, ErrEveryone
	}
	if n.Group != "" {
		if err := nameGroup(ctx, tx, n.Group); err != nil {
			return Grant{}, fmt.Errorf("add grant: %w", err)
		}
	}
	if err := n.Limit.check(ctx, tx, role); err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	grant := id.New("grt")
	_, err = tx.Exec(ctx, `
		INSERT INTO grants (id, role, group_name, user_id, expires_at, created_by, from_groups, from_users)
		VALUES ($1, $2, nullif($3, ''), nullif($4, ''), $5, $6, $7, $8)`, grant, n.Role, n.Group, n.UserID, n.ExpiresAt, byUser(by), fromGroups, fromUsers)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	g, err := readGrant(ctx, tx, grant)
	if err != nil {
		return Grant{}, fmt.Errorf("add grant: %w", err)
	}
	e := g.event("grant.create", by)
	if role.Version != nil {
		e.Details["role_version"] = *role.Version
	}
	return g, audit.Record(ctx, tx, e)
}

// sameGrant finds a grant that is in force, by role, user, group and limit.
const sameGrant = `role = $1 AND coalesce(user_id, '') = $2 AND coalesce(group_name, '') = $3
	AND from_groups IS NOT DISTINCT FROM $4::text[] AND from_users IS NOT DISTINCT FROM $5::text[]
	AND (expires_at IS NULL OR expires_at > clock_timestamp())`

// ChangeEnd changes when a grant ends that AddGrant has reported as ErrGrantExists, and records it. It returns the
// grant before and after. If it already ends then, nothing is recorded.
func ChangeEnd(ctx context.Context, tx pgx.Tx, n NewGrant, by audit.Source) (before, after Grant, err error) {
	var id string
	fromGroups, fromUsers := n.Limit.columns()
	err = tx.QueryRow(ctx, "SELECT id FROM grants WHERE "+sameGrant+" FOR UPDATE", n.Role, n.UserID, n.Group, fromGroups, fromUsers).Scan(&id)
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

// RemoveGrant deletes a grant and records it. With the last grant of a role that an extra right belongs to, the grant of that
// right goes too: otherwise it would have an effect again after a later grant of the role. This is the same if the grant of the role
// has expired, because AddGrant could not find out later that there was one.
func RemoveGrant(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, id string, by audit.Source,
) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		// Of two that remove one releasing grant each, the second must see that it removes the last one.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", grantsLock); err != nil {
			return fmt.Errorf("remove grant: %w", err)
		}
		return removeGrant(ctx, tx, id, by)
	})
}

// removeGrant needs grantsLock.
func removeGrant(ctx context.Context, tx pgx.Tx, id string, by audit.Source) error {
	g, err := readGrant(ctx, tx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoGrant
	}
	if err != nil {
		return fmt.Errorf("remove grant: %w", err)
	}
	user, group := "", ""
	if g.User != nil {
		user = g.User.ID
	} else {
		group = g.Group.Name
	}
	old, err := leftovers(ctx, tx, g.Role, user, group, id)
	if err != nil {
		return fmt.Errorf("remove grant: %w", err)
	}
	return removeAll(ctx, tx, append([]Grant{g}, old...), by)
}

// leftovers returns the grants of the extra rights that belong to this role, or are the role, if they are left over. removed is
// the ID of a grant that does not count any more.
func leftovers(ctx context.Context, tx pgx.Tx, role, user, group, removed string) (old []Grant, err error) {
	of := holders{users: []string{user}}
	if group != "" {
		of = holders{groups: []string{group}}
	}
	all, err := permissionsOfAll(ctx, tx)
	if err != nil {
		return nil, err
	}
	for extra, right := range extraRights {
		proves := right.proves(all)
		if role != extra && !slices.Contains(proves, role) || role == extra && removed != "" {
			continue
		}
		found, err := leftover(ctx, tx, extra, proves, right.keeps(all), of, removed)
		if err != nil {
			return nil, err
		}
		old = append(old, found...)
	}
	return old, nil
}

// holders are the users and the groups that a question is about.
type holders struct{ users, groups []string }

// leftover returns the grants of an extra right whose user or group had one of the roles in proves while it was there, and has
// none of those in keeps now. An expired grant shows that, because it stays in the table. Without one, the extra right came first,
// or it belongs to a role that the user has through a group. That is no leftover.
//
// It asks once for all holders: a role can have thousands, and everybody who changes a grant waits meanwhile.
func leftover(ctx context.Context, tx pgx.Tx, extra string, proves, keeps []string, of holders, removed string) ([]Grant, error) {
	rows, err := tx.Query(ctx, `
		WITH own AS (
			SELECT id, role, created_at, coalesce('user ' || user_id, 'group ' || group_name) AS holder, coalesce(expires_at, 'infinity') AS until
			FROM grants WHERE user_id = ANY ($4) OR group_name = ANY ($5)
		), had AS (
			SELECT holder, max(until) FILTER (WHERE role = ANY ($2)) AS proved,
				coalesce(bool_or(role = ANY ($3) AND until > clock_timestamp() AND id <> $6), false) AS kept
			FROM own GROUP BY holder
		)
		SELECT s.id FROM own s JOIN had USING (holder)
		WHERE s.role = $1 AND s.until > clock_timestamp() AND had.proved > s.created_at AND NOT had.kept`, extra, proves, keeps, of.users, of.groups, removed)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(found) == 0 {
		return nil, err
	}
	rows, err = tx.Query(ctx, selectGrants+" WHERE g.id = ANY ($1) ORDER BY g.created_at, g.id", found)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanGrant)
}

func removeAll(ctx context.Context, tx pgx.Tx, grants []Grant, by audit.Source) error {
	for _, g := range grants {
		if _, err := tx.Exec(ctx, "DELETE FROM grants WHERE id = $1", g.ID); err != nil {
			return fmt.Errorf("remove grant: %w", err)
		}
		if err := audit.Record(ctx, tx, g.event("grant.delete", by)); err != nil {
			return err
		}
	}
	return nil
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

// Admins names the groups and the users that have the admin role now.
func Admins(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT coalesce('group ' || g.group_name, concat_ws(' ', 'user', u.id, u.name, CASE WHEN u.blocked_at IS NOT NULL THEN '(blocked)' END))
		FROM grants g LEFT JOIN users u ON u.id = g.user_id
		WHERE g.role = $1 AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp()) ORDER BY 1`, Admin)
	if err != nil {
		return nil, fmt.Errorf("list admins: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Init gives the admin role to a group. It fails if somebody can already be an admin.
func Init(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, adminGroup string, by audit.Source,
) (Grant, error) {
	return firstAdmin(ctx, db, by, func(pgx.Tx) (NewGrant, error) { return NewGrant{Role: Admin, Group: adminGroup}, nil })
}

// InitLocal creates a local user and gives them the admin role. It returns their setup code, and fails if somebody can
// already be an admin.
func InitLocal(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, n NewLocalUser, by audit.Source,
) (g Grant, code string, err error) {
	g, err = firstAdmin(ctx, db, by, func(tx pgx.Tx) (NewGrant, error) {
		var u LocalUser
		if u, code, err = AddLocalUser(ctx, tx, n, by); err == nil && u.Blocked {
			err = ErrOwnBlock // otherwise nobody could use the setup code
		}
		return NewGrant{Role: Admin, UserID: u.ID}, err
	})
	return g, code, err
}

func firstAdmin(ctx context.Context, db interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}, by audit.Source, who func(tx pgx.Tx) (NewGrant, error),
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
		n, err := who(tx)
		if err == nil {
			g, err = AddGrant(ctx, tx, n, by)
		}
		return err
	})
	return g, err
}
