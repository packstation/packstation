// Package access knows the users and decides what they may do.
package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/database"
	"github.com/podcd/packstation/internal/id"
)

// Permission allows one kind of action.
type Permission string

// The permissions.
const (
	SubmissionsCreate     Permission = "submissions:create"
	SubmissionsReadOwn    Permission = "submissions:read-own"
	SubmissionsCancelOwn  Permission = "submissions:cancel-own"
	SubmissionsRead       Permission = "submissions:read"
	SubmissionsRelease    Permission = "submissions:release"
	SubmissionsReleaseOwn Permission = "submissions:release-own"
	SubmissionsReject     Permission = "submissions:reject"
	SubmissionsRetry      Permission = "submissions:retry"
	ReleasesRead          Permission = "releases:read"
	ReleasesRevoke        Permission = "releases:revoke"
	AuditRead             Permission = "audit:read"
	RBACManage            Permission = "rbac:manage"
	PolicyManage          Permission = "policy:manage"
	ComponentsManage      Permission = "components:manage"
	ComplianceManage      Permission = "compliance:manage"
)

// Admin is the role that can give roles to others.
const Admin = "admin"

// roles are fixed. Admins do not get submissions:release-own: nobody has it unless it is granted.
var roles = map[string][]Permission{
	"submitter": {SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn},
	"releaser": {
		SubmissionsRead, SubmissionsRelease, SubmissionsReject, SubmissionsRetry, ReleasesRead, ReleasesRevoke,
	},
	"auditor":          {AuditRead},
	"security_officer": {ComplianceManage},
	"self_release":     {SubmissionsReleaseOwn},
	Admin: {
		SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn, SubmissionsRead, SubmissionsRelease, SubmissionsReject,
		SubmissionsRetry, ReleasesRead, ReleasesRevoke, AuditRead, RBACManage, PolicyManage, ComponentsManage, ComplianceManage,
	},
}

// IsRole reports whether there is a role with this name.
func IsRole(name string) bool { return roles[name] != nil }

// User is a signed-in person or a program with a token of its own.
type User struct {
	ID          string
	Name        string
	Groups      []string // from the token of this request
	Permissions []Permission
}

// Can reports whether the user has at least one of the permissions.
func (u User) Can(any ...Permission) bool {
	return slices.ContainsFunc(any, func(p Permission) bool { return slices.Contains(u.Permissions, p) })
}

// ErrBlocked means that an operator has blocked this user.
var ErrBlocked = errors.New("the user is blocked")

// Identify returns the user a token belongs to, with the permissions they have right now. It remembers new users
// and groups, so that a release can name them. Two tokens belong to the same user if issuer and subject are equal.
func Identify(ctx context.Context, db *pgxpool.Pool, t auth.Token) (User, error) {
	u := User{Groups: t.Groups}
	var email string
	var blocked bool
	read := func() error {
		return db.QueryRow(ctx, `
			SELECT id, coalesce(name, ''), coalesce(email, ''), blocked_at IS NOT NULL FROM users WHERE issuer = $1 AND subject = $2`,
			t.Issuer, t.Subject).Scan(&u.ID, &u.Name, &email, &blocked)
	}
	err := read()
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = db.Exec(ctx, `
			INSERT INTO users (id, issuer, subject, name, email) VALUES ($1, $2, $3, $4, nullif($5, ''))
			ON CONFLICT (issuer, subject) DO NOTHING`, id.New("usr"), t.Issuer, t.Subject, cmp.Or(t.Name, t.Subject), t.Email)
		if err == nil {
			err = read() // another request may have been faster
		}
	}
	if err != nil {
		return User{}, fmt.Errorf("identify user: %w", err)
	}
	if blocked {
		return u, ErrBlocked
	}
	// A token without a name or an email says nothing about them: not every token of a user has to carry them.
	if name, mail := cmp.Or(t.Name, u.Name), cmp.Or(t.Email, email); name != u.Name || mail != email {
		if _, err := db.Exec(ctx, "UPDATE users SET name = $2, email = nullif($3, '') WHERE id = $1", u.ID, name, mail); err != nil {
			return User{}, fmt.Errorf("identify user: %w", err)
		}
		u.Name = name
	}
	if len(t.Groups) > 0 {
		_, err := db.Exec(ctx, `
			INSERT INTO groups (name) SELECT unnest($1::text[]) EXCEPT SELECT name FROM groups WHERE name = ANY ($1)
			ON CONFLICT DO NOTHING`, t.Groups)
		if err != nil {
			return User{}, fmt.Errorf("remember groups: %w", err)
		}
	}
	rows, err := db.Query(ctx, `
		SELECT DISTINCT role FROM grants
		WHERE (group_name = ANY ($1) OR user_id = $2) AND (expires_at IS NULL OR expires_at > clock_timestamp())`, t.Groups, u.ID)
	if err != nil {
		return User{}, fmt.Errorf("read grants: %w", err)
	}
	granted, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return User{}, fmt.Errorf("read grants: %w", err)
	}
	for _, role := range granted {
		u.Permissions = append(u.Permissions, roles[role]...)
	}
	slices.Sort(u.Permissions)
	u.Permissions = slices.Compact(u.Permissions)
	return u, nil
}

// Found is a user in the result of a search.
type Found struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Email *string `json:"email"`
}

// SearchUsers returns users whose name contains text, sorted by name. after is the last one of the page before.
func SearchUsers(ctx context.Context, db *pgxpool.Pool, text string, after *Found, limit int) ([]Found, error) {
	if after == nil {
		after = &Found{}
	}
	rows, err := db.Query(ctx, `
		SELECT id, name, email FROM users
		WHERE name ILIKE $1 AND (name, id) > ($2, $3) ORDER BY name, id LIMIT $4`, database.Contains(text), after.Name, after.ID, limit)
	if err != nil {
		return nil, fmt.Errorf("search users: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Found])
}

// SearchGroups returns groups whose name contains text, sorted by name.
func SearchGroups(ctx context.Context, db *pgxpool.Pool, text, after string, limit int) ([]string, error) {
	rows, err := db.Query(ctx, `
		SELECT name FROM groups WHERE name ILIKE $1 AND name > $2 ORDER BY name LIMIT $3`, database.Contains(text), after, limit)
	if err != nil {
		return nil, fmt.Errorf("search groups: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Block refuses every request of a user, or allows them again. who is an ID, or the exact subject or email address,
// because an operator may not be able to look up the ID. It returns the users it fits; if there is not exactly one,
// nothing is changed.
func Block(ctx context.Context, db *pgxpool.Pool, who string, block bool, by audit.Source) ([]Found, error) {
	var found []Found
	errNotOne := errors.New("not exactly one user")
	action := map[bool]string{true: "user.block", false: "user.unblock"}[block]
	err := audit.Change(ctx, db, func(tx pgx.Tx) (audit.Event, error) {
		rows, err := tx.Query(ctx, "SELECT id, name, email FROM users WHERE id = $1 OR subject = $1 OR lower(email) = lower($1) ORDER BY id", who)
		if err != nil {
			return audit.Event{}, err
		}
		if found, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Found]); err != nil {
			return audit.Event{}, err
		}
		if len(found) != 1 {
			return audit.Event{}, errNotOne
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET blocked_at = CASE WHEN $2 THEN coalesce(blocked_at, now()) END WHERE id = $1", found[0].ID, block); err != nil {
			return audit.Event{}, err
		}
		return audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{"user_id": found[0].ID}}, nil
	})
	if err != nil && !errors.Is(err, errNotOne) {
		return nil, fmt.Errorf("%s: %w", action, err)
	}
	return found, nil
}
