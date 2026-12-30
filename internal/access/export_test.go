package access

import (
	"context"
	"maps"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
)

// SourceOfSQL is SourceOf for a query.
var SourceOfSQL = sourceOf

// LockGroups makes everybody wait who adds a group.
var LockGroups = lockGroups

// UseProvider is UseProviders for one, or for none if p is nil.
func UseProvider(ctx context.Context, db *pgxpool.Pool, p *Provider) error {
	var all []Provider
	if p != nil {
		all = append(all, *p)
	}
	refused, err := UseProviders(ctx, db, nil, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "start"}, all...)
	if err != nil || p == nil {
		return err
	}
	return refused[p.Issuer]
}

// Roles that only the tests have. Fixed roles can't show that a limit counts for the permissions of its own grant only.
func init() {
	roles["test:reader"] = []Permission{SubmissionsRead}
	roles["test:releases"] = []Permission{ReleasesRead, ReleasesRevoke}
	roles["test:own"] = []Permission{SubmissionsRead, SubmissionsRelease, SubmissionsReleaseOwn}
	roles["test:confirm"] = []Permission{SubmissionsRead, SubmissionsRelease, ReleasesConfirmAll}
	roles["test:only-release"] = []Permission{SubmissionsRelease}
	roles["test:only-confirm"] = []Permission{ReleasesConfirmAll}
	roles["test:uploads"] = []Permission{SubmissionsCreate, SubmissionsReadOwn}
	roles["test:policy"] = []Permission{PolicyManage}
	roles["test:automatic"] = []Permission{PolicyManage, PolicyAutomaticRelease}
	roles["test:mixed"] = []Permission{SubmissionsReadOwn, SubmissionsCancelOwn, SubmissionsRetry, AuditRead}
}

// PermissionsOf returns the permissions of a role.
func PermissionsOf(role string) []Permission { return roles[role] }

// CanBeLimited is canBeLimited for a role.
func CanBeLimited(role string) bool { return canBeLimited(role, roles[role]) }

// ForEveryone is forEveryone for a role.
func ForEveryone(role string) bool { return forEveryone(roles[role]) }

// RolesWith returns the roles that an extra right belongs to.
func RolesWith(extra string) []string {
	return slices.Sorted(slices.Values(extraRights[extra].keeps(roles)))
}

// Leftover returns the IDs of the grants that leftover finds for these users and groups.
func Leftover(ctx context.Context, tx pgx.Tx, extra string, proves, keeps, users, groups []string, removed string) (ids []string, err error) {
	found, err := leftover(ctx, tx, extra, proves, keeps, holders{users, groups}, removed)
	for _, g := range found {
		ids = append(ids, g.ID)
	}
	return ids, err
}

// WithScope returns a copy of a user whose rights with these permissions are for the files that one of the limits covers, or
// for all files if limits is nil. The other permissions stay.
func (u User) WithScope(limits []Limit, permissions ...Permission) User {
	scopes := maps.Clone(u.scopes)
	if scopes == nil {
		scopes = map[Permission]scope{}
	}
	for _, p := range permissions {
		scopes[p] = scope{all: limits == nil}
		for _, l := range limits {
			scopes[p] = scopes[p].with(p, l.Groups, l.Users)
		}
	}
	u.scopes, u.Permissions = scopes, slices.Sorted(maps.Keys(scopes))
	return u
}

// WithoutRights returns a copy of a user who has no permission.
func (u User) WithoutRights() User {
	u.scopes, u.Permissions = nil, nil
	return u
}

// UsernamesFrom is what can be shown for somebody without a username.
var UsernamesFrom = usernamesFrom
