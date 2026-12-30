package access

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
)

const (
	// MaxRoles is how many custom roles there can be.
	MaxRoles           = 100
	maxRoleName        = 100
	maxRoleDescription = 500
	customRole         = "rol" // how the ID of a custom role starts, see the column custom_role of grants
	inForce            = "(expires_at IS NULL OR expires_at > clock_timestamp())"
)

var (
	// ErrNoRole means that there is no such role, or not any more.
	ErrNoRole = errors.New("there is no such role")
	// ErrRoleOutdated means that somebody has changed the role since the version that was named.
	ErrRoleOutdated = errors.New("the role has changed")
	// ErrTooManyRoles means that there are MaxRoles custom roles.
	ErrTooManyRoles = errors.New("there are too many custom roles")
)

// RoleAssignedError means that a role cannot be deleted because of this number of grants in force.
type RoleAssignedError struct{ Grants int }

func (e *RoleAssignedError) Error() string { return fmt.Sprintf("the role has %d grants", e.Grants) }

// GrantInTheWayError means that a grant in force does not allow the change of a role. Reason is "everyone" if the grant is for
// the group Everyone, or "limit" if it is for certain uploads.
type GrantInTheWayError struct {
	Grant  Grant
	Reason string
}

func (e *GrantInTheWayError) Error() string {
	return "the grant " + e.Grant.ID + " does not allow this change: " + e.Reason
}

// WrongField is what is wrong with a part of a role.
type WrongField struct{ Field, Message string }

// WrongRoleError is everything that is wrong with a role that somebody wants to save.
type WrongRoleError struct{ Fields []WrongField }

func (e *WrongRoleError) Error() string { return fmt.Sprintf("the role is not valid: %v", e.Fields) }

// PermissionInfo describes a permission for those who put roles together.
type PermissionInfo struct {
	ID        Permission   `json:"id"`
	Needs     []Permission `json:"needs"`     // it is of no use without them, its holder cannot see what they did, or the server cannot answer them
	Limitable bool         `json:"limitable"` // a limit to certain uploads has an effect on it
	Everyone  bool         `json:"everyone"`  // the group Everyone can have it
}

// Permissions returns all permissions in the order in which pages show them.
func Permissions() []PermissionInfo {
	all := []PermissionInfo{
		{ID: SubmissionsCreate, Needs: []Permission{SubmissionsReadOwn}},
		{ID: SubmissionsReadOwn},
		{ID: SubmissionsCancelOwn, Needs: []Permission{SubmissionsReadOwn}},
		{ID: SubmissionsRead},
		{ID: SubmissionsRelease, Needs: []Permission{SubmissionsRead, ReleasesRead}},
		{ID: SubmissionsReleaseOwn, Needs: []Permission{SubmissionsRelease}},
		{ID: SubmissionsReject, Needs: []Permission{SubmissionsRead}},
		{ID: SubmissionsRetry, Needs: []Permission{SubmissionsRead}},
		{ID: ReleasesRead, Needs: []Permission{SubmissionsRead}},
		{ID: ReleasesRevoke, Needs: []Permission{ReleasesRead}},
		{ID: ReleasesConfirmAll, Needs: []Permission{SubmissionsRelease, ReleasesRead}},
		{ID: PolicyManage},
		{ID: PolicyAutomaticRelease, Needs: []Permission{PolicyManage}},
		{ID: FormsManage},
		{ID: ComponentsManage},
		{ID: AuditRead},
		{ID: AccessManage},
	}
	for i := range all {
		p := &all[i]
		p.Needs = append([]Permission{}, p.Needs...)
		p.Limitable, p.Everyone = !slices.Contains(unlimited, p.ID), forEveryone([]Permission{p.ID})
	}
	return all
}

// inCustomRoles reports whether a custom role can have this permission. Whoever has access:manage is an admin: restore mode and
// the last admin depend on that.
func inCustomRoles(p Permission) bool {
	return p != AccessManage && slices.ContainsFunc(Permissions(), func(i PermissionInfo) bool { return i.ID == p })
}

// Role is a role as it is shown. Only a custom one has a version, and a description from an admin.
type Role struct {
	ID          string       `json:"id"`   // what a grant names
	Name        string       `json:"name"` // what people read
	Description string       `json:"description"`
	Custom      bool         `json:"custom"`
	Permissions []Permission `json:"permissions"`
	Version     *int         `json:"version"`
	UpdatedAt   *time.Time   `json:"updated_at"`
	UpdatedBy   *Person      `json:"updated_by"`
}

// DefaultRoles returns the roles that are always there, in the order in which pages show them.
func DefaultRoles() []Role {
	var all []Role
	for _, r := range [][2]string{
		{"submitter", "Submitter"}, {"releaser", "Releaser"}, {"auditor", "Auditor"}, {"security_officer", "Security Officer"}, {Admin, "Admin"},
		{"self_release", "Own uploads"}, {"automatic_release", "Automatic releases"},
	} {
		all = append(all, Role{ID: r[0], Name: r[1], Permissions: roles[r[0]]})
	}
	return all
}

// IsDefaultRole reports whether there is a default role with this ID.
func IsDefaultRole(role string) bool { return roles[role] != nil }

var selectRoles = "SELECT r.id, r.name, r.description, r.permissions, r.version, r.updated_at, " + PersonColumns("u") + " FROM roles r LEFT JOIN users u ON u.id = r.updated_by"

func scanRole(row pgx.CollectableRow) (Role, error) {
	r := Role{Custom: true}
	var by, name, source, username *string
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Permissions, &r.Version, &r.UpdatedAt, &by, &name, &source, &username)
	r.UpdatedBy = NewPerson(by, name, source, username)
	return r, err
}

// CustomRoles returns the roles that admins have made, by name.
func CustomRoles(ctx context.Context, db querier) ([]Role, error) {
	rows, err := db.Query(ctx, selectRoles+" ORDER BY lower(r.name), r.id")
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	all, err := pgx.CollectRows(rows, scanRole)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	return all, nil
}

// readRole returns a default or a custom role. It needs grantsLock.
func readRole(ctx context.Context, db querier, role string) (Role, error) {
	if i := slices.IndexFunc(DefaultRoles(), func(r Role) bool { return r.ID == role }); i >= 0 {
		return DefaultRoles()[i], nil
	}
	if roles[role] != nil { // only in tests
		return Role{ID: role, Permissions: roles[role]}, nil
	}
	return ReadCustomRole(ctx, db, role)
}

// ReadCustomRole returns a custom role. Whoever changes it, or decides something about a grant with it, needs grantsLock.
func ReadCustomRole(ctx context.Context, db querier, role string) (Role, error) {
	rows, err := db.Query(ctx, selectRoles+" WHERE r.id = $1", role)
	if err != nil {
		return Role{}, fmt.Errorf("read role: %w", err)
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanRole)
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, ErrNoRole
	}
	if err != nil {
		return Role{}, fmt.Errorf("read role: %w", err)
	}
	return r, nil
}

// NewRole is what an admin decides about a custom role.
type NewRole struct {
	Name, Description string
	Permissions       []Permission
}

// check needs grantsLock. It says everything that is wrong at once, and puts the permissions in order. before is the role as it
// is now, or the zero value for a new one. The name is only checked if it changes: a later version can bring a default role
// with the same name, and the custom one can still be changed then.
func (n *NewRole) check(ctx context.Context, tx pgx.Tx, before Role) error {
	n.Permissions = slices.Clone(n.Permissions)
	slices.Sort(n.Permissions)
	n.Permissions = slices.Compact(n.Permissions)
	var wrong []WrongField
	if n.Name != before.Name || before.ID == "" {
		taken := []string{}
		for _, r := range DefaultRoles() {
			taken = append(taken, r.ID, r.Name)
		}
		var isTaken bool
		switch {
		case !shownWell(n.Name, maxRoleName) || n.Name == "":
			wrong = append(wrong, WrongField{"name", fmt.Sprintf("A name has 1 to %d characters, without line breaks or spaces at the start or end.", maxRoleName)})
		default:
			err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM roles WHERE id <> $2 AND "+fmt.Sprintf(same, "name")+") OR EXISTS (SELECT FROM unnest($3::text[]) d (name) WHERE "+fmt.Sprintf(same, "name")+")",
				n.Name, before.ID, taken).Scan(&isTaken)
			if err != nil {
				return err
			}
		}
		if isTaken {
			wrong = append(wrong, WrongField{"name", "Another role has this name."})
		}
	}
	if !shownWell(n.Description, maxRoleDescription) {
		wrong = append(wrong, WrongField{"description", fmt.Sprintf("A description has up to %d characters, without line breaks or spaces at the start or end.", maxRoleDescription)})
	}
	if problem := n.permissionProblem(); problem != "" {
		wrong = append(wrong, WrongField{"permissions", problem})
	}
	if len(wrong) > 0 {
		return &WrongRoleError{wrong}
	}
	return nil
}

func (n *NewRole) permissionProblem() string {
	if len(n.Permissions) == 0 {
		return "A role needs at least one permission."
	}
	var problems []string
	for _, p := range n.Permissions {
		switch {
		case p == AccessManage:
			problems = append(problems, "Only the admin role has access:manage.")
		case !inCustomRoles(p):
			problems = append(problems, fmt.Sprintf("There is no permission %.100q.", p))
		}
	}
	for _, p := range Permissions() {
		for _, needed := range p.Needs {
			if slices.Contains(n.Permissions, p.ID) && !slices.Contains(n.Permissions, needed) {
				problems = append(problems, fmt.Sprintf("%s requires %s.", p.ID, needed))
			}
		}
	}
	if len(problems) > 5 { // somebody who sends a long list of anything
		problems = problems[:5]
	}
	return strings.Join(problems, " ")
}

// shownWell reports whether a text of an admin can be shown in one line without misleading anyone. It can be empty.
func shownWell(s string, most int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= most && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) })
}

func (r Role) event(action string, by audit.Source) audit.Event {
	return audit.Event{Source: by, Action: action, Result: audit.OK, Details: map[string]any{
		"role": r.ID, "role_name": r.Name, "description": r.Description, "permissions": r.Permissions, "role_version": *r.Version,
	}}
}

// byUser returns the ID of the user who makes a change, or nil for a command on the host.
func byUser(by audit.Source) *string {
	if by.Actor.Type != audit.User {
		return nil
	}
	return &by.Actor.ID
}

// AddRole saves a new custom role and records it.
func AddRole(ctx context.Context, tx pgx.Tx, n NewRole, by audit.Source) (Role, error) {
	if err := LockGrants(ctx, tx); err != nil {
		return Role{}, err
	}
	if err := n.check(ctx, tx, Role{}); err != nil {
		return Role{}, fmt.Errorf("add role: %w", err)
	}
	var there int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM roles").Scan(&there); err != nil {
		return Role{}, fmt.Errorf("add role: %w", err)
	}
	if there >= MaxRoles {
		return Role{}, ErrTooManyRoles
	}
	role := id.New(customRole)
	_, err := tx.Exec(ctx, "INSERT INTO roles (id, name, description, permissions, created_by, updated_by) VALUES ($1, $2, $3, $4, $5, $5)", role, n.Name, n.Description, n.Permissions, byUser(by))
	if err != nil {
		return Role{}, fmt.Errorf("add role: %w", err)
	}
	r, err := ReadCustomRole(ctx, tx, role)
	if err != nil {
		return Role{}, err
	}
	return r, audit.Record(ctx, tx, r.event("role.create", by))
}

// ChangeRole replaces what an admin has decided about a custom role, and records it. replaces is the version that the change
// started from. It counts for everybody who has the role from their next request on.
//
// Leftovers of an extra right go in both directions: such a right must have no effect again only because the role has changed.
func ChangeRole(ctx context.Context, tx pgx.Tx, role string, replaces int, n NewRole, by audit.Source) (Role, error) {
	fail := func(err error) (Role, error) { return Role{}, fmt.Errorf("change role: %w", err) }
	if err := LockGrants(ctx, tx); err != nil {
		return Role{}, err
	}
	before, err := ReadCustomRole(ctx, tx, role)
	if err != nil {
		return fail(err)
	}
	if *before.Version != replaces {
		return fail(ErrRoleOutdated)
	}
	if err := n.check(ctx, tx, before); err != nil {
		return fail(err)
	}
	if n.Name == before.Name && n.Description == before.Description && slices.Equal(n.Permissions, before.Permissions) {
		return before, nil // nothing changes, so there is nothing to record
	}
	if err := grantInTheWay(ctx, tx, role, n.Permissions); err != nil {
		return fail(err)
	}
	old, err := leftoversOfChange(ctx, tx, role, n.Permissions)
	if err != nil {
		return fail(err)
	}
	if err := removeAll(ctx, tx, old, by); err != nil {
		return fail(err)
	}
	_, err = tx.Exec(ctx, "UPDATE roles SET name = $2, description = $3, permissions = $4, version = version + 1, updated_at = now(), updated_by = $5 WHERE id = $1",
		role, n.Name, n.Description, n.Permissions, byUser(by))
	if err != nil {
		return fail(err)
	}
	after, err := ReadCustomRole(ctx, tx, role)
	if err != nil {
		return fail(err)
	}
	e := after.event("role.update", by)
	e.Details["role_name_before"], e.Details["description_before"], e.Details["permissions_before"] = before.Name, before.Description, before.Permissions
	return after, audit.Record(ctx, tx, e)
}

// grantInTheWay fails if a grant in force could not be given for a role with these permissions. With several, it names the
// oldest one, and first one for everyone.
func grantInTheWay(ctx context.Context, tx pgx.Tx, role string, permissions []Permission) error {
	var grant, reason string
	err := tx.QueryRow(ctx, `
		SELECT id, CASE WHEN group_name = $2 AND NOT $3 THEN 'everyone' ELSE 'limit' END FROM grants
		WHERE role = $1 AND `+inForce+` AND (group_name = $2 AND NOT $3 OR from_groups IS NOT NULL AND NOT $4)
		ORDER BY group_name IS NOT DISTINCT FROM $2 AND NOT $3 DESC, created_at, id LIMIT 1`,
		role, Everyone, forEveryone(permissions), canBeLimited(role, permissions)).Scan(&grant, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	g, err := readGrant(ctx, tx, grant)
	if err != nil {
		return err
	}
	return &GrantInTheWayError{g, reason}
}

// DeleteRole deletes a custom role that nobody has, and records it. Its expired grants go first, with everything that
// RemoveGrant does for each of them: later, nobody could find out what the role allowed.
func DeleteRole(ctx context.Context, tx pgx.Tx, role string, by audit.Source) error {
	fail := func(err error) error { return fmt.Errorf("delete role: %w", err) }
	if err := LockGrants(ctx, tx); err != nil {
		return err
	}
	r, err := ReadCustomRole(ctx, tx, role)
	if err != nil {
		return fail(err)
	}
	// One question for both, or a grant could end between two and would be in neither answer.
	var assigned int
	var expired []string
	err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE in_force), coalesce(array_agg(id ORDER BY created_at, id) FILTER (WHERE NOT in_force), '{}')
		FROM (SELECT id, created_at, `+inForce+` AS in_force FROM grants WHERE role = $1) g`, role).Scan(&assigned, &expired)
	if err != nil {
		return fail(err)
	}
	if assigned > 0 {
		return &RoleAssignedError{assigned}
	}
	for _, grant := range expired {
		if err := removeGrant(ctx, tx, grant, by); err != nil {
			return fail(err)
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM roles WHERE id = $1", role); err != nil {
		return fail(err)
	}
	return audit.Record(ctx, tx, r.event("role.delete", by))
}

// permissionsOfAll needs grantsLock. It returns the permissions of every role by ID.
func permissionsOfAll(ctx context.Context, tx pgx.Tx) (map[string][]Permission, error) {
	all := maps.Clone(roles)
	custom, err := CustomRoles(ctx, tx)
	for _, r := range custom {
		all[r.ID] = r.Permissions
	}
	return all, err
}

// proves returns the roles that show that somebody had a role for the right. A custom role with both permissions is one of them,
// although the right adds nothing to it: when one of the two is taken out of the role, the right must not stay behind.
func (x extraRight) proves(all map[string][]Permission) (ids []string) {
	for role, permissions := range all {
		if x.belongsTo(permissions) || !IsDefaultRole(role) && slices.Contains(permissions, x.to) {
			ids = append(ids, role)
		}
	}
	return ids
}

// keeps returns the roles that the right adds something to. Only with one of them it is no leftover.
func (x extraRight) keeps(all map[string][]Permission) (ids []string) {
	for role, permissions := range all {
		if x.belongsTo(permissions) {
			ids = append(ids, role)
		}
	}
	return ids
}

// leftoversOfChange returns the grants of extra rights that are left over when a custom role gets these permissions, of everybody
// who has the role or had it. The proof is how the roles were before. The changed role only keeps a right if it does so before
// and after: not a single grant, because somebody can have the same role twice with different limits.
func leftoversOfChange(ctx context.Context, tx pgx.Tx, role string, permissions []Permission) (old []Grant, err error) {
	before, err := permissionsOfAll(ctx, tx)
	if err != nil {
		return nil, err
	}
	after := maps.Clone(before)
	after[role] = permissions
	var of holders
	err = tx.QueryRow(ctx, "SELECT coalesce(array_agg(DISTINCT user_id) FILTER (WHERE user_id IS NOT NULL), '{}'), coalesce(array_agg(DISTINCT group_name) FILTER (WHERE group_name IS NOT NULL), '{}') FROM grants WHERE role = $1", role).
		Scan(&of.users, &of.groups)
	if err != nil {
		return nil, err
	}
	for extra, right := range extraRights {
		same := func(p Permission) bool { return slices.Contains(before[role], p) == slices.Contains(permissions, p) }
		if same(right.to) && same(right.adds) {
			continue
		}
		keepsAfter := right.keeps(after)
		keeps := slices.DeleteFunc(right.keeps(before), func(id string) bool { return !slices.Contains(keepsAfter, id) })
		found, err := leftover(ctx, tx, extra, right.proves(before), keeps, of, "")
		if err != nil {
			return nil, err
		}
		old = append(old, found...)
	}
	return old, nil
}
