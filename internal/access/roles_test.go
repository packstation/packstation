package access_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func addRole(t *testing.T, db *pgxpool.Pool, name string, permissions ...Permission) (r Role, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		r, err = AddRole(t.Context(), tx, NewRole{Name: name, Permissions: permissions}, operator)
		return err
	})
	return r, err
}

func newCustomRole(t *testing.T, db *pgxpool.Pool, name string, permissions ...Permission) Role {
	t.Helper()
	r, err := addRole(t, db, name, permissions...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func setPermissions(t *testing.T, db *pgxpool.Pool, r Role, permissions ...Permission) (after Role, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		after, err = ChangeRole(t.Context(), tx, r.ID, *r.Version, NewRole{r.Name, r.Description, permissions}, operator)
		return err
	})
	return after, err
}

func deleteRole(t *testing.T, db *pgxpool.Pool, role string) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return DeleteRole(t.Context(), tx, role, operator) })
}

func mustGrant(t *testing.T, db *pgxpool.Pool, n NewGrant) Grant {
	t.Helper()
	g, err := grant(t, db, n)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// lastEvents returns the newest events, the newest first.
func lastEvents(t *testing.T, db *pgxpool.Pool, n int) []audit.Event {
	t.Helper()
	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, n)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestCustomRole(t *testing.T) {
	db := dbtest.New(t)
	ada := func() string {
		return fmt.Sprint(identify(t, db, auth.Token{Subject: "ada", Groups: []string{"night"}}).Permissions)
	}
	r := newCustomRole(t, db, "Night shift", SubmissionsRetry, SubmissionsRead, SubmissionsRead)
	if !strings.HasPrefix(r.ID, "rol_") || !r.Custom || *r.Version != 1 || fmt.Sprint(r.Permissions) != "[submissions:read submissions:retry]" {
		t.Errorf("the new role: %+v", r)
	}
	if got := ada(); got != "[]" {
		t.Errorf("before the grant: %s", got)
	}
	g := mustGrant(t, db, NewGrant{Role: r.ID, RoleVersion: r.Version, Group: "night"})
	if e := lastEvents(t, db, 1)[0]; e.Action != "grant.create" || e.Details["role"] != r.ID || e.Details["role_name"] != "Night shift" || fmt.Sprint(e.Details["role_version"]) != "1" {
		t.Errorf("event of the grant: %+v", e)
	}
	if got := ada(); got != "[submissions:read submissions:retry]" {
		t.Errorf("with the grant: %s", got)
	}

	// The change counts from the next request on.
	after, err := setPermissions(t, db, r, SubmissionsRead, AuditRead)
	if err != nil || *after.Version != 2 {
		t.Fatal(after, err)
	}
	if got := ada(); got != "[audit:read submissions:read]" {
		t.Errorf("after the change: %s", got)
	}
	e := lastEvents(t, db, 1)[0]
	if e.Action != "role.update" || e.Details["role"] != r.ID || fmt.Sprint(e.Details["permissions_before"]) != "[submissions:read submissions:retry]" || fmt.Sprint(e.Details["permissions"]) != "[audit:read submissions:read]" {
		t.Errorf("event of the change: %+v", e)
	}
	n := len(events(t, db))
	if same, err := setPermissions(t, db, after, AuditRead, SubmissionsRead); err != nil || *same.Version != 2 || len(events(t, db)) != n {
		t.Errorf("without a change: version %d, %v", *same.Version, err)
	}
	if _, err := setPermissions(t, db, r, SubmissionsRead); !errors.Is(err, ErrRoleOutdated) {
		t.Errorf("a change of an old version: %v", err)
	}
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := ChangeRole(t.Context(), tx, r.ID, 2, NewRole{Name: "night SHIFT", Permissions: after.Permissions}, operator)
		return err
	})
	if err != nil {
		t.Errorf("only upper and lower case of its own name: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: r.ID, RoleVersion: r.Version, Group: "other"}); !errors.Is(err, ErrRoleOutdated) {
		t.Errorf("a grant for an old version: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: "rol_none", Group: "other"}); !errors.Is(err, ErrNoRole) {
		t.Errorf("a grant for a role that does not exist: %v", err)
	}

	if err, assigned := deleteRole(t, db, r.ID), (*RoleAssignedError)(nil); !errors.As(err, &assigned) || assigned.Grants != 1 {
		t.Errorf("deleted although it is assigned: %v", err)
	}
	if err := RemoveGrant(t.Context(), db, g.ID, operator); err != nil {
		t.Fatal(err)
	}
	if err := deleteRole(t, db, r.ID); err != nil {
		t.Fatal(err)
	}
	if e := lastEvents(t, db, 1)[0]; e.Action != "role.delete" || e.Details["role_name"] != "night SHIFT" {
		t.Errorf("event of the deletion: %+v", e)
	}
	if err := deleteRole(t, db, r.ID); !errors.Is(err, ErrNoRole) {
		t.Errorf("deleted twice: %v", err)
	}
	if err := deleteRole(t, db, "releaser"); !errors.Is(err, ErrNoRole) {
		t.Errorf("a default role: %v", err)
	}
}

func TestWhatACustomRoleCanBe(t *testing.T) {
	db := dbtest.New(t)
	r := newCustomRole(t, db, "Night shift", SubmissionsRead)
	fields := func(err error) string {
		wrong := (*WrongRoleError)(nil)
		if !errors.As(err, &wrong) {
			return fmt.Sprint(err)
		}
		var all []string
		for _, f := range wrong.Fields {
			all = append(all, f.Field)
		}
		return strings.Join(all, " ")
	}
	read := []Permission{SubmissionsRead}
	for _, tt := range []struct {
		what string
		n    NewRole
		want string
	}{
		{"no name", NewRole{Permissions: read}, "name"},
		{"a long name", NewRole{Name: strings.Repeat("ä", 101), Permissions: read}, "name"},
		{"a space at the end", NewRole{Name: "Readers ", Permissions: read}, "name"},
		{"a line break", NewRole{Name: "Read\ners", Permissions: read}, "name"},
		{"text that runs backwards", NewRole{Name: "Read\u202eers", Permissions: read}, "name"},
		{"a name that exists", NewRole{Name: "NIGHT shift", Permissions: read}, "name"},
		{"the ID of a default role", NewRole{Name: "security_officer", Permissions: read}, "name"},
		{"the name of a default role", NewRole{Name: "SECURITY OFFICER", Permissions: read}, "name"},
		{"the name of an extra right", NewRole{Name: "own uploads", Permissions: read}, "name"},
		{"the same name in other characters", NewRole{Name: "\uff21dmin", Permissions: read}, "name"},
		{"a long description", NewRole{Name: "Readers", Description: strings.Repeat("a", 501), Permissions: read}, "description"},
		{"no permission", NewRole{Name: "Readers"}, "permissions"},
		{"an unknown permission", NewRole{Name: "Readers", Permissions: []Permission{"files:eat"}}, "permissions"},
		{"access:manage", NewRole{Name: "Readers", Permissions: []Permission{AccessManage}}, "permissions"},
		{"everything at once", NewRole{Name: "admin", Description: "\t", Permissions: []Permission{SubmissionsRelease}}, "name description permissions"},
	} {
		err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			_, err := AddRole(t.Context(), tx, tt.n, operator)
			return err
		})
		if got := fields(err); got != tt.want {
			t.Errorf("new, %s: %s, want %s", tt.what, got, tt.want)
		}
		if tt.what == "a name that exists" { // its own
			continue
		}
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			_, err := ChangeRole(t.Context(), tx, r.ID, 1, tt.n, operator)
			return err
		})
		if got := fields(err); got != tt.want {
			t.Errorf("change, %s: %s, want %s", tt.what, got, tt.want)
		}
	}

	// Every permission needs those in the list, and all of them together are fine.
	var all []Permission
	for _, p := range Permissions() {
		if p.ID != AccessManage {
			all = append(all, p.ID)
		}
		for _, needed := range p.Needs {
			without := []Permission{}
			for _, other := range Permissions() {
				if other.ID != needed && other.ID != AccessManage {
					without = append(without, other.ID)
				}
			}
			if _, err := addRole(t, db, "Readers", without...); fields(err) != "permissions" || !strings.Contains(err.Error(), fmt.Sprintf("%s requires %s.", p.ID, needed)) {
				t.Errorf("%s without %s: %v", p.ID, needed, err)
			}
		}
	}
	newCustomRole(t, db, "Nearly everything", all...)
	if want := PermissionsOf(Admin); len(all) != len(want) { // admin has access:manage, but not submissions:release-own
		t.Errorf("%d permissions in the list, want %d", len(all), len(want))
	}

	// The database refuses what makes somebody an admin, whatever the code does.
	if _, err := db.Exec(t.Context(), "INSERT INTO roles (id, name, description, permissions) VALUES ('rol_x', 'x', '', '{access:manage,submissions:read}')"); err == nil {
		t.Error("the table took access:manage")
	}
}

// A role from before a permission needed another one keeps what it has until somebody saves it.
func TestCustomRoleWithoutWhatItNeeds(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO roles (id, name, description, permissions) VALUES ('rol_x', 'Revokers', '', '{releases:read,releases:revoke}')"); err != nil {
		t.Fatal(err)
	}
	mustGrant(t, db, NewGrant{Role: "rol_x", Group: "g"})
	can := func(want string) {
		t.Helper()
		if got := fmt.Sprint(identify(t, db, auth.Token{Subject: "ada", Groups: []string{"g"}}).Permissions); got != want {
			t.Errorf("permissions: %s, want %s", got, want)
		}
	}
	can("[releases:read releases:revoke]")
	all, err := CustomRoles(t.Context(), db)
	if err != nil || len(all) != 1 {
		t.Fatalf("%v, %v", all, err)
	}
	r := all[0]
	r.Description = "Revoke releases"
	var wrong *WrongRoleError
	if _, err := setPermissions(t, db, r, r.Permissions...); !errors.As(err, &wrong) || fmt.Sprint(wrong.Fields) != "[{permissions releases:read requires submissions:read.}]" {
		t.Errorf("saved as it was: %v", err)
	}
	can("[releases:read releases:revoke]")
	if _, err := setPermissions(t, db, r, append(r.Permissions, SubmissionsRead)...); err != nil {
		t.Errorf("with what it needs: %v", err)
	}
	can("[releases:read releases:revoke submissions:read]")
}

// A later version can bring a default role with the name of a custom one. An unknown permission is one of a newer version.
func TestCustomRoleOfAnotherVersion(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO roles (id, name, description, permissions) VALUES ('rol_x', 'Releaser', '', '{files:eat,submissions:read}')"); err != nil {
		t.Fatal(err)
	}
	mustGrant(t, db, NewGrant{Role: "rol_x", Group: "g"})
	if got := fmt.Sprint(identify(t, db, auth.Token{Subject: "ada", Groups: []string{"g"}}).Permissions); got != "[submissions:read]" {
		t.Errorf("permissions: %s", got)
	}
	r, err := ReadCustomRole(t.Context(), db, "rol_x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setPermissions(t, db, r, SubmissionsRead, AuditRead); err != nil {
		t.Errorf("its permissions cannot be changed: %v", err)
	}

	// Whoever has the default role gets nothing from the custom one with its name.
	mustGrant(t, db, NewGrant{Role: "releaser", Group: "h"})
	if u := identify(t, db, auth.Token{Subject: "bob", Groups: []string{"h"}}); u.Can(AuditRead) || !u.Can(SubmissionsRelease) {
		t.Errorf("permissions of the default role: %v", u.Permissions)
	}

	// Not even a database without its check makes somebody an admin with a custom role.
	dbtest.AsOwner(t, db, `DO $$ DECLARE c text; BEGIN
		SELECT conname INTO STRICT c FROM pg_constraint WHERE conrelid = 'roles'::regclass AND pg_get_constraintdef(oid) LIKE '%access:manage%';
		EXECUTE format('ALTER TABLE roles DROP CONSTRAINT %I', c); END $$`)
	if _, err := db.Exec(t.Context(), "UPDATE roles SET permissions = '{access:manage,submissions:read}'"); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(identify(t, db, auth.Token{Subject: "ada", Groups: []string{"g"}}).Permissions); got != "[submissions:read]" {
		t.Errorf("permissions with access:manage: %s", got)
	}
}

func TestTooManyRoles(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO roles (id, name, description, permissions) SELECT 'rol_' || n, 'r' || n, '', '{audit:read}' FROM generate_series(2, $1) n", MaxRoles); err != nil {
		t.Fatal(err)
	}
	newCustomRole(t, db, "the last one", AuditRead)
	if _, err := addRole(t, db, "one more", AuditRead); !errors.Is(err, ErrTooManyRoles) {
		t.Errorf("one more: %v", err)
	}
}

// A custom role cannot get a permission that one of its grants does not allow.
func TestGrantInTheWay(t *testing.T) {
	db := dbtest.New(t)
	past := time.Now().Add(-time.Hour)
	limit := &Limit{Groups: []string{"lab"}}
	own, reads := []Permission{SubmissionsCreate, SubmissionsReadOwn}, []Permission{SubmissionsRead}
	for i, tt := range []struct {
		what   string
		before []Permission
		grants []NewGrant
		after  []Permission
		want   string // reason and which grant
	}{
		{"everyone", own, []NewGrant{{Group: "g"}, {Group: Everyone}}, reads, "everyone 1"},
		{"everyone still can", own, []NewGrant{{Group: Everyone}}, []Permission{SubmissionsReadOwn}, ""},
		{"everyone, ended", own, []NewGrant{{Group: Everyone, ExpiresAt: &past}}, reads, ""},
		{"a limit", reads, []NewGrant{{Group: "g"}, {Group: "h", Limit: limit}, {Group: "i", Limit: limit}}, []Permission{AuditRead}, "limit 1"},
		{"a limit still has an effect", reads, []NewGrant{{Group: "h", Limit: limit}}, []Permission{AuditRead, SubmissionsRead}, ""},
		{"a limit, ended", reads, []NewGrant{{Group: "h", Limit: limit, ExpiresAt: &past}}, []Permission{AuditRead}, ""},
	} {
		r := newCustomRole(t, db, fmt.Sprint("r", i), tt.before...)
		var ids []string
		for _, n := range tt.grants {
			n.Role = r.ID
			ids = append(ids, mustGrant(t, db, n).ID)
		}
		_, err := setPermissions(t, db, r, tt.after...)
		got := ""
		if way := (*GrantInTheWayError)(nil); errors.As(err, &way) {
			got = fmt.Sprint(way.Reason, " ", slices.Index(ids, way.Grant.ID))
		} else if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.what, got, tt.want)
		}
	}
	audits := newCustomRole(t, db, "audits", AuditRead)
	if _, err := grant(t, db, NewGrant{Role: audits.ID, Group: Everyone}); !errors.Is(err, ErrEveryone) {
		t.Errorf("for everyone: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: audits.ID, Group: "g", Limit: limit}); !errors.Is(err, ErrLimitRole) {
		t.Errorf("limited: %v", err)
	}
}

// A change of a role must not leave an extra right behind, and must not wake up an old one.
func TestExtraRightAfterAChangeOfTheRole(t *testing.T) {
	db := dbtest.New(t)
	past := time.Now().Add(-time.Hour)
	limit := &Limit{Groups: []string{"lab"}}
	reads := []Permission{SubmissionsRead}
	releases := append(slices.Clone(reads), SubmissionsRelease, ReleasesRead)
	both := append(slices.Clone(releases), SubmissionsReleaseOwn)
	audits := append(slices.Clone(reads), AuditRead)
	releasesToo := append(slices.Clone(audits), SubmissionsRelease, ReleasesRead)
	const night, own = "night", "self_release"
	remove, erase, releaser := "remove", "delete", "releaser"
	for i, tt := range []struct {
		what   string
		before []Permission
		grants []NewGrant // all to one group, in this order. The role "night" is the custom one. Those with an end end after all are given.
		after  []Permission
		then   string // what happens instead of a change
		gone   bool   // self_release
	}{
		{"release is taken out", releases, []NewGrant{{Role: night}, {Role: own}}, reads, "", true},
		{"with a limit and without", releases, []NewGrant{{Role: night}, {Role: night, Limit: limit}, {Role: own}}, reads, "", true},
		{"one of the two has ended", releases, []NewGrant{{Role: night}, {Role: night, Limit: limit, ExpiresAt: &past}, {Role: own}}, reads, "", true},
		{"the grant has ended", releases, []NewGrant{{Role: night, ExpiresAt: &past}, {Role: own}}, reads, "", true},
		{"a releaser too", releases, []NewGrant{{Role: night}, {Role: releaser}, {Role: own}}, reads, "", false},
		{"something else is taken out", releasesToo, []NewGrant{{Role: night}, {Role: own}}, releases, "", false},
		{"release-own is taken out", both, []NewGrant{{Role: night}, {Role: own}}, releases, "", true},
		{"release-own is taken out, a releaser too", both, []NewGrant{{Role: night}, {Role: releaser}, {Role: own}}, releases, "", false},
		{"release-own is taken out, a releaser before", both, []NewGrant{{Role: night}, {Role: releaser, ExpiresAt: &past}, {Role: own}}, releases, "", true},
		{"both are taken out", both, []NewGrant{{Role: night}, {Role: own}}, reads, "", true},
		{"release is added, a releaser before", reads, []NewGrant{{Role: releaser, ExpiresAt: &past}, {Role: own}, {Role: night}}, releases, "", true},
		{"release is added, a releaser before, the role has ended", reads, []NewGrant{{Role: releaser, ExpiresAt: &past}, {Role: own}, {Role: night, ExpiresAt: &past}}, releases, "", true},
		{"release is added, it came first", reads, []NewGrant{{Role: own}, {Role: night}}, releases, "", false},
		{"audit is added to a role that has ended", releases, []NewGrant{{Role: night, ExpiresAt: &past}, {Role: own}}, releasesToo, "", false},
		{"release-own is added", releases, []NewGrant{{Role: night}, {Role: own}}, both, "", true},
		{"the grant is removed", both, []NewGrant{{Role: night}, {Role: own}}, nil, remove, true},
		{"the grant is removed, a releaser too", both, []NewGrant{{Role: night}, {Role: releaser}, {Role: own}}, nil, remove, false},
		{"the role is deleted after it has ended", releases, []NewGrant{{Role: night, ExpiresAt: &past}, {Role: own}}, nil, erase, true},
		{"the role is deleted after it has ended, both", both, []NewGrant{{Role: night, ExpiresAt: &past}, {Role: own}}, nil, erase, true},
	} {
		group := fmt.Sprint("g", i)
		r := newCustomRole(t, db, fmt.Sprint("r", i), tt.before...)
		var first string
		var ended []string
		for _, n := range tt.grants {
			end := n.ExpiresAt != nil
			n.Group, n.ExpiresAt = group, nil
			if n.Role == night {
				n.Role = r.ID
			}
			g := mustGrant(t, db, n)
			if first == "" {
				first = g.ID
			}
			if end {
				ended = append(ended, g.ID)
			}
		}
		// It ended after self_release was given: otherwise it would prove nothing.
		if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE id = ANY ($1)", ended); err != nil {
			t.Fatal(err)
		}
		mustGrant(t, db, NewGrant{Role: own, Group: "neighbour" + group})
		var err error
		switch tt.then {
		case remove:
			err = RemoveGrant(t.Context(), db, first, operator)
		case erase:
			err = deleteRole(t, db, r.ID)
		default:
			_, err = setPermissions(t, db, r, tt.after...)
		}
		if err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		grants, err := ListGrants(t.Context(), db, nil, 1000)
		if err != nil {
			t.Fatal(err)
		}
		has := func(group string) bool {
			return slices.ContainsFunc(grants, func(g Grant) bool { return g.Role == own && g.Group.Name == group })
		}
		if has(group) == tt.gone || !has("neighbour"+group) {
			t.Errorf("%s: self_release is gone: %v, want %v; the neighbour has it: %v", tt.what, !has(group), tt.gone, has("neighbour"+group))
		}
	}

	// The same rule for a single user.
	ada := identify(t, db, auth.Token{Subject: "ada"})
	r := newCustomRole(t, db, "user", releases...)
	mustGrant(t, db, NewGrant{Role: r.ID, UserID: ada.ID})
	mustGrant(t, db, NewGrant{Role: own, UserID: ada.ID})
	if _, err := setPermissions(t, db, r, reads...); err != nil {
		t.Fatal(err)
	}
	if e := lastEvents(t, db, 2); e[0].Action != "role.update" || e[1].Action != "grant.delete" || e[1].Details["role"] != own {
		t.Errorf("a user: events: %+v", e)
	}

	// The same rule for automatic releases.
	r = newCustomRole(t, db, "policy", PolicyManage)
	mustGrant(t, db, NewGrant{Role: r.ID, Group: "p"})
	mustGrant(t, db, NewGrant{Role: "automatic_release", Group: "p"})
	if _, err := setPermissions(t, db, r, FormsManage); err != nil {
		t.Fatal(err)
	}
	if e := lastEvents(t, db, 2); e[0].Action != "role.update" || e[1].Action != "grant.delete" || e[1].Details["role"] != "automatic_release" {
		t.Errorf("events: %+v", e)
	}
}

// One question for everybody finds the same as one for each user and group, which is simpler to read.
func TestLeftoversOfManyAtOnce(t *testing.T) {
	db := dbtest.New(t)
	const people = 40
	dbtest.AsOwner(t, db, "INSERT INTO users (id, issuer, subject, name) SELECT 'x' || i, 'https://sso', i, i FROM generate_series(1, $1) i", people)
	dbtest.AsOwner(t, db, "INSERT INTO groups (id, name, seen) SELECT 'grp_' || i, 'x' || i, true FROM generate_series(1, $1) i", people) // the same names as the users
	random := rand.New(rand.NewPCG(1, 2))                                                                                                 //nolint:gosec // the same in each run
	roles := []string{"self_release", "releaser", "auditor", "security_officer", "test:own"}
	var users, groups []string
	for i := range people {
		users, groups = append(users, fmt.Sprint("x", i+1)), append(groups, fmt.Sprint("x", i+1))
	}
	found, asked := 0, 0
	for round := range 20 {
		if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
			t.Fatal(err)
		}
		for i := range 250 {
			name := fmt.Sprint("x", 1+random.IntN(people))
			user, group := &name, (*string)(nil)
			if random.IntN(2) == 0 {
				user, group = nil, &name
			}
			from := time.Duration(random.IntN(100)) * time.Hour
			var end *time.Time
			if random.IntN(2) == 0 {
				at := time.Now().Add(-from + time.Duration(1+random.IntN(150))*time.Hour)
				end = &at
			}
			if _, err := db.Exec(t.Context(), "INSERT INTO grants (id, role, user_id, group_name, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
				fmt.Sprint("grt_", i), roles[random.IntN(len(roles))], user, group, time.Now().Add(-from), end); err != nil {
				t.Fatal(err)
			}
		}
		proves, keeps := []string{"releaser", "test:own"}, []string{"releaser"}
		if round%2 == 0 {
			keeps = []string{"auditor", "releaser"}
		}
		removed := fmt.Sprint("grt_", random.IntN(250))
		var one, all []string
		err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
			for i := range 2 * people {
				user, group := "", ""
				if i < people {
					user = users[i]
				} else {
					group = groups[i-people]
				}
				rows, err := tx.Query(t.Context(), `
					WITH own AS (SELECT *, coalesce(expires_at, 'infinity') AS until FROM grants WHERE coalesce(user_id, '') = $4 AND coalesce(group_name, '') = $5)
					SELECT id FROM own s WHERE role = $1 AND until > clock_timestamp()
						AND EXISTS (SELECT FROM own WHERE role = ANY ($2) AND until > s.created_at)
						AND NOT EXISTS (SELECT FROM own WHERE role = ANY ($3) AND until > clock_timestamp() AND id <> $6)`, "self_release", proves, keeps, user, group, removed)
				if err != nil {
					return err
				}
				ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				one = append(one, ids...)
			}
			all, err = Leftover(t.Context(), tx, "self_release", proves, keeps, users, groups, removed)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(one)
		slices.Sort(all)
		if !slices.Equal(one, all) {
			t.Errorf("round %d: one by one %q, all at once %q", round, one, all)
		}
		found, asked = found+len(all), asked+250/len(roles)
	}
	if found == 0 || found > asked/2 {
		t.Errorf("%d of about %d are left over, so this compares little", found, asked)
	}
}

// Every removed grant has its event, and they come before that of the role.
func TestDeleteARoleWithEndedGrants(t *testing.T) {
	db := dbtest.New(t)
	r := newCustomRole(t, db, "Night shift", SubmissionsRead, SubmissionsRelease, ReleasesRead)
	mustGrant(t, db, NewGrant{Role: r.ID, Group: "a"})
	mustGrant(t, db, NewGrant{Role: r.ID, Group: "b"})
	mustGrant(t, db, NewGrant{Role: "self_release", Group: "b"})
	if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE role = $1", r.ID); err != nil {
		t.Fatal(err)
	}
	if err := deleteRole(t, db, r.ID); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range lastEvents(t, db, 4) {
		name, _ := e.Details["role_name"].(string)
		got = append(got, e.Action+" "+name)
	}
	if want := "role.delete Night shift, grant.delete , grant.delete Night shift, grant.delete Night shift"; strings.Join(got, ", ") != want {
		t.Errorf("events: %q, want %q", got, want)
	}
	if grants, err := ListGrants(t.Context(), db, nil, 10); err != nil || len(grants) != 0 {
		t.Errorf("grants: %v, %v", grants, err)
	}
}

// A service account decides about no file, whatever an admin puts into its role.
func TestServiceAccountWithACustomRole(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada"}).ID
	a := service(t, db, "ci", Limit{Users: []string{ada}})
	var all []Permission
	for _, p := range Permissions() {
		if p.ID != AccessManage {
			all = append(all, p.ID)
		}
	}
	mustGrant(t, db, NewGrant{Role: newCustomRole(t, db, "everything", all...).ID, UserID: a.ID})
	never := []Permission{SubmissionsRelease, SubmissionsReleaseOwn, ReleasesConfirmAll, PolicyAutomaticRelease}
	u := identifyService(t, db, a.ID)
	for _, p := range all {
		if u.Can(p) == slices.Contains(never, p) {
			t.Errorf("%s: %v", p, u.Can(p))
		}
	}
	mustGrant(t, db, NewGrant{Role: Admin, UserID: a.ID})
	if u := identifyService(t, db, a.ID); !u.Can(PolicyAutomaticRelease) || u.Can(SubmissionsRelease) {
		t.Errorf("with admin too: %v", u.Permissions)
	}
}

// A limit is only for the permissions of its own grant, also next to a custom role, and in any order.
func TestCustomRoleNextToALimit(t *testing.T) {
	db := dbtest.New(t)
	reader := newCustomRole(t, db, "Reader", SubmissionsRead)
	finance, other := File{Uploader: "usr_x", UploaderGroups: []string{"finance"}}, File{Uploader: "usr_x", UploaderGroups: []string{"lab"}}
	all, limited := NewGrant{Role: reader.ID}, NewGrant{Role: "releaser", Limit: &Limit{Groups: []string{"finance"}}}
	for i, grants := range [][]NewGrant{{all, limited}, {limited, all}} {
		groups := []string{fmt.Sprint("a", i), fmt.Sprint("b", i)}
		for j, n := range grants {
			n.Group = groups[j]
			mustGrant(t, db, n)
		}
		u := identify(t, db, auth.Token{Subject: fmt.Sprint("ada", i), Groups: groups})
		if !u.CanOn(finance, SubmissionsRead) || !u.CanOn(other, SubmissionsRead) || !u.CanOn(finance, SubmissionsRelease) || u.CanOn(other, SubmissionsRelease) {
			t.Errorf("order %d: rights %v", i, u.Permissions)
		}
	}
}

// A request that began before the role changed does not keep what the role allowed.
func TestRecheckAfterAChangeOfTheRole(t *testing.T) {
	db := dbtest.New(t)
	r := newCustomRole(t, db, "Night shift", SubmissionsRead, SubmissionsReject)
	mustGrant(t, db, NewGrant{Role: r.ID, Group: "night"})
	u := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"night"}})
	recheck := func() error {
		return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, u, SubmissionsReject) })
	}
	if err := recheck(); err != nil {
		t.Fatal(err)
	}
	if _, err := setPermissions(t, db, r, SubmissionsRead); err != nil {
		t.Fatal(err)
	}
	if err := recheck(); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("after the change: %v", err)
	}
}

// Of two roles with the same name at the same time, one is refused in a way that an admin can read.
func TestSameNameAtTheSameTime(t *testing.T) {
	db := dbtest.New(t)
	for round := range 20 {
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := addRole(t, db, fmt.Sprint("r", round), AuditRead)
				errs <- err
			}()
		}
		a, b := <-errs, <-errs
		if a == nil {
			a = b
		} else if b != nil {
			t.Errorf("round %d: both are refused: %v, %v", round, a, b)
		}
		if wrong := (*WrongRoleError)(nil); !errors.As(a, &wrong) {
			t.Errorf("round %d: %v", round, a)
		}
	}
}

// Of a change and a grant at the same time, one comes first, and the other one sees it.
func TestRoleAndGrantAtTheSameTime(t *testing.T) {
	db := dbtest.New(t)
	for round := range 20 {
		r := newCustomRole(t, db, fmt.Sprint("r", round), SubmissionsCreate, SubmissionsReadOwn)
		changed, granted := make(chan error), make(chan error)
		go func() {
			if round%2 == 0 {
				changed <- deleteRole(t, db, r.ID)
				return
			}
			_, err := setPermissions(t, db, r, SubmissionsRead)
			changed <- err
		}()
		go func() {
			_, err := grant(t, db, NewGrant{Role: r.ID, Group: Everyone})
			granted <- err
		}()
		change, grant := <-changed, <-granted
		if (change == nil) == (grant == nil) {
			t.Errorf("round %d: change %v, grant %v", round, change, grant)
		}
		assigned, way := (*RoleAssignedError)(nil), (*GrantInTheWayError)(nil)
		if change != nil && !errors.As(change, &assigned) && !errors.As(change, &way) || grant != nil && !errors.Is(grant, ErrNoRole) && !errors.Is(grant, ErrEveryone) {
			t.Errorf("round %d: change %v, grant %v", round, change, grant)
		}
	}
}
