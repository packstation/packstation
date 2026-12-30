package access_test

import (
	"errors"
	"fmt"
	"reflect"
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

// create makes a group of Packstation.
func create(t *testing.T, db *pgxpool.Pool, name string) Group {
	t.Helper()
	g, err := register(t, db, name, "")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func addMember(t *testing.T, db *pgxpool.Pool, group, user, memberGroup string) (m Member, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		m, err = AddMember(t.Context(), tx, group, user, memberGroup, operator)
		return err
	})
	return m, err
}

func removeMember(t *testing.T, db *pgxpool.Pool, group, member string) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return RemoveMember(t.Context(), tx, group, member, operator) })
}

func deleteGroup(t *testing.T, db *pgxpool.Pool, group string, inPolicy ...string) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return DeleteGroup(t.Context(), tx, group, inPolicy, operator) })
}

func TestMembersHaveTheRolesOfTheGroup(t *testing.T) {
	db := dbtest.New(t)
	team := create(t, db, "local:team")
	if team.Kind != "packstation" || !*team.Seen {
		t.Errorf("created %+v", team)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "local:team"}); err != nil {
		t.Fatal(err)
	}
	ada, eve := auth.Token{Subject: "ada", Groups: []string{"staff"}}, auth.Token{Subject: "eve", Groups: []string{"finance"}}
	id := identify(t, db, ada).ID
	identify(t, db, eve)
	may := func(want ...bool) {
		t.Helper()
		for i, token := range []auth.Token{ada, eve} {
			u := identify(t, db, token)
			if u.Can(AuditRead) != want[i] || slices.Contains(u.Groups, "local:team") != want[i] || !slices.Contains(u.Groups, Everyone) || !slices.Equal(u.Directory, token.Groups) {
				t.Errorf("%s: %+v, want a member: %v", token.Subject, u, want[i])
			}
			err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, u, AuditRead) })
			if (err == nil) != want[i] {
				t.Errorf("%s: recheck: %v", token.Subject, err)
			}
		}
	}
	may(false, false)
	user, err := addMember(t, db, team.ID, id, "")
	if err != nil || user.User == nil || user.User.Name != "ada" || user.Group != nil {
		t.Fatalf("%+v, %v", user, err)
	}
	may(true, false)
	group, err := addMember(t, db, team.ID, "", "finance")
	if err != nil || group.Group == nil || group.Group.Name != "finance" || group.User != nil {
		t.Fatalf("%+v, %v", group, err)
	}
	may(true, true)

	first, err := ListMembers(t.Context(), db, team.ID, 0, 1)
	if err != nil || len(first) != 1 || first[0].ID != user.ID {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	if rest, err := ListMembers(t.Context(), db, team.ID, first[0].Seq, 5); err != nil || len(rest) != 1 || rest[0].ID != group.ID {
		t.Errorf("second page: %+v, %v", rest, err)
	}
	all, err := Members(t.Context(), db, []string{"local:team", "local:unknown", Everyone, "finance"})
	if got, want := fmt.Sprint(all), "map[local:team:{["+id+"] [finance]} local:unknown:{[] []}]"; err != nil || got != want {
		t.Errorf("members %s, %v, want %s", got, err, want)
	}

	// Rights that were read before do not outlive the membership.
	before := identify(t, db, ada)
	if err := removeMember(t, db, team.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, before, AuditRead) })
	if !errors.Is(err, ErrNotPermitted) {
		t.Errorf("after the member was removed: %v", err)
	}
	may(false, true)
	if err := removeMember(t, db, team.ID, group.ID); err != nil {
		t.Fatal(err)
	}
	may(false, false)

	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, 4)
	var got []string
	for _, e := range list {
		got = append(got, fmt.Sprint(e.Action, e.Details))
	}
	if want := []string{
		"group.remove_membermap[group:local:team member_group:finance]", "group.remove_membermap[group:local:team member_user_id:" + id + "]",
		"group.add_membermap[group:local:team member_group:finance]", "group.add_membermap[group:local:team member_user_id:" + id + "]",
	}; err != nil || !slices.Equal(got, want) {
		t.Errorf("events %q, %v", got, err)
	}
}

func TestMembersWithTheSameName(t *testing.T) {
	db := dbtest.New(t)
	team := create(t, db, "local:team")
	mail := "jane@example.org"
	first := identify(t, db, auth.Token{Subject: "1", Name: "Jane", Email: mail}).ID
	second := identify(t, db, auth.Token{Subject: "2", Name: "Jane"}).ID
	var third LocalUser
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		third, _, err = AddLocalUser(t.Context(), tx, NewLocalUser{Username: "jane", Name: "Jane"}, operator)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first, second, third.ID} {
		if _, err := addMember(t, db, team.ID, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	members, err := ListMembers(t.Context(), db, team.ID, 0, 10)
	if err != nil || len(members) != 3 {
		t.Fatalf("%+v, %v", members, err)
	}
	found, err := SearchUsers(t.Context(), db, UserFilter{Text: "jane"}, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members { // the list says the same about a user as the search in which they were chosen
		if !slices.ContainsFunc(found, func(f Found) bool { return reflect.DeepEqual(f, *m.User) }) {
			t.Errorf("%+v is not in %+v", *m.User, found)
		}
	}
	if u := members[0].User; u.Email == nil || *u.Email != mail || members[1].User.Email != nil || *members[2].User.Username != "jane" {
		t.Errorf("%+v", members)
	}
}

func TestMembersThatAreRefused(t *testing.T) {
	db := dbtest.New(t)
	team, other := create(t, db, "local:team"), create(t, db, "local:other")
	id := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"staff"}}).ID
	staff, err := Groups(t.Context(), db, []string{"staff"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := register(t, db, "id/1", "Shown"); err != nil {
		t.Fatal(err)
	}
	member, err := addMember(t, db, team.ID, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := addMember(t, db, team.ID, "", "staff"); err != nil {
		t.Fatal(err)
	}
	before := len(events(t, db))
	for _, tt := range []struct {
		group, user, member string
		want                error
	}{
		{team.ID, id, "", ErrMemberExists},
		{team.ID, "", "staff", ErrMemberExists},
		{team.ID, "usr_X", "", ErrUnknownUser},
		{team.ID, "", "local:other", ErrNested},
		{team.ID, "", "local:team", ErrNested},
		{team.ID, "", Everyone, ErrNested},
		{team.ID, "", "LOCAL:other", ErrNested},
		{team.ID, "", "service:x", ErrNested},
		{team.ID, "", "ldap:x", ErrNotAdded},
		{team.ID, "", "shown", ErrIsDisplayName},
		{"grp_X", id, "", ErrNoGroup},
		{"grp_everyone", id, "", ErrNotManaged},
		{staff[0].ID, id, "", ErrNotManaged},
	} {
		if _, err := addMember(t, db, tt.group, tt.user, tt.member); !errors.Is(err, tt.want) {
			t.Errorf("%+v: %v", tt, err)
		}
	}
	for _, both := range [][2]string{{"", ""}, {id, "staff"}} {
		if _, err := addMember(t, db, other.ID, both[0], both[1]); err == nil {
			t.Errorf("%q: no error", both)
		}
	}
	for _, tt := range []struct {
		group, member string
		want          error
	}{
		{other.ID, member.ID, ErrNoMember}, // of another group
		{team.ID, "mbr_X", ErrNoMember},
		{"grp_X", member.ID, ErrNoGroup},
		{"grp_everyone", member.ID, ErrNotManaged},
	} {
		if err := removeMember(t, db, tt.group, tt.member); !errors.Is(err, tt.want) {
			t.Errorf("remove %+v: %v", tt, err)
		}
	}
	for group, want := range map[string]error{"grp_X": ErrNoGroup, "grp_everyone": ErrNotManaged, staff[0].ID: ErrNotManaged} {
		if err := deleteGroup(t, db, group); !errors.Is(err, want) {
			t.Errorf("delete %s: %v", group, err)
		}
		if _, err := ListMembers(t.Context(), db, group, 0, 1); !errors.Is(err, want) {
			t.Errorf("list %s: %v", group, err)
		}
	}
	if _, err := display(t, db, "grp_everyone", "All"); !errors.Is(err, ErrNotManaged) {
		t.Errorf("display name of everyone: %v", err)
	}
	if after := len(events(t, db)); after != before {
		t.Errorf("%d events for changes that did not happen", after-before)
	}
}

func TestMostMembers(t *testing.T) {
	db := dbtest.New(t)
	team, other := create(t, db, "local:team"), create(t, db, "local:other")
	ada, eve := identify(t, db, auth.Token{Subject: "ada"}).ID, identify(t, db, auth.Token{Subject: "eve"}).ID
	for _, sql := range []string{
		"INSERT INTO groups (id, name, seen) SELECT 'grp_' || n, 'g' || n, true FROM generate_series(1, $1::int) n",
		"INSERT INTO group_members (id, group_name, member_group) SELECT 'mbr_' || n, 'local:team', 'g' || n FROM generate_series(1, $1::int) n",
	} {
		if _, err := db.Exec(t.Context(), sql, MaxMembers-1); err != nil {
			t.Fatal(err)
		}
	}
	last, err := addMember(t, db, team.ID, ada, "")
	if err != nil {
		t.Fatalf("the last one: %v", err)
	}
	if _, err := addMember(t, db, team.ID, eve, ""); !errors.Is(err, ErrTooManyMembers) {
		t.Errorf("one more: %v", err)
	}
	if _, err := addMember(t, db, team.ID, ada, ""); !errors.Is(err, ErrMemberExists) {
		t.Errorf("one that is there: %v", err)
	}
	if _, err := addMember(t, db, other.ID, eve, ""); err != nil {
		t.Errorf("another group: %v", err)
	}
	if err := removeMember(t, db, team.ID, last.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := addMember(t, db, team.ID, eve, ""); err != nil {
		t.Errorf("after one was removed: %v", err)
	}
}

func TestEveryone(t *testing.T) {
	db := dbtest.New(t)
	for _, role := range []string{"releaser", "auditor", "security_officer", "self_release", "automatic_release", Admin, "test:reader", "test:mixed", "test:policy"} {
		if _, err := grant(t, db, NewGrant{Role: role, Group: Everyone}); !errors.Is(err, ErrEveryone) {
			t.Errorf("%s: %v", role, err)
		}
	}
	if _, err := Init(t.Context(), db, Everyone, operator); !errors.Is(err, ErrEveryone) {
		t.Errorf("init: %v", err)
	}
	if u := identify(t, db, auth.Token{Subject: "ada"}); len(u.Permissions) != 0 {
		t.Errorf("before the grant: %+v", u)
	}
	if _, err := grant(t, db, NewGrant{Role: "submitter", Group: Everyone}); err != nil {
		t.Fatal(err)
	}
	if u := identify(t, db, auth.Token{Subject: "new"}); !u.Can(SubmissionsCreate) || u.Can(SubmissionsRead) {
		t.Errorf("after the grant: %+v", u)
	}
	if _, err := grant(t, db, NewGrant{Role: "test:uploads", Group: Everyone}); err != nil {
		t.Errorf("another role for own uploads: %v", err)
	}
}

// Each provider says whether its people are in the group. Without that, they are only while no other one is in use. The groups
// of a user, their roles and the filter for lists agree.
func TestEveryoneOfEachProvider(t *testing.T) {
	db := dbtest.New(t)
	const first, second, claim = "https://first", "https://second", "sub"
	tokens := map[string]auth.Token{
		"ada": {Issuer: first, Claim: claim, Subject: "ada", Email: "ada@x"},
		"bob": {Issuer: second, Claim: claim, Prefix: "second:", Subject: "bob", Email: "bob@x", Groups: []string{"second:staff"}},
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ($1, '', $3), ($2, 'second:', $3)", first, second, claim); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"kim": localUser(t, db, "kim", "")}
	for name, tk := range tokens {
		u, err := Identify(t.Context(), db, tk, false)
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = u.ID
	}
	ids["robot"] = service(t, db, "robot", Limit{Users: []string{ids["ada"]}}).ID
	if _, err := grant(t, db, NewGrant{Role: "submitter", Group: Everyone}); err != nil {
		t.Fatal(err)
	}
	set := func(issuer, claim, everyone string) {
		t.Helper()
		dbtest.AsOwner(t, db, "UPDATE sources SET claim = "+claim+", everyone = "+everyone+" WHERE issuer = $1", issuer)
	}
	const used, unused = "'sub'", "NULL"
	for _, tt := range []struct {
		name                string
		first, second       string // what they say
		firstUse, secondUse string
		several             bool // are configured
		want                string
	}{
		{"both are in use, nothing is set", "NULL", "NULL", used, used, false, "kim"},
		{"only the first one says yes", "true", "NULL", used, used, false, "ada kim"},
		{"only the second one says yes", "NULL", "true", used, used, false, "bob kim"},
		{"the first one says no", "false", "NULL", used, used, false, "kim"},
		{"both say yes", "true", "true", used, used, false, "ada bob kim"},
		{"yes and no", "true", "false", used, used, false, "ada kim"},
		{"one is in use, nothing is set", "NULL", "false", used, unused, false, "ada kim"},
		{"one is in use and says no", "false", "false", used, unused, false, "kim"},
		{"one is in use, the other one said yes", "NULL", "true", used, unused, false, "ada bob kim"},
		{"the second one is configured with a mistake, nothing is set", "NULL", "NULL", used, unused, true, "kim"},
		{"the second one is configured with a mistake, the first one says yes", "true", "NULL", used, unused, true, "ada kim"},
	} {
		set(first, tt.firstUse, tt.first)
		set(second, tt.secondUse, tt.second)
		dbtest.AsOwner(t, db, "UPDATE instance SET several_sources = $1", tt.several)
		var in []string
		for _, u := range list(t, db, UserFilter{Group: Everyone}, nil, 100) {
			in = append(in, map[string]string{ids["ada"]: "ada", ids["bob"]: "bob", ids["kim"]: "kim", ids["robot"]: "robot"}[u.ID])
		}
		slices.Sort(in)
		if got := strings.Join(in, " "); got != tt.want {
			t.Errorf("%s: the filter finds %q, want %q", tt.name, got, tt.want)
		}
		for name, id := range ids {
			want := slices.Contains(strings.Fields(tt.want), name)
			o := overview(t, db, id)
			if slices.Contains(o.Rights.Groups, Everyone) != want || o.Rights.Can(SubmissionsCreate) != want || len(o.Grants) == 1 != want {
				t.Errorf("%s: %s: groups %v, permissions %v, grants %v, want %v", tt.name, name, o.Rights.Groups, o.Rights.Permissions, o.Grants, want)
			}
			var u User
			switch tk, ok := tokens[name]; {
			case name == "robot", name == "bob" && tt.secondUse == unused:
				continue
			case ok:
				var err error
				if u, err = Identify(t.Context(), db, tk, false); err != nil {
					t.Fatal(err)
				}
			default:
				u = identifyLocal(t, db, id)
			}
			if slices.Contains(u.Groups, Everyone) != want || u.Can(SubmissionsCreate) != want || name == "bob" && !slices.Contains(u.Groups, "second:staff") {
				t.Errorf("%s: %s signs in: groups %v, permissions %v, want %v", tt.name, name, u.Groups, u.Permissions, want)
			}
		}
	}

	// A provider that was replaced is not in use. The new one says nothing yet.
	set(second, unused, "NULL")
	dbtest.AsOwner(t, db, "UPDATE instance SET several_sources = false")
	const third = "https://third"
	change(t, db, func(tx pgx.Tx) error { _, err := Replace(t.Context(), tx, first, third, nil, operator); return err })
	set(third, used, "everyone")
	carl := auth.Token{Issuer: third, Claim: claim, Subject: "carl", Email: "carl@x"}
	for _, tt := range []struct {
		second string
		want   bool
	}{{unused, true}, {used, false}} {
		set(second, tt.second, "NULL")
		if u, err := Identify(t.Context(), db, carl, false); err != nil || slices.Contains(u.Groups, Everyone) != tt.want {
			t.Errorf("after the change, claim of the second one %s: %v, %v, want %v", tt.second, u.Groups, err, tt.want)
		}
	}

	// A change that began before a second provider came is checked with the rights of now.
	set(second, unused, "NULL")
	u, err := Identify(t.Context(), db, carl, false)
	if err != nil || !u.Can(SubmissionsCreate) {
		t.Fatalf("one provider: %v, %v", u.Permissions, err)
	}
	set(second, used, "NULL")
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, u, SubmissionsCreate) })
	if !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a change of somebody who is not in the group any more: %v", err)
	}
}

func TestDeleteGroup(t *testing.T) {
	db := dbtest.New(t)
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	team := create(t, db, "local:team")
	create(t, db, "local:other")
	if _, err := display(t, db, team.ID, "Team"); err != nil {
		t.Fatal(err)
	}
	id := identify(t, db, auth.Token{Subject: "ada"}).ID
	if _, err := addMember(t, db, team.ID, id, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := addMember(t, db, team.ID, "", "staff"); err != nil {
		t.Fatal(err)
	}
	inUse := func(what, want string, inPolicy ...string) {
		t.Helper()
		var used *InUseError
		if err := deleteGroup(t, db, team.ID, inPolicy...); !errors.As(err, &used) || strings.Join(used.By, ", ") != want {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
	}
	inUse("policy", "policy", "a", "local:team")
	g, err := grant(t, db, NewGrant{Role: "auditor", Group: "local:team"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "local:other"}); err != nil {
		t.Fatal(err)
	}
	inUse("grant", "grant", "a")
	inUse("grant and policy", "grant, policy", "local:team")
	run("UPDATE grants SET expires_at = now() + interval '1 hour' WHERE id = $1", g.ID)
	inUse("grant with an end", "grant")
	run("UPDATE grants SET expires_at = now() - interval '1 hour' WHERE id = $1", g.ID)

	uses := func(what, group, want string) {
		t.Helper()
		change(t, db, func(tx pgx.Tx) error {
			if by, err := UsedBy(t.Context(), tx, Group{Name: group}, nil); err != nil || strings.Join(by, ", ") != want {
				t.Errorf("%s: %s is used by %q, %v, want %q", what, group, by, err, want)
			}
			return nil
		})
	}

	// A release, from the approval to its end.
	run("INSERT INTO policy_versions (version, document) VALUES (1, '')")
	run(`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('sub_1', $1, '{}', 'f', '{central}', now(), 'RELEASING', now())`, id)
	run(`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
		VALUES ('evl_1', 'sub_1', true, 1, repeat('a', 64), '{}', '{}', '{"uploader": false, "users": [], "groups": ["x", "local:team"]}', '{central}', 'REQUIRE_APPROVAL', 'default', now(), 86400)`)
	run("INSERT INTO authorizations (id, evaluation_id, releaser, expires_at) VALUES ('aut_1', 'evl_1', $1, now() + interval '1 day')", id)
	inUse("releasing", "release")
	uses("releasing to others", "local:other", "grant")
	run("UPDATE submissions SET state = 'RELEASE_FAILED'")
	inUse("a release that can be tried again", "release")
	run("INSERT INTO releases (id, submission_id, authorization_id, storage_key, expires_at) SELECT 'rel_1', 'sub_1', id, 'k', expires_at FROM authorizations")
	run("UPDATE submissions SET state = 'RELEASED'")
	inUse("released", "release")
	uses("released to others", "local:other", "grant")
	run("UPDATE releases SET status = 'paused'")
	inUse("paused after a restore", "release")
	run("UPDATE submissions SET state = 'RELEASING'")
	run("UPDATE releases SET status = 'expired'")
	inUse("released again", "release")
	run("UPDATE submissions SET state = 'RELEASED'")
	uses("expired", "local:team", "")
	dbtest.AsOwner(t, db, "UPDATE authorizations SET expires_at = now() - interval '1 minute'")
	run("UPDATE releases SET status = 'active'")
	uses("over, but still active", "local:team", "")
	run("UPDATE submissions SET state = 'RELEASE_FAILED'")
	uses("over before it could be tried again", "local:team", "")
	run("UPDATE submissions SET state = 'RELEASED'")
	run("UPDATE releases SET status = 'revoked'")

	if err := deleteGroup(t, db, team.ID, "a"); err != nil {
		t.Fatal(err)
	}
	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, 1)
	if want := "map[group:local:team member_groups:[staff] member_user_ids:[" + id + "]]"; err != nil || list[0].Action != "group.delete" || fmt.Sprint(list[0].Details) != want {
		t.Errorf("event %+v, %v, want %s", list, err, want)
	}
	if u := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"staff"}}); slices.Contains(u.Groups, "local:team") || len(u.Permissions) != 0 {
		t.Errorf("a member after the group was deleted: %+v", u)
	}
	if err := deleteGroup(t, db, team.ID); !errors.Is(err, ErrNoGroup) {
		t.Errorf("deleted twice: %v", err)
	}
	if _, err := register(t, db, "local:team", ""); !errors.Is(err, ErrNameUsed) {
		t.Errorf("the name again: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "local:team"}); !errors.Is(err, ErrNoLocalGroup) {
		t.Errorf("a grant: %v", err)
	}
	if _, err := addMember(t, db, team.ID, id, ""); !errors.Is(err, ErrNoGroup) {
		t.Errorf("a new member: %v", err)
	}
	if found, err := SearchGroups(t.Context(), db, "team", nil, 5); err != nil || len(found) != 0 {
		t.Errorf("found %+v, %v", found, err)
	}
	if got := shown(t, db, "local:team"); got != "local:team" { // old records still show it
		t.Errorf("shown as %q", got)
	}
	if _, err := register(t, db, "id/9", "Team"); err != nil {
		t.Errorf("its display name is free again: %v", err)
	}
}

// A grant that is extended at the last moment still counts.
func TestDeleteWhileAGrantIsExtended(t *testing.T) {
	db := dbtest.New(t)
	team := create(t, db, "local:team")
	end := time.Now().Add(2 * time.Second) // a busy computer needs some of it for the next steps
	n := NewGrant{Role: "auditor", Group: "local:team", ExpiresAt: &end}
	if _, err := grant(t, db, n); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		n.ExpiresAt = nil
		if _, err := AddGrant(t.Context(), tx, n, operator); !errors.Is(err, ErrGrantExists) {
			return fmt.Errorf("grant again: %w", err)
		}
		if _, _, err := ChangeEnd(t.Context(), tx, n, operator); err != nil {
			return err
		}
		time.Sleep(time.Until(end) + 50*time.Millisecond)
		go func() { deleted <- deleteGroup(t, db, team.ID) }()
		time.Sleep(200 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err, used := <-deleted, new(InUseError); !errors.As(err, &used) {
		t.Errorf("got %v, want the grant to be in the way", err)
	}
}

// Of two changes at the same time, each one sees what the other one did.
func TestChangesAtOnce(t *testing.T) {
	db := dbtest.New(t)
	id := identify(t, db, auth.Token{Subject: "ada"}).ID
	both := func(a, b func() error) (error, error) {
		first := make(chan error, 1)
		go func() { first <- a() }()
		second := b()
		return <-first, second
	}
	for round := range 15 {
		name := fmt.Sprint("local:g", round)
		g := create(t, db, name)

		add := func() error { _, err := addMember(t, db, g.ID, id, ""); return err }
		if a, b := both(add, add); (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrMemberExists) {
			t.Fatalf("the same member twice: %v and %v", a, b)
		}
		members, err := ListMembers(t.Context(), db, g.ID, 0, 5)
		if err != nil || len(members) != 1 {
			t.Fatalf("%+v, %v", members, err)
		}
		remove := func() error { return removeMember(t, db, g.ID, members[0].ID) }
		if a, b := both(remove, remove); (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrNoMember) {
			t.Fatalf("removed twice: %v and %v", a, b)
		}

		remove = func() error { return deleteGroup(t, db, g.ID) }
		var used *InUseError
		if a, b := both(remove, func() error { _, err := grant(t, db, NewGrant{Role: "auditor", Group: name}); return err }); (a == nil) == (b == nil) || !errors.Is(b, ErrNoLocalGroup) && !errors.As(a, &used) {
			t.Fatalf("delete: %v, grant: %v", a, b)
		}

		other := create(t, db, name+"-b")
		a, b := both(func() error { return deleteGroup(t, db, other.ID) }, func() error { _, err := addMember(t, db, other.ID, id, ""); return err })
		if a != nil || b != nil && !errors.Is(b, ErrNoGroup) {
			t.Fatalf("delete: %v, add a member: %v", a, b)
		}
	}
	var left int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM group_members").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d members of deleted groups, %v", left, err)
	}
}
