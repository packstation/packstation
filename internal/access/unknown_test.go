package access_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// Without the groups claim, a file counts as an own upload if one of the groups that are not known is responsible for
// it. The check for one file and the condition for lists are written separately.
func TestOwnUploadWithUnknownGroups(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me", Email: "me@x"}).ID, identify(t, db, auth.Token{Subject: "eve", Email: "eve@x", Groups: []string{}}).ID
	desk := localUser(t, db, "desk", "me@x")   // the same person
	alone := localUser(t, db, "alone", "")     // a local user always has known groups
	friend := localUser(t, db, "fri", "eve@x") // of a person whose groups are known
	groups := map[string]string{}
	change(t, db, func(tx pgx.Tx) error {
		for name, members := range map[string][][2]string{ // user, group
			"local:users": {{eve, ""}}, "local:mixed": {{eve, ""}, {"", "ops"}}, "local:mine": {{me, ""}, {"", "ops"}}, "local:empty": nil,
		} {
			g, err := RegisterGroup(t.Context(), tx, name, "", operator)
			if err != nil {
				return err
			}
			groups[name] = g.ID
			for _, m := range members {
				if _, err := AddMember(t.Context(), tx, g.ID, m[0], m[1], operator); err != nil {
					return err
				}
			}
		}
		return nil
	})
	for _, u := range []string{me, eve, desk, alone, friend} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: u}); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(name, uploader string) {
		t.Helper()
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_groups, responsible_users)
			SELECT $1, $2, '{}', 'f', '{central}', now(), 'PENDING_RELEASE', now(), coalesce(a.responsible_groups, '{}'), coalesce(a.responsible_users, '{}')
			FROM (SELECT) x LEFT JOIN service_accounts a ON a.user_id = $2`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	other := Limit{Users: []string{identify(t, db, auth.Token{Subject: "other"}).ID}}
	insert("person", other.Users[0])
	insert("nobody", service(t, db, "nobody", other).ID)
	for name, group := range map[string]string{"ops": "ops", "users": "local:users", "mixed": "local:mixed", "mine": "local:mine", "empty": "local:empty"} {
		insert(name, service(t, db, name, Limit{Groups: []string{group}}).ID)
	}
	both := Limit{Groups: []string{"local:users", "ops"}}
	insert("both", service(t, db, "both", both).ID)
	// Responsible only at the upload, or only later.
	for name, who := range map[string][2]Limit{"then-ops": {{Groups: []string{"ops"}}, other}, "later-ops": {other, {Groups: []string{"ops"}}}} {
		a := service(t, db, name, who[0])
		insert(name, a.ID)
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeService(t.Context(), tx, a.ID, ServiceChange{Responsible: &who[1]}, operator)
			return err
		})
	}
	all := strings.Fields("both empty later-ops mine mixed nobody ops person then-ops users")

	check := func(who string, u User, own string) {
		t.Helper()
		var alone, listed []string
		list := strings.Fields(releasable(t, db, u))
		for _, name := range all {
			f, err := ReadFile(t.Context(), db, name)
			if err != nil {
				t.Fatal(err)
			}
			if u.OwnUpload(f) {
				alone = append(alone, name)
			}
			if !slices.Contains(list, name) {
				listed = append(listed, name)
			}
		}
		if a, b := strings.Join(alone, " "), strings.Join(listed, " "); a != own || b != own {
			t.Errorf("%s: own uploads one by one %q, as a list %q, want %q", who, a, b, own)
		}
	}
	token := func(groups []string) User { return identify(t, db, auth.Token{Subject: "me", Groups: groups}) }
	const unknown = "both later-ops mine mixed ops then-ops"
	check("the other account never had a claim", identifyLocal(t, db, desk), unknown)
	check("unknown", token(nil), unknown)
	check("a local user", identifyLocal(t, db, alone), "")
	check("eve", identify(t, db, auth.Token{Subject: "eve", Groups: []string{}}), "both mixed users")
	check("a local user of eve", identifyLocal(t, db, friend), "both mixed users")

	check("empty", token([]string{}), "mine")
	check("the other account has an empty claim", identifyLocal(t, db, desk), "mine")
	check("unknown again", token(nil), unknown)
	check("the other account keeps the empty claim", identifyLocal(t, db, desk), "mine")
	check("another group", token([]string{"lab"}), "mine")
	check("the group", token([]string{"ops"}), unknown)
	check("the other account is in the group", identifyLocal(t, db, desk), unknown)
	check("unknown after the group", token(nil), unknown)
	check("the other account stays in the group", identifyLocal(t, db, desk), unknown)

	change(t, db, func(tx pgx.Tx) error {
		_, err := AddMember(t.Context(), tx, groups["local:empty"], "", "lab", operator)
		return err
	})
	check("a group has got its first group", token(nil), "both empty later-ops mine mixed ops then-ops")

	// It gives no right.
	if u := token(nil); slices.Contains(u.Groups, "ops") || slices.Contains(u.Groups, "local:mixed") || slices.Contains(u.Groups, "") || !u.GroupsUnknown() {
		t.Errorf("groups: %q", u.Groups)
	}
	if u := identifyLocal(t, db, alone); u.GroupsUnknown() {
		t.Error("the groups of a local user are unknown")
	}
	a := service(t, db, "robot", other)
	if identifyService(t, db, a.ID).GroupsUnknown() {
		t.Error("the groups of a service account are unknown")
	}
}
