package access_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// The check for one file and the condition for lists are written separately. Both must say the same for every user,
// file and permission.
func TestRightsForAFile(t *testing.T) {
	db := dbtest.New(t)
	ada, eve := identify(t, db, auth.Token{Subject: "ada"}).ID, identify(t, db, auth.Token{Subject: "eve"}).ID
	past := time.Now().Add(-time.Hour)
	for _, n := range []NewGrant{
		{Role: "releaser", Group: "all"},
		{Role: "releaser", Group: "finance-leads", Limit: &Limit{Groups: []string{"finance"}}},
		{Role: "releaser", Group: "lab-leads", Limit: &Limit{Groups: []string{"lab", "test"}}},
		{Role: "releaser", Group: "for-ada", Limit: &Limit{Users: []string{ada}}},
		{Role: "releaser", Group: "for-eve", Limit: &Limit{Users: []string{eve}}},
		{Role: "releaser", Group: "past", ExpiresAt: &past},
		{Role: "releaser", Group: "past", Limit: &Limit{Groups: []string{"lab"}}, ExpiresAt: &past},
		{Role: "submitter", Group: "staff"},
		{Role: "auditor", Group: "auditors"},
		{Role: "self_release", Group: "self"},
		{Role: Admin, Group: "admins"},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	me := identify(t, db, auth.Token{Subject: "me"}).ID
	files := map[string]File{
		"finance": {Uploader: eve, UploaderGroups: []string{"finance", "staff"}}, "lab": {Uploader: eve, UploaderGroups: []string{"lab"}}, "none": {Uploader: eve, UploaderGroups: []string{}}, "case": {Uploader: eve, UploaderGroups: []string{"Finance"}},
		"ada": {Uploader: ada, UploaderGroups: []string{"other"}}, "mine": {Uploader: me, UploaderGroups: []string{"other"}}, "mine-finance": {Uploader: me, UploaderGroups: []string{"finance"}},
	}
	for name, f := range files {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, $3, 'f', '{central}', now(), 'PENDING_RELEASE', now())`, name, f.Uploader, f.UploaderGroups); err != nil {
			t.Fatal(err)
		}
	}
	// Another condition of the same query must still count.
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'filtered-' || id, uploader, uploader_groups, 'g', requested_destinations, created_at, state, state_changed_at FROM submissions`); err != nil {
		t.Fatal(err)
	}
	const everything = "ada case finance lab mine mine-finance none"
	read, both, retry := []Permission{SubmissionsRead}, []Permission{SubmissionsReadOwn, SubmissionsRead}, []Permission{SubmissionsRetry}
	for _, tt := range []struct {
		groups string
		needs  []Permission
		want   string
	}{
		{"", both, ""},
		{"all", read, everything},
		{"admins", read, everything},
		{"finance-leads", read, "finance mine-finance"},
		{"finance-leads", retry, "finance mine-finance"},
		{"finance-leads", []Permission{ReleasesRevoke}, "finance mine-finance"},
		{"finance-leads", []Permission{AuditRead, SubmissionsReadOwn}, ""},
		{"finance-leads lab-leads", read, "finance lab mine-finance"},
		{"lab-leads for-ada", read, "ada lab"},
		{"for-ada for-eve", read, "ada case finance lab none"},
		{"finance-leads all", read, everything},
		{"all finance-leads", retry, everything},
		{"finance-leads admins", read, everything},
		{"finance-leads past", read, "finance mine-finance"},
		{"past", read, ""},
		{"finance", read, ""}, // whose files are covered, not who covers them
		{"staff", both, "mine mine-finance"},
		{"staff", read, ""},
		{"staff finance-leads", both, "finance mine mine-finance"},
		{"staff finance-leads", read, "finance mine-finance"},
		{"self", []Permission{SubmissionsReleaseOwn}, everything},
		{"self", []Permission{SubmissionsRelease}, ""},
		{"auditors finance-leads", read, "finance mine-finance"},
	} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: strings.Fields(tt.groups)})
		var one []string
		for name, f := range files {
			if u.CanOn(f, tt.needs...) {
				one = append(one, name)
			}
		}
		slices.Sort(one)
		args := pgx.NamedArgs{"filename": "f"}
		rows, err := db.Query(t.Context(), "SELECT s.id FROM submissions s WHERE s.filename = @filename AND "+u.Where(args, tt.needs...), args)
		if err != nil {
			t.Fatal(err)
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(list)
		if a, b := strings.Join(one, " "), strings.Join(list, " "); a != tt.want || b != tt.want {
			t.Errorf("groups %q, %q: one by one %q, as a list %q, want %q", tt.groups, tt.needs, a, b, tt.want)
		}
	}
}

// With the last grant of a role that an extra right belongs to, the grant of that right goes too.
func TestExtraRightGoesWithTheRole(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"g"}}).ID
	hour, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	limited := &Limit{Groups: []string{"finance"}}
	for _, tt := range []struct {
		name   string
		remove NewGrant
		others []NewGrant
		left   string // of the others
		events int
	}{
		{"the last releaser", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}}, "", 2},
		{"the last admin", NewGrant{Role: Admin, Group: "g"}, []NewGrant{{Role: "self_release", Group: "g", ExpiresAt: &hour}}, "", 2},
		{"a limited one", NewGrant{Role: "releaser", Group: "g", Limit: limited}, []NewGrant{{Role: "self_release", Group: "g"}}, "", 2},
		{"of a user", NewGrant{Role: "releaser", UserID: ada}, []NewGrant{{Role: "self_release", UserID: ada}, {Role: "self_release", Group: "g"}}, "self_release g", 2},
		{"of a group of the user", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", UserID: ada}}, "self_release " + ada, 1},
		{"another group", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "h"}}, "self_release h", 1},
		{"another limit is left", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: "releaser", Group: "g", Limit: limited}}, "releaser g, self_release g", 1},
		{"admin is left", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: Admin, Group: "g", ExpiresAt: &hour}}, "admin g, self_release g", 1},
		{"what is left has ended", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: Admin, Group: "g", ExpiresAt: &past}}, "admin g", 2},
		{"what is left is of another group", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: "releaser", Group: "h"}}, "releaser h", 2},
		{"it ended before", NewGrant{Role: "releaser", Group: "g", ExpiresAt: &past}, []NewGrant{{Role: "self_release", Group: "g"}}, "self_release g", 1},
		{"self_release ended before", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g", ExpiresAt: &past}}, "self_release g", 1},
		{"a role that cannot release", NewGrant{Role: "auditor", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}}, "self_release g", 1},
		{"the last security officer", NewGrant{Role: "security_officer", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}}, "", 2},
		{"the last security officer, a user", NewGrant{Role: "security_officer", UserID: ada}, []NewGrant{{Role: "automatic_release", UserID: ada}, {Role: "security_officer", Group: "g"}}, "security_officer g", 2},
		{"what is left is of another security officer", NewGrant{Role: "security_officer", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}, {Role: "security_officer", Group: "h"}}, "security_officer h", 2},
		{"an admin needs no automatic_release", NewGrant{Role: "security_officer", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}, {Role: Admin, Group: "g"}}, "admin g", 2},
		{"each right belongs to its own role", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}, {Role: "self_release", Group: "g"}, {Role: "security_officer", Group: "g"}}, "automatic_release g, security_officer g", 2},
		{"and the other way around", NewGrant{Role: "security_officer", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}, {Role: "self_release", Group: "g"}, {Role: "releaser", Group: "g"}}, "releaser g, self_release g", 2},
		{"another role that can release is left", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: "test:only-release", Group: "g"}}, "self_release g, test:only-release g", 1},
		{"the last role that can release", NewGrant{Role: "test:only-release", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: "test:reader", Group: "g"}}, "test:reader g", 2},
		{"what is left has the right itself", NewGrant{Role: "releaser", Group: "g"}, []NewGrant{{Role: "self_release", Group: "g"}, {Role: "test:own", Group: "g"}}, "test:own g", 2},
		{"another role for the policy is left", NewGrant{Role: "security_officer", Group: "g"}, []NewGrant{{Role: "automatic_release", Group: "g"}, {Role: "test:policy", Group: "g"}}, "automatic_release g, test:policy g", 1},
		{"self_release itself", NewGrant{Role: "self_release", Group: "g"}, []NewGrant{{Role: "releaser", Group: "g"}}, "releaser g", 1},
	} {
		if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
			t.Fatal(err)
		}
		g, err := grant(t, db, tt.remove)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range tt.others {
			if _, err := grant(t, db, n); err != nil {
				t.Fatal(err)
			}
		}
		before := len(events(t, db))
		if err := RemoveGrant(t.Context(), db, g.ID, operator); err != nil {
			t.Fatal(err)
		}
		grants, err := ListGrants(t.Context(), db, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, g := range grants {
			if g.Group != nil {
				left = append(left, g.Role+" "+g.Group.Name)
			} else {
				left = append(left, g.Role+" "+g.User.ID)
			}
		}
		slices.Sort(left)
		after := events(t, db)
		if got := strings.Join(left, ", "); got != tt.left || len(after)-before != tt.events || after[0] != "grant.delete" {
			t.Errorf("%s: left %q with %d events, want %q with %d", tt.name, got, len(after)-before, tt.left, tt.events)
		}
	}

	// Of two admins who remove one of two grants each, one removes the last.
	for round := range 15 {
		name := fmt.Sprint("race", round)
		var ids []string
		for _, n := range []NewGrant{{Role: "releaser", Group: name}, {Role: Admin, Group: name}, {Role: "self_release", Group: name}} {
			g, err := grant(t, db, n)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, g.ID)
		}
		errs := make(chan error, 2)
		for _, id := range ids[:2] {
			go func() { errs <- RemoveGrant(t.Context(), db, id, operator) }()
		}
		if err := errors.Join(<-errs, <-errs); err != nil {
			t.Fatal(err)
		}
		if u := identify(t, db, auth.Token{Subject: "rob", Groups: []string{name}}); len(u.Permissions) != 0 {
			t.Fatalf("left: %q", u.Permissions)
		}
	}
}

// An extra right does not come back with a role that is granted again, after the grant from before has expired.
func TestExtraRightDoesNotComeBack(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"team"}}).ID
	end := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	type step struct{ do, role string }
	for extra, role := range map[string]string{"self_release": "releaser", "automatic_release": "security_officer"} {
		for _, tt := range []struct {
			name  string
			steps []step
			left  string // the extra right: "old", "new" or nothing
		}{
			{"expired", []step{{"add", role}, {"add", extra}, {"expire", role}, {"add", role}}, ""},
			{"the extra right first, then expired", []step{{"add", extra}, {"add", role}, {"expire", role}, {"add", role}}, ""},
			{"expired, then deleted", []step{{"add", role}, {"add", extra}, {"expire", role}, {"delete", role}, {"add", role}}, ""},
			{"deleted", []step{{"add", role}, {"add", extra}, {"delete", role}, {"add", role}}, ""},
			{"the extra right first", []step{{"add", extra}, {"add", role}}, "old"},
			{"the extra right first, after an old role", []step{{"add", role}, {"expire", role}, {"add", extra}, {"add", role}}, "old"},
			{"an old role is deleted", []step{{"add", role}, {"expire", role}, {"add", extra}, {"delete", role}, {"add", role}}, "old"},
			{"granted again before the role", []step{{"add", role}, {"add", extra}, {"expire", role}, {"again", extra}, {"add", role}}, "new"},
			{"granted again after the role", []step{{"add", role}, {"add", extra}, {"expire", role}, {"add", role}, {"again", extra}}, "new"},
			{"both granted twice", []step{{"add", role}, {"add", extra}, {"expire", role}, {"add", role}, {"again", extra}, {"exists", role}, {"exists", extra}}, "new"},
			{"another role", []step{{"add", role}, {"add", extra}, {"expire", role}, {"add", "auditor"}}, "old"},
		} {
			for _, who := range []NewGrant{{Group: "team"}, {UserID: ada}} {
				if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("%s, %s of %s%s", tt.name, extra, who.Group, who.UserID)
				add := func(role string, end *time.Time) error {
					_, err := grant(t, db, NewGrant{Role: role, Group: who.Group, UserID: who.UserID, ExpiresAt: end})
					return err
				}
				for _, s := range tt.steps {
					// Everything until now happens an hour earlier, so a grant can expire between two others.
					dbtest.AsOwner(t, db, "UPDATE grants SET created_at = created_at - interval '1 hour', expires_at = CASE WHEN expires_at > clock_timestamp() THEN expires_at ELSE expires_at - interval '1 hour' END")
					var err error
					switch s.do {
					case "add":
						err = add(s.role, nil)
					case "again":
						err = add(s.role, &end)
					case "exists":
						if err = add(s.role, &end); !errors.Is(err, ErrGrantExists) {
							t.Errorf("%s: %s again: %v", name, s.role, err)
						}
						err = nil
					case "expire":
						_, err = db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE role = $1", s.role)
					case "delete":
						var id string
						if err = db.QueryRow(t.Context(), "SELECT id FROM grants WHERE role = $1", s.role).Scan(&id); err == nil {
							err = RemoveGrant(t.Context(), db, id, operator)
						}
					}
					if err != nil {
						t.Fatalf("%s: %s %s: %v", name, s.do, s.role, err)
					}
				}
				var left string
				if err := db.QueryRow(t.Context(), "SELECT coalesce(string_agg(CASE WHEN expires_at = $2 THEN 'new' WHEN expires_at IS NULL THEN 'old' ELSE 'another' END, ' '), '') FROM grants WHERE role = $1", extra, end).Scan(&left); err != nil {
					t.Fatal(err)
				}
				if left != tt.left {
					t.Errorf("%s: left %q, want %q", name, left, tt.left)
				}
			}
		}
	}
}

// The person is releaser through a group and as a user. Only the second one has just been granted.
func TestExtraRightInUseThroughAGroup(t *testing.T) {
	db := dbtest.New(t)
	releaser := func() User { return identify(t, db, auth.Token{Subject: "ada", Groups: []string{"team"}}) }
	ada := releaser().ID
	for _, n := range []NewGrant{{Role: "releaser", Group: "team"}, {Role: "self_release", UserID: ada}, {Role: "releaser", UserID: ada}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	if !releaser().Can(SubmissionsReleaseOwn) {
		t.Error("the right of the user is gone")
	}
}

// The removal of a leftover and the new grant are one change: both are recorded, or neither.
func TestRemovedLeftoverIsRecorded(t *testing.T) {
	db := dbtest.New(t)
	for _, role := range []string{"releaser", "self_release"} {
		if _, err := grant(t, db, NewGrant{Role: role, Group: "team"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE role = 'releaser'"); err != nil {
		t.Fatal(err)
	}
	before := len(events(t, db))
	failed := errors.New("the transaction has failed")
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := AddGrant(t.Context(), tx, NewGrant{Role: "releaser", Group: "team"}, operator)
		return errors.Join(err, failed)
	})
	if !errors.Is(err, failed) || len(events(t, db)) != before {
		t.Errorf("rolled back: %v, %q", err, events(t, db))
	}
	if n := one[int](t, db, "SELECT count(*) FROM grants WHERE role = 'self_release'"); n != 1 {
		t.Error("the leftover is gone without an event")
	}
	if _, err := grant(t, db, NewGrant{Role: "releaser", Group: "team"}); err != nil {
		t.Fatal(err)
	}
	if got := one[string](t, db, `SELECT string_agg(concat_ws(' ', action, details->>'role', details->>'group'), ', ' ORDER BY seq) FROM (SELECT * FROM audit_events ORDER BY seq DESC LIMIT 2) e`); got != "grant.delete self_release team, grant.create releaser team" {
		t.Errorf("recorded: %s", got)
	}

	own, err := grant(t, db, NewGrant{Role: "self_release", Group: "team"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = clock_timestamp() WHERE role = 'releaser'"); err != nil {
		t.Fatal(err)
	}
	before = len(events(t, db))
	if err := RemoveGrant(t.Context(), db, own.ID, operator); err != nil {
		t.Fatal(err)
	}
	if n := len(events(t, db)) - before; n != 1 {
		t.Errorf("a leftover was deleted with %d events", n)
	}
}

// What the rules say about the roles of Packstation, and about others.
func TestRulesForRoles(t *testing.T) {
	var limited, everyone []string
	for _, r := range append(Roles(), Role{Name: "test:reader"}, Role{Name: "test:uploads"}, Role{Name: "test:policy"}, Role{Name: "test:mixed"}) {
		if CanBeLimited(r.Name) {
			limited = append(limited, r.Name)
		}
		if ForEveryone(r.Name) {
			everyone = append(everyone, r.Name)
		}
	}
	for _, tt := range []struct {
		what string
		got  []string
		want string
	}{
		{"can be limited", limited, "releaser test:reader test:mixed"},
		{"for everyone", everyone, "submitter test:uploads"},
		{"with self_release", RolesWith("self_release"), "admin releaser test:confirm test:only-release"},
		{"with automatic_release", RolesWith("automatic_release"), "security_officer test:policy"},
	} {
		if got := strings.Join(tt.got, " "); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.what, got, tt.want)
		}
	}
}

func TestLimitsOfGrants(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada"}).ID
	if _, err := register(t, db, "id/1", "Shown"); err != nil {
		t.Fatal(err)
	}
	team := create(t, db, "local:team")
	limited := func(groups, users []string) NewGrant {
		return NewGrant{Role: "releaser", Group: "leads", Limit: &Limit{Groups: groups, Users: users}}
	}
	for _, tt := range []struct {
		n     NewGrant
		want  error
		field string
	}{
		{NewGrant{Role: Admin, Group: "x", Limit: &Limit{Groups: []string{"a"}}}, ErrLimitRole, ""},
		{NewGrant{Role: "self_release", Group: "x", Limit: &Limit{Groups: []string{"a"}}}, ErrLimitRole, ""},
		{limited(nil, nil), ErrLimitEmpty, ""},
		{limited([]string{"a", "local:unknown"}, nil), ErrNoLocalGroup, "groups[1]"},
		{limited([]string{"shown"}, nil), ErrIsDisplayName, "groups[0]"},
		{limited([]string{"a"}, []string{ada, "usr_X"}), ErrUnknownUser, "users[1]"},
	} {
		_, err := grant(t, db, tt.n)
		var at *LimitError
		if errors.As(err, &at); !errors.Is(err, tt.want) || (tt.field != "") != (at != nil) || at != nil && at.Field != tt.field {
			t.Errorf("%+v: %v", tt.n.Limit, err)
		}
	}

	g, err := grant(t, db, limited([]string{"local:team", "b", "id/1", "b"}, []string{ada, ada}))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(names(g.Uploads.Groups)); got != "[b id/1 local:team]" || !slices.Equal(g.Uploads.Users, []Person{{ID: ada, Name: "ada", Source: "https://sso"}}) || g.Uploads.Groups[2].Kind != "packstation" || g.Uploads.Groups[0].Kind != "directory" || *g.Uploads.Groups[1].DisplayName != "Shown" {
		t.Errorf("shown as %s, %+v", got, g.Uploads)
	}
	u := identify(t, db, auth.Token{Subject: "rob", Groups: []string{"leads"}})
	if shown, err := u.ShowLimits(t.Context(), db); err != nil || len(shown) != 1 || len(shown[0].Permissions) != 6 || asJSON(t, shown[0].Uploads) != asJSON(t, g.Uploads) {
		t.Errorf("the user sees %+v, %v", shown, err)
	}
	if got := shown(t, db, "b"); got != "b" {
		t.Errorf("a new group in a limit is not registered: %q", got)
	}

	// Another limit is another grant, the same one in another order is not.
	if _, err := grant(t, db, limited([]string{"id/1", "local:team", "b"}, []string{ada})); !errors.Is(err, ErrGrantExists) {
		t.Errorf("the same limit: %v", err)
	}
	for _, n := range []NewGrant{limited([]string{"b"}, []string{ada}), limited([]string{"b", "id/1", "local:team"}, nil), {Role: "releaser", Group: "leads"}} {
		if _, err := grant(t, db, n); err != nil {
			t.Errorf("another limit: %v", err)
		}
	}
	end := time.Now().Add(time.Hour).Truncate(time.Second)
	n := limited([]string{"b"}, []string{ada})
	n.ExpiresAt = &end
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, after, err := ChangeEnd(t.Context(), tx, n, operator)
		if err == nil && (len(after.Uploads.Groups) != 1 || !after.ExpiresAt.Equal(end)) {
			err = fmt.Errorf("changed %+v", after)
		}
		return err
	}); err != nil {
		t.Error(err)
	}
	all, err := ListGrants(t.Context(), db, nil, 10)
	if ending := slices.DeleteFunc(all, func(g Grant) bool { return g.ExpiresAt == nil }); err != nil || len(ending) != 1 {
		t.Errorf("%d grants with an end, %v, want 1", len(ending), err)
	}

	// The limit keeps the group in use until the grant ends.
	var used *InUseError
	if err := deleteGroup(t, db, team.ID); !errors.As(err, &used) {
		t.Errorf("delete a group that a limit names: %v", err)
	}
	if _, err := db.Exec(t.Context(), "UPDATE grants SET expires_at = now() - interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if err := deleteGroup(t, db, team.ID); err != nil {
		t.Errorf("after the end of the grants: %v", err)
	}
}
