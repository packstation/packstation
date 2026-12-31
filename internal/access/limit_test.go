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
		{Role: "test:release-own", Group: "self"},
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

// A security officer is a releaser who can also change the policy and the forms.
func TestAnOfficerCanWhatAReleaserCan(t *testing.T) {
	can := map[string][]Permission{}
	for _, r := range DefaultRoles() {
		can[r.ID] = r.Permissions
	}
	want := slices.Sorted(slices.Values(append(slices.Clone(can["releaser"]), PolicyManage, FormsManage)))
	if got := slices.Sorted(slices.Values(can["security_officer"])); len(can["releaser"]) == 0 || !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// What the rules say about the roles of Packstation, and about others.
func TestRulesForRoles(t *testing.T) {
	var limited, everyone []string
	for _, r := range append(DefaultRoles(), Role{ID: "test:reader"}, Role{ID: "test:uploads"}, Role{ID: "test:policy"}, Role{ID: "test:mixed"}) {
		if CanBeLimited(r.ID) {
			limited = append(limited, r.ID)
		}
		if ForEveryone(r.ID) {
			everyone = append(everyone, r.ID)
		}
	}
	for _, tt := range []struct {
		what string
		got  []string
		want string
	}{
		{"can be limited", limited, "releaser security_officer test:reader test:mixed"},
		{"for everyone", everyone, "submitter test:uploads"},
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
		{NewGrant{Role: "auditor", Group: "x", Limit: &Limit{Groups: []string{"a"}}}, ErrLimitRole, ""},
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
