package access_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

func change(t *testing.T, db *pgxpool.Pool, f func(tx pgx.Tx) error) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), db, f); err != nil {
		t.Fatal(err)
	}
}

func service(t *testing.T, db *pgxpool.Pool, name string, who Limit) (a ServiceAccount) {
	t.Helper()
	change(t, db, func(tx pgx.Tx) (err error) {
		a, err = AddService(t.Context(), tx, name, "", who, operator)
		return err
	})
	return a
}

func identifyService(t *testing.T, db *pgxpool.Pool, user string) User {
	t.Helper()
	var value string
	change(t, db, func(tx pgx.Tx) (err error) {
		_, value, err = AddToken(t.Context(), tx, user, NewToken{Name: "t", ExpiresAt: time.Now().Add(time.Hour), Destination: Central}, operator)
		return err
	})
	u, _, err := IdentifyService(t.Context(), db, value, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// The check for one file and the condition for lists are written separately, as in TestRightsForAFile.
func TestWhoCanRelease(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me"}).ID, identify(t, db, auth.Token{Subject: "eve"}).ID
	change(t, db, func(tx pgx.Tx) error {
		g, err := RegisterGroup(t.Context(), tx, "local:ops", "", operator)
		if err == nil {
			_, err = AddMember(t.Context(), tx, g.ID, "", "ops", operator)
		}
		return err
	})
	for _, n := range []NewGrant{
		{Role: "releaser", Group: "all"},
		{Role: "releaser", Group: "finance-leads", Limit: &Limit{Groups: []string{"finance"}}},
		{Role: "test:release-own", Group: "self"},
		{Role: Admin, Group: "admins"},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	accounts := map[string]string{
		"by-me": service(t, db, "by-me", Limit{Users: []string{me}}).ID, "by-ops": service(t, db, "by-ops", Limit{Groups: []string{"ops"}}).ID,
		"by-local": service(t, db, "by-local", Limit{Groups: []string{"local:ops"}}).ID, "by-eve": service(t, db, "by-eve", Limit{Users: []string{eve}, Groups: []string{"others"}}).ID,
	}
	insert := func(name, uploader, group string) {
		t.Helper()
		_, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_groups, responsible_users)
			SELECT $1, $2, ARRAY[$3], 'f', '{central}', now(), 'PENDING_RELEASE', now(), coalesce(a.responsible_groups, '{}'), coalesce(a.responsible_users, '{}')
			FROM (SELECT) x LEFT JOIN service_accounts a ON a.user_id = $2`, name, uploader, group)
		if err != nil {
			t.Fatal(err)
		}
	}
	insert("mine", me, "finance")
	insert("eve", eve, "finance")
	insert("lab", eve, "lab")
	for name, id := range accounts {
		insert(name, id, "finance")
	}
	// Responsible only at the upload, or only later.
	for name, who := range map[string][2]Limit{
		"before-me": {{Users: []string{me}}, {Users: []string{eve}}}, "before-eve": {{Users: []string{eve}}, {Users: []string{me}}},
		"before-ops": {{Groups: []string{"ops"}}, {Groups: []string{"lab"}}}, "before-lab": {{Groups: []string{"lab"}}, {Groups: []string{"ops"}}},
	} {
		a := service(t, db, name, who[0])
		insert(name, a.ID, "finance")
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeService(t.Context(), tx, a.ID, ServiceChange{Responsible: &who[1]}, operator)
			return err
		})
	}
	const all = "before-eve before-lab before-me before-ops by-eve by-local by-me by-ops eve lab mine"
	for groups, want := range map[string]string{
		"":                       "",
		"self":                   "",
		"all":                    "before-lab before-ops by-eve by-local by-ops eve lab",
		"admins":                 "before-lab before-ops by-eve by-local by-ops eve lab",
		"all ops":                "by-eve eve lab",
		"all others":             "before-lab before-ops by-local by-ops eve lab",
		"all self":               all,
		"all self ops":           all,
		"admins self":            all,
		"finance-leads":          "before-lab before-ops by-eve by-local by-ops eve",
		"finance-leads self ops": strings.Replace(all, " lab", "", 1), // the limit counts for own uploads too
	} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: strings.Fields(groups)})
		var one []string
		for _, name := range strings.Fields(all) {
			f, err := ReadFile(t.Context(), db, name)
			if err != nil {
				t.Fatal(err)
			}
			if u.CanRelease(f) {
				one = append(one, name)
			}
			if own := !strings.Contains(" before-lab before-ops by-eve by-local by-ops eve lab ", " "+name+" "); groups == "all self" && u.OwnUpload(f) != own {
				t.Errorf("%s counts as an own upload: %v, want %v", name, !own, own)
			}
		}
		if a, b := strings.Join(one, " "), releasable(t, db, u); a != want || b != want {
			t.Errorf("groups %q: one by one %q, as a list %q, want %q", groups, a, b, want)
		}
	}
	// Being responsible gives no right to see or cancel an upload.
	grantedTo := identify(t, db, auth.Token{Subject: "me", Groups: []string{"ops"}})
	grantedTo = grantedTo.WithScope(nil, SubmissionsReadOwn, SubmissionsCancelOwn)
	if f, _ := ReadFile(t.Context(), db, "by-me"); grantedTo.CanOn(f, SubmissionsReadOwn, SubmissionsCancelOwn) {
		t.Error("a responsible person sees the upload")
	}
	if !grantedTo.CanOn(File{Uploader: grantedTo.ID}, SubmissionsReadOwn) {
		t.Error("the user can't see their own upload")
	}
	if _, err := ReadFile(t.Context(), db, "sub_none"); err != ErrNoFile { //nolint:errorlint // it has to be this one
		t.Errorf("unknown submission: %v", err)
	}
}

// Only a limit makes the size of a list worth a question. Without a database, a question would fail.
func TestFromAsksOnlyForALimit(t *testing.T) {
	limit := []Limit{{Groups: []string{"red"}}}
	for name, u := range map[string]User{
		"nothing": {}, "own files": User{}.WithScope(nil, SubmissionsReadOwn), "all files": User{}.WithScope(nil, SubmissionsReadOwn, SubmissionsRead),
		"a limit for something else": User{}.WithScope(nil, SubmissionsReadOwn).WithScope(limit, SubmissionsRelease),
	} {
		if from, few, err := u.From(t.Context(), nil, pgx.NamedArgs{}, SubmissionsReadOwn, SubmissionsRead); from != "submissions s" || few || err != nil {
			t.Errorf("%s: %q, %v, %v", name, from, few, err)
		}
	}
}

func releasable(t *testing.T, db *pgxpool.Pool, u User) string {
	t.Helper()
	read := func(query string, args pgx.NamedArgs) string {
		t.Helper()
		rows, err := db.Query(t.Context(), query, args)
		if err != nil {
			t.Fatal(err)
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(list)
		return strings.Join(list, " ")
	}
	args, joined := pgx.NamedArgs{}, pgx.NamedArgs{}
	list := read("SELECT s.id FROM submissions s WHERE "+u.WhereReleasable(args), args)
	if counted := read("SELECT s.id FROM submissions s"+JoinAccount+"WHERE "+u.WhereReleasableJoined(joined), joined); counted != list {
		t.Errorf("a list has %q, but the counts have %q", list, counted)
	}

	// With own uploads, no reason why they are own ones matters, only the limit and the uploader.
	u = u.WithScope(nil, SubmissionsReadOwn)
	limited := u.WithScope([]Limit{{Groups: []string{"nobody"}}}, u.Permissions...)
	reader := u.WithoutRights().WithScope(nil, SubmissionsRead, SubmissionsReadOwn)
	defer func(few int) { Few = few }(Few)
	for i, u := range []User{u, u, limited, limited, reader} {
		Few = []int{5000, -1}[i%2] // each limit as one that matches few files, and as one that matches many
		var want []string
		for id := range strings.FieldsSeq(read("SELECT id FROM submissions", nil)) {
			f, err := ReadFile(t.Context(), db, id)
			if err != nil {
				t.Fatal(err)
			}
			if u.CanOn(f, SubmissionsRelease, SubmissionsReadOwn) {
				want = append(want, id)
			}
		}
		uploads := &submission.Submissions{DB: db}
		all, err := uploads.List(t.Context(), u, submission.Filter{Releasable: true, IncludeOwn: true}, nil, 1000)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range all {
			got = append(got, s.ID)
		}
		slices.Sort(got)
		counts, _, err := uploads.Count(t.Context(), u, nil, true, true, 0)
		if err != nil {
			t.Fatal(err)
		}
		var open, counted int64
		for id := range strings.FieldsSeq(read("SELECT id FROM submissions WHERE "+workflow.WhereOpen, nil)) {
			if slices.Contains(want, id) {
				open++
			}
		}
		for _, n := range counts {
			counted += n
		}
		if !slices.Equal(got, want) || counted != open {
			t.Errorf("with own uploads, %v: a list has %q, want %q, and the counts %d, want %d", u.Permissions, got, want, counted, open)
		}
	}
	return list
}

// A person could otherwise upload a file and release it with an account.
func TestServiceAccountCannotRelease(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada"}).ID
	a := service(t, db, "robot", Limit{Users: []string{ada}})
	change(t, db, func(tx pgx.Tx) error {
		g, err := RegisterGroup(t.Context(), tx, "local:robots", "", operator)
		if err == nil {
			_, err = AddMember(t.Context(), tx, g.ID, a.ID, "", operator)
		}
		return err
	})
	for _, n := range []NewGrant{
		{Role: Admin, UserID: a.ID}, {Role: "releaser", UserID: a.ID}, {Role: "releaser", Group: "local:robots"}, {Role: "test:release-own", Group: "local:robots"},
	} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := grant(t, db, NewGrant{Role: newCustomRole(t, db, "own", SubmissionsRead, SubmissionsRelease, ReleasesRead, SubmissionsReleaseOwn).ID, UserID: a.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('ada', $1, '{}', 'f', '{central}', now(), 'PENDING_RELEASE', now())`, ada); err != nil {
		t.Fatal(err)
	}
	u := identifyService(t, db, a.ID)
	if u.Can(SubmissionsRelease, SubmissionsReleaseOwn, ReleasesConfirmAll) || !u.Can(SubmissionsReject) || !u.Can(ReleasesRevoke) || !u.Can(AccessManage) || releasable(t, db, u) != "" {
		t.Errorf("permissions: %v, releasable %q", u.Permissions, releasable(t, db, u))
	}
	if !u.Can(PolicyAutomaticRelease) {
		t.Error("an account with the admin role cannot save a policy with automatic releases")
	}
	if fmt.Sprint(u.Groups) != "[local:robots]" {
		t.Errorf("groups: %v", u.Groups)
	}
	o, err := ReadOverview(t.Context(), db, a.ID)
	if err != nil || fmt.Sprint(o.Rights.Permissions) != fmt.Sprint(u.Permissions) || fmt.Sprint(o.Rights.Groups) != "[local:robots]" || o.BlockedAt != nil || o.Disabled {
		t.Errorf("overview: %+v, %v", o, err)
	}
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, u, SubmissionsRelease) })
	if err != ErrNotPermitted { //nolint:errorlint // it has to be this one
		t.Errorf("in the transaction of a change: %v", err)
	}
	off := true
	change(t, db, func(tx pgx.Tx) error {
		_, err := ChangeService(t.Context(), tx, a.ID, ServiceChange{Disabled: &off}, operator)
		return err
	})
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, u, SubmissionsReject) })
	if err != ErrBlocked { //nolint:errorlint // it has to be this one
		t.Errorf("turned off during a request: %v", err)
	}
	if o, err := ReadOverview(t.Context(), db, a.ID); err != nil || !o.Disabled || o.BlockedAt != nil {
		t.Errorf("overview of an account that is off: %+v, %v", o, err)
	}
}

// Only an admin role lets a service account save a policy with automatic releases, not a custom role with the permission.
func TestServiceAndAutomaticReleases(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada"}).ID
	a := service(t, db, "robot", Limit{Users: []string{ada}})
	change(t, db, func(tx pgx.Tx) error {
		g, err := RegisterGroup(t.Context(), tx, "local:robots", "", operator)
		if err == nil {
			_, err = AddMember(t.Context(), tx, g.ID, a.ID, "", operator)
		}
		return err
	})
	for _, tt := range []struct {
		n    NewGrant
		want bool
	}{
		{NewGrant{Role: "security_officer", UserID: a.ID}, false},
		{NewGrant{Role: newCustomRole(t, db, "automatic", PolicyManage, PolicyAutomaticRelease).ID, UserID: a.ID}, false},
		{NewGrant{Role: "test:automatic", Group: "local:robots"}, false},
		{NewGrant{Role: Admin, Group: "local:robots"}, true},
	} {
		if _, err := grant(t, db, tt.n); err != nil {
			t.Fatal(err)
		}
		u := identifyService(t, db, a.ID)
		if !u.Can(PolicyManage) || u.Can(PolicyAutomaticRelease) != tt.want {
			t.Errorf("after %s: %v", tt.n.Role, u.Permissions)
		}
	}
}

// It gets no right to decide what is released, whatever role has it. Only as an admin it can save any policy.
func TestServiceNeverDecides(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada"}).ID
	a := service(t, db, "robot", Limit{Users: []string{ada}})
	for _, role := range []string{"test:automatic", "test:own", "test:confirm"} {
		if _, err := grant(t, db, NewGrant{Role: role, UserID: a.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if u := identifyService(t, db, a.ID); fmt.Sprint(u.Permissions) != "[policy:manage submissions:read]" {
		t.Errorf("permissions: %v", u.Permissions)
	}
	if _, err := grant(t, db, NewGrant{Role: "test:automatic", UserID: ada}); err != nil {
		t.Fatal(err)
	}
	if u := identify(t, db, auth.Token{Subject: "ada"}); fmt.Sprint(u.Permissions) != "[policy:automatic-release policy:manage]" {
		t.Errorf("permissions of a user with this role: %v", u.Permissions)
	}
	if _, err := grant(t, db, NewGrant{Role: Admin, UserID: a.ID}); err != nil {
		t.Fatal(err)
	}
	if u := identifyService(t, db, a.ID); !u.Can(PolicyAutomaticRelease) || u.Can(SubmissionsRelease, SubmissionsReleaseOwn, ReleasesConfirmAll) {
		t.Errorf("permissions of an admin: %v", u.Permissions)
	}
}
