package access_test

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/submission"
)

// anyLimit lets a grant of every role have a limit. The table refuses it for most of the default ones.
func anyLimit(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	dbtest.AsOwner(t, db, `DO $$ DECLARE c text; BEGIN
		SELECT conname INTO STRICT c FROM pg_constraint WHERE conrelid = 'grants'::regclass AND pg_get_constraintdef(oid) LIKE '%submitter%';
		EXECUTE format('ALTER TABLE grants DROP CONSTRAINT %I', c); END $$`)
}

// insertGrant is grant without its checks. Without groups, the limit is empty.
func insertGrant(t *testing.T, db *pgxpool.Pool, id, role, group string, from ...string) {
	t.Helper()
	users := []string{}
	if from == nil {
		users = nil
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES ($1, $2, $3, $4, $5)", id, role, group, from, users); err != nil {
		t.Fatal(err)
	}
}

// asJSON is how the API shows a value.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func insertFile(t *testing.T, db *pgxpool.Pool, id string, f File) {
	t.Helper()
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ($1, $2, $3, 'f', '{central}', now(), 'PENDING_RELEASE', now())`, id, f.Uploader, f.UploaderGroups); err != nil {
		t.Fatal(err)
	}
}

// Somebody who can read all files and release those of finance must not release the others.
func TestLimitCountsForItsOwnGrant(t *testing.T) {
	db := dbtest.New(t)
	eve := identify(t, db, auth.Token{Subject: "eve"}).ID
	finance, lab := File{Uploader: eve, UploaderGroups: []string{"finance"}}, File{Uploader: eve, UploaderGroups: []string{"lab"}}
	team := create(t, db, "local:team")
	if _, err := addMember(t, db, team.ID, "", "through"); err != nil {
		t.Fatal(err)
	}
	// The grants are read in the order of their IDs.
	insertGrant(t, db, "a1", "test:reader", "first")
	insertGrant(t, db, "b1", "releaser", "first", "finance")
	insertGrant(t, db, "a2", "releaser", "last", "finance")
	insertGrant(t, db, "b2", "test:reader", "last")
	insertGrant(t, db, "a3", "test:reader", "local:team")
	insertGrant(t, db, "b3", "releaser", "through", "finance")
	for _, group := range []string{"first", "last", "through"} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: []string{group}})
		if !u.CanOn(finance, SubmissionsRead) || !u.CanOn(lab, SubmissionsRead) {
			t.Errorf("%s: can't read every file", group)
		}
		for _, p := range []Permission{SubmissionsRelease, SubmissionsReject, SubmissionsRetry, ReleasesRead, ReleasesRevoke} {
			if !u.CanOn(finance, p) || u.CanOn(lab, p) {
				t.Errorf("%s, %s: finance %t, lab %t", group, p, u.CanOn(finance, p), u.CanOn(lab, p))
			}
		}
		if !u.CanRelease(finance) || u.CanRelease(lab) {
			t.Errorf("%s: releases finance %t, lab %t", group, u.CanRelease(finance), u.CanRelease(lab))
		}
	}
}

// The right for own uploads can have a smaller limit than the one to release.
func TestLimitForOwnUploads(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	insertGrant(t, db, "a", "releaser", "g")
	insertGrant(t, db, "b", "test:own", "g", "finance")
	u := identify(t, db, auth.Token{Subject: "me", Groups: []string{"g"}})
	for name, tt := range map[string]struct {
		f    File
		want bool
	}{
		"own, finance": {File{Uploader: u.ID, UploaderGroups: []string{"finance"}}, true},
		"own, lab":     {File{Uploader: u.ID, UploaderGroups: []string{"lab"}}, false},
		"of others":    {File{Uploader: "usr_X", UploaderGroups: []string{"lab"}}, true},
	} {
		if got := u.CanRelease(tt.f); got != tt.want {
			t.Errorf("%s: %t, want %t", name, got, tt.want)
		}
	}
}

// A service account has none of the files for what it must not do, whatever its roles say.
func TestNoScopeForAServiceAccount(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	me := identify(t, db, auth.Token{Subject: "me"})
	bot := service(t, db, "bot", Limit{Users: []string{me.ID}})
	f := File{Uploader: "usr_X", UploaderGroups: []string{"finance"}}
	for i, role := range []string{"releaser", Admin, "test:automatic", "test:own", "test:confirm"} {
		if _, err := db.Exec(t.Context(), "INSERT INTO grants (id, role, user_id, from_groups, from_users) VALUES ($1, $2, $3, $4, $5)",
			fmt.Sprint("g", i), role, bot.ID, []string{"finance"}, []string{}); err != nil {
			t.Fatal(err)
		}
	}
	u, err := User{ID: bot.ID, Source: Service}.Refresh(t.Context(), begin(t, db))
	if err != nil {
		t.Fatal(err)
	}
	if !u.CanOn(f, SubmissionsRead) {
		t.Error("can't read")
	}
	for _, p := range []Permission{SubmissionsRelease, SubmissionsReleaseOwn, ReleasesConfirmAll} {
		if u.Can(p) || u.CanOn(f, p) || u.Where(pgx.NamedArgs{}, p) != "(false)" {
			t.Errorf("%s: a service account has it", p)
		}
	}
}

func begin(t *testing.T, db *pgxpool.Pool) pgx.Tx {
	t.Helper()
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(t.Context()) })
	return tx
}

// A copy of a user keeps the rights it had, also while another copy reads them again.
func TestRefreshLeavesTheOldRights(t *testing.T) {
	db := dbtest.New(t)
	insertGrant(t, db, "a", "releaser", "g", "finance")
	insertGrant(t, db, "b", "releaser", "g", "lab")
	old := identify(t, db, auth.Token{Subject: "me", Groups: []string{"g"}})
	finance, lab := File{Uploader: "usr_X", UploaderGroups: []string{"finance"}}, File{Uploader: "usr_X", UploaderGroups: []string{"lab"}}
	if _, err := db.Exec(t.Context(), "DELETE FROM grants WHERE id = 'b'"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			if !old.CanOn(lab, SubmissionsRelease) {
				t.Error("the old copy has changed")
				return
			}
		}
	}()
	u, err := old.Refresh(t.Context(), begin(t, db))
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if !u.CanOn(finance, SubmissionsRelease) || u.CanOn(lab, SubmissionsRelease) {
		t.Error("the new copy has the wrong rights")
	}
	if !old.CanOn(finance, SubmissionsRelease) || !old.CanOn(lab, SubmissionsRelease) {
		t.Error("the old copy has changed")
	}
}

// Every combination of grants gives what each of them gives alone. For a single file, for a list, and for a list that asks
// for several permissions.
func TestRandomGrants(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // a seed makes a failure repeatable
	me := identify(t, db, auth.Token{Subject: "me"}).ID
	eve := identify(t, db, auth.Token{Subject: "eve"}).ID
	from := []string{"finance", "lab", "ops"}
	some := func() (all []string) {
		for _, g := range from {
			if r.IntN(2) == 0 {
				all = append(all, g)
			}
		}
		return append([]string{}, all...)
	}
	files := map[string]File{}
	for i := range 16 {
		f := File{Uploader: []string{me, eve}[i%2], UploaderGroups: some()}
		files[fmt.Sprint("sub_", i)] = f
		insertFile(t, db, fmt.Sprint("sub_", i), f)
	}
	type given struct {
		role string
		from []string
	}
	roles := []string{"submitter", "releaser", "auditor", "test:release-own", Admin, "test:reader", "test:releases", "test:own", "test:confirm", "test:mixed"}
	var all []Permission
	for _, role := range roles {
		all = append(all, PermissionsOf(role)...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	unlimited := []Permission{SubmissionsCreate, SubmissionsReadOwn, SubmissionsCancelOwn, AuditRead, AccessManage, PolicyManage, PolicyAutomaticRelease, ComponentsManage, FormsManage, StatisticsRead}

	for round := range 60 {
		if _, err := db.Exec(t.Context(), "DELETE FROM grants"); err != nil {
			t.Fatal(err)
		}
		var grants []given
		for i := range r.IntN(5) {
			g := given{role: roles[r.IntN(len(roles))]}
			if limit := some(); len(limit) > 0 && r.IntN(4) > 0 {
				g.from = limit
			}
			grants = append(grants, g)
			insertGrant(t, db, fmt.Sprint("g", i), g.role, "g", g.from...)
		}
		u := identify(t, db, auth.Token{Subject: "me", Groups: []string{"g"}})
		want := func(f File, p Permission) bool {
			return slices.ContainsFunc(grants, func(g given) bool {
				if !slices.Contains(PermissionsOf(g.role), p) || (p == SubmissionsReadOwn || p == SubmissionsCancelOwn) && f.Uploader != me {
					return false
				}
				return g.from == nil || slices.Contains(unlimited, p) || slices.ContainsFunc(f.UploaderGroups, func(of string) bool { return slices.Contains(g.from, of) })
			})
		}
		list := func(args pgx.NamedArgs, where string) []string {
			rows, err := db.Query(t.Context(), "SELECT s.id FROM submissions s WHERE "+where+" ORDER BY s.id", args)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			return ids
		}
		expected := func(is func(File) bool) (ids []string) {
			for id, f := range files {
				if is(f) {
					ids = append(ids, id)
				}
			}
			slices.Sort(ids)
			return ids
		}
		for _, p := range all {
			for id, f := range files {
				if got := u.CanOn(f, p); got != want(f, p) {
					t.Errorf("round %d, %v: %s for %s %+v is %t", round, grants, p, id, f, got)
				}
			}
			args := pgx.NamedArgs{}
			if got := list(args, u.Where(args, p)); !slices.Equal(got, expected(func(f File) bool { return want(f, p) })) {
				t.Errorf("round %d, %v: the list for %s has %q", round, grants, p, got)
			}
		}
		// One query with several conditions, as the list of releases has.
		args, both := pgx.NamedArgs{}, []Permission{all[r.IntN(len(all))], all[r.IntN(len(all))], all[r.IntN(len(all))]}
		where := u.Where(args, both[0]) + " AND " + u.Where(args, both[1], both[2])
		if got := list(args, where); !slices.Equal(got, expected(func(f File) bool { return want(f, both[0]) && (want(f, both[1]) || want(f, both[2])) })) {
			t.Errorf("round %d, %v: the list for %q has %q", round, grants, both, got)
		}
		if t.Failed() {
			return
		}
	}
}

// The database keeps its plans for the queries of a releaser: the same limit has the same text for each permission.
func TestTextOfALimit(t *testing.T) {
	db := dbtest.New(t)
	insertGrant(t, db, "a", "releaser", "g", "finance", "lab")
	insertGrant(t, db, "b", "releaser", "g", "ops")
	u := identify(t, db, auth.Token{Subject: "me", Groups: []string{"g"}})
	const want = "(false OR s.uploader = ANY (@access_from_users) OR s.uploader_groups && @access_from_groups)"
	args := pgx.NamedArgs{}
	for _, p := range []Permission{SubmissionsRead, SubmissionsRelease, ReleasesRead} {
		if got := u.Where(args, p); got != want {
			t.Errorf("%s: %s", p, got)
		}
	}
	if len(args) != 2 || fmt.Sprint(args["access_from_groups"]) != "[finance lab ops]" {
		t.Errorf("values %v", args)
	}
}

func TestShowLimits(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	for _, g := range []string{"finance", "lab"} {
		if _, err := register(t, db, g, ""); err != nil {
			t.Fatal(err)
		}
	}
	insertGrant(t, db, "a", "releaser", "one", "finance")
	insertGrant(t, db, "b", "releaser", "two", "lab", "finance")
	insertGrant(t, db, "c", "test:reader", "all")
	insertGrant(t, db, "d", "test:reader", "read-lab", "lab")
	insertGrant(t, db, "e", "test:mixed", "mixed", "lab")
	insertGrant(t, db, "f", "releaser", "again", "finance")
	const five, six = "releases:read releases:revoke submissions:reject submissions:release submissions:retry", "releases:read releases:revoke submissions:read submissions:reject submissions:release submissions:retry"
	for groups, want := range map[string]string{
		"":             "",
		"all":          "",
		"one":          six + " from finance",
		"one again":    six + " from finance",
		"one two":      six + " from finance; " + six + " from finance lab",
		"one all":      five + " from finance",
		"one read-lab": six + " from finance; submissions:read from lab",
		"mixed":        "submissions:retry from lab",
	} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: strings.Fields(groups)})
		limits, err := u.ShowLimits(t.Context(), db)
		if err != nil || limits == nil {
			t.Fatal(limits, err)
		}
		var got []string
		for _, l := range limits {
			var p []string
			for _, one := range l.Permissions {
				p = append(p, string(one))
			}
			got = append(got, strings.Join(p, " ")+" from "+strings.Join(names(l.Uploads.Groups), " "))
			if l.Uploads.Users == nil || l.Uploads.Groups[0].Kind != "directory" {
				t.Errorf("%q: %+v", groups, l.Uploads)
			}
		}
		if s := strings.Join(got, "; "); s != want {
			t.Errorf("%q: %q, want %q", groups, s, want)
		}
		if o := overview(t, db, u.ID); asJSON(t, o.Limits) != asJSON(t, limits) {
			t.Errorf("%q: the overview has %+v, the user %+v", groups, o.Limits, limits)
		}
	}
}

// A list of what somebody can release asks for two permissions in one query. The limit of one must not become that of the
// other: here, reading is for lab and finance, releasing only for finance.
func TestListWithTwoLimits(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	insertGrant(t, db, "a", "test:reader", "g", "lab")
	insertGrant(t, db, "b", "releaser", "g", "finance")
	insertGrant(t, db, "c", "test:release-own", "g") // so that only the limits decide
	eve := identify(t, db, auth.Token{Subject: "eve"}).ID
	for _, group := range []string{"finance", "lab", "ops"} {
		insertFile(t, db, group, File{Uploader: eve, UploaderGroups: []string{group}})
	}
	insertGrant(t, db, "d", "test:reader", "h", "lab")
	insertGrant(t, db, "e", "test:only-release", "h") // of all files, but the others do not exist for them
	insertGrant(t, db, "f", "test:release-own", "h")
	// The same with limits that only name people. Both have no groups, so only the people tell them apart.
	for role, uploader := range map[string]string{"test:reader": "ann", "releaser": "ben"} {
		id := identify(t, db, auth.Token{Subject: uploader}).ID
		insertFile(t, db, uploader, File{Uploader: id, UploaderGroups: []string{}})
		if _, err := db.Exec(t.Context(), "INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES ($1, $2, 'i', '{}', ARRAY[$3])", uploader, role, id); err != nil {
			t.Fatal(err)
		}
	}
	insertGrant(t, db, "g", "test:release-own", "i")
	uploads := &submission.Submissions{DB: db}
	for _, tt := range []struct {
		group string
		f     submission.Filter
		want  string
	}{
		{"g", submission.Filter{}, "finance lab"},
		{"g", submission.Filter{Releasable: true}, "finance"},
		{"g", submission.Filter{Releasable: true, IncludeOwn: true}, "finance"},
		{"h", submission.Filter{}, "lab"},
		{"h", submission.Filter{Releasable: true}, "lab"},
		{"h", submission.Filter{Releasable: true, IncludeOwn: true}, "lab"},
		{"i", submission.Filter{}, "ann ben"},
		{"i", submission.Filter{Releasable: true}, "ben"},
		{"i", submission.Filter{Releasable: true, IncludeOwn: true}, "ben"},
	} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: []string{tt.group}})
		all, err := uploads.List(t.Context(), u, tt.f, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		// The newest file is one that the user can't see. It must not take the place of another one: a short page is the last.
		if first, err := uploads.List(t.Context(), u, tt.f, nil, 1); err != nil || len(first) != 1 || first[0].ID != all[0].ID {
			t.Errorf("%s, %+v: a page of one has %+v, %v", tt.group, tt.f, first, err)
		}
		counts, _, err := uploads.Count(t.Context(), u, nil, tt.f.Releasable, tt.f.IncludeOwn, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, s := range all {
			ids = append(ids, s.ID)
		}
		slices.Sort(ids)
		if got := strings.Join(ids, " "); got != tt.want || int(counts["PENDING_RELEASE"]) != len(ids) {
			t.Errorf("%s, %+v: %q, want %q, and %d in the counts", tt.group, tt.f, got, tt.want, counts["PENDING_RELEASE"])
		}
	}
}

// Confirming all paused releases at once needs both rights for the file, the one for that and the one to release it.
func TestPausedWithTwoLimits(t *testing.T) {
	db := dbtest.New(t)
	anyLimit(t, db)
	eve := identify(t, db, auth.Token{Subject: "eve"}).ID
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Truncate(time.Second)
	run("UPDATE instance SET restored_at = $1", at)
	run("INSERT INTO policy_versions (version, document) VALUES (1, '')")
	for _, group := range []string{"finance", "lab", "ops"} {
		insertFile(t, db, group, File{Uploader: eve, UploaderGroups: []string{group}})
		run("INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1::text, $1, repeat('a', 64), 1, $1)", group)
		run(`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
			VALUES ('evl_' || $1::text, $1, true, 1, repeat('a', 64), '{}', '{}', '{"uploader": true, "users": [], "groups": []}', '{central}', 'REQUIRE_APPROVAL', 'default', now(), 86400)`, group)
		run("INSERT INTO authorizations (id, evaluation_id, releaser, expires_at) VALUES ('aut_' || $1::text, 'evl_' || $1::text, $2, now() + interval '1 day')", group, eve)
		run("INSERT INTO releases (id, submission_id, authorization_id, storage_key, expires_at, status) SELECT 'rel_' || $1::text, $1, id, $1, expires_at, 'paused' FROM authorizations WHERE id = 'aut_' || $1::text", group)
	}
	insertGrant(t, db, "a", Admin, "admins")
	insertGrant(t, db, "b", "releaser", "releasers")
	insertGrant(t, db, "c", "test:confirm", "finance-leads", "finance")
	insertGrant(t, db, "d", "releaser", "lab-leads", "lab")
	insertGrant(t, db, "e", "test:only-confirm", "confirmers")
	for groups, want := range map[string]string{
		"admins":                    "finance lab ops",
		"releasers":                 "",
		"finance-leads":             "finance",
		"finance-leads releasers":   "finance",
		"finance-leads lab-leads":   "finance",
		"finance-leads admins":      "finance lab ops",
		"releasers lab-leads other": "",
		"confirmers":                "",
		"confirmers lab-leads":      "lab",
	} {
		u := identify(t, db, auth.Token{Subject: "me", Groups: strings.Fields(groups)})
		all, err := (&release.Releases{DB: db}).Paused(t.Context(), u, at)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range all {
			got = append(got, r.Submission)
		}
		slices.Sort(got)
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %q, want %q", groups, s, want)
		}
	}
}
