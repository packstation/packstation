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
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/submission"
)

// Each permission can have a limit of its own. This compares all lists and counts with the checks for a single file, for
// every combination of limits, and whether a list starts from the files inside a limit or not.
func TestListsWithSeveralLimits(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me"}), identify(t, db, auth.Token{Subject: "eve"})
	type file struct {
		File
		id       string
		received bool // and it can be downloaded
		open     bool
	}
	var files []file
	var sql strings.Builder
	sql.WriteString(`INSERT INTO policy_versions (version, document) VALUES (1, '');`)
	for _, uploader := range []string{me.ID, eve.ID} {
		for _, groups := range []string{"red", "blue", "red,blue", "green"} {
			for _, status := range []string{"active", "paused"} {
				for _, to := range []string{"", me.ID} {
					n := len(files)
					files = append(files, file{File{Uploader: uploader, UploaderGroups: strings.Split(groups, ",")}, fmt.Sprintf("%02d", n), to != "" && status == "active", status == "paused"})
					fmt.Fprintf(&sql, `
						INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at) VALUES ('%[1]s', '%[2]s', '{%[3]s}', 'f', '{central}', now(), '%[6]s', now());
						INSERT INTO objects (id, submission_id, storage_key, digest, bytes) VALUES ('%[1]s', '%[1]s', 'a%[1]s', repeat('a', 64), 1);
						INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
							SELECT '%[1]s', '%[1]s', false, max(version), repeat('a', 64), '{}', '{}', '{"uploader":false,"users":["%[4]s"],"groups":[]}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM policy_versions;
						INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('%[1]s', '%[1]s', 'r', now() + interval '1 day');
						INSERT INTO releases (id, submission_id, authorization_id, storage_key, status, released_at, expires_at) SELECT '%[1]s', '%[1]s', '%[1]s', 'b%[1]s', '%[5]s', now(), expires_at FROM authorizations WHERE id = '%[1]s';`,
						files[n].id, uploader, groups, to, status, map[bool]string{true: "PENDING_RELEASE", false: "RELEASED"}[files[n].open])
				}
			}
		}
	}
	dbtest.AsOwner(t, db, sql.String())

	submissions, releases := &submission.Submissions{DB: db}, &release.Releases{DB: db}
	defer func(few int) { Few = few }(Few)
	scopes := map[string][]Limit{"none": {}, "red": {{Groups: []string{"red"}}}, "blue": {{Groups: strings.Fields("1 2 3 4 5 6 7 8 9 blue")}}, "all": nil} // blue: enough for a hash table
	for read, readLimits := range scopes {
		for rel, relLimits := range scopes {
			for see, seeLimits := range scopes {
				u := me.WithoutRights().WithScope(readLimits, SubmissionsRead).WithScope(relLimits, SubmissionsRelease).WithScope(seeLimits, ReleasesRead).WithScope(nil, SubmissionsReadOwn)
				u = u.WithScope([]Limit{{Groups: []string{"green"}}}, SubmissionsReleaseOwn) // releases more than their own of these
				want, open := map[string][]string{}, map[string]int64{}
				for _, f := range files {
					canRead, canSee := u.CanOn(f.File, SubmissionsReadOwn, SubmissionsRead), u.CanOn(f.File, ReleasesRead) || f.received
					for list, in := range map[string]bool{
						"files": canRead, "releasable files": canRead && u.CanRelease(f.File), "releasable and own files": canRead && u.CanOn(f.File, SubmissionsRelease) || u.CanOn(f.File, SubmissionsReadOwn),
						"releases": canSee, "releasable releases": canSee && u.CanRelease(f.File),
					} {
						if in {
							want[list] = append(want[list], f.id)
							if f.open {
								open[list]++
							}
						}
					}
				}
				for _, Few = range []int{5000, -1} {
					check := func(list string, got []string, page int, n, wantN int64, err error) {
						t.Helper()
						slices.Sort(got)
						if err != nil || !slices.Equal(got, want[list]) || n != wantN || page != min(2, len(got)) { // a short page looks like the last one
							t.Errorf("reads %s, releases %s, sees releases of %s, few is %d: %s are %v, %d on a page of 2, %d in the count, want %v and %d (%v)", read, rel, see, Few, list, got, page, n, want[list], wantN, err)
						}
					}
					for list, f := range map[string]submission.Filter{"files": {}, "releasable files": {Releasable: true}, "releasable and own files": {Releasable: true, IncludeOwn: true}} {
						var ids []string
						all, err := submissions.List(t.Context(), u, f, nil, 100)
						for _, s := range all {
							ids = append(ids, s.ID)
						}
						page, pageErr := submissions.List(t.Context(), u, f, nil, 2)
						n, _, countErr := submissions.Count(t.Context(), u, nil, f.Releasable, f.IncludeOwn, 0)
						if most, more, err := submissions.Count(t.Context(), u, nil, f.Releasable, f.IncludeOwn, 2); err != nil || most["PENDING_RELEASE"] != min(2, open[list]) || (len(more) == 1) != (open[list] > 2) {
							t.Errorf("reads %s, releases %s: %s, counted up to 2: %v and more in %v (%v), want %d", read, rel, list, most, more, err, open[list])
						}
						check(list, ids, len(page), n["PENDING_RELEASE"], open[list], errors.Join(err, pageErr, countErr))
					}
					for list, f := range map[string]release.Filter{"releases": {}, "releasable releases": {Releasable: true}} {
						var ids []string
						all, err := releases.List(t.Context(), u, f, nil, 100)
						for _, r := range all {
							ids = append(ids, r.ID)
						}
						page, pageErr := releases.List(t.Context(), u, f, nil, 2)
						n, countErr := releases.Count(t.Context(), u, f)
						check(list, ids, len(page), n, int64(len(want[list])), errors.Join(err, pageErr, countErr))
					}
				}
			}
		}
	}
}

// The condition for a limit has another form if there are many groups. Both must mean the same as the check for a single file.
func TestManyGroupsInALimit(t *testing.T) {
	db := dbtest.New(t)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same in each run
	some := func(most int) []string {
		groups := []string{}
		for range r.IntN(most + 1) {
			groups = append(groups, fmt.Sprint("g", r.IntN(40))) // also twice
		}
		return groups
	}
	uploader := identify(t, db, auth.Token{Subject: "eve"}).ID
	files := map[string]File{}
	for i := range 100 {
		f := File{Uploader: uploader, UploaderGroups: some(6)}
		files[fmt.Sprint(i)] = f
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, $3, 'f', '{central}', now(), 'RECEIVING', now())`, fmt.Sprint(i), f.Uploader, f.UploaderGroups); err != nil {
			t.Fatal(err)
		}
	}
	defer func(few int) { Few = few }(Few)
	for range 100 {
		limit := some(20)
		u := User{}.WithScope([]Limit{{Groups: limit}}, SubmissionsRead)
		var want []string
		for id, f := range files {
			if u.CanOn(f, SubmissionsRead) {
				want = append(want, id)
			}
		}
		slices.Sort(want)
		read := func(from, where string, args pgx.NamedArgs) {
			t.Helper()
			rows, err := db.Query(t.Context(), "SELECT s.id FROM "+from+" WHERE "+where, args)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			slices.Sort(got)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%q from %s where %s: %v, want %v (%v)", limit, from, where, got, want, err)
			}
		}
		args := pgx.NamedArgs{"groups": limit}
		read("submissions s", u.Where(args, SubmissionsRead), args)
		read("submissions s", "s.uploader_groups && @groups", args)
		read("submissions s", "EXISTS (SELECT FROM unnest(s.uploader_groups) g WHERE g = ANY (@groups))", args)
		for _, Few = range []int{100, len(want), len(want) - 1} { // never stops early: no file is in more than 6 groups
			from, few, err := u.From(t.Context(), db, args, SubmissionsRead)
			if err != nil || few != (len(want) <= Few) {
				t.Errorf("%q: %d files, at most %d: %v (%v)", limit, len(want), Few, few, err)
			}
			if few {
				read(from, "true", args)
			}
		}
	}
}

// Files that are in very many of the groups are found again and again. That has to stop, and must not look like all of them.
func TestFilesInManyGroupsOfALimit(t *testing.T) {
	db := dbtest.New(t)
	uploader := identify(t, db, auth.Token{Subject: "eve"}).ID
	var groups []string
	for i := range 40 {
		groups = append(groups, fmt.Sprintf("g%02d", i))
	}
	for i, in := range [][]string{groups, groups, groups, {"last"}} {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, $3, 'f', '{central}', now(), 'RECEIVING', now())`, fmt.Sprint(i), uploader, in); err != nil {
			t.Fatal(err)
		}
	}
	defer func(few int) { Few = few }(Few)
	Few = 4
	for n, want := range map[int]bool{5: true, 40: false} {
		u := User{}.WithScope([]Limit{{Groups: append(groups[:n:n], "last")}}, SubmissionsRead)
		if _, few, err := u.From(t.Context(), db, pgx.NamedArgs{}, SubmissionsRead); err != nil || few != want {
			t.Errorf("4 files in %d groups: few is %v, want %v (%v)", n, few, want, err)
		}
	}
}

// To find the files inside a limit must never read the whole table: not right after an import, when PostgreSQL has no
// statistics yet, not with statistics that show a single uploader, and not from the sixth time on, when it can use one plan
// for all values.
func TestFilesInsideALimitComeFromAnIndex(t *testing.T) {
	for name, tt := range map[string]struct{ files, groups int }{"small table": {1000, 0}, "many long names": {5000, 10}} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			eve := identify(t, db, auth.Token{Subject: "eve"}).ID
			dbtest.AsOwner(t, db, `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
				SELECT i, $1, ARRAY['g' || i % 1000] || ARRAY(SELECT 'a group with a long name, as in a directory ' || i % 1000 + n FROM generate_series(1, $3) n), 'f', '{central}', now(), 'RECEIVING', now()
				FROM generate_series(1, $2) i`, eve, tt.files, tt.groups)
			var groups, users []string
			for i := range 30 {
				groups, users = append(groups, fmt.Sprint("none", i)), append(users, fmt.Sprint("nobody", i))
			}
			ask := func(when string) {
				t.Helper()
				tx, err := db.Begin(t.Context()) // one connection, which counts what it reads
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(t.Context()) //nolint:errcheck // it only reads
				before := 0
				for _, limit := range []Limit{{Groups: append(groups, "g1")}, {Users: append(users, "somebody")}, {Groups: []string{"g1"}, Users: users}} {
					u := User{}.WithScope([]Limit{limit}, SubmissionsRead)
					for range 10 {
						if _, few, err := u.From(t.Context(), tx, pgx.NamedArgs{}, SubmissionsRead); err != nil || !few {
							t.Fatal(few, err)
						}
					}
					var n int
					if err := tx.QueryRow(t.Context(), "SELECT seq_scan FROM pg_stat_xact_user_tables WHERE relname = 'submissions'").Scan(&n); err != nil || n != before {
						t.Errorf("%s statistics, %d groups and %d users: read the whole table %d times in 10 questions (%v)", when, len(limit.Groups), len(limit.Users), n-before, err)
					}
					before = n
				}
			}
			ask("without")
			dbtest.AsOwner(t, db, "ANALYZE submissions")
			ask("with")
		})
	}
}

// reading returns one connection, and how many submissions it has read from the table.
func reading(t *testing.T, db *pgxpool.Pool) (one *pgxpool.Pool, read func() int) {
	t.Helper()
	cfg := db.Config()
	cfg.MaxConns = 1
	one, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(one.Close)
	return one, func() (n int) {
		t.Helper()
		if _, err := one.Exec(t.Context(), "SELECT pg_stat_force_next_flush()"); err != nil {
			t.Fatal(err)
		}
		if err := one.QueryRow(t.Context(), "SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_user_tables WHERE relname = 'submissions'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
}

// My Parcels asks for the current files of a user. It must not read all files that they have ever uploaded.
func TestCurrentFilesWithoutReadingTheOthers(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me"}), identify(t, db, auth.Token{Subject: "eve"})
	dbtest.AsOwner(t, db, `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'old' || i, CASE i % 10 WHEN 0 THEN $1 ELSE $2 END, ARRAY['red'], 'f', ARRAY['central'], now() - interval '1 year' + i * interval '1 minute', 'EXPIRED', now() - interval '31 days' FROM generate_series(1, 20000) i
		UNION ALL SELECT prefix || name, uploader, ARRAY[split_part(name, ' ', 2)], 'f', ARRAY['central'], now() - age, state, now() - interval '29 days'
			FROM (VALUES ('1 red', interval '2 years', 'RELEASED'), ('2 blue', interval '300 days', 'PENDING_RELEASE'), ('3 red', interval '1 day', 'EXPIRED')) v (name, age, state), (VALUES ('', $1), ('eve ', $2)) u (prefix, uploader)`, me.ID, eve.ID)
	for visible := false; !visible; time.Sleep(20 * time.Millisecond) { // VACUUM only marks what is on the disk, and a test database can be late with that
		dbtest.AsOwner(t, db, "VACUUM ANALYZE submissions")
		if err := db.QueryRow(t.Context(), "SELECT relallvisible = relpages FROM pg_class WHERE relname = 'submissions'").Scan(&visible); err != nil {
			t.Fatal(err)
		}
	}
	one, read := reading(t, db)
	red := []Limit{{Groups: []string{"red"}}}
	own := me.WithoutRights().WithScope(nil, SubmissionsReadOwn)
	for name, tt := range map[string]struct {
		User
		whose, want string
		all         bool // reads all, because the index does not know the groups
	}{
		"uploader":                   {own, me.ID, "1 red, 2 blue, 3 red", false},
		"releaser":                   {own.WithScope(nil, SubmissionsRead, SubmissionsRelease), me.ID, "1 red, 2 blue, 3 red", false},
		"releaser with a limit":      {own.WithScope(red, SubmissionsRead, SubmissionsRelease), me.ID, "1 red, 2 blue, 3 red", false},
		"only what a limit includes": {me.WithoutRights().WithScope(red, SubmissionsRead), me.ID, "1 red, 3 red", true},
		"somebody else":              {own, eve.ID, "", true},
		"somebody else, for a releaser with a limit": {own.WithScope(red, SubmissionsRead, SubmissionsRelease), eve.ID, "eve 1 red, eve 3 red", true},
	} {
		for _, oldest := range []bool{true, false} {
			list := func(limit int) string {
				t.Helper()
				all, err := (&submission.Submissions{DB: one}).List(t.Context(), tt.User, submission.Filter{Uploader: tt.whose, Current: new(true), OldestFirst: oldest}, nil, limit)
				if err != nil {
					t.Fatal(err)
				}
				var ids []string
				for _, s := range all {
					ids = append(ids, s.ID)
				}
				if !oldest {
					slices.Reverse(ids)
				}
				return strings.Join(ids, ", ")
			}
			before := read()
			got := list(51)
			if n := read() - before; got != tt.want || n > 20 && !tt.all {
				t.Errorf("%s, oldest first %t: %q after reading %d files, want %q", name, oldest, got, n, tt.want)
			}
			// One that the user can't see must not take the place of another one: a short page is the last.
			if page := list(2); strings.Count(page, ",") != min(1, strings.Count(tt.want, ",")) {
				t.Errorf("%s, oldest first %t: a page of two has %q", name, oldest, page)
			}
		}
	}
}

// With a maximum, the time must not grow with the number of open files.
func TestCountStopsReading(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me"}), identify(t, db, auth.Token{Subject: "eve"})
	dbtest.AsOwner(t, db, `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT i, $1, ARRAY['g' || i % 2], 'f', ARRAY['central'], now(), 'PENDING_RELEASE', now() FROM generate_series(1, 20000) i`, eve.ID)
	dbtest.AsOwner(t, db, "ANALYZE submissions")
	one, read := reading(t, db)
	own := me.WithoutRights().WithScope(nil, SubmissionsReadOwn)
	for name, u := range map[string]User{
		"all files": own.WithScope(nil, SubmissionsRead, SubmissionsRelease), "half of them": own.WithScope([]Limit{{Groups: []string{"g1"}}}, SubmissionsRead, SubmissionsRelease),
	} {
		for _, includeOwn := range []bool{true, false} {
			before := read()
			counts, more, err := (&submission.Submissions{DB: one}).Count(t.Context(), u, nil, true, includeOwn, 100)
			if n := read() - before; err != nil || counts["PENDING_RELEASE"] != 100 || len(more) != 1 || n > 1000 {
				t.Errorf("%s, own ones too %t: read %d files for %v, more in %v (%v)", name, includeOwn, n, counts, more, err)
			}
		}
	}
}

// The rights are checked for one active release after another until the page is full, and not for all of them.
func TestActiveReleasesStopReading(t *testing.T) {
	db := dbtest.New(t)
	me, eve := identify(t, db, auth.Token{Subject: "me"}), identify(t, db, auth.Token{Subject: "eve"})
	dbtest.AsOwner(t, db, `INSERT INTO policy_versions (version, document) VALUES (1, ''); ALTER TABLE releases DISABLE TRIGGER USER`) // it takes long
	for _, sql := range []string{                                                                                                      // 1 of 10 files is in the limit, and 1 of 20 releases is active
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT i, $1, ARRAY['g' || i / 20 % 10], 'f', '{central}', now(), 'RELEASED', now() FROM generate_series(1, 20000) i`,
		`INSERT INTO objects (id, submission_id, storage_key, digest, bytes) SELECT id, id, 'a' || id, repeat('a', 64), 1 FROM submissions WHERE uploader = $1`,
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT id, id, false, 1, repeat('a', 64), '{}', '{}', '{"uploader":false,"users":[],"groups":[]}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM submissions WHERE uploader = $1`,
		`INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) SELECT id, id, 'r', now() + interval '1 day' FROM submissions WHERE uploader = $1`,
		`INSERT INTO releases (id, submission_id, authorization_id, storage_key, status, released_at, expires_at)
			SELECT id, id, id, 'b' || id, CASE id::int % 20 WHEN 0 THEN 'active' ELSE 'revoked' END, now() - id::int * interval '1 second', (SELECT max(expires_at) FROM authorizations) FROM submissions WHERE uploader = $1`,
	} {
		dbtest.AsOwner(t, db, sql, eve.ID)
	}
	dbtest.AsOwner(t, db, "ANALYZE")
	one, read := reading(t, db)
	defer func(few int) { Few = few }(Few)
	Few = 100
	u := me.WithoutRights().WithScope([]Limit{{Groups: []string{"g1"}}}, ReleasesRead)
	releases, filter := &release.Releases{DB: one}, release.Filter{Statuses: []string{release.Active}}
	var after *release.Position
	for page := range 2 { // the second one starts where the first one ended
		before := read()
		l, err := releases.List(t.Context(), u, filter, after, 20)
		if n := read() - before; err != nil || len(l) != 20 || n > 500 {
			t.Fatalf("page %d: read %d files for %d releases (%v)", page+1, n, len(l), err)
		}
		for i, r := range l {
			if want := fmt.Sprint((page*20+i)*200 + 20); r.ID != want {
				t.Errorf("page %d has %s at %d, want %s", page+1, r.ID, i, want)
			}
		}
		at := l[len(l)-1].Position()
		after = &at
	}
}
