package access_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// Another provider gets the prefix and calls its groups differently, so nobody there is in the responsible group. A person
// who still has the token of the service account must not release what they upload with it.
func TestServiceAccountsAfterReplace(t *testing.T) {
	for _, c := range []struct{ name, before, after string }{
		{"with another address", "ann@old", "ann@new"},
		{"without an address", "ann@old", ""},
		{"with the same address", "ann@old", "ann@old"},
		{"for somebody who had never signed in", "", "ann@new"},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := dbtest.New(t)
			in := func(issuer, subject, email, group string) User {
				u, err := Identify(t.Context(), db, auth.Token{Issuer: issuer, Claim: "sub", Subject: subject, Email: email, Groups: []string{group}}, false)
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			start(t, db, provider("old", ""))
			in("old", "boss", "boss@old", "devs")
			if c.before != "" {
				in("old", "ann", c.before, "devs")
			}
			if _, err := addMember(t, db, create(t, db, "local:team").ID, "", "devs"); err != nil {
				t.Fatal(err)
			}
			direct, team := service(t, db, "direct", Limit{Groups: []string{"devs"}}).ID, service(t, db, "team", Limit{Groups: []string{"local:team"}}).ID
			replaceSource(t, db, "old", "new")
			start(t, db, provider("new", ""))
			if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: in("new", "ann", c.after, "developers").ID}); err != nil {
				t.Fatal(err)
			}
			upload(t, db, "direct", direct)
			upload(t, db, "team", team)
			ann := in("new", "ann", c.after, "developers")
			for _, id := range []string{"direct", "team"} {
				if f, err := ReadFile(t.Context(), db, id); err != nil || ann.WhyOwn(f) != OwnUnclear {
					t.Errorf("%s: %q, %v", id, ann.WhyOwn(f), err)
				}
			}
			if list := releasable(t, db, ann); list != "" {
				t.Errorf("can release %s", list)
			}
		})
	}
}

func upload(t *testing.T, db *pgxpool.Pool, id, uploader string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, id, uploader); err != nil {
		t.Fatal(err)
	}
}

// waiting returns the names of the service accounts that an admin has to confirm.
func waiting(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	all, err := ListServices(t.Context(), db, "", nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := range all { // oldest first
		if a := all[len(all)-1-i]; a.Waiting {
			names = append(names, a.Name)
		}
	}
	return strings.Join(names, " ")
}

func version(t *testing.T, db *pgxpool.Pool, user string) string {
	t.Helper()
	c, err := ReadConfirmation(t.Context(), db, user)
	if err != nil {
		t.Fatal(err)
	}
	return c.Version
}

func confirm(t *testing.T, db *pgxpool.Pool, user, version string) error {
	t.Helper()
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := Confirm(t.Context(), tx, user, version, operator); return err })
}

func setResponsible(t *testing.T, db *pgxpool.Pool, user string, who Limit) {
	t.Helper()
	change(t, db, func(tx pgx.Tx) error {
		_, err := ChangeService(t.Context(), tx, user, ServiceChange{Responsible: &who}, operator)
		return err
	})
}

func TestConfirm(t *testing.T) {
	db := dbtest.New(t)
	start(t, db, provider("old", ""))
	if _, err := signIn(t, db, provider("old", ""), "ann", "devs", "ops"); err != nil {
		t.Fatal(err)
	}
	rob, jane := localUser(t, db, "rob", ""), localUser(t, db, "jane", "")
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: rob}); err != nil {
		t.Fatal(err)
	}
	team := create(t, db, "local:team")
	if _, err := addMember(t, db, team.ID, "", "devs"); err != nil {
		t.Fatal(err)
	}
	build := service(t, db, "build", Limit{Groups: []string{"local:team", "ops"}, Users: []string{jane}}).ID
	service(t, db, "person", Limit{Users: []string{jane}})
	replaceSource(t, db, "old", "new")
	start(t, db, provider("new", ""))
	if got := waiting(t, db); got != "build" {
		t.Fatalf("waiting: %q", got)
	}
	free := func(what, want string) {
		t.Helper()
		if got := releasable(t, db, identifyLocal(t, db, rob)); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	upload(t, db, "1", build)
	free("before", "")

	c, err := ReadConfirmation(t.Context(), db, build)
	if err != nil || !c.Waiting || len(c.Groups) != 2 || len(c.Users) != 1 || c.Users[0].ID != jane {
		t.Fatalf("%+v, %v", c, err)
	}
	if g := c.Groups[0]; g.Name != "local:team" || g.Seen != nil || g.Members == nil || g.Members.Users != 0 || len(g.Members.Groups) != 1 || g.Members.Groups[0].Name != "devs" || *g.Members.Groups[0].Seen {
		t.Errorf("%+v", g)
	}
	if g := c.Groups[1]; g.Name != "ops" || g.Seen == nil || *g.Seen || g.Members != nil {
		t.Errorf("%+v", g)
	}

	// Everything that the admin has seen counts.
	seen := map[string]string{c.Version: "at first"}
	outdated := func(what string) {
		t.Helper()
		for v, when := range seen {
			if err := confirm(t, db, build, v); !errors.Is(err, ErrOtherResponsible) {
				t.Errorf("%s, with the version from %q: %v", what, when, err)
			}
		}
		seen[version(t, db, build)] = what
	}
	m, err := addMember(t, db, team.ID, rob, "")
	if err != nil {
		t.Fatal(err)
	}
	outdated("a person was added to the group")
	if err := removeMember(t, db, team.ID, m.ID); err != nil {
		t.Fatal(err)
	}
	if version(t, db, build) != c.Version {
		t.Error("the same groups and people have another version")
	}
	if _, err := addMember(t, db, team.ID, "", "others"); err != nil {
		t.Fatal(err)
	}
	outdated("a group was added to the group")
	if _, err := signIn(t, db, provider("new", ""), "bob", "ops"); err != nil {
		t.Fatal(err)
	}
	outdated("somebody was seen in a group")
	setResponsible(t, db, build, Limit{Groups: []string{"local:team", "ops"}})
	outdated("a person is not responsible any more")
	setResponsible(t, db, build, Limit{Groups: []string{"local:team"}})
	outdated("a group is not responsible any more")
	free("nothing was confirmed", "")
	if got := waiting(t, db); got != "build" {
		t.Errorf("saving the account has ended it: %q", got)
	}
	if err := confirm(t, db, "usr_none", c.Version); !errors.Is(err, ErrNoService) {
		t.Errorf("no such account: %v", err)
	}
	if err := confirm(t, db, build, ""); !errors.Is(err, ErrOtherResponsible) {
		t.Errorf("without a version: %v", err)
	}

	now := version(t, db, build)
	for _, file := range []string{"2", "3"} { // the second one is a double click
		if err := confirm(t, db, build, now); err != nil {
			t.Fatal(err)
		}
		upload(t, db, file, build)
	}
	var confirmed int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'service_account.confirm' AND details->>'name' = 'build'").Scan(&confirmed); err != nil || confirmed != 1 {
		t.Errorf("%d events, %v", confirmed, err)
	}
	free("only the files since the confirmation", "2 3")
	if got := waiting(t, db); got != "" {
		t.Errorf("still waiting: %q", got)
	}
	f, err := ReadFile(t.Context(), db, "1")
	if why := identifyLocal(t, db, rob).WhyOwn(f); err != nil || why != OwnUnclear {
		t.Errorf("the file from before: %q, %v", why, err)
	}

	// The same groups again, as a script does it.
	setResponsible(t, db, build, Limit{Groups: []string{"local:team", "local:team"}})
	if got := waiting(t, db); got != "" {
		t.Errorf("after the same groups again: %q", got)
	}
	off := true
	change(t, db, func(tx pgx.Tx) error {
		_, err := ChangeService(t.Context(), tx, build, ServiceChange{Disabled: &off}, operator)
		return err
	})
	if got := waiting(t, db); got != "" {
		t.Errorf("after it was turned off: %q", got)
	}
	setResponsible(t, db, build, Limit{Groups: []string{"local:team"}, Users: []string{jane}})
	if got := waiting(t, db); got != "build" {
		t.Errorf("after a change: %q", got)
	}
}

// An account can get a group from before the change later, directly or through a group of Packstation.
func TestConfirmationForLaterChanges(t *testing.T) {
	db := dbtest.New(t)
	start(t, db, provider("old", ""), provider("partner", "partner:"))
	for p, groups := range map[string][]string{"old": {"devs", "ops", "qa"}, "partner": {"partner:devs"}} {
		if _, err := signIn(t, db, provider(p, strings.TrimPrefix(p+":", "old:")), "ann", groups...); err != nil {
			t.Fatal(err)
		}
	}
	jane, rob := localUser(t, db, "jane", ""), localUser(t, db, "rob", "")
	groups := map[string]Group{}
	for name, member := range map[string]string{"with-devs": "devs", "with-ops": "ops", "with-new": "new", "with-partner": "partner:devs", "with-nobody": ""} {
		groups[name] = create(t, db, "local:"+name)
		if member == "" {
			continue
		}
		if _, err := addMember(t, db, groups[name].ID, "", member); err != nil {
			t.Fatal(err)
		}
	}
	dbtest.AsOwner(t, db, "UPDATE groups SET created_at = now() + interval '1 hour'") // a clock that was corrected changes nothing
	replaceSource(t, db, "old", "new")
	start(t, db, provider("new", ""), provider("partner", "partner:"))
	if _, err := signIn(t, db, provider("new", ""), "bob", "ops"); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		who  Limit
		want bool
	}{
		{"devs", Limit{Groups: []string{"devs"}}, true},
		{"with-devs", Limit{Groups: []string{"local:with-devs"}}, true},
		{"one-of-two", Limit{Groups: []string{"ops", "devs"}, Users: []string{jane}}, true},
		{"ops", Limit{Groups: []string{"ops", "local:with-ops"}}, false},
		{"later", Limit{Groups: []string{"registered-later"}}, false},
		{"partner", Limit{Groups: []string{"partner:devs", "local:with-partner"}}, false},
		{"nobody", Limit{Groups: []string{"local:with-nobody"}}, false},
		{"jane", Limit{Users: []string{jane}}, false},
	} {
		if a := service(t, db, "new-"+tt.name, tt.who); a.Waiting != tt.want {
			t.Errorf("a new account for %s waits: %v", tt.name, a.Waiting)
		}
		a := service(t, db, "changed-"+tt.name, Limit{Users: []string{rob}})
		if setResponsible(t, db, a.ID, tt.who); strings.Contains(waiting(t, db)+" ", "changed-"+tt.name+" ") != tt.want {
			t.Errorf("a changed account for %s: %q", tt.name, waiting(t, db))
		}
	}

	// All start again as confirmed, apart from what follows.
	clear := func() {
		t.Helper()
		all, err := ListServices(t.Context(), db, "", nil, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			if err := confirm(t, db, a.ID, version(t, db, a.ID)); err != nil {
				t.Fatal(err)
			}
		}
	}
	add := func(group, user, member string) string {
		t.Helper()
		m, err := addMember(t, db, groups[group].ID, user, member)
		if err != nil {
			t.Fatal(err)
		}
		return m.ID
	}
	check := func(what, want string) {
		t.Helper()
		if got := waiting(t, db); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		clear()
	}
	clear()
	m := add("with-devs", jane, "")
	check("a person joins a group with an old one", "")
	if err := removeMember(t, db, groups["with-devs"].ID, m); err != nil {
		t.Fatal(err)
	}
	check("a person leaves it, and the old one stays", "new-with-devs changed-with-devs")
	add("with-nobody", "", "ops")
	check("a group with people joins", "")
	m = add("with-nobody", "", "qa")
	check("an old group joins", "new-nobody changed-nobody")
	if err := removeMember(t, db, groups["with-nobody"].ID, m); err != nil {
		t.Fatal(err)
	}
	check("it leaves again", "")
	service(t, db, "both", Limit{Groups: []string{"devs", "local:with-nobody"}})
	check("a new account with an old group", "both")
	add("with-nobody", "", "another")
	check("something else changes in the other group", "")
}

// Whatever is running while the provider is replaced must not get around the confirmation.
func TestReplaceDuringAChange(t *testing.T) {
	prepare := func(t *testing.T) (*pgxpool.Pool, string) {
		db := dbtest.New(t)
		start(t, db, provider("old", ""))
		ann, err := signIn(t, db, provider("old", ""), "ann", "devs")
		if err != nil {
			t.Fatal(err)
		}
		return db, service(t, db, "build", Limit{Users: []string{ann.ID}}).ID
	}
	replace := func(tx pgx.Tx) error { _, err := Replace(t.Context(), tx, "old", "new", nil, operator); return err }

	t.Run("of an account", func(t *testing.T) {
		db, build := prepare(t)
		tx, err := db.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background()) //nolint:errcheck // done before, if the test has passed
		if _, err := ChangeService(t.Context(), tx, build, ServiceChange{Responsible: &Limit{Groups: []string{"devs"}}}, operator); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- pgx.BeginFunc(t.Context(), db, replace) }()
		waitForLock(t, db, "the command does not wait for the change")
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := waiting(t, db); got != "build" {
			t.Errorf("waiting: %q", got)
		}
	})
	t.Run("with a token of the old one", func(t *testing.T) {
		db, _ := prepare(t)
		tx, err := db.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background()) //nolint:errcheck // done before, if the test has passed
		if err := replace(tx); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := signIn(t, db, provider("old", ""), "ann", "devs", "another")
			done <- err
		}()
		waitForLock(t, db, "the token does not wait for the command")
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrNoSource) {
			t.Errorf("the token: %v", err)
		}
		var groups string
		if err := db.QueryRow(t.Context(), "SELECT string_agg(concat_ws(' ', name, seen, orphaned), ', ' ORDER BY name) FROM groups WHERE name <> 'local:everyone'").Scan(&groups); err != nil || groups != "devs f t" {
			t.Errorf("groups: %q, %v", groups, err)
		}
	})
}

// The command also goes back to the first provider. Its people are the same as before, and the accounts wait again: nobody
// knows who is in the groups now.
func TestConfirmationAfterGoingBack(t *testing.T) {
	db := dbtest.New(t)
	old, other := provider("old", ""), provider("new", "")
	start(t, db, old)
	ann, err := signIn(t, db, old, "ann", "devs")
	if err != nil {
		t.Fatal(err)
	}
	build := service(t, db, "build", Limit{Groups: []string{"devs"}}).ID
	replaceSource(t, db, "old", "new")
	start(t, db, other)
	if err := confirm(t, db, build, version(t, db, build)); err != nil {
		t.Fatal(err)
	}
	replaceSource(t, db, "new", "old")
	start(t, db, old)
	if got := waiting(t, db); got != "build" {
		t.Errorf("waiting: %q", got)
	}
	again, err := signIn(t, db, old, "ann", "devs")
	if err != nil || again.ID != ann.ID {
		t.Errorf("ann is %s, was %s, %v", again.ID, ann.ID, err)
	}
	if got := waiting(t, db); got != "build" {
		t.Errorf("a sign-in is no confirmation: %q", got)
	}
}

// Move is for the same provider, but nobody can check that. If it is another one, none of the users comes back.
func TestGroupsAfterMove(t *testing.T) {
	db := dbtest.New(t)
	old, moved := provider("old", ""), provider("new", "")
	start(t, db, old)
	for _, name := range []string{"ann", "eve"} {
		if _, err := signIn(t, db, old, name, "devs"); err != nil {
			t.Fatal(err)
		}
	}
	rob := localUser(t, db, "rob", "")
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: rob}); err != nil {
		t.Fatal(err)
	}
	if _, err := addMember(t, db, create(t, db, "local:team").ID, "", "devs"); err != nil {
		t.Fatal(err)
	}
	direct, team := service(t, db, "direct", Limit{Groups: []string{"devs"}}).ID, service(t, db, "team", Limit{Groups: []string{"local:team"}}).ID
	upload(t, db, "1-direct", direct)
	upload(t, db, "1-team", team)
	free := func(what, want string) {
		t.Helper()
		if got := releasable(t, db, identifyLocal(t, db, rob)); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	move := func(from, to string) {
		t.Helper()
		change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, from, to, operator); return err })
	}
	move("old", "new")
	start(t, db, moved)
	free("after the move", "")
	if _, err := signIn(t, db, moved, "somebody-new", "developers"); err != nil {
		t.Fatal(err)
	}
	upload(t, db, "2-direct", direct)
	upload(t, db, "2-team", team)
	free("somebody new has signed in", "")
	start(t, db, moved) // a restart
	free("after a restart", "")
	if _, err := signIn(t, db, moved, "eve", "devs"); err != nil {
		t.Fatal(err)
	}
	free("the first user is back", "1-direct 1-team 2-direct 2-team")
	if got := waiting(t, db); got != "" {
		t.Errorf("waiting for a confirmation: %q", got)
	}

	// It goes on for the next address, also if some have never come back from the first one.
	move("new", "third")
	start(t, db, provider("third", ""))
	free("after the next move", "")
	if _, err := signIn(t, db, provider("third", ""), "ann", "devs"); err != nil {
		t.Fatal(err)
	}
	free("the first user is back again", "1-direct 1-team 2-direct 2-team")
}

// If none of the users comes back, an admin can confirm an account. The other accounts still wait for a user or an admin.
func TestConfirmAfterMove(t *testing.T) {
	old, now := provider("old", ""), provider("new", "")
	prepare := func(t *testing.T) (db *pgxpool.Pool, direct, team string, free func(what, want string)) {
		db = dbtest.New(t)
		start(t, db, old)
		if _, err := signIn(t, db, old, "ann", "devs"); err != nil {
			t.Fatal(err)
		}
		rob := localUser(t, db, "rob", "")
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: rob}); err != nil {
			t.Fatal(err)
		}
		if _, err := addMember(t, db, create(t, db, "local:team").ID, "", "devs"); err != nil {
			t.Fatal(err)
		}
		direct, team = service(t, db, "direct", Limit{Groups: []string{"devs"}}).ID, service(t, db, "team", Limit{Groups: []string{"local:team"}}).ID
		return db, direct, team, func(what, want string) {
			t.Helper()
			if got := releasable(t, db, identifyLocal(t, db, rob)); got != want {
				t.Errorf("%s: %q, want %q", what, got, want)
			}
		}
	}
	move := func(t *testing.T, db *pgxpool.Pool, from, to string) {
		t.Helper()
		change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, from, to, operator); return err })
		start(t, db, provider(to, ""))
	}
	must := func(t *testing.T, db *pgxpool.Pool, id string) {
		t.Helper()
		if err := confirm(t, db, id, version(t, db, id)); err != nil {
			t.Fatal(err)
		}
	}
	state := func(t *testing.T, db *pgxpool.Pool, what, want string) {
		t.Helper()
		if got := waiting(t, db); got != want {
			t.Errorf("%s: waiting %q, want %q", what, got, want)
		}
	}

	t.Run("one after the other", func(t *testing.T) {
		db, direct, team, free := prepare(t)
		state(t, db, "before", "")
		upload(t, db, "1-direct", direct)
		upload(t, db, "1-team", team)
		move(t, db, "old", "new")
		if _, err := signIn(t, db, now, "bob", "devs"); err != nil { // the only earlier user has left
			t.Fatal(err)
		}
		state(t, db, "after the move", "direct team")
		if c, err := ReadConfirmation(t.Context(), db, direct); err != nil || !c.Waiting || c.Reason == nil || *c.Reason != ProviderMoved {
			t.Errorf("%+v, %v", c, err)
		}
		must(t, db, direct)
		upload(t, db, "2-direct", direct)
		upload(t, db, "2-team", team)
		free("one is confirmed", "2-direct")
		state(t, db, "one is confirmed", "team")
		must(t, db, team)
		upload(t, db, "3-team", team)
		free("both are confirmed", "2-direct 3-team")
		state(t, db, "both are confirmed", "")
		must(t, db, direct) // again, which changes nothing
		start(t, db, now)
		free("confirmed again, and a restart", "2-direct 3-team")
		if _, err := signIn(t, db, now, "ann", "devs"); err != nil {
			t.Fatal(err)
		}
		free("the earlier user is back", "1-direct 1-team 2-direct 2-team 3-team")
	})
	t.Run("another claim at the same time", func(t *testing.T) {
		db, direct, _, free := prepare(t)
		change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "old", "new", operator); return err })
		other := now
		other.Claim = "oid"
		start(t, db, other)
		if _, err := signIn(t, db, other, "ann", "devs"); err != nil {
			t.Fatal(err)
		}
		state(t, db, "a new account of the same person", "direct team")
		must(t, db, direct)
		upload(t, db, "1", direct)
		free("confirmed", "1")
	})
	t.Run("each move asks again", func(t *testing.T) {
		db, direct, team, free := prepare(t)
		page := version(t, db, direct)
		move(t, db, "old", "new")
		if err := confirm(t, db, direct, page); !errors.Is(err, ErrOtherResponsible) {
			t.Errorf("a page from before the move: %v", err)
		}
		must(t, db, direct)
		must(t, db, team)
		first := version(t, db, direct)
		for _, to := range []string{"third", "new"} {
			page = version(t, db, direct)
			move(t, db, map[string]string{"third": "new", "new": "third"}[to], to)
			state(t, db, "moved to "+to, "direct team")
			if err := confirm(t, db, direct, page); !errors.Is(err, ErrOtherResponsible) {
				t.Errorf("moved to %s, a page from before: %v", to, err)
			}
			must(t, db, direct)
			state(t, db, "moved to "+to+" and confirmed", "team")
			upload(t, db, to, team)
		}
		free("not confirmed after the last move", "")
		move(t, db, "new", "fourth")
		move(t, db, "fourth", "new")
		if err := confirm(t, db, direct, first); !errors.Is(err, ErrOtherResponsible) {
			t.Errorf("a page from the first time at this address: %v", err)
		}
	})
	t.Run("after the clock has stepped back", func(t *testing.T) {
		db, direct, team, _ := prepare(t)
		move(t, db, "old", "new")
		must(t, db, direct)
		must(t, db, team)
		dbtest.AsOwner(t, db, "UPDATE service_accounts SET move_confirmed_at = move_confirmed_at + interval '1 hour'")
		move(t, db, "new", "third")
		state(t, db, "the next move", "direct team")
		must(t, db, direct)
		state(t, db, "confirmed", "team")
	})
	t.Run("a move does not confirm a new provider", func(t *testing.T) {
		db, direct, _, free := prepare(t)
		replaceSource(t, db, "old", "new")
		start(t, db, now)
		if _, err := signIn(t, db, now, "bob", "others"); err != nil {
			t.Fatal(err)
		}
		move(t, db, "new", "third")
		if c, err := ReadConfirmation(t.Context(), db, direct); err != nil || c.Reason == nil || *c.Reason != ProviderReplaced {
			t.Errorf("%+v, %v", c, err)
		}
		if _, err := signIn(t, db, provider("third", ""), "bob", "others"); err != nil {
			t.Fatal(err)
		}
		state(t, db, "a user is back", "direct team")
		upload(t, db, "1", direct)
		free("not confirmed", "")
		move(t, db, "third", "fourth")
		must(t, db, direct) // both at once
		state(t, db, "confirmed", "team")
		upload(t, db, "2", direct)
		free("confirmed", "2")
	})
	t.Run("not for other groups", func(t *testing.T) {
		db, direct, team, free := prepare(t)
		upload(t, db, "0", direct)
		move(t, db, "old", "new")
		must(t, db, direct)
		must(t, db, team)
		upload(t, db, "1", direct)
		setResponsible(t, db, direct, Limit{Groups: []string{"qa"}})
		state(t, db, "another group is responsible", "direct")
		upload(t, db, "2", direct)
		free("another group is responsible", "")
		var group string
		if err := db.QueryRow(t.Context(), "SELECT id FROM groups WHERE name = 'local:team'").Scan(&group); err != nil {
			t.Fatal(err)
		}
		if _, err := addMember(t, db, group, "", "ops"); err != nil {
			t.Fatal(err)
		}
		state(t, db, "another member", "direct team")
		service(t, db, "new", Limit{Groups: []string{"devs"}})
		state(t, db, "a new account", "direct team new")
	})
	t.Run("a group of nobody else", func(t *testing.T) {
		db, direct, _, free := prepare(t)
		move(t, db, "old", "new")
		must(t, db, direct)
		upload(t, db, "1", direct)
		dbtest.AsOwner(t, db, "UPDATE submissions SET responsible_groups = '{devs}'")
		setResponsible(t, db, direct, Limit{Users: []string{localUser(t, db, "sam", "")}})
		state(t, db, "a local user is responsible", "team")
		upload(t, db, "2", direct)
		free("a local user is responsible", "1 2")
	})
}

// Only the accounts of the provider that was moved wait, and only its last move counts.
func TestConfirmAfterMoveOfOneProvider(t *testing.T) {
	db := dbtest.New(t)
	start(t, db, provider("a", ""), provider("b", "b:"))
	for p, group := range map[Provider]string{provider("a", ""): "devs", provider("b", "b:"): "b:devs"} {
		if _, err := signIn(t, db, p, "ann", group); err != nil {
			t.Fatal(err)
		}
	}
	one := service(t, db, "of-a", Limit{Groups: []string{"devs"}}).ID
	service(t, db, "of-b", Limit{Groups: []string{"b:devs"}})
	service(t, db, "of-nobody", Limit{Users: []string{localUser(t, db, "rob", "")}})
	service(t, db, "of-local", Limit{Groups: []string{create(t, db, "local:team").Name}})
	change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "a", "a2", operator); return err })
	start(t, db, provider("a2", ""), provider("b", "b:"))
	if got := waiting(t, db); got != "of-a" {
		t.Errorf("a moved: %q", got)
	}
	if err := confirm(t, db, one, version(t, db, one)); err != nil {
		t.Fatal(err)
	}
	change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "b", "b2", operator); return err })
	start(t, db, provider("a2", ""), provider("b2", "b:"))
	if got := waiting(t, db); got != "of-b" {
		t.Errorf("b moved: %q", got)
	}
	upload(t, db, "1", one)
	if f, err := ReadFile(t.Context(), db, "1"); err != nil || f.SourceAway || f.Unconfirmed {
		t.Errorf("%+v, %v", f, err)
	}
}

// Without users, nobody could come back.
func TestMoveWithoutUsers(t *testing.T) {
	db := dbtest.New(t)
	start(t, db, provider("a", "a:"), provider("b", "b:"))
	build := service(t, db, "build", Limit{Groups: []string{"b:devs"}}).ID
	upload(t, db, "1", build)
	change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "b", "c", operator); return err })
	start(t, db, provider("a", "a:"), provider("c", "b:"))
	if f, err := ReadFile(t.Context(), db, "1"); err != nil || f.SourceAway || f.Unconfirmed {
		t.Errorf("%+v, %v", f, err)
	}
}

// A page that an admin opened before the provider was replaced must not confirm anything afterwards.
func TestConfirmWithAnOldPage(t *testing.T) {
	for _, group := range []string{"devs", "registered"} { // the second one was never seen, so nothing about it changes
		db := dbtest.New(t)
		start(t, db, provider("first", ""))
		if _, err := signIn(t, db, provider("first", ""), "ann", "devs"); err != nil {
			t.Fatal(err)
		}
		build := service(t, db, "build", Limit{Groups: []string{group}}).ID
		for i, to := range []string{"second", "third", "second"} { // also between two changes, and back
			page := version(t, db, build)
			replaceSource(t, db, []string{"first", "second", "third"}[i], to)
			if err := confirm(t, db, build, page); !errors.Is(err, ErrOtherResponsible) || waiting(t, db) != "build" {
				t.Errorf("%s, a page from before change %d: %v, waiting %q", group, i+1, err, waiting(t, db))
			}
		}
		page := version(t, db, build)
		start(t, db, provider("second", "")) // a restart is no change
		if err := confirm(t, db, build, page); err != nil || waiting(t, db) != "" {
			t.Errorf("%s, the page of now: %v", group, err)
		}
	}
}

// The groups and members cannot change between the check of the version and the confirmation.
func TestConfirmDuringAChange(t *testing.T) {
	for name, change := range map[string]func(tx pgx.Tx, build, team string) error{
		"of a member": func(tx pgx.Tx, _, team string) error {
			_, err := AddMember(t.Context(), tx, team, "", "qa", operator)
			return err
		},
		"of the account": func(tx pgx.Tx, build, _ string) error {
			_, err := ChangeService(t.Context(), tx, build, ServiceChange{Responsible: &Limit{Groups: []string{"qa"}}}, operator)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			start(t, db, provider("old", ""))
			if _, err := signIn(t, db, provider("old", ""), "ann", "devs", "qa"); err != nil {
				t.Fatal(err)
			}
			team := create(t, db, "local:team")
			if _, err := addMember(t, db, team.ID, "", "devs"); err != nil {
				t.Fatal(err)
			}
			build := service(t, db, "build", Limit{Groups: []string{"local:team"}}).ID
			replaceSource(t, db, "old", "new")
			page := version(t, db, build)
			tx, err := db.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background()) //nolint:errcheck // done before, if the test has passed
			if err := change(tx, build, team.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := Confirm(t.Context(), tx, build, page, operator); return err })
			}()
			waitForLock(t, db, "the confirmation does not wait for the change")
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, ErrOtherResponsible) {
				t.Errorf("confirmed what the admin has not seen: %v", err)
			}
			if got := waiting(t, db); got != "build" {
				t.Errorf("waiting: %q", got)
			}
		})
	}
}

// An admin has confirmed the account after the change of its own provider, so a change of another one is no reason to ask again.
func TestReplaceAnotherProvider(t *testing.T) {
	db := dbtest.New(t)
	main, partner := provider("main", ""), provider("partner", "p:")
	start(t, db, main, partner)
	for p, group := range map[Provider]string{main: "devs", partner: "p:devs"} {
		if _, err := signIn(t, db, p, "ann", group); err != nil {
			t.Fatal(err)
		}
	}
	service(t, db, "of-main", Limit{Groups: []string{"devs"}})
	build := service(t, db, "of-partner", Limit{Groups: []string{"p:devs"}}).ID
	replaceSource(t, db, "partner", "partner-2")
	if err := confirm(t, db, build, version(t, db, build)); err != nil {
		t.Fatal(err)
	}
	replaceSource(t, db, "main", "main-2")
	if got := waiting(t, db); got != "of-main" {
		t.Errorf("waiting: %q", got)
	}
}

// Only Replace gives the groups of one provider to another one. Other changes of the providers are no reason to ask an admin.
func TestNoConfirmationForOtherChanges(t *testing.T) {
	main, partner := provider("main", ""), provider("partner", "p:")
	remember := func(t *testing.T, db *pgxpool.Pool) {
		change(t, db, func(tx pgx.Tx) error { return Remember(t.Context(), tx, "p:admins", nil, main, partner) })
	}
	both := func(t *testing.T, db *pgxpool.Pool) { start(t, db, main, partner) }
	for name, steps := range map[string][]func(t *testing.T, db *pgxpool.Pool){
		"a command remembers a provider before its first start": {remember, both},
		"a second provider is added":                            {both},
		"it is removed and added again": {both, func(t *testing.T, db *pgxpool.Pool) {
			if _, err := signIn(t, db, partner, "eve", "p:devs"); err != nil {
				t.Fatal(err)
			}
			service(t, db, "partner", Limit{Groups: []string{"p:devs"}})
		}, func(t *testing.T, db *pgxpool.Pool) { start(t, db, main) }, func(t *testing.T, db *pgxpool.Pool) {
			service(t, db, "added-while-it-is-away", Limit{Groups: []string{"p:devs"}})
		}, both},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			// One account that was never asked about, one that was confirmed and one that waits.
			start(t, db, provider("old", ""))
			if _, err := signIn(t, db, provider("old", ""), "ann", "devs", "ops"); err != nil {
				t.Fatal(err)
			}
			confirmed := service(t, db, "confirmed", Limit{Groups: []string{"devs"}}).ID
			service(t, db, "waits", Limit{Groups: []string{"ops"}})
			replaceSource(t, db, "old", "main")
			start(t, db, main)
			if err := confirm(t, db, confirmed, version(t, db, confirmed)); err != nil {
				t.Fatal(err)
			}
			if _, err := signIn(t, db, main, "bob", "devs"); err != nil {
				t.Fatal(err)
			}
			service(t, db, "new", Limit{Groups: []string{"devs"}})
			if _, err := addMember(t, db, create(t, db, "local:team").ID, "", "devs"); err != nil {
				t.Fatal(err)
			}
			service(t, db, "team", Limit{Groups: []string{"local:team"}})

			for i, step := range steps {
				step(t, db)
				if got := waiting(t, db); got != "waits" {
					t.Errorf("after step %d: %q", i+1, got)
				}
			}
			all, err := ListServices(t.Context(), db, "", nil, 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range all {
				upload(t, db, a.Name, a.ID)
				if f, err := ReadFile(t.Context(), db, a.Name); err != nil || f.SourceAway || f.Unconfirmed != (a.Name == "waits") {
					t.Errorf("a file of %s: %+v, %v", a.Name, f, err)
				}
			}
			var marked int
			if err := db.QueryRow(t.Context(), "SELECT count(*) FROM groups WHERE orphaned AND name <> 'ops' OR NOT seen AND name = 'devs'").Scan(&marked); err != nil || marked != 0 {
				t.Errorf("%d groups were marked, %v", marked, err)
			}
		})
	}
}
