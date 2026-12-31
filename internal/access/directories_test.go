package access_test

import (
	"errors"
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
)

func directory(id string) Provider {
	return Provider{Issuer: id, Claim: "entryUUID", Prefix: "ldap:", Directory: true}
}

// startWith is start for a directory that can be another one than before. It returns what is stored, with the successor.
func startWith(t *testing.T, db *pgxpool.Pool, all ...Provider) string {
	t.Helper()
	refused, err := UseProviders(t.Context(), db, nil, operator, all...)
	if err != nil {
		t.Fatal(err)
	}
	got := sourcesOf(t, db)
	for _, err := range refused {
		if e := new(ReplacedError); errors.As(err, &e) {
			got += " next " + e.ID
		} else {
			got += " " + err.Error()
		}
	}
	return got
}

func takeOver(t *testing.T, db *pgxpool.Pool, p Provider) error {
	t.Helper()
	searched, err := GroupsToSearch(t.Context(), db, p)
	if err != nil {
		t.Fatal(err)
	}
	return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return TakeOver(t.Context(), tx, p, searched, nil, operator) })
}

func addGroup(t *testing.T, db *pgxpool.Pool, p Provider, name, displayName string) (g Group, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { g, err = AddGroup(t.Context(), tx, p, name, displayName, operator); return err })
	return g, err
}

func countEvents(t *testing.T, db *pgxpool.Pool, action string) (n int) {
	t.Helper()
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = $1", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDirectoryAtTheStart(t *testing.T) {
	main, silent := provider("main", ""), directory("")
	used := func(t *testing.T, db *pgxpool.Pool) {
		start(t, db, main, directory("d1"))
		if _, err := signIn(t, db, directory("d1"), "ann", "ldap:g1"); err != nil {
			t.Fatal(err)
		}
	}
	for name, tt := range map[string]struct {
		before func(t *testing.T, db *pgxpool.Pool)
		starts []string // the ID that the directory answers with, empty for no answer
		want   string
	}{
		"the first one":                        {nil, []string{"d1"}, "d1=ldap:* main=*"},
		"it has never answered":                {nil, []string{""}, "main=*"},
		"the address was wrong":                {nil, []string{"d1", "d2"}, "d2=ldap:* main=*"},
		"it does not answer any more":          {used, []string{""}, "d1=ldap:* main=*"},
		"another one":                          {used, []string{"d2"}, "d1=ldap: main=* next d2"},
		"another one, then no answer":          {used, []string{"d2", ""}, "d1=ldap: main=* next d2"},
		"another one, then no answer twice":    {used, []string{"d2", "", ""}, "d1=ldap: main=* next d2"},
		"another one, then the first one":      {used, []string{"d2", "d1", ""}, "d1=ldap:* main=*"},
		"another one, then a third one":        {used, []string{"d2", "d3"}, "d1=ldap: main=* next d3"},
		"another one, only a group was stored": {func(t *testing.T, db *pgxpool.Pool) { _, _ = addGroup(t, db, directory("d1"), "ldap:g1", "") }, []string{"d2"}, "d1=ldap: main=* next d2"},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			if tt.before != nil {
				tt.before(t, db)
			}
			var got string
			for _, id := range tt.starts {
				d := silent
				d.Issuer = id
				got = startWith(t, db, main, d)
			}
			if got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
			var several bool
			if err := db.QueryRow(t.Context(), "SELECT several_sources FROM instance").Scan(&several); err != nil || !several {
				t.Errorf("several sources: %v, %v", several, err)
			}
		})
	}

	// A policy can name groups of the directory before there is one.
	db := dbtest.New(t)
	if refused, err := UseProviders(t.Context(), db, []string{"ldap:g1"}, operator, directory("d1")); err != nil || len(refused) != 0 {
		t.Errorf("with a policy: %v, %v", refused, err)
	}
	if refused, err := UseProviders(t.Context(), db, []string{"ldap:g1"}, operator, directory("d2")); err != nil || len(refused) != 0 {
		t.Errorf("with a policy, and the address was wrong: %v, %v", refused, err)
	}
}

func TestTakeOver(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	d2.Separate = true
	start(t, db, d1)
	if _, err := signIn(t, db, d1, "ann", "ldap:g1", "ldap:g2"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ldap:g1", "ldap:g2"} {
		if _, err := addGroup(t, db, d1, name, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "ldap:g1"}); err != nil {
		t.Fatal(err)
	}
	ci := service(t, db, "ci", Limit{Groups: []string{"ldap:g1"}}).ID
	upload(t, db, "before", ci)
	eve, err := signIn(t, db, d1, "eve", "ldap:g1")
	if err != nil {
		t.Fatal(err)
	}
	dbtest.AsOwner(t, db, "UPDATE users SET blocked_at = now() WHERE id = $1", eve.ID)

	if err := takeOver(t, db, d2); !errors.Is(err, ErrNoSource) {
		t.Errorf("not found by a start: %v", err)
	}
	if got := startWith(t, db, d2); got != "d1=ldap: next d2" {
		t.Fatal(got)
	}
	for _, d := range []Provider{d1, d2} { // nobody can sign in before the takeover
		if _, err := signIn(t, db, d, "bob", "ldap:n1"); !errors.Is(err, ErrNoSource) {
			t.Errorf("%s: %v", d.Issuer, err)
		}
	}
	if err := takeOver(t, db, d1); !errors.Is(err, ErrNoSource) {
		t.Errorf("a server that still runs with the old one: %v", err)
	}
	for _, searched := range [][]string{nil, {"ldap:g1"}} {
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return TakeOver(t.Context(), tx, d2, searched, nil, operator) }); !errors.Is(err, ErrNotSearched) {
			t.Errorf("searched only %q: %v", searched, err)
		}
	}
	for range 2 { // the second one is a sign-in at the same time
		if err := takeOver(t, db, d2); err != nil {
			t.Fatal(err)
		}
	}
	if got := sourcesOf(t, db); got != "d1(had ldap:) d2=ldap:*" {
		t.Error(got)
	}
	var separate, isDirectory bool
	if err := db.QueryRow(t.Context(), "SELECT separate, directory FROM sources WHERE issuer = 'd2'").Scan(&separate, &isDirectory); err != nil || !separate || !isDirectory {
		t.Errorf("the settings of the new one: %v %v %v", separate, isDirectory, err)
	}
	if n := countEvents(t, db, "identity_provider.replace"); n != 1 {
		t.Errorf("%d events", n)
	}
	// The takeover has no output, so the event has to name them: their new accounts are not blocked.
	var blocked []string
	if err := db.QueryRow(t.Context(), "SELECT ARRAY(SELECT jsonb_array_elements_text(details->'blocked_user_ids')) FROM audit_events WHERE action = 'identity_provider.replace'").Scan(&blocked); err != nil || !slices.Equal(blocked, []string{eve.ID}) {
		t.Errorf("blocked users in the event: %q, %v", blocked, err)
	}
	if u, err := signIn(t, db, d2, "bob", "ldap:n1"); err != nil || len(u.Permissions) != 0 {
		t.Errorf("somebody of the new one: %+v, %v", u, err)
	}
	if _, err := signIn(t, db, d1, "ann", "ldap:g1"); !errors.Is(err, ErrNoSource) {
		t.Errorf("somebody of the old one: %v", err)
	}

	// The service account waits, and nobody can confirm it with the old group.
	if got := waiting(t, db); got != "ci" {
		t.Errorf("waiting: %q", got)
	}
	if err := confirm(t, db, ci, version(t, db, ci)); !errors.As(err, new(*PreviousGroupsError)) || !strings.Contains(err.Error(), "ldap:g1") {
		t.Errorf("confirmed with a group of the old directory: %v", err)
	}
	team := create(t, db, "local:team")
	if _, err := addMember(t, db, team.ID, "", "ldap:g2"); err != nil {
		t.Fatal(err)
	}
	setResponsible(t, db, ci, Limit{Groups: []string{"local:team"}})
	if err := confirm(t, db, ci, version(t, db, ci)); !errors.As(err, new(*PreviousGroupsError)) {
		t.Errorf("confirmed with an old group inside: %v", err)
	}
	if _, err := addGroup(t, db, d2, "ldap:n1", ""); err != nil {
		t.Fatal(err)
	}
	setResponsible(t, db, ci, Limit{Groups: []string{"ldap:n1"}})
	if err := confirm(t, db, ci, version(t, db, ci)); err != nil {
		t.Errorf("confirm: %v", err)
	}
	if f, err := ReadFile(t.Context(), db, "before"); err != nil || !f.Unconfirmed {
		t.Errorf("a file from before: %+v, %v", f, err)
	}

	// A copy that shows only now: one of its groups belongs to the old directory.
	if _, err := signIn(t, db, d2, "eve", "ldap:n1", "ldap:g1"); !errors.Is(err, ErrOtherDirectory) {
		t.Errorf("a group of the old directory: %v", err)
	}
	if _, err := addGroup(t, db, d2, "ldap:g1", ""); !errors.Is(err, ErrOtherDirectory) {
		t.Errorf("added a group of the old directory: %v", err)
	}

	// The old one comes back with its users and groups.
	if got := startWith(t, db, d1); got != "d1(had ldap:) d2=ldap: next d1" {
		t.Fatal(got)
	}
	if err := takeOver(t, db, d1); err != nil {
		t.Fatal(err)
	}
	if u, err := signIn(t, db, d1, "ann", "ldap:g1"); err != nil || !u.Can(AuditRead) {
		t.Errorf("the old one again: %+v, %v", u, err)
	}
	if _, err := signIn(t, db, d1, "ann", "ldap:n1"); !errors.Is(err, ErrOtherDirectory) {
		t.Errorf("a group of the one in between: %v", err)
	}
}

// A copy has the same people and groups, so the command is right for it.
func TestMoveDirectory(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	start(t, db, d1)
	ann, err := signIn(t, db, d1, "ann", "ldap:g1")
	if err != nil {
		t.Fatal(err)
	}
	if err := StoreLookup(t.Context(), db, "d1", ann.ID, Lookup{Start: one[time.Time](t, db, "SELECT clock_timestamp()"), State: Disabled}); err != nil {
		t.Fatal(err)
	}
	startWith(t, db, d2)
	change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "d1", "d2", operator); return err })
	if got := startWith(t, db, d2); got != "d2=ldap:*" {
		t.Fatal(got)
	}
	if u, err := signIn(t, db, d2, "ann", "ldap:g1", "ldap:g2"); err != nil || u.ID != ann.ID {
		t.Errorf("after the command: %+v, %v", u, err)
	}
	if l, err := ReadLookup(t.Context(), db, ann.ID); err != nil || l.State != "" { // so the new one is asked
		t.Errorf("an answer of the previous directory: %+v, %v", l, err)
	}
	if err := StoreLookup(t.Context(), db, "d2", ann.ID, Lookup{Start: one[time.Time](t, db, "SELECT clock_timestamp()"), State: Active}); err != nil {
		t.Fatal(err)
	}
	change(t, db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, User{ID: ann.ID, Source: "d2"}) })
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := Replace(t.Context(), tx, "d2", "d3", nil, operator); return err }); !errors.Is(err, ErrDirectory) {
		t.Errorf("replaced by the command: %v", err)
	}
}

func TestAddGroup(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	// Before the first start, for the first admin.
	g, err := addGroup(t, db, d, "ldap:g1", "Admins")
	if err != nil || g.Name != "ldap:g1" || *g.DisplayName != "Admins" {
		t.Fatal(g, err)
	}
	if _, err := grant(t, db, NewGrant{Role: Admin, Group: "ldap:g1"}); err != nil {
		t.Errorf("a role for it: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "ldap:typo"}); err == nil {
		t.Error("a role for a group that is not known")
	}
	start(t, db, d)
	if u, err := signIn(t, db, d, "ann", "ldap:g1", "ldap:g2"); err != nil || !u.Can(AccessManage) {
		t.Errorf("the first admin: %+v, %v", u, err)
	}
	added := func(name string) (added bool) {
		if err := db.QueryRow(t.Context(), "SELECT added FROM groups WHERE name = $1", name).Scan(&added); err != nil {
			t.Fatal(err)
		}
		return added
	}
	if !added("ldap:g1") || added("ldap:g2") {
		t.Error("only a group that an admin has added is marked")
	}
	for _, name := range []string{"ldap:g2", "ldap:g8"} { // known from a sign-in, and new
		for _, displayName := range []string{"Lab\u3164", "local:x", " Lab"} {
			if g, err := addGroup(t, db, d, name, displayName); !errors.Is(err, ErrDisplayName) {
				t.Errorf("%s as %+q: %+v, %v", name, displayName, g, err)
			}
		}
	}
	if added("ldap:g2") {
		t.Error("a wrong display name adds the group")
	}
	if _, err := register(t, db, "id/1", "Lab\u3164"); !errors.Is(err, ErrDisplayName) {
		t.Errorf("a group of the identity provider: %v", err)
	}
	if g, err := addGroup(t, db, d, "ldap:g2", "Lab"); err != nil || *g.DisplayName != "Lab" || !*g.Seen || !added("ldap:g2") {
		t.Errorf("known from a sign-in: %+v, %v", g, err)
	}
	if _, err := addGroup(t, db, d, "ldap:g2", "Lab"); !errors.Is(err, ErrGroupExists) {
		t.Errorf("again: %v", err)
	}
	if _, err := addGroup(t, db, directory("d2"), "ldap:g3", ""); !errors.Is(err, ErrNoSource) {
		t.Errorf("another directory: %v", err)
	}
	// Nobody else can name such a group.
	for _, name := range []string{"ldap:g9", "LDAP:g1"} {
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := RegisterGroup(t.Context(), tx, name, "", operator); return err }); !errors.Is(err, ErrReserved) {
			t.Errorf("registered %s: %v", name, err)
		}
	}
	start(t, db, provider("main", ""), d)
	if u, err := signIn(t, db, provider("main", ""), "eve", "ldap:g1", "devs"); err != nil || u.Can(AccessManage) || !slices.Equal(u.Directory, []string{"devs"}) {
		t.Errorf("a provider named a group of the directory: %+v, %v", u, err)
	}
}

// The start, the takeover and the sign-in ask for the kind of the source and not for the text ldap:. Everything that adds a
// group for an admin still needs ldap:, so a second directory needs more than another prefix.
func TestDirectoryWithAnotherPrefix(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	d1.Prefix, d2.Prefix = "lab:", "lab:"
	start(t, db, d1)
	if _, err := signIn(t, db, d1, "ann", "lab:g1"); err != nil {
		t.Fatal(err)
	}
	if got := startWith(t, db, d2); got != "d1=lab: next d2" {
		t.Error(got)
	}
	if err := takeOver(t, db, d2); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, db, d2, "bob", "lab:g1"); !errors.Is(err, ErrOtherDirectory) {
		t.Errorf("a group of the old one: %v", err)
	}
	d1.Prefix = "ldap:" // a directory never changes its prefix
	if got := startWith(t, db, d1); !strings.Contains(got, `have the prefix "lab:"`) {
		t.Error(got)
	}
}

func TestAddressesOfADirectory(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	in := func(name string, emails ...string) (User, error) {
		return Identify(t.Context(), db, auth.Token{Issuer: "d1", Claim: d.Claim, Prefix: d.Prefix, Subject: name, Email: emails[0], Emails: emails, Groups: []string{}}, false)
	}
	ann, err := in("ann", "a@x", "b@x", "c@x")
	if err != nil {
		t.Fatal(err)
	}
	shown := func() (email, all string) {
		if err := db.QueryRow(t.Context(), "SELECT email, (SELECT string_agg(address, ' ' ORDER BY address) FROM user_addresses WHERE user_id = id) FROM users WHERE id = $1", ann.ID).Scan(&email, &all); err != nil {
			t.Fatal(err)
		}
		return email, all
	}
	if email, all := shown(); email != "a@x" || all != "a@x b@x c@x" {
		t.Errorf("%s, %s", email, all)
	}
	if _, err := in("ann", "0@x", "a@x"); err != nil {
		t.Fatal(err)
	}
	if email, all := shown(); email != "a@x" || all != "0@x a@x b@x c@x" {
		t.Errorf("the address on the page changed: %s, %s", email, all)
	}
	if _, err := in("ann", "0@x"); err != nil {
		t.Fatal(err)
	}
	if email, _ := shown(); email != "0@x" {
		t.Errorf("the address is gone, but still shown: %s", email)
	}
	if n := countEvents(t, db, "user.add_email"); n != 1 {
		t.Errorf("%d events", n)
	}
	change(t, db, func(tx pgx.Tx) error { return SetBlocked(t.Context(), tx, ann.ID, true, operator) })
	if _, err := in("ann-2", "new@x", "C@x"); !errors.Is(err, ErrBlocked) {
		t.Errorf("the second address of a blocked user: %v", err)
	}
}

// A person can be in many groups, and all of them have to be known after the sign-in.
func TestManyGroupsOfADirectory(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	if _, err := addGroup(t, db, d, "ldap:g7", "Lab"); err != nil {
		t.Fatal(err)
	}
	var groups []string
	for i := range 1000 {
		groups = append(groups, fmt.Sprint("ldap:g", i))
	}
	for range 2 {
		if u, err := signIn(t, db, d, "ann", groups...); err != nil || len(u.Directory) != 1000 {
			t.Fatalf("%d groups, %v", len(u.Directory), err)
		}
	}
	var seen, added int
	var name string
	if err := db.QueryRow(t.Context(), "SELECT count(*) FILTER (WHERE seen AND directory = 'd1'), count(*) FILTER (WHERE added), max(display_name) FROM groups WHERE name LIKE 'ldap:%'").Scan(&seen, &added, &name); err != nil || seen != 1000 || added != 1 || name != "Lab" {
		t.Errorf("%d seen, %d added, %q, %v", seen, added, name, err)
	}
}

// A start locks the table, and a takeover runs inside a sign-in. Neither may wait for the other for ever.
func TestStartDuringATakeOver(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	start(t, db, d1)
	if _, err := signIn(t, db, d1, "ann", "ldap:g1"); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		from, to := d1, d2
		if i%2 == 1 {
			from, to = d2, d1
		}
		startWith(t, db, to)
		searched, err := GroupsToSearch(t.Context(), db, to)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error)
		for range 3 {
			go func() {
				done <- pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return TakeOver(t.Context(), tx, to, searched, nil, operator) })
			}()
			go func() {
				_, err := UseProviders(t.Context(), db, nil, operator, to)
				done <- err
			}()
			go func() {
				_, err := Identify(t.Context(), db, auth.Token{Issuer: from.Issuer, Claim: from.Claim, Prefix: from.Prefix, Subject: "ann", Groups: []string{fmt.Sprint("ldap:x", i)}}, false)
				if errors.Is(err, ErrNoSource) {
					err = nil
				}
				done <- err
			}()
		}
		for range 9 {
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("round %d: %v", i, err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("they wait for each other")
			}
		}
		if got := sourcesOf(t, db); !strings.Contains(got, to.Issuer+"=ldap:*") {
			t.Fatalf("round %d: %s", i, got)
		}
	}
}

// packstation init can run while somebody signs in with a new group, also while an admin adds one.
func TestFirstAdminDuringASignIn(t *testing.T) {
	main, d := provider("main", ""), directory("d1")
	for name, other := range map[string]func(t *testing.T, db *pgxpool.Pool) error{
		"a sign-in": func(t *testing.T, db *pgxpool.Pool) error { _, err := signIn(t, db, d, "ann", "ldap:g2"); return err },
		"a new group": func(t *testing.T, db *pgxpool.Pool) error {
			_, err := addGroup(t, db, d, "ldap:g3", "Three")
			return err
		},
		"another grant": func(t *testing.T, db *pgxpool.Pool) error {
			_, err := grant(t, db, NewGrant{Role: "auditor", Group: "x"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			start(t, db, main, d)
			if _, err := signIn(t, db, d, "ann", "ldap:g1"); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
				if err := Remember(t.Context(), tx, "ops", nil, main, d); err != nil {
					return err
				}
				go func() { done <- other(t, db) }()
				waitForLock(t, db, name+" does not wait for init")
				_, err := AddGrant(t.Context(), tx, NewGrant{Role: Admin, Group: "ops"}, operator)
				return err
			})
			if err != nil {
				t.Errorf("init: %v", err)
			}
			if err := <-done; err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
}

func TestUnknownGroups(t *testing.T) {
	db := dbtest.New(t)
	d1 := directory("d1")
	other := Provider{Issuer: "e1", Claim: "entryUUID", Prefix: "site:", Directory: true}
	all := []string{"ldap:known", "ldap:seen", "ldap:none", "site:none", "staff", "p:staff", "local:everyone", "local:with", "local:without", "local:nobody", "local:gone"}
	unknown := func(what, want string) {
		t.Helper()
		groups, err := UnknownGroups(t.Context(), db, all)
		var got []string
		for _, g := range groups {
			name := g.Group
			if g.Member != nil {
				name += "=" + *g.Member
			}
			if g.Reason == PreviousDirectory {
				name += "(old)"
			}
			got = append(got, name)
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %q, %v, want %q", what, got, err, want)
		}
	}
	// Before the first start, "site:" can be a group of the identity provider.
	unknown("no directory yet", "ldap:known ldap:none ldap:seen")
	start(t, db, provider("main", ""), provider("partner", "p:"), d1, other)
	if _, err := addGroup(t, db, d1, "ldap:known", "Known"); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, db, d1, "ann", "ldap:seen"); err != nil {
		t.Fatal(err)
	}
	dbtest.AsOwner(t, db, "UPDATE groups SET added = true") // or it cannot be a member
	for name, member := range map[string]string{"local:with": "ldap:known", "local:without": "ldap:seen"} {
		id := create(t, db, name).ID
		if _, err := addMember(t, db, id, "", member); err != nil {
			t.Fatal(err)
		}
		if name == "local:with" { // two members
			if _, err := addMember(t, db, id, "", "ldap:seen"); err != nil {
				t.Fatal(err)
			}
		}
	}
	dbtest.AsOwner(t, db, "UPDATE groups SET added = false WHERE name = 'ldap:seen'")
	create(t, db, "local:nobody")
	if _, err := signIn(t, db, other, "eve", "site:seen"); err != nil { // otherwise its row goes away when it is turned off
		t.Fatal(err)
	}
	unknown("one added, one seen", "ldap:none site:none")
	start(t, db, provider("main", ""))
	unknown("the directory is turned off", "ldap:none site:none")

	startWith(t, db, provider("main", ""), directory("d2"))
	if err := takeOver(t, db, directory("d2")); err != nil {
		t.Fatal(err)
	}
	unknown("another directory", "ldap:known(old) ldap:none ldap:seen(old) local:with=ldap:known(old) local:with=ldap:seen(old) local:without=ldap:seen(old) site:none")
	if _, err := signIn(t, db, directory("d2"), "bob", "ldap:new"); err != nil {
		t.Fatal(err)
	}
	all = append(all, "ldap:new")
	unknown("a group of the other directory", "ldap:known(old) ldap:none ldap:seen(old) local:with=ldap:known(old) local:with=ldap:seen(old) local:without=ldap:seen(old) site:none")
}

// A directory has too many groups to show all. That is only about pages: the rights come from all of them.
func TestGroupsThatAreNotAdded(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	if _, err := addGroup(t, db, d, "ldap:g1", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "ldap:g1"}); err != nil {
		t.Fatal(err)
	}
	shown := func(what, want string, others int) User {
		t.Helper()
		u, err := signIn(t, db, d, "ann", "ldap:g1", "ldap:g2")
		if err != nil {
			t.Fatal(err)
		}
		groups, n, err := ShownGroups(t.Context(), db, u.Groups)
		if err != nil || strings.Join(names(groups), " ") != want || n != others {
			t.Errorf("%s: own groups %q and %d others, %v", what, names(groups), n, err)
		}
		if got := names(overview(t, db, u.ID).Groups); strings.Join(got, " ") != want {
			t.Errorf("%s: groups on the page of the user: %q", what, got)
		}
		found, err := SearchGroups(t.Context(), db, "", nil, 10)
		if err != nil || strings.Join(names(found), " ") != want {
			t.Errorf("%s: found %q, %v", what, names(found), err)
		}
		return u
	}
	before := shown("one is added", "ldap:g1 local:everyone", 1)
	for name, err := range map[string]error{
		"grant": func() error { _, err := grant(t, db, NewGrant{Role: "auditor", Group: "ldap:g2"}); return err }(),
		"limit": func() error {
			_, err := grant(t, db, NewGrant{Role: "releaser", Group: "ldap:g1", Limit: &Limit{Groups: []string{"ldap:g2"}}})
			return err
		}(),
		"member": func() error { _, err := addMember(t, db, create(t, db, "local:team").ID, "", "ldap:g2"); return err }(),
	} {
		if !errors.Is(err, ErrNotAdded) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dbtest.AsOwner(t, db, "DELETE FROM groups WHERE name = 'local:team'")
	dbtest.AsOwner(t, db, "UPDATE groups SET added = false WHERE name = 'ldap:g1'")
	after := shown("none is added", "local:everyone", 2)
	if !slices.Equal(before.Groups, after.Groups) || !slices.Equal(before.Permissions, after.Permissions) || !after.Can(AuditRead) {
		t.Errorf("rights: %q %q, before %q %q", after.Groups, after.Permissions, before.Groups, before.Permissions)
	}
}
