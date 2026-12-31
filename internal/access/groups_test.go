package access_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func register(t *testing.T, db *pgxpool.Pool, name, displayName string) (g Group, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		g, err = RegisterGroup(t.Context(), tx, name, displayName, operator)
		return err
	})
	return g, err
}

func display(t *testing.T, db *pgxpool.Pool, id, displayName string) (g Group, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		g, err = SetDisplayName(t.Context(), tx, id, displayName, operator)
		return err
	})
	return g, err
}

func shown(t *testing.T, db *pgxpool.Pool, names ...string) string {
	t.Helper()
	groups, err := Groups(t.Context(), db, names)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, g := range groups {
		if g.DisplayName != nil {
			g.Name += "=" + *g.DisplayName
		}
		all = append(all, g.Name)
	}
	return strings.Join(all, " ")
}

func TestDisplayNames(t *testing.T) {
	db := dbtest.New(t)
	research, err := register(t, db, "id/1", "Research")
	if err != nil {
		t.Fatal(err)
	}
	identify(t, db, auth.Token{Subject: "ada", Groups: []string{"id/2", "Staff"}})
	groups, err := Groups(t.Context(), db, []string{"id/2"})
	if err != nil || len(groups) != 1 {
		t.Fatalf("%v, %v", groups, err)
	}
	second := groups[0].ID

	for _, tt := range []struct {
		name, displayName string
		want              error
	}{
		{"id/1", "", ErrGroupExists},
		{"research", "", ErrIsDisplayName},
		{"id/3", "research", ErrDisplayNameTaken},
		{"id/3", "ID/1", ErrDisplayNameTaken},
		{"id/3", "staff", ErrDisplayNameTaken},
		{"id/3", "\uff32esearch", ErrDisplayNameTaken}, // a wide R
	} {
		if _, err := register(t, db, tt.name, tt.displayName); !errors.Is(err, tt.want) {
			t.Errorf("register %q as %q: %v, want %v", tt.name, tt.displayName, err, tt.want)
		}
	}
	for displayName, want := range map[string]error{"RESEARCH": ErrDisplayNameTaken, "Staff": ErrDisplayNameTaken, "Lab": nil} {
		if _, err := display(t, db, second, displayName); !errors.Is(err, want) {
			t.Errorf("display id/2 as %q: %v, want %v", displayName, err, want)
		}
	}
	if _, err := display(t, db, "grp_X", "X"); !errors.Is(err, ErrNoGroup) {
		t.Errorf("no such group: %v", err)
	}
	for _, displayName := range []string{"research", "Research", "Research", ""} { // its own name in another case, twice the same, none
		if _, err := display(t, db, research.ID, displayName); err != nil {
			t.Errorf("display id/1 as %q: %v", displayName, err)
		}
	}
	if got := shown(t, db, "Staff", "unknown", "id/2", "id/1"); got != "Staff id/2=Lab id/1" {
		t.Errorf("got %q", got)
	}

	// Only the name in the token decides.
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "lab"}); !errors.Is(err, ErrIsDisplayName) {
		t.Errorf("a grant to a display name: %v", err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "id/2"}); err != nil {
		t.Fatal(err)
	}
	if u := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"id/2"}}); !u.Can(AuditRead) {
		t.Error("a member of the group has no role")
	}
	if got := events(t, db); !slices.Equal(got, []string{"grant.create", "group.update", "group.update", "group.update", "group.update", "group.create"}) {
		t.Errorf("events %q", got)
	}

	// A token brings a group that is called like another one is displayed.
	if u := identify(t, db, auth.Token{Subject: "eve", Groups: []string{"Lab"}}); u.Can(AuditRead) {
		t.Error("a group with the display name of another one got its role")
	}
	if got := shown(t, db, "id/2", "Lab"); got != "id/2 Lab" {
		t.Errorf("got %q", got)
	}
	list, err := audit.List(t.Context(), db, audit.Filter{Action: "group.update"}, nil, 1)
	if err != nil || list[0].Actor.Type != audit.System || fmt.Sprint(list[0].Details) != "map[display_name:<nil> group:id/2 previous_display_name:Lab]" {
		t.Errorf("event %+v, %v", list, err)
	}
}

// A group that never came in a token may have a typing error.
func TestSeen(t *testing.T) {
	db := dbtest.New(t)
	seen := func(name string) bool {
		t.Helper()
		groups, err := SearchGroups(t.Context(), db, name, nil, 2)
		if err != nil || len(groups) != 1 || groups[0].Seen == nil {
			t.Fatalf("%s: %+v, %v", name, groups, err)
		}
		return *groups[0].Seen
	}
	if g, err := register(t, db, "registered", "Shown"); err != nil || *g.Seen {
		t.Errorf("registered: %+v, %v", g, err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "granted"}); err != nil {
		t.Fatal(err)
	}
	if seen("registered") || seen("granted") {
		t.Error("seen before any token")
	}
	identify(t, db, auth.Token{Subject: "ada", Groups: []string{"granted", "new", "registered"}})
	if !seen("registered") || !seen("granted") || !seen("new") {
		t.Error("not seen after a token")
	}
	if got := shown(t, db, "registered"); got != "registered=Shown" {
		t.Errorf("the token changed the group: %s", got)
	}
}

func TestReservedNames(t *testing.T) {
	db := dbtest.New(t)
	for name, want := range map[string]error{
		"service:a": ErrReserved, "ldap:a": ErrReserved, "Ldap:a": ErrReserved, " local:a": ErrReserved, "LOCAL:a": ErrReserved,
		"local:": ErrLocalName, "local:A": ErrLocalName, "local:-a": ErrLocalName, "local:a b": ErrLocalName, "local:\u00e4": ErrLocalName,
		"local:a\n": ErrLocalName, "local:" + strings.Repeat("a", 65): ErrLocalName,
		"local:" + strings.Repeat("a", 64): nil, "local:0a._-": nil, Everyone: ErrGroupExists,
	} {
		if _, err := register(t, db, name, ""); !errors.Is(err, want) {
			t.Errorf("register %q: %v, want %v", name, err, want)
		}
	}
	for name, want := range map[string]error{"service:a": ErrNoLocalGroup, "LOCAL:a": ErrNoLocalGroup, "local:unknown": ErrNoLocalGroup, "ldap:a": ErrNotAdded} {
		if _, err := grant(t, db, NewGrant{Role: "auditor", Group: name}); !errors.Is(err, want) {
			t.Errorf("grant %q: %v", name, err)
		}
	}
}

// An ID in the place of a name would become a group without members. A group that is called so in a token is fine.
func TestAnIDIsNoName(t *testing.T) {
	db := dbtest.New(t)
	const name = "grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"
	if _, err := register(t, db, name, ""); !errors.Is(err, ErrIsID) {
		t.Errorf("register: %v", err)
	}
	if _, err := Init(t.Context(), db, name, operator); !errors.Is(err, ErrIsID) {
		t.Errorf("first admins: %v", err)
	}
	for _, n := range []NewGrant{{Role: "auditor", Group: name}, {Role: "releaser", Group: "team", Limit: &Limit{Groups: []string{name}}}} {
		if _, err := grant(t, db, n); !errors.Is(err, ErrIsID) {
			t.Errorf("grant %+v: %v", n, err)
		}
	}
	identify(t, db, auth.Token{Subject: "ada", Groups: []string{name}})
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: name}); err != nil {
		t.Errorf("after it was in a token: %v", err)
	}
}

func TestGrantRegistersTheGroup(t *testing.T) {
	db := dbtest.New(t)
	g, err := grant(t, db, NewGrant{Role: "auditor", Group: "later"})
	if err != nil || g.Group == nil || g.Group.ID == "" || g.Group.Name != "later" {
		t.Fatalf("got %+v, %v", g.Group, err)
	}
	if _, err := register(t, db, "later", ""); !errors.Is(err, ErrGroupExists) {
		t.Errorf("got %v", err)
	}
}

// Of two groups that get the same name at the same time, one is refused.
func TestSameDisplayNameAtOnce(t *testing.T) {
	db := dbtest.New(t)
	for round := range 15 {
		errs := make(chan error, 2)
		for _, n := range []string{"a", "b"} {
			go func() {
				_, err := register(t, db, fmt.Sprint(n, round), fmt.Sprint("Name ", round))
				errs <- err
			}()
		}
		if a, b := <-errs, <-errs; (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrDisplayNameTaken) {
			t.Fatalf("got %v and %v", a, b)
		}
	}
}

func TestValidDisplayName(t *testing.T) {
	for name, want := range map[string]bool{
		"Research": true, "Forschung & Entwicklung (Köln)": true, "\u7814\u7a76": true, strings.Repeat("ö", 255): true,
		"local:x": false, "LOCAL:x": false, "service:x": false, "ldap:x": false, "local": true, "": false, " ": false, "a ": false, "\ta": false, "a\nb": false, "a\u202eb": false, "a\u200bb": false, "a\u2028b": false, strings.Repeat("ö", 256): false,
		"\u3164": false, "\u2800": false, "\u115f": false, "\u1160": false, "\uffa0": false, "\u0301": false, "Finance\u3164": false, "Fin\u2800ance": false, "K\u00f6ln e\u0301": true, "\U0001f9ea": true,
		"a\xffb": false, "a\x00b": false, // the database cannot store them
	} {
		if ValidDisplayName(name) != want {
			t.Errorf("%q: want %v", name, want)
		}
	}
}

// A group can have a display name from before it was refused. Nothing takes it away, and an admin can keep or change it.
func TestDisplayNameFromBefore(t *testing.T) {
	db := dbtest.New(t)
	const before = "Finance\u3164"
	g, err := register(t, db, "id/1", "Finance")
	if err != nil {
		t.Fatal(err)
	}
	other, err := register(t, db, "id/2", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), "UPDATE groups SET display_name = $1 WHERE id = $2", before, g.ID); err != nil {
		t.Fatal(err)
	}
	identify(t, db, auth.Token{Subject: "ada", Groups: []string{"id/1"}})
	if got := shown(t, db, "id/1"); got != "id/1="+before {
		t.Errorf("after a sign-in: %+q", got)
	}
	for _, tt := range []struct {
		id, name string
		want     error
	}{{g.ID, before, nil}, {g.ID, before + "\u3164", ErrDisplayName}, {g.ID, " Finance", ErrDisplayName}, {other.ID, before, ErrDisplayName}, {g.ID, before, nil}, {g.ID, "Finance", nil}, {g.ID, before, ErrDisplayName}, {g.ID, "", nil}} {
		if _, err := display(t, db, tt.id, tt.name); !errors.Is(err, tt.want) {
			t.Errorf("%s as %+q: %v, want %v", tt.id, tt.name, err, tt.want)
		}
	}
}

func TestSearchGroups(t *testing.T) {
	db := dbtest.New(t)
	for name, displayName := range map[string]string{"9f1": "Beta", "7c2": "alpha team", "team-x": "", "5a5": "Gamma"} {
		if _, err := register(t, db, name, displayName); err != nil {
			t.Fatal(err)
		}
	}
	var all []string
	var after *Group
	for {
		page, err := SearchGroups(t.Context(), db, "a", after, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		all, after = append(all, page[0].Name), &page[0]
	}
	if slices.Sort(all); strings.Join(all, " ") != "5a5 7c2 9f1 local:everyone team-x" {
		t.Errorf("page by page: %q", all)
	}
	for text, want := range map[string]string{"TEAM": "7c2 team-x", "9f": "9f1", "gam": "5a5", "%": ""} {
		groups, err := SearchGroups(t.Context(), db, text, nil, 10)
		got := names(groups)
		if slices.Sort(got); err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %q, %v, want %q", text, got, err, want)
		}
	}
}
