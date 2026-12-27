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

	. "github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/database/dbtest"
)

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"}

func identify(t *testing.T, db *pgxpool.Pool, token auth.Token) User {
	t.Helper()
	token.Issuer = "https://sso"
	u, err := Identify(t.Context(), db, token)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func grant(t *testing.T, db *pgxpool.Pool, n NewGrant) (g Grant, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		g, err = AddGrant(t.Context(), tx, n, operator)
		return err
	})
	return g, err
}

func events(t *testing.T, db *pgxpool.Pool) (all []string) {
	t.Helper()
	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		all = append(all, e.Action)
	}
	return all
}

func TestIdentify(t *testing.T) {
	db := dbtest.New(t)
	first := identify(t, db, auth.Token{Subject: "ada", Name: "Ada", Email: "ada@x", ClientID: "ui", Groups: []string{"a", "b"}})
	again := identify(t, db, auth.Token{Subject: "ada", ClientID: "cli"})
	if first.ID != again.ID || again.Name != "Ada" {
		t.Errorf("the same person with two clients: %+v and %+v", first, again)
	}
	if u := identify(t, db, auth.Token{Subject: "ada", Name: "Ada L."}); u.ID != first.ID || u.Name != "Ada L." {
		t.Errorf("after a new name: %+v", u)
	}
	if u := identify(t, db, auth.Token{Subject: "eve", Name: "Ada L.", Email: "ada@x"}); u.ID == first.ID {
		t.Error("the same name and email made two people one")
	}
	if u := identify(t, db, auth.Token{Subject: "robot"}); u.Name != "robot" || len(u.Permissions) != 0 {
		t.Errorf("a program without a name: %+v", u)
	}
	other, err := Identify(t.Context(), db, auth.Token{Issuer: "https://other", Subject: "ada"})
	if err != nil || other.ID == first.ID {
		t.Errorf("the same subject at another provider: %+v, %v", other, err)
	}

	// The first requests of a new user can arrive together.
	for round := range 20 {
		ids := make(chan string, 4)
		for range cap(ids) {
			go func() {
				u, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: fmt.Sprint("new", round), Groups: []string{"new"}})
				if err != nil {
					t.Error(err)
				}
				ids <- u.ID
			}()
		}
		id := <-ids
		for range cap(ids) - 1 {
			if next := <-ids; next != id {
				t.Errorf("one person became %s and %s", id, next)
			}
		}
	}
	if groups, err := SearchGroups(t.Context(), db, "", "", 10); err != nil || !slices.Equal(groups, []string{"a", "b", "new"}) {
		t.Errorf("groups: %q, %v", groups, err)
	}
}

func TestGrants(t *testing.T) {
	db := dbtest.New(t)
	robot := auth.Token{Subject: "robot"}
	user := identify(t, db, robot)

	if _, err := grant(t, db, NewGrant{Role: "submitter", UserID: "usr_X"}); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("a grant to nobody: %v", err)
	}
	for _, n := range []NewGrant{{Role: "submitter"}, {Role: "submitter", Group: "g", UserID: user.ID}, {Role: "boss", Group: "g"}} {
		if _, err := grant(t, db, n); err == nil {
			t.Errorf("accepted %+v", n)
		}
	}
	g, err := grant(t, db, NewGrant{Role: "submitter", UserID: user.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got := identify(t, db, robot).Permissions; !slices.Equal(got, []Permission{SubmissionsCancelOwn, SubmissionsCreate, SubmissionsReadOwn}) {
		t.Errorf("a grant to a user gives %q", got)
	}
	if _, err := grant(t, db, NewGrant{Role: "submitter", UserID: user.ID}); !errors.Is(err, ErrGrantExists) {
		t.Errorf("the same grant again: %v", err)
	}
	if err := RemoveGrant(t.Context(), db, g.ID, operator); err != nil {
		t.Fatal(err)
	}
	if err := RemoveGrant(t.Context(), db, g.ID, operator); !errors.Is(err, ErrNoGrant) {
		t.Errorf("removed twice: %v", err)
	}
	if got := identify(t, db, robot).Permissions; len(got) != 0 {
		t.Errorf("after the grant is gone: %q", got)
	}

	// Two at the same time give one grant. An expired one is not in the way.
	past := time.Now().Add(-time.Hour)
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "g", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	member := auth.Token{Subject: "member", Groups: []string{"g"}}
	if got := identify(t, db, member).Permissions; len(got) != 0 {
		t.Errorf("an expired grant gives %q", got)
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() { _, err := grant(t, db, NewGrant{Role: "auditor", Group: "g"}); errs <- err }()
	}
	if a, b := <-errs, <-errs; (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrGrantExists) {
		t.Errorf("two at once: %v and %v", a, b)
	}
	if got := identify(t, db, member).Permissions; !slices.Equal(got, []Permission{AuditRead}) {
		t.Errorf("a grant to a group gives %q", got)
	}
	if got, want := events(t, db), []string{"grant.create", "grant.create", "grant.delete", "grant.create"}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}

	var seen []string
	var after *Grant
	for {
		page, err := ListGrants(t.Context(), db, after, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		seen, after = append(seen, page[0].ID), &page[0]
	}
	if len(seen) != 2 || seen[0] == seen[1] {
		t.Errorf("page by page: %q", seen)
	}

	for round := range 20 { // the same race again, because one try can miss it
		n := NewGrant{Role: "auditor", Group: fmt.Sprint("race", round)}
		for range 2 {
			go func() { _, err := grant(t, db, n); errs <- err }()
		}
		if a, b := <-errs, <-errs; (a == nil) == (b == nil) {
			t.Fatalf("two at once: %v and %v", a, b)
		}
	}
}

func TestInit(t *testing.T) {
	db := dbtest.New(t)
	if _, err := Init(t.Context(), db, "admins", operator); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), db, "others", operator); err == nil {
		t.Error("a second init made more admins")
	}
	u := identify(t, db, auth.Token{Subject: "ada", Groups: []string{"admins"}})
	if !u.Can(RBACManage) || u.Can(SubmissionsReleaseOwn) {
		t.Errorf("an admin has %q", u.Permissions)
	}
	if u := identify(t, db, auth.Token{Subject: "eve", Groups: []string{"Admins", "admins "}}); u.Can(RBACManage) {
		t.Error("a group with almost the same name is an admin")
	}
}

// Somebody whose provider lets them choose their email or subject must not be able to protect a user from a block.
func TestBlockByIDIsNeverUnclear(t *testing.T) {
	db := dbtest.New(t)
	eve := identify(t, db, auth.Token{Subject: "eve"})
	identify(t, db, auth.Token{Subject: "x", Email: eve.ID})
	identify(t, db, auth.Token{Subject: eve.ID})
	if found, err := Block(t.Context(), db, eve.ID, true, operator); err != nil || len(found) != 1 || found[0].ID != eve.ID {
		t.Fatalf("got %+v, %v", found, err)
	}
	if _, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "eve"}); !errors.Is(err, ErrBlocked) {
		t.Errorf("got %v", err)
	}
}

func TestSameNewGroupsAtOnce(t *testing.T) {
	db := dbtest.New(t)
	for round := range 25 {
		a := []string{fmt.Sprint(round, "a"), fmt.Sprint(round, "b"), fmt.Sprint(round, "c"), fmt.Sprint(round, "d")}
		b := slices.Clone(a)
		slices.Reverse(b)
		errs := make(chan error, 6)
		for i := range cap(errs) {
			go func() {
				_, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: fmt.Sprint(i), Groups: [][]string{a, b}[i%2]})
				errs <- err
			}()
		}
		for range cap(errs) {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestBlock(t *testing.T) {
	db := dbtest.New(t)
	ada, twin := auth.Token{Issuer: "https://sso", Subject: "ada", Email: "Shared@x"}, auth.Token{Issuer: "https://sso", Subject: "twin", Email: "shared@x"}
	id := identify(t, db, ada).ID
	identify(t, db, twin)

	for who, want := range map[string]int{"shared@x": 2, "nobody": 0, "%": 0} {
		if found, err := Block(t.Context(), db, who, true, operator); err != nil || len(found) != want {
			t.Errorf("block %q: %v, %v, want %d users", who, found, err, want)
		}
	}
	for _, token := range []auth.Token{ada, twin} {
		if _, err := Identify(t.Context(), db, token); err != nil {
			t.Errorf("an unclear name blocked %s: %v", token.Subject, err)
		}
	}
	if found, err := Block(t.Context(), db, "ada", true, operator); err != nil || len(found) != 1 || found[0].ID != id {
		t.Fatalf("got %v, %v", found, err)
	}
	if _, err := Identify(t.Context(), db, ada); !errors.Is(err, ErrBlocked) {
		t.Errorf("a blocked user: %v", err)
	}
	if _, err := Identify(t.Context(), db, twin); err != nil {
		t.Errorf("somebody else is blocked too: %v", err)
	}
	if _, err := Block(t.Context(), db, id, false, operator); err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(t.Context(), db, ada); err != nil {
		t.Errorf("after unblocking: %v", err)
	}
	if got, want := events(t, db), []string{"user.unblock", "user.block"}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

func TestSearch(t *testing.T) {
	db := dbtest.New(t)
	for _, name := range []string{"Bea", "Abe_100%", "abel", "Carl"} {
		identify(t, db, auth.Token{Subject: name, Name: name, Email: name + "@x", Groups: []string{"team " + name}})
	}
	for text, want := range map[string]int{"abe": 2, "BE": 3, "0%": 1, "_": 1, `\`: 0, "x": 0, "a%l": 0} {
		users, err := SearchUsers(t.Context(), db, text, nil, 10)
		if err != nil || len(users) != want {
			t.Errorf("%q finds %d users, %v, want %d", text, len(users), err, want)
		}
	}
	var names []string
	var after *Found
	for {
		page, err := SearchUsers(t.Context(), db, "e", after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range page {
			names = append(names, u.Name)
		}
		if len(page) < 2 {
			break
		}
		after = &page[1]
	}
	if slices.Sort(names); strings.Join(names, " ") != "Abe_100% Bea abel" {
		t.Errorf("page by page: %q", names)
	}
}
