package access_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"}

func identify(t *testing.T, db *pgxpool.Pool, token auth.Token) User {
	t.Helper()
	token.Issuer = "https://sso"
	u, err := Identify(t.Context(), db, token, false)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func names(groups []Group) (all []string) {
	for _, g := range groups {
		all = append(all, g.Name)
	}
	return all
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
	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, 1000)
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
	if u, err := Identify(t.Context(), db, auth.Token{Issuer: "https://other", Subject: "ada"}, false); !errors.Is(err, ErrNoSource) {
		t.Errorf("a provider that is not in use: %+v, %v", u, err)
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://other', 'other', '')"); err != nil {
		t.Fatal(err)
	}
	other, err := Identify(t.Context(), db, auth.Token{Issuer: "https://other", Prefix: "other", Subject: "ada"}, false)
	if err != nil || other.ID == first.ID {
		t.Errorf("the same subject at another provider: %+v, %v", other, err)
	}

	// The first requests of a new user can arrive together.
	for round := range 20 {
		ids := make(chan string, 4)
		for range cap(ids) {
			go func() {
				u, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: fmt.Sprint("new", round), Groups: []string{"new"}}, false)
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
	groups, err := SearchGroups(t.Context(), db, "", nil, 10)
	if got := names(groups); err != nil || !slices.Equal(got, []string{"a", "b", Everyone, "new"}) {
		t.Errorf("groups: %q, %v", got, err)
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
	if g.User == nil || *g.User != (Person{ID: user.ID, Name: "robot", Source: "https://sso"}) {
		t.Errorf("the grant is for %+v", g.User)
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
	// Of two who remove the same grant at the same time, one is told that it is gone, and there is one event.
	for range 10 {
		g, err := grant(t, db, NewGrant{Role: "submitter", UserID: user.ID})
		if err != nil {
			t.Fatal(err)
		}
		before := len(events(t, db))
		errs := make(chan error, 2)
		for range 2 {
			go func() { errs <- RemoveGrant(t.Context(), db, g.ID, operator) }()
		}
		a, b := <-errs, <-errs
		if (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrNoGrant) || len(events(t, db))-before != 1 {
			t.Fatalf("removed by two: %v, %v, %d events", a, b, len(events(t, db))-before)
		}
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

func TestChangeEnd(t *testing.T) {
	db := dbtest.New(t)
	change := func(n NewGrant) (before, after Grant, err error) {
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			before, after, err = ChangeEnd(t.Context(), tx, n, operator)
			return err
		})
		return before, after, err
	}
	soon, later, past := time.Now().Add(time.Hour).Truncate(time.Second), time.Now().Add(2*time.Hour).Truncate(time.Second), time.Now().Add(-time.Hour)
	other, err := grant(t, db, NewGrant{Role: "auditor", Group: "other", ExpiresAt: &soon})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "g", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := change(NewGrant{Role: "auditor", Group: "g"}); !errors.Is(err, ErrNoGrant) {
		t.Errorf("an expired grant came back: %v", err)
	}
	g, err := grant(t, db, NewGrant{Role: "auditor", Group: "g", ExpiresAt: &soon})
	if err != nil {
		t.Fatal(err)
	}
	if before, after, err := change(NewGrant{Role: "auditor", Group: "g", ExpiresAt: &later}); err != nil || after.ID != g.ID || !before.ExpiresAt.Equal(soon) || !after.ExpiresAt.Equal(later) {
		t.Errorf("to a later end: %+v, %+v, %v", before, after, err)
	}
	for range 2 { // the second time, there is nothing to record
		if _, after, err := change(NewGrant{Role: "auditor", Group: "g"}); err != nil || after.ExpiresAt != nil {
			t.Errorf("without an end: %+v, %v", after, err)
		}
	}
	list, err := audit.List(t.Context(), db, audit.Filter{Action: "grant.update"}, nil, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("%d events, %v, want 2", len(list), err)
	}
	if d := list[0].Details; d["grant_id"] != g.ID || d["expires_at"] != nil || d["expires_at_before"] == nil {
		t.Errorf("the event says %v", d)
	}
	all, err := ListGrants(t.Context(), db, nil, 10)
	if err != nil || !slices.ContainsFunc(all, func(g Grant) bool { return g.ID == other.ID && g.ExpiresAt.Equal(soon) }) {
		t.Errorf("the grant of another group changed: %+v, %v", all, err)
	}
}

func TestLongGroupName(t *testing.T) {
	db := dbtest.New(t)
	name := strings.Repeat("\u00e4", 255)
	if _, err := Init(t.Context(), db, name+"b", operator); err == nil {
		t.Error("init accepted a group with 256 characters")
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: name + "b"}); err == nil {
		t.Error("grant accepted a group with 256 characters")
	}
	if _, err := Init(t.Context(), db, name, operator); err != nil {
		t.Error(err)
	}
}

func TestInitWhenTheLastAdminHasExpired(t *testing.T) {
	db := dbtest.New(t)
	past := time.Now().Add(-time.Minute)
	if _, err := grant(t, db, NewGrant{Role: Admin, Group: "old", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(t.Context(), db, "new", operator); err != nil {
		t.Error(err)
	}
}

// Both look for an admin before one of them adds one.
func TestInitTwiceAtOnce(t *testing.T) {
	db := dbtest.New(t)
	errs := make(chan error, 2)
	var hold atomic.Int32
	for i := range cap(errs) {
		go func() {
			_, err := Init(t.Context(), slowCommit{db, &hold}, fmt.Sprint("admins", i), operator)
			errs <- err
		}()
	}
	if a, b := <-errs, <-errs; (a == nil) == (b == nil) {
		t.Errorf("got %v and %v, want one admin", a, b)
	}
}

// slowCommit keeps a transaction open until there is a second one, or for a moment.
type slowCommit struct {
	*pgxpool.Pool
	open *atomic.Int32
}

type slowTx struct {
	pgx.Tx
	open *atomic.Int32
}

func (s slowCommit) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := s.Pool.Begin(ctx)
	return slowTx{tx, s.open}, err
}

func (s slowTx) Commit(ctx context.Context) error {
	s.open.Add(1)
	for range 20 {
		if s.open.Load() > 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s.Tx.Commit(ctx)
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
	if !u.Can(AccessManage) || u.Can(SubmissionsReleaseOwn) {
		t.Errorf("an admin has %q", u.Permissions)
	}
	if u := identify(t, db, auth.Token{Subject: "eve", Groups: []string{"Admins", "admins "}}); u.Can(AccessManage) {
		t.Error("a group with almost the same name is an admin")
	}
}

// Somebody whose provider lets them choose their email or subject must not be able to protect a user from a block.
func TestBlockByIDIsNeverUnclear(t *testing.T) {
	db := dbtest.New(t)
	eve := identify(t, db, auth.Token{Subject: "eve"})
	identify(t, db, auth.Token{Subject: "x", Email: eve.ID})
	identify(t, db, auth.Token{Subject: eve.ID})
	identify(t, db, auth.Token{Subject: "y", Username: eve.ID})
	if found, err := Block(t.Context(), db, eve.ID, true, operator); err != nil || len(found) != 1 || found[0].ID != eve.ID {
		t.Fatalf("got %+v, %v", found, err)
	}
	if _, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "eve"}, false); !errors.Is(err, ErrBlocked) {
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
				_, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: fmt.Sprint(i), Groups: [][]string{a, b}[i%2]}, false)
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
		if _, err := Identify(t.Context(), db, token, false); err != nil {
			t.Errorf("an unclear name blocked %s: %v", token.Subject, err)
		}
	}
	if found, err := Block(t.Context(), db, "ada", true, operator); err != nil || len(found) != 1 || found[0].ID != id {
		t.Fatalf("got %v, %v", found, err)
	}
	if _, err := Identify(t.Context(), db, ada, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("a blocked user: %v", err)
	}
	if _, err := Identify(t.Context(), db, twin, false); err != nil {
		t.Errorf("somebody else is blocked too: %v", err)
	}
	if _, err := Block(t.Context(), db, id, false, operator); err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(t.Context(), db, ada, false); err != nil {
		t.Errorf("after unblocking: %v", err)
	}
	if got, want := events(t, db), []string{"user.unblock", "user.block"}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
	list, err := audit.List(t.Context(), db, audit.Filter{}, nil, 2)
	if err != nil || list[0].Details["user_id"] != id || list[1].Details["user_id"] != id {
		t.Errorf("the events do not name the user: %+v, %v", list, err)
	}
}

func TestGrantSaysWhoIsBlocked(t *testing.T) {
	db := dbtest.New(t)
	ada, eve := identify(t, db, auth.Token{Subject: "ada"}), identify(t, db, auth.Token{Subject: "eve"})
	if _, err := Block(t.Context(), db, eve.ID, true, operator); err != nil {
		t.Fatal(err)
	}
	byEve := audit.Source{Actor: audit.Actor{Type: audit.User, ID: eve.ID, Name: "Eve", Source: "https://sso"}, CorrelationID: "c"}
	want := map[string]bool{}
	for _, tt := range []struct {
		n       NewGrant
		by      audit.Source
		blocked bool
	}{
		{NewGrant{Role: "auditor", UserID: eve.ID}, operator, true},
		{NewGrant{Role: "auditor", UserID: ada.ID}, operator, false},
		{NewGrant{Role: "auditor", Group: "g"}, operator, false},
		{NewGrant{Role: "releaser", UserID: ada.ID}, byEve, false},
	} {
		var g Grant
		err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
			g, err = AddGrant(t.Context(), tx, tt.n, tt.by)
			return err
		})
		if err != nil || g.Blocked != tt.blocked {
			t.Errorf("after creating %+v: blocked %v, %v", tt.n, g.Blocked, err)
		}
		want[g.ID] = tt.blocked
	}
	list, err := ListGrants(t.Context(), db, nil, 10)
	if err != nil || len(list) != len(want) {
		t.Fatalf("%d grants, %v, want %d", len(list), err, len(want))
	}
	for _, g := range list {
		if blocked, ok := want[g.ID]; !ok || g.Blocked != blocked {
			t.Errorf("in the list: %+v", g)
		}
	}
}

// A user who makes changes all the time is blocked after a few of them, and so is everything else that ends their rights. The
// block still waits for a change that runs.
func TestBlockDuringChanges(t *testing.T) {
	db := dbtest.New(t)
	var user LocalUser
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		user, _, err = AddLocalUser(t.Context(), tx, NewLocalUser{Username: "ada"}, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	local := func(ctx context.Context, f func(tx pgx.Tx) error) error { return pgx.BeginFunc(ctx, db, f) }
	ends := map[string]func(context.Context) error{
		"on the host": func(ctx context.Context) error { _, err := Block(ctx, db, user.ID, true, operator); return err },
		"with the API": func(ctx context.Context) error {
			return local(ctx, func(tx pgx.Tx) error {
				yes := true
				_, err := ChangeLocalUser(ctx, tx, user.ID, LocalUserChange{Blocked: &yes}, operator)
				return err
			})
		},
		"new setup code": func(ctx context.Context) error {
			return local(ctx, func(tx pgx.Tx) error { _, _, err := NewSetupCode(ctx, tx, user.ID, operator); return err })
		},
	}

	// The change of a user, up to the point where the rights are checked.
	change := func(ctx context.Context, meanwhile func()) error {
		return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if err := Recheck(ctx, tx, User{ID: user.ID, Source: "https://sso"}); err != nil && !errors.Is(err, ErrBlocked) {
				return err
			}
			meanwhile()
			return nil
		})
	}
	for name, end := range ends {
		if err := change(t.Context(), func() {
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			if err := end(ctx); err == nil {
				t.Errorf("%s: it did not wait for the change that runs", name)
			}
		}); err != nil {
			t.Fatal(err)
		}
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var all sync.WaitGroup
	var changes atomic.Int64
	for range 12 { // of 16 connections
		all.Go(func() {
			for ctx.Err() == nil {
				if err := change(ctx, func() {}); err != nil && ctx.Err() == nil {
					t.Error(err)
					return
				}
				changes.Add(1)
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	for range 5 {
		for name, end := range ends {
			// Not a time: on a busy computer, everything takes longer. If it has to wait until no change runs, it never ends.
			ctx, giveUp := context.WithCancel(t.Context())
			begin := changes.Load()
			go func() {
				for changes.Load() < begin+1000 && ctx.Err() == nil {
					time.Sleep(time.Millisecond)
				}
				giveUp()
			}()
			err := end(ctx)
			giveUp()
			t.Logf("%s: %d changes meanwhile", name, changes.Load()-begin)
			if err != nil {
				t.Errorf("%s: after %d changes: %v", name, changes.Load()-begin, err)
			}
		}
		if t.Failed() {
			break
		}
	}
	stop()
	all.Wait()
}

func TestSearch(t *testing.T) {
	db := dbtest.New(t)
	for _, name := range []string{"Bea", "Abe_100%", "abel", "Carl"} {
		identify(t, db, auth.Token{Subject: name, Name: name, Email: name + "@x", Groups: []string{"team " + name}})
	}
	identify(t, db, auth.Token{Subject: "dora", Name: "Dora"}) // no email address
	for text, want := range map[string]int{"abe": 2, "BE": 3, "0%": 1, "_": 1, `\`: 0, "@X": 4, "carl@": 1, "dor": 1, "a%l": 0, "x%": 0} {
		users, err := SearchUsers(t.Context(), db, UserFilter{Text: text}, nil, 10)
		if err != nil || len(users) != want {
			t.Errorf("%q finds %d users, %v, want %d", text, len(users), err, want)
		}
	}
	identify(t, db, auth.Token{Subject: "Carl"}) // a token without the email does not remove it
	if users, err := SearchUsers(t.Context(), db, UserFilter{Text: "carl"}, nil, 10); err != nil || len(users) != 1 || users[0].Email == nil || *users[0].Email != "Carl@x" || users[0].Source != "https://sso" {
		t.Errorf("the email of Carl: %+v, %v", users, err)
	}
	identify(t, db, auth.Token{Subject: "Carl", Email: "new@x"})
	if users, err := SearchUsers(t.Context(), db, UserFilter{Text: "carl"}, nil, 10); err != nil || len(users) != 1 || users[0].Name != "Carl" || *users[0].Email != "new@x" {
		t.Errorf("the new email of Carl: %+v, %v", users, err)
	}

	var all []string
	var after *UserPosition
	for {
		page, err := SearchUsers(t.Context(), db, UserFilter{Text: "e"}, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range page {
			all = append(all, u.Name)
		}
		if len(page) < 2 {
			break
		}
		at := page[1].Position()
		after = &at
	}
	if slices.Sort(all); strings.Join(all, " ") != "Abe_100% Bea Carl abel" { // Carl by the address
		t.Errorf("page by page: %q", all)
	}
}
