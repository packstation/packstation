package access_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// Accounts with the same email address count as one person for own uploads, together with those that an admin has connected
// with one of them. The check for one file and the condition for lists are written separately.
func TestSameAddress(t *testing.T) {
	db := dbtest.New(t)
	person := func(name string, addresses ...string) string {
		t.Helper()
		for _, a := range addresses {
			identify(t, db, auth.Token{Subject: name, Email: a, Groups: []string{"of-" + name}})
		}
		return identify(t, db, auth.Token{Subject: name, Groups: []string{"of-" + name}}).ID // says nothing about the address
	}
	all := map[string]string{
		"s": person("s", "a@x"), "d": person("d", "A@X"), "e": person("e", "b@x"), "f": person("f", "b@x"),
		"g": person("g", "a@x", "c@x"), "h": person("h", "c@x"), "n": person("n"), "o": person("o"),
	}
	all["l"], all["m"], all["k"] = localUser(t, db, "l", all["d"]), localUser(t, db, "m", all["s"]), localUser(t, db, "k", all["e"])
	set := func(name string, c LocalUserChange) {
		change(t, db, func(tx pgx.Tx) error { _, err := ChangeLocalUser(t.Context(), tx, all[name], c, operator); return err })
	}
	address, none := "a@x", ""
	set("k", LocalUserChange{Email: &address})
	set("k", LocalUserChange{Email: &none}) // it still counts
	for _, id := range all {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: id}); err != nil {
			t.Fatal(err)
		}
	}
	uploads := map[string]string{}
	for name, id := range all {
		uploads[name] = id
		uploads["for-"+name] = service(t, db, "for-"+name, Limit{Users: []string{id}}).ID
		group := "of-" + name
		if strings.Contains("lmk", name) {
			group = "local:" + name
			if _, err := addMember(t, db, create(t, db, group).ID, id, ""); err != nil {
				t.Fatal(err)
			}
		}
		uploads["group-"+name] = service(t, db, "group-"+name, Limit{Groups: []string{group}}).ID
	}
	insert := func(when string) {
		t.Helper()
		for name, uploader := range uploads {
			if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
				VALUES ($1, $2, '{}', 'f', '{main}', clock_timestamp(), 'PENDING_RELEASE', now())`, when+name, uploader); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert("then:")
	set("m", LocalUserChange{SamePerson: &none})
	insert("later:")

	// s, d, g and k have a@x, e and f have b@x, g and h have c@x. l is connected with d, k with e, and m was with s.
	for name, tt := range map[string]struct{ own, address, before string }{ // through an account, through an address, and only then
		"s": {"s", "d e g k l", "m"},
		"d": {"d l", "e g k s", "m"},
		"l": {"d l", "e g k s", "m"},
		"m": {"m", "", "d e g k l s"},
		"k": {"e k", "d f g l s", "m"},
		"e": {"e k", "d f g l s", "m"},
		"f": {"f", "e k", ""}, // not s: that would be two addresses
		"g": {"g", "d e h k l s", "m"},
		"h": {"h", "g", ""},
		"n": {"n", "", ""},
		"o": {"o", "", ""},
	} {
		var u User
		if strings.Contains("lmk", name) {
			u = identifyLocal(t, db, all[name])
		} else {
			u = identify(t, db, auth.Token{Subject: name, Groups: []string{"of-" + name}})
		}
		list := strings.Fields(releasable(t, db, u))
		for other := range all {
			for _, kind := range []string{"", "for-", "group-"} {
				for _, when := range []string{"then:", "later:"} {
					var want Own
					switch {
					case strings.Contains(tt.own, other):
						want = OwnAccount
					case strings.Contains(tt.address, other), when == "then:" && strings.Contains(tt.before, other):
						want = OwnAddress
					}
					if when == "then:" && name+other == "sm" || when == "then:" && name+other == "ms" {
						want = OwnAccount
					}
					upload := when + kind + other
					f, err := ReadFile(t.Context(), db, upload)
					if err != nil {
						t.Fatal(err)
					}
					if got, listed := u.WhyOwn(f), slices.Contains(list, upload); got != want || listed != (want == "") {
						t.Errorf("%s and %s: %q, in the list %v, want %q", name, upload, got, listed, want)
					}
				}
			}
		}
	}

	// The pages show only what an admin has connected.
	if o, err := ReadOverview(t.Context(), db, all["s"]); err != nil || len(o.Accounts) != 0 {
		t.Errorf("connected with s: %+v, %v", o.Accounts, err)
	}
	if o, err := ReadOverview(t.Context(), db, all["d"]); err != nil || len(o.Accounts) != 1 || o.Accounts[0].ID != all["l"] {
		t.Errorf("connected with d: %+v, %v", o.Accounts, err)
	}
}

// The first email address of an account blocks it if it belongs to a blocked one.
func TestBlockByAddress(t *testing.T) {
	db := dbtest.New(t)
	token := func(name, email string) auth.Token {
		return auth.Token{Issuer: "https://sso", Subject: name, Email: email}
	}
	root := operator
	root.Actor = audit.Actor{Type: audit.User, ID: localUser(t, db, "root", ""), Name: "root", Source: Local}
	set := func(id string, on bool) error {
		return pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return SetBlocked(t.Context(), tx, id, on, root) })
	}
	try := func(what string, tk auth.Token, blocked bool) string {
		t.Helper()
		u, err := Identify(t.Context(), db, tk, false)
		if errors.Is(err, ErrBlocked) != blocked || err != nil && !blocked {
			t.Fatalf("%s: %v, want blocked %v", what, err, blocked)
		}
		return u.ID
	}
	state := func(what, id, by, of string) {
		t.Helper()
		o, err := ReadOverview(t.Context(), db, id)
		if err != nil {
			t.Fatal(err)
		}
		var gotBy, gotOf string
		if o.BlockedBy != nil {
			gotBy = o.BlockedBy.ID
		}
		if o.BlockedFor != nil {
			gotOf = o.BlockedFor.ID
		}
		if o.BlockedAt == nil || gotBy != by || gotOf != of {
			t.Errorf("%s: blocked at %v by %q, same address as %q, want %q and %q", what, o.BlockedAt, gotBy, gotOf, by, of)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	ada, late, other := try("ada", token("ada", "ada@x"), false), try("late", token("late", ""), false), try("other", token("other", "other@x"), false)
	same := try("same", token("same", "ADA@x"), false)
	ok(set(ada, true))
	try("an account from before the block", token("same", "ada@x"), false)
	try("not the first address", token("other", "ada@x"), false)

	second := try("a new account", token("second", "Ada@X"), true)
	state("a new account", second, "", ada)
	if _, err := db.Exec(t.Context(), "INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at) VALUES ('\\x01', $1, 'c', now(), now() + interval '1 hour', now(), now())", late); err != nil {
		t.Fatal(err)
	}
	try("the first address of an old account", token("late", "ada@x"), true)
	state("the first address of an old account", late, "", ada)
	var sessions, events int
	ok(db.QueryRow(t.Context(), "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM audit_events WHERE action = 'user.block' AND actor_type = 'system' AND details = jsonb_build_object('user_id', $1::text, 'same_address_as', $2::text))", late, ada).Scan(&sessions, &events))
	if sessions != 0 || events != 1 {
		t.Errorf("after the block: %d sessions, %d events", sessions, events)
	}
	try("again", token("late", "ada@x"), true)

	// An admin can undo it for good.
	ok(set(second, false))
	try("unblocked", token("second", "ada@x"), false)
	ok(set(ada, false))
	ok(set(ada, true))
	try("the other one is blocked again", token("second", "ada@x"), false)
	try("another address of a blocked account", token("second", "second@x"), false)

	// A blocked account that comes with a new address blocks the next one too.
	try("ada", token("ada", "new@x"), true)
	third := try("the new address", token("third", "new@x"), true)
	state("the new address", third, "", ada)

	// Only the host undoes its own block, but an admin undoes what follows from it.
	if _, err := Block(t.Context(), db, ada, true, operator); err != nil {
		t.Fatal(err)
	}
	fourth := try("after a block on the host", token("fourth", "ada@x"), true)
	if err := set(ada, false); !errors.Is(err, ErrHostBlock) {
		t.Errorf("unblock ada: %v", err)
	}
	ok(set(fourth, false))
	if _, err := Block(t.Context(), db, third, true, operator); err != nil {
		t.Fatal(err)
	}
	state("blocked on the host as well", third, "", "")
	if err := set(third, false); !errors.Is(err, ErrHostBlock) {
		t.Errorf("unblock third: %v", err)
	}
	if other == ada || same == ada {
		t.Error("two accounts are one")
	}
}

// Several first requests at once give one user, one address and one block.
func TestFirstSignInsAtOnce(t *testing.T) {
	db := dbtest.New(t)
	ada := identify(t, db, auth.Token{Subject: "ada", Email: "ada@x"}).ID
	if _, err := Block(t.Context(), db, ada, true, operator); err != nil {
		t.Fatal(err)
	}
	for round := range 5 {
		var all sync.WaitGroup
		for i := range 8 {
			all.Go(func() {
				tk := auth.Token{Issuer: "https://sso", Subject: fmt.Sprint("new", round), Email: []string{"ada@x", "ADA@x"}[i%2]}
				if _, err := Identify(t.Context(), db, tk, false); !errors.Is(err, ErrBlocked) {
					t.Errorf("round %d: %v", round, err)
				}
			})
		}
		all.Wait()
	}
	var users, addresses, events int
	if err := db.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM users WHERE starts_with(subject, 'new')), (SELECT count(*) FROM user_addresses WHERE user_id <> $1),
		(SELECT count(*) FROM audit_events WHERE action = 'user.block' AND details ? 'same_address_as')`, ada).Scan(&users, &addresses, &events); err != nil {
		t.Fatal(err)
	}
	if users != 5 || addresses != 5 || events != 5 {
		t.Errorf("%d users, %d addresses, %d events, want 5 each", users, addresses, events)
	}
}

// A block by address waits for the changes of the user that still run, like any other block.
func TestBlockByAddressWaits(t *testing.T) {
	db := dbtest.New(t)
	ada, late := identify(t, db, auth.Token{Subject: "ada", Email: "ada@x"}), identify(t, db, auth.Token{Subject: "late"})
	if _, err := Block(t.Context(), db, ada.ID, true, operator); err != nil {
		t.Fatal(err)
	}
	blocked := make(chan error, 1)
	change(t, db, func(tx pgx.Tx) error {
		if err := Recheck(t.Context(), tx, late); err != nil {
			return err
		}
		go func() {
			_, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "late", Email: "ada@x"}, false)
			blocked <- err
		}()
		select {
		case err := <-blocked:
			t.Errorf("it did not wait: %v", err)
			blocked <- err
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	if err := <-blocked; !errors.Is(err, ErrBlocked) {
		t.Errorf("after the change: %v", err)
	}
}

// After a change to another provider, most people have an old account with the same address. That does not make
// every file their own, as it is with a connection.
func TestSameAddressAfterAnotherProvider(t *testing.T) {
	db := dbtest.New(t)
	old, other := identify(t, db, auth.Token{Subject: "ada", Email: "ada@x"}).ID, localUser(t, db, "other", "")
	address := "ada@x"
	local := localUser(t, db, "ada", "")
	change(t, db, func(tx pgx.Tx) error {
		_, err := ChangeLocalUser(t.Context(), tx, local, LocalUserChange{Email: &address}, operator)
		return err
	})
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: local}); err != nil {
		t.Fatal(err)
	}
	if err := UseProvider(t.Context(), db, nil); err != nil { // the old one is not in use
		t.Fatal(err)
	}
	for name, uploader := range map[string]string{"old": old, "other": other} {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{main}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	u := identifyLocal(t, db, local)
	for name, want := range map[string]Own{"old": OwnSource, "other": ""} {
		if f, err := ReadFile(t.Context(), db, name); err != nil || u.WhyOwn(f) != want {
			t.Errorf("%s: %q, %v, want %q", name, u.WhyOwn(f), err, want)
		}
	}
	if got := releasable(t, db, u); got != "other" {
		t.Errorf("in the list: %q", got)
	}
}
