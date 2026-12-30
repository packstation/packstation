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

// Accounts with the same email address count as one person for own uploads, now or earlier, whatever source they are from. The
// check for one file and the condition for lists are written separately.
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
	all["l"], all["m"], all["k"] = localUser(t, db, "l", "a@x"), localUser(t, db, "m", "A@x"), localUser(t, db, "k", "b@x")
	setEmail(t, db, all["m"], "") // it still counts
	setEmail(t, db, all["k"], "a@x")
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
	for name, uploader := range uploads {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}

	// s, d, g, l, m and k have a@x, e, f and k have b@x, g and h have c@x.
	for name, address := range map[string]string{
		"s": "d g k l m", "d": "g k l m s", "g": "d h k l m s", "l": "d g k m s", "m": "d g k l s",
		"k": "d e f g l m s", "e": "f k", "f": "e k", // e and f not with s: that would be two addresses
		"h": "g", "n": "", "o": "",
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
				var want Own
				switch {
				case other == name:
					want = OwnAccount
				case strings.Contains(address, other):
					want = OwnAddress
				}
				f, err := ReadFile(t.Context(), db, kind+other)
				if err != nil {
					t.Fatal(err)
				}
				if got, listed := u.WhyOwn(f), slices.Contains(list, kind+other); got != want || listed != (want == "") {
					t.Errorf("%s and %s: %q, in the list %v, want %q", name, kind+other, got, listed, want)
				}
			}
		}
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

// Every address after the first one is an event, once. An admin sees them all.
func TestLaterAddresses(t *testing.T) {
	db := dbtest.New(t)
	var u User
	for _, a := range []string{"", "Ada@x", "ada@X", "New@x", "", "ada@x", "new@x", "b@x"} {
		u = identify(t, db, auth.Token{Subject: "ada", Email: a})
	}
	ada := u.ID
	var atOnce sync.WaitGroup
	change(t, db, func(tx pgx.Tx) error { // two requests that both find a new address, and wait for each other
		if err := Recheck(t.Context(), tx, u); err != nil {
			return err
		}
		for range 2 {
			atOnce.Go(func() {
				if _, err := Identify(t.Context(), db, auth.Token{Issuer: "https://sso", Subject: "ada", Email: "c@x"}, false); err != nil {
					t.Error(err)
				}
			})
		}
		time.Sleep(300 * time.Millisecond)
		return nil
	})
	atOnce.Wait()
	local, address := localUser(t, db, "local", ""), "ada@x"
	for _, a := range []*string{&address, new("c@x"), new("")} {
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeLocalUser(t.Context(), tx, local, LocalUserChange{Email: a}, operator)
			return err
		})
	}
	var got string
	if err := db.QueryRow(t.Context(), `SELECT string_agg(actor_type || ' ' || details::text, ', ' ORDER BY time, id) FROM audit_events WHERE action = 'user.add_email'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(`system {"email": "New@x", "user_id": %[1]q}, system {"email": "b@x", "user_id": %[1]q}, system {"email": "c@x", "user_id": %[1]q}`, ada); got != want {
		t.Errorf("events: %s, want %s", got, want)
	}
	for id, want := range map[string]string{ada: "[ada@x b@x new@x]", local: "[ada@x c@x]", identify(t, db, auth.Token{Subject: "bob", Email: "Bob@x"}).ID: "[]"} {
		if o, err := ReadOverview(t.Context(), db, id); err != nil || o.Earlier == nil || fmt.Sprint(o.Earlier) != want {
			t.Errorf("earlier addresses of %s: %v, %v, want %s", id, o.Earlier, err, want)
		}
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

// After a change to another provider, most people have an old account with the same address. That does not make every file
// their own. The new account with the address counts at once.
func TestSameAddressAfterAnotherProvider(t *testing.T) {
	db := dbtest.New(t)
	old, other := identify(t, db, auth.Token{Subject: "ada", Email: "ada@x"}).ID, localUser(t, db, "other", "")
	local := localUser(t, db, "ada", "ada@x")
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: local}); err != nil {
		t.Fatal(err)
	}
	const issuer = "https://new" // the old one is not in use
	if err := UseProvider(t.Context(), db, &Provider{Issuer: issuer, Claim: "sub", Prefix: "new:"}); err != nil {
		t.Fatal(err)
	}
	ada, err := Identify(t.Context(), db, auth.Token{Issuer: issuer, Claim: "sub", Prefix: "new:", Subject: "ada", Email: "Ada@x"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, uploader := range map[string]string{"old": old, "new": ada.ID, "other": other} {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	u := identifyLocal(t, db, local)
	for name, want := range map[string]Own{"old": OwnSource, "new": OwnAddress, "other": ""} {
		if f, err := ReadFile(t.Context(), db, name); err != nil || u.WhyOwn(f) != want {
			t.Errorf("%s: %q, %v, want %q", name, u.WhyOwn(f), err, want)
		}
	}
	if got := releasable(t, db, u); got != "other" {
		t.Errorf("in the list: %q", got)
	}
}

// Two accounts from different sources can be one person if one of them has no email address. That does not count for a source
// where the releaser has an account with the same address. The check for one file and the condition for lists are written
// separately.
func TestNoAddress(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO sources (issuer, prefix, claim, separate, former_prefix) VALUES
		('sso', '', 'sub', false, NULL), ('dir', 'dir:', 'sub', false, NULL), ('closed', 'closed:', 'sub', true, NULL), ('old', NULL, NULL, false, 'old:')`); err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{"s": "sso", "d": "dir", "c": "closed", "o": "old"}
	prefixes := map[string]string{"s": "", "d": "dir:", "c": "closed:"}
	token := func(name string) auth.Token {
		return auth.Token{Issuer: sources[name[:1]], Prefix: prefixes[name[:1]], Claim: "sub", Subject: name, Groups: []string{prefixes[name[:1]] + "of-" + name, prefixes[name[:1]] + "old-" + name}}
	}
	all := map[string]string{}
	for _, name := range []string{"s1", "s0", "s2", "s3", "s4", "d1", "d0", "c1", "c0"} { // 0: without an address
		tk := token(name)
		if name[1] != '0' {
			tk.Email = name + "@x"
		}
		u, err := Identify(t.Context(), db, tk, false)
		if err != nil {
			t.Fatal(err)
		}
		all[name] = u.ID
	}
	// Somebody from a source that is not in use, in a group whose name belongs to another one now.
	if _, err := db.Exec(t.Context(), "INSERT INTO users (id, issuer, claim, subject, name, token_groups, token_at) VALUES ('usr_old', 'old', 'sub', 'o0', 'o0', '{of-s1}', now())"); err != nil {
		t.Fatal(err)
	}
	all["l1"], all["l0"] = localUser(t, db, "l1", "l1@x"), localUser(t, db, "l0", "")
	all["as-s2"], all["was-s3"], all["as-s4"] = localUser(t, db, "as-s2", "S2@x"), localUser(t, db, "was-s3", "s3@x"), localUser(t, db, "as-s4", "s4@x")
	setEmail(t, db, all["was-s3"], "new@x")
	s4 := token("s4")
	s4.Email = "new-s4@x"
	if _, err := Identify(t.Context(), db, s4, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range all {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: id}); err != nil {
			t.Fatal(err)
		}
	}
	uploads := map[string]string{} // the uploader, and a group at the time of the upload
	groups := map[string]string{}
	for name, id := range all {
		uploads["by:"+name] = id
		uploads["user:"+name] = service(t, db, "user-"+name, Limit{Users: []string{id}}).ID
		if _, err := addMember(t, db, create(t, db, "local:has-"+name).ID, id, ""); err != nil {
			t.Fatal(err)
		}
		uploads["member:"+name] = service(t, db, "member-"+name, Limit{Groups: []string{"local:has-" + name}}).ID
		uploads["then-user:"+name] = service(t, db, "then-user-"+name, Limit{Users: []string{all["l1"]}}).ID
		if prefix, ok := prefixes[name[:1]]; ok && len(name) == 2 {
			group := prefix + "of-" + name
			uploads["group:"+name] = service(t, db, "group-"+name, Limit{Groups: []string{group}}).ID
			if _, err := addMember(t, db, create(t, db, "local:of-"+name).ID, "", group); err != nil {
				t.Fatal(err)
			}
			uploads["group-member:"+name] = service(t, db, "group-member-"+name, Limit{Groups: []string{"local:of-" + name}}).ID
			uploads["then-group:"+name] = service(t, db, "then-group-"+name, Limit{Users: []string{all["l1"]}}).ID
			groups["then-group:"+name] = group
			uploads["then-old-group:"+name], groups["then-old-group:"+name] = uploads["then-group:"+name], prefix+"old-"+name
		}
		if _, err := addMember(t, db, create(t, db, "local:old-"+name).ID, id, ""); err != nil {
			t.Fatal(err)
		}
		uploads["then-old-member:"+name], groups["then-old-member:"+name] = uploads["then-user:"+name], "local:old-"+name
	}
	for name, uploader := range uploads {
		kind, who, _ := strings.Cut(name, ":")
		then, thenGroups := []string{}, []string{}
		if kind == "then-user" {
			then = append(then, all[who])
		}
		if g := groups[name]; g != "" {
			thenGroups = append(thenGroups, g)
		}
		state := "PENDING_RELEASE"
		if strings.HasPrefix(kind, "then-old-") { // no open file and no service account has these groups
			state = "EXPIRED"
		}
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_users, responsible_groups)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), $5, now(), $3, $4)`, name, uploader, then, thenGroups, state); err != nil {
			t.Fatal(err)
		}
	}
	identified := func(name string) User {
		t.Helper()
		if sources[name[:1]] == "" || len(name) > 2 {
			return identifyLocal(t, db, all[name])
		}
		tk := token(name)
		if name[1] != '0' {
			tk.Email = name + "@x"
		}
		if name == "s4" {
			tk = s4
		}
		u, err := Identify(t.Context(), db, tk, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	check := func(name, unknown string) {
		t.Helper()
		u := identified(name)
		list := strings.Fields(releasable(t, db, u))
		for upload := range uploads {
			kind, who, _ := strings.Cut(upload, ":")
			f, err := ReadFile(t.Context(), db, upload)
			if err != nil {
				t.Fatal(err)
			}
			got, listed := u.WhyOwn(f), slices.Contains(list, upload)
			if listed != (got == "") {
				t.Errorf("%s and %s: %q, but in the list %v", name, upload, got, listed)
			}
			if got == OwnAccount {
				continue // see TestOwnUploadOfAnotherAccount
			}
			people := []string{who}
			if strings.HasPrefix(kind, "then-") {
				people = append(people, "l1") // who is responsible now
			}
			want := slices.ContainsFunc(people, func(p string) bool { return slices.Contains(strings.Fields(unknown), p) })
			if (got == OwnUnknown) != want {
				t.Errorf("%s and %s: %q, want unknown %v", name, upload, got, want)
			}
		}
	}
	const sso, local = "s0 s1 s2 s3 s4", "l0 l1 as-s2 was-s3 as-s4"
	for name, unknown := range map[string]string{
		"s1":     "d0 l0",
		"s0":     "d0 d1 c0 c1 " + local,
		"s2":     "d0",    // The same if as-s2 is somebody else with a shared address. That is a known limit.
		"s3":     "d0 l0", // only an earlier address is the same
		"s4":     "d0 l0",
		"d1":     "s0 l0",
		"d0":     "c0 c1 " + sso + " " + local,
		"c1":     "s0 d0 l0",
		"c0":     "s0 d0 l0", // separate, so as if it had an address
		"l1":     "s0 d0",
		"l0":     "d0 d1 c0 c1 " + sso,
		"as-s2":  "d0",
		"was-s3": "s0 d0",
		"as-s4":  "s0 d0",
	} {
		check(name, unknown)
	}

	// With one provider and local users, nobody counts.
	if _, err := db.Exec(t.Context(), "UPDATE sources SET claim = NULL WHERE issuer <> 'sso'"); err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Fields(sso + " " + local) {
		check(name, "")
	}
}
