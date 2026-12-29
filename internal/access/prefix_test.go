package access_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

func TestSourceOf(t *testing.T) {
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, former_prefix) VALUES ('https://sso', '', NULL), ('https://first', 'first:', NULL), ('https://gone', NULL, 'gone:')"); err != nil {
		t.Fatal(err)
	}
	var prefixes []string
	if err := db.QueryRow(t.Context(), "SELECT "+Prefixes).Scan(&prefixes); err != nil {
		t.Fatal(err)
	}
	var none bool
	if err := db.QueryRow(t.Context(), "SELECT "+SourceOfSQL("NULL::text")+" IS NULL").Scan(&none); err != nil || !none {
		t.Errorf("no group has a source, %v", err)
	}
	for group, want := range map[string]string{
		"ops": "", "first": "", "first:": "first:", "first:ops": "first:", "first:a:b": "first:", "First:ops": "", " first:ops": "", "other:ops": "", "a:first:ops": "", ":first:ops": "", ":": "", "firsts:ops": "",
	} {
		var inSQL string
		if err := db.QueryRow(t.Context(), "SELECT "+SourceOfSQL("$1::text"), group).Scan(&inSQL); err != nil {
			t.Fatal(err)
		}
		if got := SourceOf(group, prefixes); got != want || inSQL != want {
			t.Errorf("%q: %q in Go, %q in SQL, want %q", group, got, inSQL, want)
		}
	}
}

// Two providers. Neither can name a group of the other one, and what is not known about one says nothing about the other.
func TestGroupsOfTwoProviders(t *testing.T) {
	db := dbtest.New(t)
	const sso, first, claim = "https://sso", "https://first", "sub"
	inUse := func(issuers ...string) {
		t.Helper()
		if _, err := db.Exec(t.Context(), "UPDATE sources SET claim = CASE WHEN issuer = ANY ($1) THEN $2 END", issuers, claim); err != nil {
			t.Fatal(err)
		}
	}
	user := func(issuer, name string, groups []string) User {
		t.Helper()
		token := auth.Token{Issuer: issuer, Claim: claim, Subject: name, Email: name + "@sso", Groups: groups} // for the other rule, see TestGroupsAndAddresses
		if issuer == first {
			token.Prefix, token.Email = "first:", name+"@first"
		}
		u, err := Identify(t.Context(), db, token, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	start(t, db, provider(sso, ""), provider(first, "first:"))
	me, bob := user(sso, "me", nil).ID, user(first, "bob", nil).ID
	for _, tt := range []struct {
		issuer      string
		names, want []string
	}{
		{sso, []string{"ops", "first:ops", "First:ops", " \tfirst:ops", "other:ops", "first"}, []string{"first", "ops", "other:ops"}},
		{sso, []string{"first:ops"}, []string{}},
		{sso, nil, nil},
		{first, []string{"first:ops", "ops", "other:ops"}, []string{"first:ops"}},
	} {
		u := user(tt.issuer, "names", tt.names)
		slices.Sort(u.Directory)
		if !slices.Equal(u.Directory, tt.want) || (u.Directory == nil) != (tt.want == nil) || slices.ContainsFunc(u.Groups, func(g string) bool { return g != Everyone && !slices.Contains(tt.want, g) }) {
			t.Errorf("%s, %q: %q, all %q, want %q", tt.issuer, tt.names, u.Directory, u.Groups, tt.want)
		}
	}

	var withOps, withFirst Group
	change(t, db, func(tx pgx.Tx) (err error) {
		if withOps, err = RegisterGroup(t.Context(), tx, "local:with-ops", "", operator); err != nil {
			return err
		}
		withFirst, err = RegisterGroup(t.Context(), tx, "local:with-first", "", operator)
		return err
	})
	for group, member := range map[string]string{withOps.ID: "ops", withFirst.ID: "first:ops"} {
		if _, err := addMember(t, db, group, "", member); err != nil {
			t.Fatal(err)
		}
	}
	desk, home, rob := localUser(t, db, "desk", me), localUser(t, db, "home", bob), localUser(t, db, "rob", "")
	for _, u := range []string{me, bob, desk, home, rob} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: u}); err != nil {
			t.Fatal(err)
		}
	}
	accounts := map[string]string{"ops": "ops", "with-ops": "local:with-ops", "first": "first:ops", "with-first": "local:with-first"}
	for name, group := range accounts {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, responsible_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', $3, 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, service(t, db, name, Limit{Groups: []string{group}}).ID, []string{group}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, u User, want string) {
		t.Helper()
		if got := releasable(t, db, u); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
		for name := range accounts {
			if f, err := ReadFile(t.Context(), db, name); err != nil || u.CanRelease(f) != slices.Contains(strings.Fields(want), name) {
				t.Errorf("%s: %s alone is not the same as in the list, %v", what, name, err)
			}
		}
	}
	const all, ofSSO, ofFirst = "first ops with-first with-ops", "ops with-ops", "first with-first"
	check("somebody else", identifyLocal(t, db, rob), all)
	check("no groups in the token", user(sso, "me", nil), ofFirst)
	check("no groups in the token of the other provider", user(first, "bob", nil), ofSSO)
	check("a connected account without groups", identifyLocal(t, db, desk), ofFirst)
	check("a connected account of the other provider without groups", identifyLocal(t, db, home), ofSSO)
	check("in no group", user(sso, "me", []string{}), all)

	inUse(sso)
	check("the provider with the prefix is not in use", identifyLocal(t, db, rob), ofSSO)
	inUse(first)
	check("the provider without a prefix is not in use", identifyLocal(t, db, rob), ofFirst)
	inUse(sso, first)

	rules := map[string][]string{"ops": {"a"}, "first:ops": {"b"}}
	for _, group := range []string{"ops", "first:ops"} {
		if _, err := grant(t, db, NewGrant{Role: "auditor", Group: group}); err != nil {
			t.Fatal(err)
		}
	}
	for from, want := range map[string]string{
		sso:   "[auditor: ops member of local:with-ops: ops policy rule a: ops]",
		first: "[auditor: first:ops member of local:with-first: first:ops policy rule b: first:ops]",
	} {
		undo := errors.New("only to look")
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			m, err := Replace(t.Context(), tx, from, "https://new", rules, operator)
			if err != nil {
				return err
			}
			if got := fmt.Sprint(m.Groups); got != want {
				t.Errorf("replace %s: %s, want %s", from, got, want)
			}
			return undo
		}); !errors.Is(err, undo) {
			t.Error(err)
		}
	}

	// The files are from before, so those of the replaced provider are away. The other one is as before.
	change(t, db, func(tx pgx.Tx) error {
		g, err := RegisterGroup(t.Context(), tx, "local:only-carl", "", operator)
		if err != nil {
			return err
		}
		_, err = AddMember(t.Context(), tx, g.ID, localUser(t, db, "carl", ""), "", operator)
		return err
	})
	accounts["only-carl"] = "local:only-carl"
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('only-carl', $1, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, service(t, db, "only-carl", Limit{Groups: []string{"local:only-carl"}}).ID); err != nil {
		t.Fatal(err)
	}
	replaceSource(t, db, first, "https://new")
	inUse(sso, "https://new")
	check("replaced", identifyLocal(t, db, rob), "only-carl ops with-ops")
	check("replaced, no groups in a token", user(sso, "me", nil), "only-carl")

	replaceSource(t, db, sso, "https://newer")
	inUse("https://newer", "https://new")
	check("both replaced", identifyLocal(t, db, rob), "only-carl")
}

// What is not known about the groups of a provider does not change the rules for addresses, and the other way round.
func TestGroupsAndAddresses(t *testing.T) {
	db := dbtest.New(t)
	const sso, first, claim = "https://sso", "https://first", "sub"
	user := func(issuer, name, address string, groups []string) User {
		t.Helper()
		token := auth.Token{Issuer: issuer, Claim: claim, Subject: name, Email: address, Groups: groups}
		token.Prefix = map[string]string{first: "first:", "https://third": "third:"}[issuer]
		u, err := Identify(t.Context(), db, token, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	start(t, db, provider(sso, ""), provider(first, "first:"))
	ada, adaFirst := user(sso, "ada", "ada@x", nil).ID, user(first, "ada", "ada@x", nil).ID
	bob, bobFirst := user(sso, "bob", "bob@x", []string{"with-bob"}).ID, user(first, "bob", "bob@first", nil).ID
	mute, muteFirst := user(sso, "mute", "", []string{"with-mute"}).ID, user(first, "mute", "", nil).ID
	desk := localUser(t, db, "desk", ada)
	for _, id := range []string{ada, bobFirst, muteFirst, desk} {
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: id}); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{"by-ada": ada, "by-ada-first": adaFirst, "by-bob": bob, "by-mute": mute}
	for name, groups := range map[string][]string{
		"of-ops": {"ops"}, "of-first": {"first:ops"}, "of-bob": {"with-bob"}, "of-mute": {"with-mute"}, "of-mute-and-first": {"with-mute", "first:ops"},
	} {
		files[name] = service(t, db, name, Limit{Groups: groups}).ID
	}
	for name, uploader := range files {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, u User, want map[string]Own) {
		t.Helper()
		list := strings.Fields(releasable(t, db, u))
		for name := range files {
			f, err := ReadFile(t.Context(), db, name)
			if err != nil {
				t.Fatal(err)
			}
			if got := u.WhyOwn(f); got != want[name] || slices.Contains(list, name) != (got == "") {
				t.Errorf("%s, %s: %q, want %q, in the list %v", what, name, got, want[name], slices.Contains(list, name))
			}
		}
	}

	// The groups of both accounts are unknown: her own ones, and those of the account with the same address.
	check("same address", user(sso, "ada", "ada@x", nil), map[string]Own{
		"by-ada": OwnAccount, "of-ops": OwnAccount, "of-bob": OwnAccount, "of-mute": OwnAccount, "of-mute-and-first": OwnAccount,
		"by-ada-first": OwnAddress, "of-first": OwnAddress,
		"by-mute": OwnUnknown, // for the account at the other provider
	})
	// The groups of the other provider do not count, but a member without an address does.
	check("another address", user(first, "bob", "bob@first", nil), map[string]Own{
		"of-first": OwnAccount, "of-mute-and-first": OwnAccount, "by-mute": OwnUnknown, "of-mute": OwnUnknown,
	})
	check("no address", user(first, "mute", "", nil), map[string]Own{
		"of-first": OwnAccount, "of-mute-and-first": OwnAccount, "by-ada": OwnUnknown, "by-bob": OwnUnknown, "of-bob": OwnUnknown, "by-mute": OwnUnknown, "of-mute": OwnUnknown,
	})

	if _, err := db.Exec(t.Context(), "UPDATE sources SET claim = NULL WHERE issuer = $1", first); err != nil {
		t.Fatal(err)
	}
	check("the other provider is not in use", user(sso, "ada", "ada@x", nil), map[string]Own{
		"by-ada": OwnAccount, "of-ops": OwnAccount, "of-bob": OwnAccount, "of-mute": OwnAccount, "of-mute-and-first": OwnAccount,
		"by-ada-first": OwnSource, "of-first": OwnSource,
	})
	if _, err := db.Exec(t.Context(), "UPDATE sources SET claim = CASE WHEN issuer = $1 THEN $2 END", first, claim); err != nil {
		t.Fatal(err)
	}
	check("connected with an account that is not in use", identifyLocal(t, db, desk), map[string]Own{
		"by-ada": OwnAccount, "of-ops": OwnAccount, "of-bob": OwnAccount, "of-mute": OwnAccount, "of-mute-and-first": OwnAccount,
		"by-ada-first": OwnAddress, "of-first": OwnAddress, "by-bob": OwnSource, "by-mute": OwnSource,
	})

	// Her third account is at a provider in use, so for somebody else without an address, this is the reason.
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://third', 'third:', $1)", claim); err != nil {
		t.Fatal(err)
	}
	user("https://third", "ada", "ada@x", []string{})
	files = map[string]string{"by-mute-first": muteFirst, "by-bob-first": bobFirst}
	for name, uploader := range files {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	check("a third account", identifyLocal(t, db, desk), map[string]Own{"by-mute-first": OwnUnknown, "by-bob-first": OwnConnection})
}

// Two accounts from two providers belong to one person. Each provider counts for the files of the other one, so a list has to
// ask for both. Either the accounts have no address, or the uploaders.
func TestAccountsOfTwoProviders(t *testing.T) {
	t.Run("accounts without an address", func(t *testing.T) { accountsOfTwoProviders(t, "", "uploader@x") })
	t.Run("uploaders without an address", func(t *testing.T) { accountsOfTwoProviders(t, "ada@y", "") })
}

func accountsOfTwoProviders(t *testing.T, account, uploader string) {
	t.Helper()
	db := dbtest.New(t)
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://sso', '', 'sub'), ('https://first', 'first:', 'sub')"); err != nil {
		t.Fatal(err)
	}
	var locals []string
	for issuer, prefix := range map[string]string{"https://sso": "", "https://first": "first:"} {
		user := func(name, address string) string {
			t.Helper()
			u, err := Identify(t.Context(), db, auth.Token{Issuer: issuer, Claim: "sub", Prefix: prefix, Subject: name, Email: address, Groups: []string{}}, false)
			if err != nil {
				t.Fatal(err)
			}
			return u.ID
		}
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, issuer, user("uploader", uploader)); err != nil {
			t.Fatal(err)
		}
		local, address, other := localUser(t, db, "local-"+strings.TrimPrefix(issuer, "https://"), ""), "ada@x", user("ada", account)
		change(t, db, func(tx pgx.Tx) error {
			_, err := ChangeLocalUser(t.Context(), tx, local, LocalUserChange{Email: &address, SamePerson: &other}, operator)
			return err
		})
		if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: local}); err != nil {
			t.Fatal(err)
		}
		locals = append(locals, local)
	}
	for _, local := range locals {
		u := identifyLocal(t, db, local)
		if list := releasable(t, db, u); list != "" {
			t.Errorf("%s: in the list: %s", u.Name, list)
		}
		for _, file := range []string{"https://sso", "https://first"} {
			if f, err := ReadFile(t.Context(), db, file); err != nil || u.WhyOwn(f) != OwnUnknown {
				t.Errorf("%s, a file from %s: %q, %v", u.Name, file, u.WhyOwn(f), err)
			}
		}
	}
}

// The prefix belongs to the provider, and only a command passes it on.
func TestProviderWithAnotherPrefix(t *testing.T) {
	db := dbtest.New(t)
	p := Provider{Issuer: "https://first", Claim: "sub", Prefix: "first:"}
	token := auth.Token{Issuer: p.Issuer, Claim: p.Claim, Prefix: p.Prefix, Subject: "bob", Groups: []string{"first:ops"}}
	use := func(p Provider) error { return UseProvider(t.Context(), db, &p) }
	if err := use(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(t.Context(), db, token, false); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "other:"} {
		if other := (*PrefixError)(nil); !errors.As(use(Provider{Issuer: p.Issuer, Claim: p.Claim, Prefix: prefix}), &other) || other.Remembered != p.Prefix {
			t.Errorf("%q: %v", prefix, other)
		}
		if _, err := Identify(t.Context(), db, token, false); !errors.Is(err, ErrNoSource) {
			t.Errorf("%q: signed in, %v", prefix, err)
		}
	}
	if other := (*SourceError)(nil); !errors.As(use(Provider{Issuer: "https://second", Claim: "sub", Prefix: p.Prefix}), &other) || other.Expected != p.Issuer {
		t.Errorf("another provider with this prefix: %v", other)
	}
	if err := use(p); err != nil {
		t.Errorf("as before: %v", err)
	}
	if u, err := Identify(t.Context(), db, token, false); err != nil || !slices.Equal(u.Directory, token.Groups) {
		t.Errorf("as before: %q, %v", u.Directory, err)
	}
}
