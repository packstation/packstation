package access_test

import (
	"context"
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

// The file of somebody whose identity provider is not in use counts as an own upload of everybody, because they can have
// another account now. The check for one file and the condition for lists are written separately.
func TestSourceNotInUse(t *testing.T) {
	db := dbtest.New(t)
	const sso, claim = "https://sso", "sub"
	if err := UseProvider(t.Context(), db, &Provider{Issuer: sso, Claim: claim, Prefix: ""}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://first', 'first:', NULL)"); err != nil {
		t.Fatal(err)
	}
	ada := identify(t, db, auth.Token{Claim: claim, Subject: "ada", Groups: []string{"ops"}}).ID
	jane, rob, boss := localUser(t, db, "jane", ""), localUser(t, db, "rob", ""), localUser(t, db, "boss", "")
	for name, member := range map[string][2]string{"local:with-ada": {ada}, "local:with-ops": {"", "ops"}, "local:with-jane": {jane}} {
		if _, err := addMember(t, db, create(t, db, name).ID, member[0], member[1]); err != nil {
			t.Fatal(err)
		}
	}
	create(t, db, "local:empty")
	for _, n := range []NewGrant{{Role: "releaser", UserID: rob}, {Role: "releaser", UserID: boss}, {Role: "test:release-own", UserID: boss}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(name, uploader string, at Limit) {
		t.Helper()
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_groups, responsible_users)
			VALUES ($1, $2, '{}', 'f', '{central}', now(), 'PENDING_RELEASE', now(), $3, $4)`, name, uploader, append([]string{}, at.Groups...), append([]string{}, at.Users...)); err != nil {
			t.Fatal(err)
		}
	}
	insert("ada", ada, Limit{})
	insert("jane", jane, Limit{})
	for name, who := range map[string]Limit{
		"for-ada": {Users: []string{jane, ada}}, "for-jane": {Users: []string{jane}}, "for-ops": {Groups: []string{"ops"}}, "for-empty": {Groups: []string{"local:empty"}},
		"for-with-ada": {Groups: []string{"local:with-ada"}}, "for-with-ops": {Groups: []string{"local:empty", "local:with-ops"}}, "for-with-jane": {Groups: []string{"local:with-jane"}},
	} {
		insert(name, service(t, db, name, who).ID, Limit{})
	}
	insert("was-for-ada", service(t, db, "was-for-ada", Limit{Users: []string{jane}}).ID, Limit{Users: []string{ada}})
	insert("was-for-ops", service(t, db, "was-for-ops", Limit{Users: []string{jane}}).ID, Limit{Groups: []string{"ops"}})
	const all = "ada for-ada for-empty for-jane for-ops for-with-ada for-with-jane for-with-ops jane was-for-ada was-for-ops"

	check := func(name, want string) {
		t.Helper()
		var away, own []string
		r := identifyLocal(t, db, rob)
		for _, id := range strings.Fields(all) {
			f, err := ReadFile(t.Context(), db, id)
			if err != nil {
				t.Fatal(err)
			}
			if r.WhyOwn(f) == OwnSource {
				away = append(away, id)
			}
			if !r.CanRelease(f) {
				own = append(own, id)
			}
		}
		listed := strings.Fields(releasable(t, db, r))
		hidden := slices.DeleteFunc(strings.Fields(all), func(id string) bool { return slices.Contains(listed, id) })
		if got := strings.Join(away, " "); got != want || strings.Join(own, " ") != want || strings.Join(hidden, " ") != want {
			t.Errorf("%s: one by one %q, not releasable %q, not in the list %q, want %q", name, got, own, hidden, want)
		}
		if got := releasable(t, db, identifyLocal(t, db, boss)); got != all {
			t.Errorf("%s: with the role for own uploads: %q", name, got)
		}
	}
	const people, everything = "ada for-ada for-with-ada was-for-ada", "ada for-ada for-ops for-with-ada for-with-ops was-for-ada was-for-ops"
	for _, tt := range []struct {
		name  string
		p     *Provider
		other string // the issuer that the database belongs to
		want  string
	}{
		{"in use", &Provider{Issuer: sso, Claim: claim, Prefix: ""}, "", ""},
		{"another claim: other people, the same groups", &Provider{Issuer: sso, Claim: "oid", Prefix: ""}, "", people},
		{"in use again", &Provider{Issuer: sso, Claim: claim, Prefix: ""}, "", ""},
		{"another provider", &Provider{Issuer: "https://new", Claim: claim, Prefix: ""}, sso, everything},
		{"the first one is back", &Provider{Issuer: sso, Claim: claim, Prefix: ""}, "", ""},
		{"no provider", nil, "", everything},
	} {
		err := UseProvider(t.Context(), db, tt.p)
		if other := (*SourceError)(nil); errors.As(err, &other) != (tt.other != "") || other != nil && *other != (SourceError{tt.other, tt.p.Issuer}) || other == nil && err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		check(tt.name, tt.want)
	}

	// Whoever is responsible by accident of an old member can be removed. Without a row, nothing is known about a source.
	var member string
	if err := db.QueryRow(t.Context(), "SELECT m.id FROM group_members m WHERE m.user_id = $1", ada).Scan(&member); err != nil {
		t.Fatal(err)
	}
	var group string
	if err := db.QueryRow(t.Context(), "SELECT id FROM groups WHERE name = 'local:with-ada'").Scan(&group); err != nil {
		t.Fatal(err)
	}
	if err := removeMember(t, db, group, member); err != nil {
		t.Fatal(err)
	}
	check("ada is not in the group any more", strings.Replace(everything, "for-with-ada ", "", 1))
	dbtest.AsOwner(t, db, "DELETE FROM sources WHERE issuer = $1", sso)
	check("the source is unknown", strings.Replace(everything, "for-with-ada ", "", 1))
}

// A provider belongs to the database from the first sign-in on, not from the first start.
func TestFirstSignInRemembersTheProvider(t *testing.T) {
	db := dbtest.New(t)
	for _, issuer := range []string{"https://mistake", "https://sso"} {
		if err := UseProvider(t.Context(), db, &Provider{Issuer: issuer, Claim: "sub", Prefix: ""}); err != nil {
			t.Fatal(err)
		}
	}
	sub, oid := auth.Token{Claim: "sub", Subject: "ada"}, auth.Token{Claim: "oid", Subject: "ada"}
	first := identify(t, db, sub)
	if other := (*SourceError)(nil); !errors.As(UseProvider(t.Context(), db, &Provider{Issuer: "https://mistake", Claim: "sub", Prefix: ""}), &other) {
		t.Error("two providers for the same groups")
	}
	if err := UseProvider(t.Context(), db, &Provider{Issuer: "https://sso", Claim: "oid", Prefix: ""}); err != nil {
		t.Fatal(err)
	}
	// The same text in another claim is somebody else.
	u := identify(t, db, oid)
	if u.ID == first.ID || identify(t, db, oid).ID != u.ID {
		t.Error("the claim does not count")
	}
	if err := UseProvider(t.Context(), db, &Provider{Issuer: "https://sso", Claim: "sub", Prefix: ""}); err != nil {
		t.Fatal(err)
	}
	if identify(t, db, sub).ID != first.ID {
		t.Error("the claim is back, but not the user")
	}
}

// Two servers can start with different providers before anybody has signed in. The first user decides.
func TestIdentifyWithTwoProviders(t *testing.T) {
	db := dbtest.New(t)
	first, second := Provider{Issuer: "https://sso", Claim: "sub", Prefix: ""}, Provider{Issuer: "https://second", Claim: "sub", Prefix: ""} // identify uses the first
	token := func(p Provider, claim string) auth.Token {
		return auth.Token{Issuer: p.Issuer, Claim: claim, Subject: "ada", Groups: []string{"ops"}}
	}
	for _, p := range []Provider{first, second} {
		if err := UseProvider(t.Context(), db, &p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := grant(t, db, NewGrant{Role: "releaser", Group: "ops"}); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, token auth.Token) {
		t.Helper()
		if u, err := Identify(t.Context(), db, token, false); !errors.Is(err, ErrNoSource) || len(u.Permissions) != 0 {
			t.Errorf("%s: %+v, %v", what, u, err)
		}
	}
	ada := identify(t, db, token(first, "sub")).ID
	refused("the other provider", token(second, "sub"))
	refused("another claim", token(first, "oid"))
	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM users").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d users, %v", n, err)
	}
	// A server that was started before still accepts its tokens.
	if err := UseProvider(t.Context(), db, nil); err != nil {
		t.Fatal(err)
	}
	refused("turned off", token(first, "sub"))
	if err := UseProvider(t.Context(), db, &first); err != nil {
		t.Fatal(err)
	}
	if u := identify(t, db, token(first, "sub")); u.ID != ada {
		t.Errorf("back again: %s, want %s", u.ID, ada)
	}
}

// The same provider with a new address. Nobody can check that it is the same one, so a file is away until its people have
// signed in again.
func TestMoveSource(t *testing.T) {
	db := dbtest.New(t)
	const from, to, claim = "https://sso", "https://new", "sub"
	if err := UseProvider(t.Context(), db, &Provider{Issuer: from, Claim: claim, Prefix: ""}); err != nil {
		t.Fatal(err)
	}
	token := func(issuer, name string) auth.Token {
		return auth.Token{Issuer: issuer, Claim: claim, Subject: name, Groups: []string{"ops"}}
	}
	ada, eve := identify(t, db, token(from, "ada")).ID, identify(t, db, token(from, "eve")).ID
	jane, rob := localUser(t, db, "jane", ""), localUser(t, db, "rob", "")
	if _, err := grant(t, db, NewGrant{Role: "releaser", UserID: rob}); err != nil {
		t.Fatal(err)
	}
	if _, err := addMember(t, db, create(t, db, "local:eve").ID, eve, ""); err != nil {
		t.Fatal(err)
	}
	for name, uploader := range map[string]string{
		"ada": ada, "eve": eve, "jane": jane, "for-ada": service(t, db, "for-ada", Limit{Users: []string{ada}}).ID,
		"for-eve": service(t, db, "for-eve", Limit{Groups: []string{"local:eve"}}).ID, "for-ops": service(t, db, "for-ops", Limit{Groups: []string{"ops"}}).ID,
	} {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', now(), 'PENDING_RELEASE', now())`, name, uploader); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{ada, jane} {
		if _, err := db.Exec(t.Context(), "INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at) VALUES (sha256($1::bytea), $2, '', now(), now(), now(), now())", []byte(user), user); err != nil {
			t.Fatal(err)
		}
	}
	list := func(name, want string) {
		t.Helper()
		if got := releasable(t, db, identifyLocal(t, db, rob)); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	list("before", "ada eve for-ada for-eve for-ops jane")

	move := func(from, to string) (m Moved, err error) {
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) { m, err = Move(t.Context(), tx, from, to, operator); return err })
		return m, err
	}
	for _, tt := range []struct {
		from, to string
		want     error
	}{{"https://other", to, ErrUnknownSource}, {from, from, ErrSourceExists}, {Local, to, ErrUnknownSource}, {from, Local, ErrSourceExists}} {
		if _, err := move(tt.from, tt.to); !errors.Is(err, tt.want) {
			t.Errorf("%s to %s: %v", tt.from, tt.to, err)
		}
	}
	list("refused", "ada eve for-ada for-eve for-ops jane")
	if m, err := move(from, to); err != nil || m.Users != 2 || m.Sessions != 1 || m.Groups != nil {
		t.Fatalf("moved %+v, %v", m, err)
	}
	var left string
	if err := db.QueryRow(t.Context(), "SELECT string_agg(user_id, ' ') FROM sessions").Scan(&left); err != nil || left != jane {
		t.Errorf("sessions of %q are left, %v", left, err)
	}
	var details string
	if err := db.QueryRow(t.Context(), "SELECT details::text FROM audit_events WHERE action = 'identity_provider.move'").Scan(&details); err != nil ||
		details != `{"users": 2, "issuer": "https://new", "ended_sessions": 1, "previous_issuer": "https://sso"}` {
		t.Errorf("event %s, %v", details, err)
	}

	// The server still runs with the old address.
	for _, name := range []string{"ada", "somebody-new"} {
		if u, err := Identify(t.Context(), db, token(from, name), false); !errors.Is(err, ErrNoSource) {
			t.Errorf("%s with the old address: %+v, %v", name, u, err)
		}
	}
	list("before the restart", "jane")
	if err := UseProvider(t.Context(), db, &Provider{Issuer: to, Claim: claim, Prefix: ""}); err != nil {
		t.Fatal(err)
	}
	list("after the restart", "jane") // for-ops too: at another provider, nobody would come back
	if u, err := Identify(t.Context(), db, token(to, "ada"), false); err != nil || u.ID != ada {
		t.Errorf("ada is %s, %v", u.ID, err)
	}
	list("ada is back", "ada for-ada for-ops jane")
	if u, err := Identify(t.Context(), db, token(to, "eve"), true); err != nil || u.ID != eve {
		t.Errorf("eve is %s, %v", u.ID, err)
	}
	list("all are back", "ada eve for-ada for-eve for-ops jane")
}

// A browser signs in while the command runs. Its session has the refresh token of the old address.
func TestMoveSourceDuringASignIn(t *testing.T) {
	for name, move := range map[string]func(context.Context, pgx.Tx) (Moved, error){
		"move": func(ctx context.Context, tx pgx.Tx) (Moved, error) {
			return Move(ctx, tx, "https://sso", "https://new", operator)
		},
		"replace": func(ctx context.Context, tx pgx.Tx) (Moved, error) {
			return Replace(ctx, tx, "https://sso", "https://new", nil, operator)
		},
	} {
		db := dbtest.New(t)
		if err := UseProvider(t.Context(), db, &Provider{Issuer: "https://sso", Claim: "sub", Prefix: ""}); err != nil {
			t.Fatal(err)
		}
		ada := identify(t, db, auth.Token{Claim: "sub", Subject: "ada"}).ID
		signIn, err := db.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer signIn.Rollback(context.Background()) //nolint:errcheck // done before, if the test has passed
		for _, q := range []string{"SELECT FROM users WHERE id = $1 FOR SHARE", "INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at) VALUES ('x', $1, '', now(), now(), now(), now())"} {
			if _, err := signIn.Exec(t.Context(), q, ada); err != nil {
				t.Fatal(err)
			}
		}
		moved := make(chan error, 1)
		go func() {
			moved <- pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
				m, err := move(t.Context(), tx)
				if err == nil && m.Sessions != 1 {
					err = fmt.Errorf("ended %d sessions", m.Sessions)
				}
				return err
			})
		}()
		waitForLock(t, db, name+" does not wait for the sign-in")
		if err := signIn.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-moved; err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Another provider gets the names of the groups. The groups can have other members there, so the files from before stay
// away, and only the files from then on count.
func TestReplaceSource(t *testing.T) {
	db := dbtest.New(t)
	const from, to, claim = "https://sso", "https://new", "sub"
	use := func(issuer string) error {
		return UseProvider(t.Context(), db, &Provider{Issuer: issuer, Claim: claim, Prefix: ""})
	}
	token := func(issuer, name string) auth.Token {
		return auth.Token{Issuer: issuer, Claim: claim, Subject: name, Groups: []string{"ops"}}
	}
	replace := func(from, to string) (m Moved, err error) {
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
			m, err = Replace(t.Context(), tx, from, to, map[string][]string{"ops": {"b", "a"}, "local:team": {"a"}}, operator)
			return err
		})
		return m, err
	}
	if err := use(from); err != nil {
		t.Fatal(err)
	}
	ada, jane, rob := identify(t, db, token(from, "ada")).ID, localUser(t, db, "jane", ""), localUser(t, db, "rob", "")
	for _, n := range []NewGrant{{Role: "releaser", UserID: rob}, {Role: "auditor", Group: "ops"}, {Role: "admin", UserID: ada}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := addMember(t, db, create(t, db, "local:team").ID, "", "ops"); err != nil {
		t.Fatal(err)
	}
	onFile, onAccount, team := service(t, db, "on-file", Limit{Users: []string{jane}}).ID, service(t, db, "on-account", Limit{Groups: []string{"ops"}}).ID, service(t, db, "team", Limit{Groups: []string{"local:team"}}).ID
	upload := func(when string) {
		t.Helper()
		for name, uploader := range map[string]string{"ada": ada, "jane": jane, "file": onFile, "account": onAccount, "team": team} {
			groups := []string{}
			if name == "file" {
				groups = []string{"ops"}
			}
			if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, responsible_groups, filename, requested_destinations, created_at, state, state_changed_at)
				VALUES ($1, $2, '{}', $3, 'f', '{central}', clock_timestamp(), 'PENDING_RELEASE', now())`, when+"-"+name, uploader, groups); err != nil {
				t.Fatal(err)
			}
		}
	}
	list := func(what, want string) {
		t.Helper()
		if got := releasable(t, db, identifyLocal(t, db, rob)); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	upload("1")
	list("before", "1-account 1-ada 1-file 1-jane 1-team")
	if _, err := db.Exec(t.Context(), "INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at) VALUES ('x', $1, '', now(), now(), now(), now())", ada); err != nil {
		t.Fatal(err)
	}

	if _, err := replace(to, from); !errors.Is(err, ErrUnknownSource) {
		t.Errorf("from an unknown one: %v", err)
	}
	if _, err := replace(from, from); !errors.Is(err, ErrSourceExists) {
		t.Errorf("the same twice: %v", err)
	}
	m, err := replace(from, to)
	if err != nil || m.Users != 1 || m.Sessions != 1 || fmt.Sprint(m.Groups) != "[auditor: ops member of local:team: ops policy rule a: ops policy rule b: ops]" {
		t.Fatalf("replaced %+v, %v", m, err)
	}
	var details string
	if err := db.QueryRow(t.Context(), "SELECT details::text FROM audit_events WHERE action = 'identity_provider.replace'").Scan(&details); err != nil ||
		details != `{"users": 1, "groups": ["auditor: ops", "member of local:team: ops", "policy rule a: ops", "policy rule b: ops"], "issuer": "https://new", "ended_sessions": 1, "previous_issuer": "https://sso", "blocked_user_ids": [], "service_accounts": ["on-account", "team"]}` {
		t.Errorf("event %s, %v", details, err)
	}
	refused := func(what, issuer string) {
		t.Helper()
		if u, err := Identify(t.Context(), db, token(issuer, "ada"), false); !errors.Is(err, ErrNoSource) {
			t.Errorf("%s: %+v, %v", what, u, err)
		}
	}
	refused("the old one", from)
	if other := (*SourceError)(nil); !errors.As(use(from), &other) || other.Expected != to {
		t.Errorf("the old one is configured: %v", other)
	}
	refused("the old one is configured", from)
	list("the old one is configured", "1-jane")

	if err := use(to); err != nil {
		t.Fatal(err)
	}
	upload("2")
	list("the new one", "1-jane 2-file 2-jane") // the other two wait for a confirmation, see TestConfirm
	again, err := Identify(t.Context(), db, token(to, "ada"), false)
	if err != nil || again.ID == ada || again.Can(AccessManage) || !again.Can(AuditRead) {
		t.Errorf("the same user ID at the new one: %+v, %v", again, err)
	}
	refused("the old one still", from)

	// Without the flag, the old one is known. It gets back only what it has lost to another one.
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, to, from, operator); return err }); !errors.Is(err, ErrSourceExists) {
		t.Errorf("a move back: %v", err)
	}
	if _, err := replace(from, "https://third"); !errors.Is(err, ErrUnknownSource) {
		t.Errorf("from the one that has lost them: %v", err)
	}
	if _, err := replace(to, Local); !errors.Is(err, ErrSourceExists) {
		t.Errorf("to local users: %v", err)
	}
	if m, err := replace(to, from); err != nil || m.Users != 1 {
		t.Fatalf("back: %+v, %v", m, err)
	}
	if err := use(from); err != nil {
		t.Fatal(err)
	}
	upload("3")
	list("back", "1-ada 1-jane 2-ada 2-jane 3-ada 3-file 3-jane")
	if u := identify(t, db, token(from, "ada")); u.ID != ada || !u.Can(AccessManage) {
		t.Errorf("back: %+v", u)
	}
	refused("the one that was tried", to)
}

func replaceSource(t *testing.T, db *pgxpool.Pool, from, to string) {
	t.Helper()
	change(t, db, func(tx pgx.Tx) error { _, err := Replace(t.Context(), tx, from, to, nil, operator); return err })
}

// The first token from the new address removes the mark. One that comes while the provider moves on to a third address does
// not: nobody has seen a token from there.
func TestSignInDuringTheNextMove(t *testing.T) {
	db := dbtest.New(t)
	const claim = "sub"
	use := func(issuer string) {
		t.Helper()
		if err := UseProvider(t.Context(), db, &Provider{Issuer: issuer, Claim: claim, Prefix: ""}); err != nil {
			t.Fatal(err)
		}
	}
	use("https://sso")
	ada := identify(t, db, auth.Token{Claim: claim, Subject: "ada"}).ID
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := Move(t.Context(), tx, "https://sso", "https://second", operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	use("https://second")
	next, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer next.Rollback(context.Background()) //nolint:errcheck // done before, if the test has passed
	if _, err := Move(t.Context(), next, "https://second", "https://third", operator); err != nil {
		t.Fatal(err)
	}
	signedIn := make(chan error, 1)
	go func() {
		_, err := Identify(t.Context(), db, auth.Token{Issuer: "https://second", Claim: claim, Subject: "ada"}, false)
		signedIn <- err
	}()
	waitForLock(t, db, "the sign-in does not wait for the move")
	if err := next.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-signedIn; err != nil { // it began before the move
		t.Error(err)
	}
	var marked bool
	if err := db.QueryRow(t.Context(), "SELECT moved_at IS NOT NULL FROM users WHERE id = $1 AND issuer = 'https://third'", ada).Scan(&marked); err != nil || !marked {
		t.Errorf("the mark for the third address: %v, %v", marked, err)
	}
	if err := db.QueryRow(t.Context(), "SELECT moved_at IS NOT NULL FROM sources WHERE issuer = 'https://third'").Scan(&marked); err != nil || !marked {
		t.Errorf("the mark for its groups: %v, %v", marked, err)
	}
}

func waitForLock(t *testing.T, db *pgxpool.Pool, otherwise string) {
	t.Helper()
	for end, waits := time.Now().Add(20*time.Second), false; !waits; time.Sleep(10 * time.Millisecond) {
		if err := db.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')").Scan(&waits); err != nil || time.Now().After(end) {
			t.Fatalf("%s, %v", otherwise, err)
		}
	}
}
