package access_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	. "github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// The file of somebody whose identity provider is not in use counts as an own upload of everybody, because they can have
// another account now. The check for one file and the condition for lists are written separately.
func TestSourceNotInUse(t *testing.T) {
	db := dbtest.New(t)
	const sso, claim = "https://sso", "sub"
	if err := UseProvider(t.Context(), db, &Provider{sso, claim}); err != nil {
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
	for _, n := range []NewGrant{{Role: "releaser", UserID: rob}, {Role: "releaser", UserID: boss}, {Role: "self_release", UserID: boss}} {
		if _, err := grant(t, db, n); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(name, uploader string, at Limit) {
		t.Helper()
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at, responsible_groups, responsible_users)
			VALUES ($1, $2, '{}', 'f', '{main}', now(), 'PENDING_RELEASE', now(), $3, $4)`, name, uploader, append([]string{}, at.Groups...), append([]string{}, at.Users...)); err != nil {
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
		{"in use", &Provider{sso, claim}, "", ""},
		{"another claim: other people, the same groups", &Provider{sso, "oid"}, "", people},
		{"in use again", &Provider{sso, claim}, "", ""},
		{"another provider", &Provider{"https://new", claim}, sso, everything},
		{"the first one is back", &Provider{sso, claim}, "", ""},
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
		if err := UseProvider(t.Context(), db, &Provider{issuer, "sub"}); err != nil {
			t.Fatal(err)
		}
	}
	sub, oid := auth.Token{Claim: "sub", Subject: "ada"}, auth.Token{Claim: "oid", Subject: "ada"}
	first := identify(t, db, sub)
	if other := (*SourceError)(nil); !errors.As(UseProvider(t.Context(), db, &Provider{"https://mistake", "sub"}), &other) {
		t.Error("two providers for the same groups")
	}
	if err := UseProvider(t.Context(), db, &Provider{"https://sso", "oid"}); err != nil {
		t.Fatal(err)
	}
	// The same text in another claim is somebody else.
	u := identify(t, db, oid)
	if u.ID == first.ID || identify(t, db, oid).ID != u.ID {
		t.Error("the claim does not count")
	}
	if err := UseProvider(t.Context(), db, &Provider{"https://sso", "sub"}); err != nil {
		t.Fatal(err)
	}
	if identify(t, db, sub).ID != first.ID {
		t.Error("the claim is back, but not the user")
	}
}

// Two servers can start with different providers before anybody has signed in. The first user decides.
func TestIdentifyWithTwoProviders(t *testing.T) {
	db := dbtest.New(t)
	first, second := Provider{"https://sso", "sub"}, Provider{"https://second", "sub"} // identify uses the first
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
