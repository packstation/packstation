package access_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	. "github.com/packstation/packstation/internal/access" //nolint:staticcheck
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
)

// sourcesOf returns the table, such as "a= b=b: c(had c:)". A star means in use.
func sourcesOf(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	rows, _ := db.Query(t.Context(), `SELECT issuer || coalesce('=' || prefix, '(had ' || former_prefix || ')') || CASE WHEN claim IS NULL THEN '' ELSE '*' END FROM sources ORDER BY issuer`)
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(all, " ")
}

func provider(issuer, prefix string) Provider {
	return Provider{Issuer: issuer, Claim: "sub", Prefix: prefix}
}

func start(t *testing.T, db *pgxpool.Pool, all ...Provider) {
	t.Helper()
	if refused, err := UseProviders(t.Context(), db, nil, operator, all...); err != nil || len(refused) != 0 {
		t.Fatal(refused, err)
	}
}

func signIn(t *testing.T, db *pgxpool.Pool, p Provider, name string, groups ...string) (User, error) {
	t.Helper()
	return Identify(t.Context(), db, auth.Token{Issuer: p.Issuer, Claim: p.Claim, Prefix: p.Prefix, Subject: name, Email: name + "@" + p.Issuer, Groups: groups}, false)
}

// Until somebody has signed in, a provider follows the configuration. After that, only a command can change it.
func TestStartWithSeveralProviders(t *testing.T) {
	db := dbtest.New(t)
	var inPolicy []string
	refused := func(all ...Provider) string {
		t.Helper()
		no, err := UseProviders(t.Context(), db, inPolicy, operator, all...)
		if err != nil {
			t.Fatal(err)
		}
		var text []string
		for issuer, err := range no {
			other, prefix := (*SourceError)(nil), (*PrefixError)(nil)
			switch {
			case errors.As(err, &other):
				text = append(text, issuer+" belongs to "+other.Expected)
			case errors.As(err, &prefix):
				text = append(text, issuer+" had "+prefix.Remembered)
			case errors.Is(err, ErrPrefixUsed):
				text = append(text, issuer+" used")
			default:
				t.Error(err)
			}
		}
		slices.Sort(text)
		return strings.Join(text, ", ")
	}
	moves := 0
	step := func(what, wantRefused, want string, wantMoves int, all ...Provider) {
		t.Helper()
		if got := refused(all...); got != wantRefused {
			t.Errorf("%s: refused %q, want %q", what, got, wantRefused)
		}
		if got := sourcesOf(t, db); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
		var n int
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'identity_provider.move'").Scan(&n); err != nil || n-moves != wantMoves {
			t.Errorf("%s: %d moves recorded, want %d, %v", what, n-moves, wantMoves, err)
		}
		moves = n
	}
	step("one without a prefix", "", "", 0, provider("a", ""))
	step("one with a prefix", "", "b=b:*", 0, provider("b", "b:"))
	step("two", "", "a=* b=b:*", 0, provider("a", ""), provider("b", "b:"))
	step("a corrected issuer", "", "a=* c=b:*", 1, provider("a", ""), provider("c", "b:"))
	step("another prefix", "", "a=* c=c:*", 0, provider("a", ""), provider("c", "c:"))
	step("two swap their prefixes", "", "a=c:* c=*", 2, provider("a", "c:"), provider("c", ""))
	step("back, and one is gone", "", "a=*", 1, provider("a", ""))
	inPolicy = []string{"rule:ops"}
	step("with a rule of the policy", "r used", "a=*", 0, provider("a", ""), provider("r", "rule:"))
	inPolicy = nil
	step("two again", "", "a=* b=b:*", 0, provider("a", ""), provider("b", "b:"))

	// An admin gives a role before anybody has signed in.
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "b:ops"}); err != nil {
		t.Fatal(err)
	}
	step("not configured, but its group has a role", "", "a=* b=b: d=d:*", 0, provider("a", ""), provider("d", "d:"))
	step("configured again", "", "a=* b=b:*", 0, provider("a", ""), provider("b", "b:"))
	step("another prefix, but its group has a role", "b had b:", "a=* b=b:", 0, provider("a", ""), provider("b", "c:"))
	step("the same without the others", "b had b:", "b=b:", 0, provider("b", ""))
	step("as before", "", "a=* b=b:*", 0, provider("a", ""), provider("b", "b:"))
	step("the prefix for another one", "b had b:, d belongs to b", "a=* b=b:", 0, provider("a", ""), provider("b", "d:"), provider("d", "b:"))
	step("the same in the other order", "b had b:, d belongs to b", "a=* b=b:", 0, provider("d", "b:"), provider("b", "d:"), provider("a", ""))
	step("a corrected issuer gets the role", "", "a=* e=b:*", 1, provider("a", ""), provider("e", "b:"))
	step("one, and it was not remembered", "", "e=b: g=*", 1, provider("g", ""))
	step("two again", "", "a=* e=b:*", 1, provider("a", ""), provider("e", "b:"))

	u, err := signIn(t, db, provider("e", "b:"), "ada", "b:ops")
	if err != nil || !u.Can(AuditRead) {
		t.Fatalf("%+v, %v", u, err)
	}
	step("somebody has signed in: another prefix", "e had b:", "a=* e=b:", 0, provider("a", ""), provider("e", "e:"))
	step("another issuer", "f belongs to e", "a=* e=b:", 0, provider("a", ""), provider("f", "b:"))
	step("none", "", "e=b:", 0)
	step("as before", "", "a=* e=b:*", 0, provider("a", ""), provider("e", "b:"))

	// Only its own prefix comes back to a provider that has passed it on.
	if _, err := signIn(t, db, provider("a", ""), "jane"); err != nil {
		t.Fatal(err)
	}
	replaceSource(t, db, "a", "n")
	step("passed on", "", "a(had ) e=b:* n=*", 0, provider("n", ""), provider("e", "b:"))
	step("the old one", "a belongs to n", "a(had ) e=b:* n=", 0, provider("a", ""), provider("e", "b:"))
	step("the old one with another prefix", "a had ", "a(had ) e=b:* n=*", 0, provider("a", "z:"), provider("n", ""), provider("e", "b:"))
	step("the new one with another prefix", "n had ", "a(had ) e=b:* n=", 0, provider("n", "z:"), provider("e", "b:"))
	step("another one instead of the new one", "h belongs to n", "a(had ) e=b:* n=", 0, provider("h", ""), provider("e", "b:"))
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := Replace(t.Context(), tx, "e", "a", nil, operator)
		return err
	}); !errors.Is(err, ErrFormerPrefix) {
		t.Errorf("the prefix of a third one: %v", err)
	}
	var unknown []string
	if err := db.QueryRow(t.Context(), "SELECT "+UnknownSources+" FROM users w WHERE issuer = 'a'").Scan(&unknown); err != nil || !slices.Equal(unknown, []string{""}) {
		t.Errorf("unknown groups after passing it on: %q, %v", unknown, err)
	}
	replaceSource(t, db, "n", "a")
	step("its own one back", "", "a=* e=b:* n(had )", 0, provider("a", ""), provider("e", "b:"))
}

// Without its prefix, a group of a provider could be named by one that has none.
func TestPrefixStays(t *testing.T) {
	main, partner, corrected := provider("main", ""), provider("partner", "p:"), provider("partner", "partner:")
	for name, tt := range map[string]struct {
		role     bool
		inPolicy []string
		refused  bool
	}{
		"a role":         {true, nil, true},
		"in the policy":  {false, []string{"p:admins"}, true},
		"no known group": {false, []string{"admins", "partners"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			start(t, db, main, partner)
			if tt.role {
				if _, err := grant(t, db, NewGrant{Role: Admin, Group: "p:admins"}); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 { // it isn't different at the next start
				refused, err := UseProviders(t.Context(), db, tt.inPolicy, operator, main, corrected)
				prefix := (*PrefixError)(nil)
				if err != nil || errors.As(refused["partner"], &prefix) != tt.refused || len(refused) > 1 || tt.refused && prefix.Remembered != "p:" {
					t.Errorf("%v, %v", refused, err)
				}
			}
			want := "main=* partner=partner:*"
			if tt.refused {
				want = "main=* partner=p:"
				if u, err := signIn(t, db, main, "eve", "p:admins"); err == nil && (len(u.Permissions) != 0 || slices.Contains(u.Groups, "p:admins")) {
					t.Errorf("a group of the other provider: %+v", u)
				}
			}
			if got := sourcesOf(t, db); got != want {
				t.Errorf("%s, want %s", got, want)
			}
			if _, err := signIn(t, db, corrected, "pat", "partner:devs"); errors.Is(err, ErrNoSource) != tt.refused {
				t.Errorf("sign-in with the new prefix: %v", err)
			}
		})
	}
}

// The names without a prefix belong to one provider too.
func TestNoPrefixStays(t *testing.T) {
	main, partner := provider("main", ""), provider("partner", "p:")
	for name, tt := range map[string]struct {
		group    string // has a role
		inPolicy []string
		stays    bool
	}{
		"a role":                   {"admins", nil, true},
		"a role, like a prefix":    {"x:admins", nil, true},
		"in the policy":            {"", []string{"admins"}, true},
		"of the other one":         {"p:admins", nil, false},
		"of the other, in a rule":  {"", []string{"p:admins", "local:everyone"}, false},
		"of Packstation":           {"local:team", nil, false},
		"nothing has been granted": {"", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			start(t, db, main, partner)
			if tt.group != "" {
				if strings.HasPrefix(tt.group, "local:") {
					change(t, db, func(tx pgx.Tx) error { _, err := RegisterGroup(t.Context(), tx, tt.group, "", operator); return err })
				}
				if _, err := grant(t, db, NewGrant{Role: "auditor", Group: tt.group}); err != nil {
					t.Fatal(err)
				}
			}
			partnerStays := strings.HasPrefix(tt.group, "p:") || slices.Contains(tt.inPolicy, "p:admins")
			for _, order := range [][]Provider{{provider("main", "m:"), provider("partner", "")}, {provider("partner", ""), provider("main", "m:")}} {
				refused, err := UseProviders(t.Context(), db, tt.inPolicy, operator, order...)
				prefix := (*PrefixError)(nil)
				if err != nil || errors.As(refused["main"], &prefix) != tt.stays || tt.stays && prefix.Remembered != "" || (refused["partner"] != nil) != (tt.stays || partnerStays) {
					t.Errorf("%v, %v", refused, err)
				}
			}
			if tt.stays {
				if u, err := signIn(t, db, provider("partner", ""), "eve", tt.group); !errors.Is(err, ErrNoSource) {
					t.Errorf("the other provider without a prefix: %+v, %v", u, err)
				}
				if got := sourcesOf(t, db); !strings.HasPrefix(got, "main= ") {
					t.Error(got)
				}
				start(t, db, provider("corrected", ""), partner)
				if got := sourcesOf(t, db); got != "corrected=* partner=p:*" {
					t.Errorf("a corrected issuer: %s", got)
				}
			}
		})
	}
}

// What a group got before must not apply to the people of a new provider, wherever its name is.
func TestPrefixInUse(t *testing.T) {
	db := dbtest.New(t)
	ada := localUser(t, db, "ada", "")
	robot := service(t, db, "robot", Limit{Users: []string{ada}}).ID
	sso := provider("https://sso", "")
	start(t, db, sso)
	give := func(n NewGrant) error {
		_, err := grant(t, db, n)
		return err
	}
	for name, add := range map[string]func(tx pgx.Tx, group string) error{
		"in a token":  func(_ pgx.Tx, g string) error { _, err := signIn(t, db, sso, "bob", "a", g); return err },
		"registered":  func(tx pgx.Tx, g string) error { _, err := RegisterGroup(t.Context(), tx, g, "", operator); return err },
		"with a role": func(_ pgx.Tx, g string) error { return give(NewGrant{Role: "auditor", Group: g}) },
		"limit of a role": func(_ pgx.Tx, g string) error {
			return give(NewGrant{Role: "releaser", UserID: ada, Limit: &Limit{Groups: []string{g}}})
		},
		"member": func(tx pgx.Tx, g string) error {
			team, err := RegisterGroup(t.Context(), tx, "local:team", "", operator)
			if err == nil {
				_, err = AddMember(t.Context(), tx, team.ID, "", g, operator)
			}
			return err
		},
		"responsible": func(tx pgx.Tx, g string) error {
			_, err := AddService(t.Context(), tx, "new", "", Limit{Groups: []string{g}}, operator)
			return err
		},
		"responsible since a change": func(tx pgx.Tx, g string) error {
			_, err := ChangeService(t.Context(), tx, robot, ServiceChange{Responsible: &Limit{Groups: []string{g}}}, operator)
			return err
		},
	} {
		prefix := strings.ReplaceAll(name, " ", "-") + ":"
		change(t, db, func(tx pgx.Tx) error { return add(tx, prefix+"g") })
		refused, err := UseProviders(t.Context(), db, nil, operator, sso, provider("new", prefix))
		if err != nil || !errors.Is(refused["new"], ErrPrefixUsed) || sourcesOf(t, db) != "https://sso=*" {
			t.Errorf("%s: %v, %v, %s", name, refused, err, sourcesOf(t, db))
		}
	}
	for _, free := range []string{"p:", "groups:", "users:", "g:"} {
		start(t, db, sso, provider("new", free))
	}
}

// The groups of a token count as used from the moment that they are stored.
func TestGroupsAreRememberedFirst(t *testing.T) {
	db := dbtest.New(t)
	sso := provider("https://sso", "")
	start(t, db, sso)
	if _, err := signIn(t, db, sso, "bob"); err != nil {
		t.Fatal(err)
	}
	change(t, db, func(tx pgx.Tx) error { // nobody else can add a group now
		if err := LockGroups(t.Context(), tx); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		if _, err := Identify(ctx, db, auth.Token{Issuer: sso.Issuer, Claim: sso.Claim, Subject: "bob", Groups: []string{"new:ops"}}, false); err == nil {
			t.Error("the sign-in did not wait")
		}
		return nil
	})
	var stored int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM users WHERE token_groups <> '{}'").Scan(&stored); err != nil || stored != 0 {
		t.Errorf("%d users have groups that are not known, %v", stored, err)
	}
}

// Two servers have one database, and one of them was started with another prefix. Its people would be in no group.
func TestRunningServerWithAnotherPrefix(t *testing.T) {
	good, bad := provider("https://first", "first:"), provider("https://first", "")
	for name, before := range map[string]bool{"before the first sign-in": false, "later": true} {
		db := dbtest.New(t)
		if err := UseProvider(t.Context(), db, &good); err != nil {
			t.Fatal(err)
		}
		if before {
			if _, err := signIn(t, db, good, "bob", "first:devs"); err != nil {
				t.Fatal(err)
			}
		}
		prefix := (*PrefixError)(nil)
		if u, err := signIn(t, db, bad, "bob", "devs"); !errors.Is(err, ErrNoSource) || !errors.As(err, &prefix) || prefix.Remembered != good.Prefix || len(u.Permissions) != 0 {
			t.Errorf("%s: %+v, %v", name, u, err)
		}
		var users int // with one, the prefix could not be corrected any more
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM users").Scan(&users); err != nil || (users == 1) != before {
			t.Errorf("%s: %d users, %v", name, users, err)
		}
		if _, err := signIn(t, db, good, "bob", "first:devs"); !errors.Is(err, ErrNoSource) || sourcesOf(t, db) != "https://first=first:" {
			t.Errorf("%s: it is still in use: %v, %s", name, err, sourcesOf(t, db))
		}
		if err := UseProvider(t.Context(), db, &good); err != nil {
			t.Fatal(err)
		}
		if u, err := signIn(t, db, good, "bob", "first:devs"); err != nil || !slices.Equal(u.Directory, []string{"first:devs"}) {
			t.Errorf("%s: started again: %+v, %v", name, u, err)
		}
	}
}

// The first person signs in while a server starts with a corrected issuer. The provider has a user then, so it stays.
func TestStartDuringTheFirstSignIn(t *testing.T) {
	db := dbtest.New(t)
	old, corrected := provider("https://old", "first:"), provider("https://new", "first:")
	if err := UseProvider(t.Context(), db, &old); err != nil {
		t.Fatal(err)
	}
	first, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(t.Context()) //nolint:errcheck // done before, if the test has passed
	if _, err := first.Exec(t.Context(), "INSERT INTO users (id, issuer, claim, subject) SELECT 'usr_1', issuer, claim, 'ada' FROM sources FOR SHARE"); err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() { started <- UseProvider(t.Context(), db, &corrected) }()
	waitForLock(t, db, "the start does not wait for the sign-in")
	if err := first.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if other := (*SourceError)(nil); !errors.As(<-started, &other) || other.Expected != old.Issuer {
		t.Errorf("the corrected one: %v", other)
	}
}

// An older server remembers its provider at that moment. It must not stay in use beside the new one.
func TestStartWhileAProviderIsRemembered(t *testing.T) {
	db := dbtest.New(t)
	first, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(t.Context()) //nolint:errcheck // done before, if the test has passed
	if _, err := first.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('old', '', 'sub')"); err != nil {
		t.Fatal(err)
	}
	started := make(chan error, 1)
	go func() {
		started <- UseProvider(t.Context(), db, &Provider{Issuer: "new", Claim: "sub", Prefix: "new:"})
	}()
	waitForLock(t, db, "the start does not wait for the sign-in")
	if err := first.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-started; err != nil || sourcesOf(t, db) != "new=new:*" {
		t.Errorf("%v, %s", err, sourcesOf(t, db))
	}
}

// Several servers of one installation start together.
func TestStartsAtTheSameTime(t *testing.T) {
	db := dbtest.New(t)
	a, b := provider("a", ""), provider("b", "b:")
	b.Separate = true
	const servers = 8
	started := make(chan error, servers)
	for range servers {
		go func() {
			refused, err := UseProviders(t.Context(), db, nil, operator, a, b)
			started <- errors.Join(err, refused["a"], refused["b"])
		}()
	}
	for range servers {
		if err := <-started; err != nil {
			t.Error(err)
		}
	}
	separate := func(want string) {
		t.Helper()
		var got string
		if err := db.QueryRow(t.Context(), "SELECT string_agg(issuer, ' ') FROM sources WHERE separate").Scan(&got); err != nil && want != "" || got != want {
			t.Errorf("separate: %q, want %q, %v", got, want, err)
		}
	}
	if got := sourcesOf(t, db); got != "a=* b=b:*" {
		t.Error(got)
	}
	separate("b")
	a.Separate, b.Separate = true, false
	if _, err := UseProviders(t.Context(), db, nil, operator, a, b); err != nil {
		t.Fatal(err)
	}
	separate("a")
}

// Another server still runs with an older configuration. Nobody has signed in with its provider before.
func TestFirstSignInAtAnotherServer(t *testing.T) {
	for name, tt := range map[string]struct {
		now, before Provider
		signedIn    bool
	}{
		"both with a prefix":   {provider("new", "new:"), provider("old", "old:"), false},
		"the old one has none": {provider("new", "new:"), provider("old", ""), false},
		"the new one has none": {provider("new", ""), provider("old", "old:"), false},
		"both have none":       {provider("new", ""), provider("old", ""), true},
	} {
		db := dbtest.New(t)
		start(t, db, tt.now)
		if tt.signedIn {
			if _, err := signIn(t, db, tt.now, "ada"); err != nil {
				t.Fatal(name, err)
			}
		}
		before := sourcesOf(t, db)
		if _, err := signIn(t, db, tt.before, "bob"); !errors.Is(err, ErrNoSource) {
			t.Errorf("%s: %v", name, err)
		}
		if got := sourcesOf(t, db); got != before {
			t.Errorf("%s: %q, before %q", name, got, before)
		}
		if _, err := signIn(t, db, tt.now, "ada"); err != nil {
			t.Errorf("%s: the new one: %v", name, err)
		}
	}
}

// A provider that is turned off because of a mistake still counts. Otherwise the mistake would give the people of the first
// one what is for everyone.
func TestSeveralConfigured(t *testing.T) {
	first, second := provider("first", ""), provider("second", "second:")
	for name, tt := range map[string]struct {
		mistake Provider
		before  func(t *testing.T, db *pgxpool.Pool)
		is      func(error) bool
	}{
		"another prefix": {provider("second", "other:"), nil, func(err error) bool { return errors.As(err, new(*PrefixError)) }},
		"another issuer": {provider("new", "second:"), nil, func(err error) bool { return errors.As(err, new(*SourceError)) }},
		"a prefix in use": {provider("third", "used:"), func(t *testing.T, db *pgxpool.Pool) {
			if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "used:ops"}); err != nil {
				t.Fatal(err)
			}
		}, func(err error) bool { return errors.Is(err, ErrPrefixUsed) }},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			check := func(what string, want bool) {
				t.Helper()
				var several bool
				if err := db.QueryRow(t.Context(), "SELECT "+SeveralSources).Scan(&several); err != nil || several != want {
					t.Errorf("%s: several: %v, %v", what, several, err)
				}
				if u, err := signIn(t, db, first, "ada"); err != nil || slices.Contains(u.Groups, Everyone) == want {
					t.Errorf("%s: groups %v, %v", what, u.Groups, err)
				}
			}
			start(t, db, first)
			check("one", false)
			start(t, db, first, second)
			check("two", true)
			if _, err := signIn(t, db, second, "bob"); err != nil {
				t.Fatal(err)
			}
			if tt.before != nil {
				tt.before(t, db)
			}
			refused, err := UseProviders(t.Context(), db, nil, operator, first, tt.mistake)
			if err != nil || len(refused) != 1 || !tt.is(refused[tt.mistake.Issuer]) {
				t.Fatalf("refused: %v, %v", refused, err)
			}
			check("two, and one is turned off", true)
			var several bool
			refused, err = UseProviders(t.Context(), db, nil, operator, provider("fourth", ""), tt.mistake)
			if err != nil || len(refused) != 2 {
				t.Fatalf("both refused: %v, %v", refused, err)
			}
			if err := db.QueryRow(t.Context(), "SELECT "+SeveralSources).Scan(&several); err != nil || !several {
				t.Errorf("both are turned off: %v, %v", several, err)
			}
			start(t, db, first)
			check("taken out", false)
		})
	}
}

// A server with an older configuration starts again while the new one runs. The last start decides for both.
func TestStartOfAnotherServer(t *testing.T) {
	db := dbtest.New(t)
	first, second := provider("first", ""), provider("second", "second:")
	start(t, db, first, second)
	if _, err := signIn(t, db, second, "bob", "second:ops"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		start(t, db, first)
		for _, name := range []string{"bob", "eve"} { // eve signs in for the first time
			if _, err := signIn(t, db, second, name); !errors.Is(err, ErrNoSource) {
				t.Errorf("%s after the start of the old one: %v", name, err)
			}
		}
		if _, err := signIn(t, db, first, "ada"); err != nil {
			t.Error(err)
		}
		start(t, db, first, second)
		if u, err := signIn(t, db, second, "bob", "second:ops"); err != nil || !slices.Equal(u.Directory, []string{"second:ops"}) || slices.Contains(u.Groups, Everyone) {
			t.Errorf("after the start of the new one: %+v, %v", u, err)
		}
	}
}

// With one provider, everybody is in the group unless the configuration says something else. It applies from the first
// sign-in on.
func TestEveryoneInTheConfiguration(t *testing.T) {
	for _, tt := range []struct {
		first, second *bool
		alone         bool
		want          string
	}{
		{nil, nil, true, "ada"},
		{new(true), nil, true, "ada"},
		{new(false), nil, true, ""},
		{new(true), new(false), false, "ada"},
		{new(false), new(true), false, "bob"},
	} {
		db := dbtest.New(t)
		first, second := provider("first", ""), provider("second", "second:")
		first.Everyone, second.Everyone = tt.first, tt.second
		all := []Provider{first, second}
		if tt.alone {
			all = all[:1]
		}
		start(t, db, all...)
		var in []string
		for i, name := range []string{"ada", "bob"}[:len(all)] {
			u, err := signIn(t, db, all[i], name)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(u.Groups, Everyone) {
				in = append(in, name)
			}
		}
		if got := strings.Join(in, " "); got != tt.want {
			t.Errorf("%+v: %q", tt, got)
		}
		start(t, db, provider("first", "")) // not set any more
		if u, err := signIn(t, db, first, "ada"); err != nil || !slices.Contains(u.Groups, Everyone) {
			t.Errorf("%+v, then not set: %+v, %v", tt, u, err)
		}
	}
}

// A command records the provider of the first admins, while a server can run with another configuration.
func TestRemember(t *testing.T) {
	main, partner := provider("main", ""), provider("partner", "p:")
	for name, tt := range map[string]struct {
		before func(t *testing.T, db *pgxpool.Pool)
		group  string
		all    []Provider
		want   string // what is stored
		is     func(error) bool
	}{
		"a new database":              {nil, "p:admins", []Provider{partner}, "partner=p:", nil},
		"the second one":              {nil, "p:admins", []Provider{main, partner}, "partner=p:", nil},
		"without a prefix":            {nil, "admins", []Provider{main, partner}, "", nil},
		"no provider":                 {nil, "p:admins", nil, "", nil},
		"a group of Packstation":      {nil, "local:admins", []Provider{partner}, "", nil},
		"no provider for this group":  {nil, "admins", []Provider{partner}, "", func(err error) bool { return strings.Contains(err.Error(), "begin with a prefix: p:") }},
		"a server runs with only one": {func(t *testing.T, db *pgxpool.Pool) { start(t, db, provider("main", "m:")) }, "p:admins", []Provider{main, partner}, "main=m:* partner=p:", nil},
		"a server runs with both":     {func(t *testing.T, db *pgxpool.Pool) { start(t, db, main, partner) }, "p:admins", []Provider{main, partner}, "main=* partner=p:*", nil},
		"it has another prefix":       {func(t *testing.T, db *pgxpool.Pool) { start(t, db, main, provider("partner", "x:")) }, "p:admins", []Provider{main, partner}, "main=* partner=x:*", func(err error) bool { return errors.As(err, new(*PrefixError)) }},
		"another one has the prefix":  {func(t *testing.T, db *pgxpool.Pool) { start(t, db, main, provider("other", "p:")) }, "p:admins", []Provider{main, partner}, "main=* other=p:*", func(err error) bool { return errors.As(err, new(*SourceError)) }},
		"another one without a prefix": {func(t *testing.T, db *pgxpool.Pool) { start(t, db, provider("other", ""), partner) }, "admins", []Provider{main, partner}, "other=* partner=p:*", func(err error) bool {
			return errors.As(err, new(*SourceError))
		}},
		"the prefix is in use": {func(t *testing.T, db *pgxpool.Pool) {
			if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "p:ops"}); err != nil {
				t.Fatal(err)
			}
		}, "p:admins", []Provider{main, partner}, "", func(err error) bool { return errors.Is(err, ErrPrefixUsed) }},
	} {
		t.Run(name, func(t *testing.T) {
			db := dbtest.New(t)
			if tt.before != nil {
				tt.before(t, db)
			}
			err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Remember(t.Context(), tx, tt.group, nil, tt.all...) })
			if (err != nil) != (tt.is != nil) || err != nil && !tt.is(err) {
				t.Errorf("got %v", err)
			}
			if got := sourcesOf(t, db); got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}

	// The group works from the first start on, and one that runs without a prefix goes on.
	db := dbtest.New(t)
	start(t, db, main)
	change(t, db, func(tx pgx.Tx) error { return Remember(t.Context(), tx, "p:admins", nil, main, partner) })
	if _, err := grant(t, db, NewGrant{Role: Admin, Group: "p:admins"}); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, db, main, "bob", "devs"); err != nil {
		t.Errorf("first sign-in at the running server: %v", err)
	}
	start(t, db, main, partner)
	if u, err := signIn(t, db, partner, "ada", "p:admins"); err != nil || !u.Can(AccessManage) {
		t.Errorf("the first admin: %+v, %v", u, err)
	}
}
