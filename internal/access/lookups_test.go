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

// directoryUser makes a user of a directory that has answered already.
func directoryUser(t *testing.T, db *pgxpool.Pool, p Provider, name string, groups ...string) string {
	t.Helper()
	u, err := signIn(t, db, p, name, groups...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), "UPDATE users SET token_at = now() - interval '1 day' WHERE id = $1", u.ID); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// openSession adds a session. password is when the password was changed, or empty.
func openSession(t *testing.T, db *pgxpool.Pool, user, id, password string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), `INSERT INTO sessions (id_hash, user_id, client_id, token_at, token_expires_at, created_at, seen_at, password_changed_at)
		VALUES (sha256($1::bytea), $2, '', now(), now(), now(), now(), nullif($3, '')::timestamptz)`, []byte(id), user, password); err != nil {
		t.Fatal(err)
	}
}

func one[T any](t *testing.T, db *pgxpool.Pool, sql string, args ...any) (v T) {
	t.Helper()
	if err := db.QueryRow(t.Context(), sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func at(s string) time.Time {
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return v
}

func TestStoreLookup(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann", "ldap:g1")
	directoryUser(t, db, d, "bob", "ldap:g2")
	if _, err := addGroup(t, db, d, "ldap:g2", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := grant(t, db, NewGrant{Role: "auditor", Group: "ldap:g2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyDirectory(t.Context(), db, ann, time.Time{}, false); !errors.Is(err, ErrNoSource) {
		t.Errorf("without a lookup: %v", err)
	}
	last, err := ReadLookup(t.Context(), db, ann)
	if err != nil || last.State != "" || last.Source != "d1" || last.Subject != "ann" || !last.Groups {
		t.Fatalf("before the first lookup: %+v, %v", last, err)
	}
	now := last.Now
	store := func(l Lookup) {
		t.Helper()
		if err := StoreLookup(t.Context(), db, "d1", ann, l); err != nil {
			t.Fatal(err)
		}
	}
	rights := func() string {
		u, err := IdentifyDirectory(t.Context(), db, ann, time.Time{}, true)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprint(u.Name, u.Source, u.Directory, u.Can(AuditRead))
	}
	for _, tt := range []struct {
		name string
		l    Lookup
		want string
	}{
		{"new groups", Lookup{Start: now.Add(-3 * time.Minute), State: Active, Name: "Ann", Groups: []string{"ldap:g1", "ldap:g2"}}, "Annd1[ldap:g1 ldap:g2] true"},
		{"an answer that was asked for earlier", Lookup{Start: now.Add(-4 * time.Minute), State: Active, Name: "Old", Groups: []string{"ldap:g1"}}, "Annd1[ldap:g1 ldap:g2] true"},
		{"an earlier no", Lookup{Start: now.Add(-4 * time.Minute), State: NotFound}, "Annd1[ldap:g1 ldap:g2] true"},
		{"without a name and groups", Lookup{Start: now.Add(-2 * time.Minute), State: Active}, "Annd1[] false"},
		{"disabled", Lookup{Start: now.Add(-time.Minute), State: Disabled}, ErrNotActive.Error()},
		{"active again", Lookup{Start: now, State: Active, Groups: []string{"ldap:g2"}}, "Annd1[ldap:g2] true"},
	} {
		store(tt.l)
		if got := rights(); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
	if last, err = ReadLookup(t.Context(), db, ann); err != nil || last.State != Active || last.Age <= 0 || last.Age > time.Minute {
		t.Errorf("the last one: %+v, %v", last, err)
	}

	// The clock was set back by an hour.
	if _, err := db.Exec(t.Context(), "UPDATE directory_users SET looked_at = clock_timestamp() + interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if last, err = ReadLookup(t.Context(), db, ann); err != nil || last.Age >= 0 {
		t.Errorf("one from the future: %+v, %v", last, err)
	}
	store(Lookup{Start: last.Now, State: Expired})
	if got := rights(); got != ErrNotActive.Error() {
		t.Errorf("after one from the future: %s", got)
	}
}

func TestLookupEndsSessions(t *testing.T) {
	const before, changed, later = "2026-12-01T10:00:00Z", "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z"
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	for i, tt := range []struct {
		name     string
		sessions []string // when the password was changed, as it was at the sign-in
		l        Lookup
		left     int
		reason   string
	}{
		{"the same password", []string{changed, changed}, Lookup{State: Active, PasswordChanged: at(changed)}, 2, ""},
		{"a new password", []string{before, changed, later, ""}, Lookup{State: Active, PasswordChanged: at(changed)}, 2, "The password was changed."},
		{"a server that is behind", []string{later}, Lookup{State: Active, PasswordChanged: at(changed)}, 1, ""},
		{"the time cannot be read any more", []string{before, ""}, Lookup{State: Active}, 2, ""},
		{"has to be changed", []string{changed}, Lookup{State: MustChange}, 0, "The password has to be changed."},
		{"not found", []string{changed, ""}, Lookup{State: NotFound}, 0, "The user is not found in the directory."},
		{"disabled", []string{changed}, Lookup{State: Disabled}, 0, "The user is disabled in the directory."},
		{"expired", []string{changed}, Lookup{State: Expired}, 0, "The user is expired in the directory."},
		{"no session", nil, Lookup{State: Expired}, 0, ""},
	} {
		user, other := directoryUser(t, db, d, fmt.Sprint("u", i), "ldap:g1"), directoryUser(t, db, d, fmt.Sprint("o", i))
		for k, password := range tt.sessions {
			openSession(t, db, user, fmt.Sprint(i, k), password)
		}
		openSession(t, db, other, fmt.Sprint("other", i), before)
		tt.l.Start = one[time.Time](t, db, "SELECT clock_timestamp()")
		if err := StoreLookup(t.Context(), db, "d1", user, tt.l); err != nil {
			t.Fatal(err)
		}
		if n := one[int](t, db, "SELECT count(*) FROM sessions WHERE user_id = $1", user); n != tt.left {
			t.Errorf("%s: %d sessions are left, want %d", tt.name, n, tt.left)
		}
		if n := one[int](t, db, "SELECT count(*) FROM sessions WHERE user_id = $1", other); n != 1 {
			t.Errorf("%s: the session of another user has ended", tt.name)
		}
		if got := one[string](t, db, "SELECT coalesce(string_agg(reason || (details->>'ended_sessions'), ''), '') FROM audit_events WHERE action = 'session.end' AND details->>'user_id' = $1", user); tt.reason == "" && got != "" || tt.reason != "" && got != fmt.Sprint(tt.reason, len(tt.sessions)-tt.left) {
			t.Errorf("%s: event %q", tt.name, got)
		}
		if tt.l.State != Active { // what they are responsible for is still theirs, and a new sign-in finds it
			if got := one[[]string](t, db, "SELECT token_groups FROM users WHERE id = $1", user); !slices.Equal(got, []string{"ldap:g1"}) {
				t.Errorf("%s: groups %q", tt.name, got)
			}
			err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Recheck(t.Context(), tx, User{ID: user, Source: "d1"}) })
			if !errors.Is(err, ErrBlocked) {
				t.Errorf("%s: a change that is running: %v", tt.name, err)
			}
		}
	}
}

// A request or a download that is running ends with a new password, like the session that it is from.
func TestPasswordChangedDuringARequest(t *testing.T) {
	const before, changed, later = "2026-12-01T10:00:00Z", "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z"
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann")
	for _, tt := range []struct {
		signIn, lookup string // empty: not known
		ended          bool
	}{
		{changed, changed, false},
		{before, changed, true},
		{"", changed, true},
		{later, changed, false}, // from a server that is behind
		{before, "", false},
		{"", "", false},
	} {
		var signedIn, l time.Time
		if tt.signIn != "" {
			signedIn = at(tt.signIn)
		}
		if tt.lookup != "" {
			l = at(tt.lookup)
		}
		if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: one[time.Time](t, db, "SELECT clock_timestamp()"), State: Active, PasswordChanged: l}); err != nil {
			t.Fatal(err)
		}
		u, err := IdentifyDirectory(t.Context(), db, ann, signedIn, false)
		if tt.ended != errors.Is(err, ErrPasswordChanged) || !tt.ended && (err != nil || !u.PasswordChanged.Equal(signedIn)) {
			t.Errorf("%+v: a new request: %v", tt, err)
		}
		err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			return Recheck(t.Context(), tx, User{ID: ann, Source: "d1", PasswordChanged: signedIn})
		})
		if tt.ended != errors.Is(err, ErrBlocked) || !tt.ended && err != nil {
			t.Errorf("%+v: a request that is running: %v", tt, err)
		}
	}
}

// A change that has passed its check is finished before an answer that would stop it is stored.
func TestLookupWaitsForAChange(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann")
	stored := make(chan struct{})
	change(t, db, func(tx pgx.Tx) error {
		if err := Recheck(t.Context(), tx, User{ID: ann, Source: "d1"}); err != nil {
			return err
		}
		go func() {
			defer close(stored)
			if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: time.Now(), State: Disabled}); err != nil {
				t.Error(err)
			}
		}()
		select {
		case <-stored:
			t.Error("the answer was stored during the change")
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	})
	<-stored
}

// The groups of a lookup are newer than those of a sign-in from before it.
func TestLookupIsNewerThanASignIn(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann", "ldap:g1")
	begun := one[time.Time](t, db, "SELECT clock_timestamp()")
	if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: one[time.Time](t, db, "SELECT clock_timestamp()"), State: Active, Groups: []string{"ldap:g2"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(t.Context(), db, auth.Token{Issuer: "d1", Claim: d.Claim, Prefix: d.Prefix, Subject: "ann", Groups: []string{"ldap:g1"}, IssuedAt: begun}, false); err != nil {
		t.Fatal(err)
	}
	if got := one[[]string](t, db, "SELECT token_groups FROM users WHERE id = $1", ann); !slices.Equal(got, []string{"ldap:g2"}) {
		t.Errorf("groups %q", got)
	}
}

func TestAddressesOfALookup(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	eve, ann := directoryUser(t, db, d, "eve"), directoryUser(t, db, d, "ann")
	dbtest.AsOwner(t, db, "UPDATE users SET blocked_at = now() WHERE id = $1", eve)
	store := func(emails ...string) string {
		t.Helper()
		if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: one[time.Time](t, db, "SELECT clock_timestamp()"), State: Active, Emails: emails}); err != nil {
			t.Fatal(err)
		}
		return one[string](t, db, "SELECT email FROM users WHERE id = $1", ann)
	}
	if got := store("a@d1", "ANN@d1", "ann@d1"); got != "ann@d1" {
		t.Errorf("the shown address changed to %s", got)
	}
	known := countEvents(t, db, "user.add_email")
	if known != 1 {
		t.Errorf("%d events for one new address", known)
	}
	if got := store("b@d1", "c@d1"); got != "b@d1" {
		t.Errorf("without the shown address: %s", got)
	}
	if n := countEvents(t, db, "user.add_email"); n != known+2 {
		t.Errorf("%d events for two new addresses", n-known)
	}
	if got := store(); got != "b@d1" {
		t.Errorf("without an address: %s", got)
	}
	if n := countEvents(t, db, "user.add_email"); n != known+2 {
		t.Error("an event without a new address")
	}

	// Somebody without an address gets the one of a blocked user.
	bob := directoryUser(t, db, d, "bob")
	dbtest.AsOwner(t, db, "DELETE FROM user_addresses WHERE user_id = $1", bob)
	openSession(t, db, bob, "bob", "")
	if err := StoreLookup(t.Context(), db, "d1", bob, Lookup{Start: time.Now(), State: Active, Emails: []string{"x@d1", "EVE@d1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyDirectory(t.Context(), db, bob, time.Time{}, false); !errors.Is(err, ErrBlocked) {
		t.Errorf("the address of a blocked user: %v", err)
	}
	if n := one[int](t, db, "SELECT count(*) FROM sessions WHERE user_id = $1", bob); n != 0 {
		t.Error("the session is still there")
	}
}

// An answer belongs to one directory. It is not stored for another one, and it is not a sign-in.
func TestLookupOfAnotherDirectory(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	start(t, db, d1)
	ann := directoryUser(t, db, d1, "ann", "ldap:g1")
	openSession(t, db, ann, "ann", "")
	begin := one[time.Time](t, db, "SELECT clock_timestamp()")
	none := func(name, source string, groups ...string) {
		t.Helper()
		for _, state := range []LookupState{Active, NotFound} {
			if err := StoreLookup(t.Context(), db, source, ann, Lookup{Start: begin, State: state, Groups: groups}); !errors.Is(err, ErrNoSource) {
				t.Errorf("%s, %s: %v", name, state, err)
			}
		}
		if n := one[int](t, db, "SELECT count(*) FROM directory_users"); n != 0 {
			t.Errorf("%s: it was stored", name)
		}
	}
	none("a server with another directory", "d2", "ldap:g2")
	if n := one[int](t, db, "SELECT count(*) FROM sessions"); n != 1 {
		t.Error("another directory has ended the session")
	}

	change(t, db, func(tx pgx.Tx) error { _, err := Move(t.Context(), tx, "d1", "d2", operator); return err })
	none("moved", "d1", "ldap:g1")
	none("moved, before the start", "d2", "ldap:g1")
	start(t, db, d2)
	none("moved, before a sign-in", "d2", "ldap:g1")
	none("moved, before a sign-in, with a new group", "d2", "ldap:g3")
	if _, err := ReadLookup(t.Context(), db, ann); !errors.Is(err, ErrNoSource) {
		t.Errorf("read after the move: %v", err)
	}
	if !one[bool](t, db, "SELECT u.moved_at IS NOT NULL AND s.moved_at IS NOT NULL FROM users u JOIN sources s ON s.issuer = u.issuer WHERE u.id = $1", ann) {
		t.Error("a lookup counts as a sign-in")
	}
	if u, err := signIn(t, db, d2, "ann", "ldap:g1"); err != nil || u.ID != ann {
		t.Fatal(u, err)
	}
	if err := StoreLookup(t.Context(), db, "d2", ann, Lookup{Start: begin, State: Active, Groups: []string{"ldap:g1"}}); err != nil {
		t.Errorf("after the sign-in: %v", err)
	}
	if _, err := ReadLookup(t.Context(), db, service(t, db, "ci", Limit{Users: []string{ann}}).ID); !errors.Is(err, ErrNoSource) {
		t.Errorf("a service account: %v", err)
	}
}

// Nothing of the answer is stored if one of its groups belongs to the previous directory.
func TestLookupWithAGroupOfThePreviousDirectory(t *testing.T) {
	db := dbtest.New(t)
	d1, d2 := directory("d1"), directory("d2")
	start(t, db, d1)
	directoryUser(t, db, d1, "ann", "ldap:old")
	startWith(t, db, d2)
	if err := takeOver(t, db, d2); err != nil {
		t.Fatal(err)
	}
	bob := directoryUser(t, db, d2, "bob", "ldap:new")
	openSession(t, db, bob, "bob", "")
	err := StoreLookup(t.Context(), db, "d2", bob, Lookup{Start: time.Now(), State: Active, Name: "Robert", Emails: []string{"r@d2"}, Groups: []string{"ldap:next", "ldap:old"}, PasswordChanged: time.Now()})
	if other := (*OtherDirectoryError)(nil); !errors.Is(err, ErrOtherDirectory) || !errors.As(err, &other) || *other != (OtherDirectoryError{"ldap:old", "d1"}) {
		t.Errorf("got %v", err)
	}
	if got := one[string](t, db, `SELECT concat_ws(' ', name, array_to_string(token_groups, ','), (SELECT count(*) FROM directory_users), (SELECT count(*) FROM sessions),
		(SELECT count(*) FROM groups WHERE name = 'ldap:next'), (SELECT count(*) FROM user_addresses WHERE address = 'r@d2')) FROM users WHERE id = $1`, bob); got != "bob ldap:new 0 1 0 0" {
		t.Errorf("stored: %s", got)
	}
	// The last start did not reach the directory, and this one does. Nobody has to restart.
	if got := startWith(t, db, directory("")); !strings.Contains(got, "d2=ldap:*") {
		t.Errorf("without an answer: %s", got)
	}
}

// A directory that has never answered is not in use. When it answers, the same function adds it, without a restart.
func TestDirectoryAnswersLater(t *testing.T) {
	db := dbtest.New(t)
	if got := startWith(t, db, directory("")); got != "" {
		t.Errorf("before the first answer: %s", got)
	}
	if _, err := signIn(t, db, directory("d1"), "ann"); !errors.Is(err, ErrNoSource) {
		t.Errorf("a sign-in before that: %v", err)
	}
	if got := startWith(t, db, directory("d1")); got != "d1=ldap:*" {
		t.Errorf("after the answer: %s", got)
	}
	if _, err := signIn(t, db, directory("d1"), "ann", "ldap:g1"); err != nil {
		t.Error(err)
	}
}

func TestUseOfADirectoryUser(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	ann := directoryUser(t, db, d, "ann")
	reset := func() {
		if _, err := db.Exec(t.Context(), "UPDATE users SET used_at = now() - interval '1 day'"); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	if err := StoreLookup(t.Context(), db, "d1", ann, Lookup{Start: time.Now(), State: Active}); err != nil {
		t.Fatal(err)
	}
	for _, background := range []bool{true, false} {
		if _, err := IdentifyDirectory(t.Context(), db, ann, time.Time{}, background); err != nil {
			t.Fatal(err)
		}
		if used := one[bool](t, db, "SELECT used_at > now() - interval '1 hour' FROM users WHERE id = $1", ann); used == background {
			t.Errorf("background %v: used %v", background, used)
		}
	}
}

// Sign-ins, lookups and commands at the same time must not wait for each other for ever.
func TestLookupsAtTheSameTime(t *testing.T) {
	db := dbtest.New(t)
	d := directory("d1")
	start(t, db, d)
	users := []string{directoryUser(t, db, d, "u0"), directoryUser(t, db, d, "u1")}
	errs := make(chan error, 200)
	for i := range 100 {
		go func() {
			err := StoreLookup(t.Context(), db, "d1", users[i%2], Lookup{Start: time.Now(), State: Active, Emails: []string{fmt.Sprint("m", i%7, "@d1")}, Groups: []string{fmt.Sprint("ldap:n", i/4), fmt.Sprint("ldap:n", i/5)}})
			if err != nil {
				err = fmt.Errorf("lookup: %w", err)
			}
			errs <- err
		}()
		go func() {
			if i%10 == 0 {
				_, err := UseProviders(t.Context(), db, nil, operator, d)
				errs <- err
				return
			}
			_, err := signIn(t, db, d, fmt.Sprint("u", i%3), fmt.Sprint("ldap:n", i/5), fmt.Sprint("ldap:n", i/4))
			if errors.Is(err, ErrNoSource) { // during a start
				err = nil
			}
			errs <- err
		}()
	}
	for range 200 {
		if err := <-errs; err != nil && !errors.Is(err, ErrNoSource) {
			t.Error(err)
		}
	}
}
