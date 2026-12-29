package cli

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/server"
)

func (d *directoryTest) now() string {
	s := d.source()
	return strings.TrimSpace(s.State + " " + s.Reason)
}

func (d *directoryTest) becomes(t *testing.T, want string) {
	t.Helper()
	d.wait(t, want, func() bool { return d.now() == want })
}

func bothAre(id string) map[string]string { return map[string]string{"ldaps://a": id, "ldaps://b": id} }

func TestStateOfTheDirectory(t *testing.T) {
	db := dbtest.New(t)
	d := newDirectoryTest(t, db, &network{})
	d.begin(t)
	if s := d.source(); d.now() != "unreachable no_answer" || s.Source != "" || s.Since.IsZero() || !s.NextTry.IsZero() {
		t.Errorf("before the first answer: %+v", s)
	}
	first := d.source().Since
	d.set(func() { d.ids = map[string]string{"ldaps://a": "d1", "ldaps://b": "d2"} })
	d.becomes(t, "not_in_use mixed_directories")
	d.set(func() { d.refuse = true })
	d.becomes(t, "unreachable search_account")
	if got := d.source().Since; !got.Equal(first) {
		t.Errorf("not usable since %v, now %v", first, got)
	}
	d.set(func() { d.refuse, d.ids = false, bothAre("d1") })
	d.becomes(t, "in_use")
	d.wait(t, "the lockout", func() bool { return d.source().Settings.(server.DirectorySettings).Lockout != nil })
	s := d.source()
	if l := s.Settings.(server.DirectorySettings); s.Source != "d1" || !s.Since.IsZero() || l.Lockout.Threshold != 5 || *l.Lockout.Window != 1800 || l.UsernameAttribute != "uid" || l.EmailAttribute != "mail" || l.GroupBaseDN != "dc=example" {
		t.Errorf("in use: %+v", s)
	}

	// While it answers, it is not asked again. Nobody uses Packstation, but an outage shows after a while.
	checks := func() (n int) { d.set(func() { n = d.probes }); return n }
	before := checks()
	time.Sleep(50 * time.Millisecond)
	if n := checks(); n != before {
		t.Errorf("%d more checks", n-before)
	}
	d.set(func() { d.ids = nil })
	time.Sleep(50 * time.Millisecond)
	if d.now() != "in_use" {
		t.Errorf("without a check: %s", d.now())
	}
	d.state.set(func() { d.state.heard = time.Now().Add(-quietDirectory) })
	d.becomes(t, "unreachable no_answer")
	since := d.source().Since
	d.set(func() { d.refuse = true })
	d.becomes(t, "unreachable search_account")
	if got := d.source().Since; !got.Equal(since) {
		t.Errorf("the outage began at %v, now %v", since, got)
	}
	d.set(func() { d.refuse, d.ids = false, bothAre("d1") })
	d.becomes(t, "in_use")

	// A wrong new password shows without a request.
	d.set(func() { d.refuse = true })
	if err := os.WriteFile(d.file, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.becomes(t, "unreachable search_account")
	d.set(func() { d.refuse = false })
	d.becomes(t, "in_use")

	// An error of a lookup is no outage as long as the directory answers.
	before = checks()
	d.state.saw(directory.ErrNoAnswer)
	d.wait(t, "a check after an error", func() bool { return checks() > before })
	d.wait(t, "an answer", func() bool { return !d.state.due() })
	if d.now() != "in_use" {
		t.Errorf("after one error: %s", d.now())
	}
}

// The lookups of the users notice an outage before the check does.
func TestLookupsNoteTheState(t *testing.T) {
	d := newDirectoryTest(t, dbtest.New(t), &network{ids: bothAre("d1")})
	d.begin(t)
	d.wait(t, "the first check", func() bool { return !d.state.due() })
	lookup := func(err error) {
		d.set(func() { d.read = err })
		_, _, _ = d.ldapDirectory.sources.Of("d1").Directory.Read(t.Context(), "jane")
	}
	d.set(func() { d.ids = nil })
	lookup(errors.Join(directory.ErrNoAnswer, context.Canceled)) // the server stops, or the directory was replaced
	time.Sleep(50 * time.Millisecond)
	if d.now() != "in_use" {
		t.Errorf("after a lookup that was stopped: %s", d.now())
	}
	lookup(directory.ErrNoAnswer)
	d.becomes(t, "unreachable no_answer")
	d.checking.Lock() // from here on, only the lookup can tell
	defer d.checking.Unlock()
	lookup(directory.ErrNotFound) // also an answer
	if s := d.source(); d.now() != "in_use" || !s.Since.IsZero() {
		t.Errorf("after an answer: %+v", s)
	}
}

func TestCopyOfTheDirectory(t *testing.T) {
	db := dbtest.New(t)
	if err := newDirectoryTest(t, db, &network{}).sources(t.Context(), "d1"); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "d1")
	d := newDirectoryTest(t, db, &network{ids: bothAre("d2")})
	d.begin(t)
	if d.now() != "in_use" {
		t.Errorf("before anybody signs in: %s", d.now())
	}
	err := d.users.Load().AddGroup(t.Context(), "ldap:g1", "", audit.Source{}, func(func(pgx.Tx) (access.Group, error)) error { return nil })
	if s := d.source(); d.now() != "not_in_use copy" || s.Since.IsZero() || s.Source != "d2" {
		t.Errorf("%+v, %v", s, err)
	}
	d.state.down(directory.ErrNoAnswer)
	if d.now() != "unreachable no_answer" {
		t.Errorf("an outage comes first: %s", d.now())
	}
}

// A directory that hangs gets one question at a time, and the rest of the loop goes on.
func TestDirectoryThatHangs(t *testing.T) {
	d := newDirectoryTest(t, dbtest.New(t), &network{ids: bothAre("d1")})
	d.begin(t)
	d.becomes(t, "in_use")
	d.wait(t, "the first check", func() bool { return !d.state.due() })
	var before int
	d.set(func() { d.silent, before = true, d.probes })
	d.state.saw(directory.ErrNoAnswer)
	d.wait(t, "a check", func() (is bool) { d.set(func() { is = d.probes > before }); return is })
	if err := os.WriteFile(d.file, []byte("next"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.wait(t, "the next password", func() (is bool) { d.set(func() { is = d.sent[len(d.sent)-1] == "d1:next" }); return is })
	time.Sleep(50 * time.Millisecond)
	d.set(func() {
		if d.probes != before+1 {
			t.Errorf("%d checks at the same time", d.probes-before)
		}
	})
}

func TestReasonsOfTheDirectory(t *testing.T) {
	for want, err := range map[string]error{
		server.NoAnswer: errors.Join(errNotAll, directory.ErrNoAnswer), server.SearchAccount: directory.ErrSearchAccount, server.MixedDirectories: errMixed,
		server.PrefixOfOtherSource: &access.SourceError{}, "": errors.New("the database is down"),
	} {
		var s directoryState
		if s.down(err); s.reason != want {
			t.Errorf("%v: %q, want %q", err, s.reason, want)
		}
	}
}

func TestSourcesOfTheConfiguration(t *testing.T) {
	all := signInSources(config.Config{Auth: config.Auth{
		OIDC: config.OIDC{Issuer: "https://a", ClientID: "web", ClientSecret: "geheim", UserIDClaim: "sub"},
		AdditionalProviders: []config.AdditionalProvider{
			{ID: "b", OIDC: config.OIDC{Issuer: "https://b", GroupPrefix: "b:"}}, {ID: "c", OIDC: config.OIDC{Issuer: "https://c", Name: "C", WithoutEmail: config.Separate}},
		},
	}}, nil, map[string]error{"https://b": &access.PrefixError{Remembered: "old:"}, "https://c": access.ErrPrefixUsed})()
	if a := all[0]; a.ID != "default" || a.State != server.InUse || a.Name != "single sign-on" || *a.Settings.(server.ProviderSettings).ClientID != "web" {
		t.Errorf("%+v", a)
	}
	if b := all[1]; b.State != server.NotInUse || b.Reason != server.PrefixChanged || b.PreviousPrefix != "old:" || b.Name != "" || b.Settings.(server.ProviderSettings).ClientID != nil {
		t.Errorf("%+v", b)
	}
	if c := all[2]; c.Reason != server.PrefixOfOtherSource || c.Name != "C" || !c.Separate {
		t.Errorf("%+v", c)
	}
}

// A provider can have had the prefix of the directory before it was reserved. Then the directory must not get its groups.
func TestDirectoryWithATakenPrefix(t *testing.T) {
	db := dbtest.New(t)
	dbtest.AsOwner(t, db, "INSERT INTO sources (issuer, prefix, claim) VALUES ('https://sso', 'ldap:', 'sub')")
	dbtest.AsOwner(t, db, "INSERT INTO users (id, issuer, claim, subject) VALUES ('usr_1', 'https://sso', 'sub', 'jane')")
	d := newDirectoryTest(t, db, &network{ids: bothAre("d1")})
	var other *access.SourceError
	if err := d.sources(t.Context(), "d1"); !errors.As(err, &other) || other.Expected != "https://sso" || !strings.HasPrefix(err.Error(), "auth.ldap: ") {
		t.Errorf("at the start: %v", err)
	}
	if err := d.sources(t.Context(), ""); err != nil {
		t.Errorf("without an answer: %v", err)
	}
}

// A group from the host takes the lock for grants first, as everything else that changes both. In the other order, an admin
// who assigns a role at the same time and this command would wait for each other.
func TestLocksForAGroupOnTheHost(t *testing.T) {
	db := dbtest.New(t)
	d := newDirectoryTest(t, db, &network{ids: bothAre("d1")})
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if err := access.LockGrants(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	done := make(chan error, 1)
	go func() {
		done <- d.addGroup(t.Context(), "ldap:g1", "", by, func(tx pgx.Tx) error {
			_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "auditor", Group: "ldap:g1"}, by)
			return err
		})
	}()
	d.wait(t, "it waits for the lock", func() (is bool) {
		if err := db.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))").Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	})
	// The command has no other lock yet, so this change can go on.
	if _, err := tx.Exec(t.Context(), "SET LOCAL lock_timeout = '3s'"); err != nil {
		t.Fatal(err)
	}
	if _, err := access.AddGroup(t.Context(), tx, d.provider("d1"), "ldap:g2", "Other", by); err != nil {
		t.Fatalf("the command took the lock for groups first: %v", err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}
