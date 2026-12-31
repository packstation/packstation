package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/directory"
)

// network has the LDAP servers of a test.
type network struct {
	mu     sync.Mutex
	ids    map[string]string // by address. Without an entry, there is no answer.
	refuse bool
	sent   []string // the passwords of the search account
	asked  int
	probes int            // see Answers
	silent bool           // no answer before the end of the context
	base   error          // instead of an ID
	groups error          // see GroupBase
	read   error          // for each user
	open   map[string]int // directories by ID that were not closed
}

func (n *network) set(f func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f()
}

type fakeServer struct {
	directory.Directory // for the methods that these tests do not use
	*network
	directory.Settings
}

func (n *network) server(s directory.Settings) (ldapServer, error) {
	n.set(func() { n.open[s.ID]++ })
	return &fakeServer{network: n, Settings: s}, nil
}

func (f *fakeServer) Identities(context.Context) (map[string][]string, []error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	found, silent := map[string][]string{}, []error(nil)
	for _, a := range f.Addresses {
		if f.base != nil {
			silent = append(silent, fmt.Errorf("%s: %w: %w", a, directory.ErrNoAnswer, f.base))
		} else if id := f.ids[a]; id != "" {
			found[id] = append(found[id], a)
		} else {
			silent = append(silent, directory.ErrNoAnswer)
		}
	}
	if f.refuse {
		return nil, nil, directory.ErrSearchAccount
	}
	return found, silent, nil
}

func (f *fakeServer) Read(context.Context, string) (directory.User, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return directory.User{}, nil, f.read
}

func (f *fakeServer) AnyGroup(context.Context, []string, func([]string)) (string, error) {
	return "g1", nil
}

func (f *fakeServer) Answers(ctx context.Context) (*directory.Lockout, error) {
	f.mu.Lock()
	f.probes++
	silent := f.silent
	f.mu.Unlock()
	if silent {
		<-ctx.Done()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse {
		return nil, directory.ErrSearchAccount
	}
	for _, a := range f.Addresses {
		if f.ids[a] == f.ID && ctx.Err() == nil {
			return &directory.Lockout{Threshold: 5, Window: 30 * time.Minute}, nil
		}
	}
	return nil, errors.Join(directory.ErrNoAnswer, ctx.Err())
}

func (f *fakeServer) SetPassword(password string) {
	f.set(func() { f.sent = append(f.sent, f.ID+":"+password) })
}
func (f *fakeServer) GroupBase(context.Context) error { return f.groups }

func (f *fakeServer) ReadRefusals(context.Context) error { return nil }

func (f *fakeServer) ReadGroup(_ context.Context, id string) (directory.Group, error) {
	if id != "g1" {
		return directory.Group{}, directory.ErrNotFound
	}
	return directory.Group{ID: id, Name: "Admins"}, nil
}

func (f *fakeServer) Close() { f.set(func() { f.open[f.ID]-- }) }

type directoryTest struct {
	*ldapDirectory
	*network
	log  *lockedBuffer
	file string
}

// newDirectoryTest is a start of the server.
func newDirectoryTest(t *testing.T, db *pgxpool.Pool, n *network) *directoryTest {
	t.Helper()
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := &lockedBuffer{}
	d, err := newDirectory(config.LDAP{
		Type: config.OtherDirectory, Addresses: []string{"ldaps://a", "ldaps://b"}, SearchAccount: "cn=p", SearchPasswordFile: file, BaseDN: "dc=example", FailedSignIns: config.FailedSignIns{Max: 3, ResetAfter: time.Hour},
	}, db, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if n.open == nil {
		n.open = map[string]int{}
	}
	d.open = n.server
	return &directoryTest{d, n, log, file}
}

func (d *directoryTest) sources(ctx context.Context, id string) error {
	_, _, _, err := useProviders(ctx, d.db, config.Config{}, d.ldapDirectory, id, d.ldapDirectory.log)
	return err
}

// signedIn stores a user of a directory with a group, so the directory has something that another one cannot get.
func signedIn(t *testing.T, db *pgxpool.Pool, id string) {
	t.Helper()
	dbtest.AsOwner(t, db, "INSERT INTO groups (name, id, seen, directory) VALUES ('ldap:g1', 'grp_1', true, $1)", id)
	if _, err := access.Identify(t.Context(), db, auth.Token{Issuer: id, Claim: "entryUUID", Prefix: directoryPrefix, Subject: "jane", Name: "Jane"}, false); err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryID(t *testing.T) {
	for name, tt := range map[string]struct {
		known   string // from an earlier start
		answers map[string]string
		refuse  bool
		want    string
		err     error
		log     string
	}{
		"the first one":                   {answers: map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}, want: "d1"},
		"the first one, but not all":      {answers: map[string]string{"ldaps://b": "d1"}, err: errNotAll},
		"the first one, but different":    {answers: map[string]string{"ldaps://a": "d1", "ldaps://b": "d2"}, err: errMixed},
		"the same as before":              {known: "d1", answers: map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}, want: "d1"},
		"the same as before, but not all": {known: "d1", answers: map[string]string{"ldaps://b": "d1"}, want: "d1"},
		"one address is wrong":            {known: "d1", answers: map[string]string{"ldaps://a": "d2", "ldaps://b": "d1"}, want: "d1", log: "addresses=[ldaps://a] directory=d1 other=d2"},
		"another one":                     {known: "d1", answers: map[string]string{"ldaps://a": "d2", "ldaps://b": "d2"}, want: "d2"},
		"another one, but not all":        {known: "d1", answers: map[string]string{"ldaps://a": "d2"}, err: errNotAll},
		"no answer":                       {known: "d1", err: directory.ErrNoAnswer},
		"refused":                         {known: "d1", answers: map[string]string{"ldaps://a": "d1"}, refuse: true, err: directory.ErrSearchAccount},
	} {
		db := dbtest.New(t)
		if tt.known != "" {
			before := newDirectoryTest(t, db, &network{})
			if err := before.sources(t.Context(), tt.known); err != nil {
				t.Fatal(err)
			}
		}
		d := newDirectoryTest(t, db, &network{ids: tt.answers, refuse: tt.refuse})
		id, known, err := d.identify(t.Context())
		if id != tt.want || known != tt.known || !errors.Is(err, tt.err) || (err == nil) != (tt.err == nil) {
			t.Errorf("%s: %q, before %q, %v", name, id, known, err)
		}
		if got := d.log.String(); !strings.Contains(got, tt.log) || (got == "") != (tt.log == "") {
			t.Errorf("%s: log %s", name, got)
		}
		if d.network.open[""] != 0 {
			t.Errorf("%s: a connection stays open", name)
		}
	}
}

// begin does what serve does with the directory.
func (d *directoryTest) begin(t *testing.T) {
	t.Helper()
	id, known, err := d.identify(t.Context())
	if err != nil {
		d.report(err)
	}
	if err := d.sources(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if use := id + known; id == "" && known != "" {
		if err := d.use(t.Context(), use, false); err != nil {
			t.Fatal(err)
		}
	} else if id != "" {
		if err := d.use(t.Context(), id, true); err != nil {
			t.Fatal(err)
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { d.run(ctx, 10*time.Millisecond, d.sources) })
	t.Cleanup(func() {
		stop()
		running.Wait()
		for id, n := range d.network.open {
			if n != 0 {
				t.Errorf("%d connections to the directory %q stay open", n, id)
			}
		}
	})
}

func (d *directoryTest) wait(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not in time. Log: %s", what, d.log)
		}
	}
}

func (d *directoryTest) looks() (n int) {
	d.set(func() { n = d.asked })
	return n
}

func TestDirectoryThatAnswersLater(t *testing.T) {
	db := dbtest.New(t)
	before := newDirectoryTest(t, db, &network{})
	if err := before.sources(t.Context(), "d1"); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "d1")
	both := func(id string) map[string]string { return map[string]string{"ldaps://a": id, "ldaps://b": id} }

	d := newDirectoryTest(t, db, &network{})
	d.begin(t)
	if d.users.Load() != nil || !d.ldapDirectory.sources.Has("d1") {
		t.Errorf("without an answer: users %v, the sessions of the known one stay: %v", d.users.Load(), d.ldapDirectory.sources.Has("d1"))
	}
	d.wait(t, "more looks", func() bool { return d.looks() > 4 })
	if n := strings.Count(d.log.String(), "can't sign in yet"); n != 1 {
		t.Errorf("%d lines in the log: %s", n, d.log)
	}
	d.set(func() { d.ids = both("d1") })
	d.wait(t, "the same one answers", func() bool { return d.users.Load() != nil })
	looks := d.looks()
	time.Sleep(50 * time.Millisecond)
	if d.looks() != looks {
		t.Error("it is still asked for its ID")
	}

	d = newDirectoryTest(t, db, &network{})
	d.begin(t)
	d.set(func() { d.ids = both("d2") })
	d.wait(t, "another one answers", func() bool { return d.users.Load() != nil })
	if d.ldapDirectory.sources.Has("d1") || !d.ldapDirectory.sources.Has("d2") || !strings.Contains(d.log.String(), "previous=d1 directory=d2") {
		t.Errorf("d1: %v, d2: %v, log: %s", d.ldapDirectory.sources.Has("d1"), d.ldapDirectory.sources.Has("d2"), d.log)
	}
	if known, err := access.KnownDirectory(t.Context(), db, directoryPrefix); known != "d2" || err != nil {
		t.Errorf("known: %s, %v", known, err)
	}

	// It was another one before, and a restart without an answer does not forget that.
	d = newDirectoryTest(t, db, &network{})
	d.begin(t)
	if d.ldapDirectory.sources.Has("d1") || !d.ldapDirectory.sources.Has("d2") {
		t.Error("the previous directory is back")
	}
}

// Nobody has to send a request for that.
func TestUsersWhoAreResponsibleAreChecked(t *testing.T) {
	db := dbtest.New(t)
	d := newDirectoryTest(t, db, &network{ids: map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}, read: directory.ErrNotFound})
	if err := d.sources(t.Context(), "d1"); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "d1")
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		var jane string
		if err := tx.QueryRow(t.Context(), "SELECT id FROM users WHERE subject = 'jane'").Scan(&jane); err != nil {
			return err
		}
		a, err := access.AddService(t.Context(), tx, "builds", "", access.Limit{Users: []string{jane}}, by)
		if err != nil {
			return err
		}
		_, _, err = access.AddToken(t.Context(), tx, a.ID, access.NewToken{Name: "ci", Destination: access.Central, ExpiresAt: time.Now().Add(time.Hour)}, by)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d.begin(t)
	d.wait(t, "jane has left", func() bool {
		var left bool
		if err := db.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM directory_users WHERE state = 'not_found')").Scan(&left); err != nil {
			t.Fatal(err)
		}
		return left
	})
}

func TestAWrongBaseDN(t *testing.T) {
	db := dbtest.New(t)
	both := map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}
	d := newDirectoryTest(t, db, &network{})
	d.begin(t)
	lines := func() int { return strings.Count(d.log.String(), "can't sign in yet") }
	d.wait(t, "no answer", func() bool { return d.looks() > 2 })
	d.set(func() { d.ids, d.base = both, &directory.BaseError{Setting: "baseDn", DN: "ou=poeple,dc=example"} })
	d.wait(t, "the reason has changed", func() bool { return lines() == 2 })
	looks := d.looks()
	d.wait(t, "more looks", func() bool { return d.looks() > looks+2 })
	if s := d.log.String(); lines() != 2 || !strings.Contains(s, `baseDn \"ou=poeple,dc=example\" is not in the directory`) || strings.Contains(s, "directory can sign in") || d.users.Load() != nil {
		t.Errorf("log: %s", s)
	}
	d.set(func() { d.base = nil })
	d.wait(t, "corrected", func() bool { return d.users.Load() != nil })

	// In an Active Directory, this stops nobody from signing in.
	d = newDirectoryTest(t, db, &network{ids: both, groups: &directory.BaseError{Setting: "groupBaseDn", DN: "ou=gruops,dc=example"}})
	d.begin(t)
	if s := d.log.String(); d.users.Load() == nil || strings.Count(s, "admins can't find and add groups") != 1 || !strings.Contains(s, "groupBaseDn") {
		t.Errorf("log: %s", s)
	}
}

func TestPasswordOfTheSearchAccount(t *testing.T) {
	db := dbtest.New(t)
	d := newDirectoryTest(t, db, &network{ids: map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}})
	d.begin(t)
	sent := func() (all []string) {
		d.set(func() { all = slices.Clone(d.sent) })
		return all
	}
	write := func(password string) {
		t.Helper()
		if err := os.WriteFile(d.file+".new", []byte(password), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(d.file+".new", d.file); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if got := sent(); !slices.Equal(got, []string{":first", "d1:first"}) {
		t.Errorf("without a change: %q", got)
	}
	write("")
	d.wait(t, "empty", func() bool { return strings.Contains(d.log.String(), "can't be read again") })
	if err := os.Remove(d.file); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := strings.Count(d.log.String(), "can't be read again"); n != 1 || len(sent()) != 2 {
		t.Errorf("no file: %d lines in the log, %q", n, sent())
	}
	write("second\n")
	d.wait(t, "another one", func() bool { return len(sent()) == 3 })
	time.Sleep(50 * time.Millisecond)
	if got := sent(); !slices.Equal(got[2:], []string{"d1:second"}) || strings.Contains(d.log.String(), "second\n") {
		t.Errorf("another one: %q, log: %s", got, d.log)
	}

	// A refused one is reported again after a change.
	d = newDirectoryTest(t, db, &network{refuse: true})
	d.begin(t)
	refusals := func() int { return strings.Count(d.log.String(), "can't sign in yet") }
	d.wait(t, "more looks", func() bool { return d.looks() > 4 })
	if n := refusals(); n != 1 {
		t.Errorf("%d lines about a refusal", n)
	}
	write("third")
	d.wait(t, "still refused", func() bool { return refusals() == 2 })
	d.set(func() { d.refuse, d.ids = false, map[string]string{"ldaps://a": "d1"} })
	d.wait(t, "accepted", func() bool { return d.users.Load() != nil })
	if got := sent(); !slices.Contains(got, "d1:third") {
		t.Errorf("sent %q", got)
	}
}

func TestMistakesInTheDirectorySettings(t *testing.T) {
	good := config.LDAP{Type: config.OtherDirectory, Addresses: []string{"ldaps://a"}, SearchAccount: "cn=p", SearchPasswordFile: "/not-there", BaseDN: "dc=example"}
	for want, change := range map[string]func(*config.LDAP){
		"auth.ldap.addresses: ":                func(l *config.LDAP) { l.Addresses = []string{"dc1.example.org"} },
		"auth.ldap.baseDn: ":                   func(l *config.LDAP) { l.BaseDN = "example" },
		"auth.ldap.groupBaseDn: ":              func(l *config.LDAP) { l.GroupBaseDN = "example" },
		"auth.ldap.userFilter: ":               func(l *config.LDAP) { l.UserFilter = "a=b" },
		"auth.ldap.groupFilter: ":              func(l *config.LDAP) { l.GroupFilter = "a=b" },
		"auth.ldap.usernameAttribute: ":        func(l *config.LDAP) { l.UsernameAttribute = "a b" },
		"auth.ldap.searchPasswordFile: cannot": func(*config.LDAP) {},
	} {
		l := good
		change(&l)
		if _, err := newDirectory(l, nil, slog.New(slog.DiscardHandler)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s%v", want, err)
		}
	}
}

func TestGroupOfTheDirectoryOnTheHost(t *testing.T) {
	both := map[string]string{"ldaps://a": "d1", "ldaps://b": "d1"}
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "corr"}
	db := dbtest.New(t)
	first := func(group string) func(pgx.Tx) error {
		return func(tx pgx.Tx) error { _, err := access.Init(t.Context(), tx, group, by); return err }
	}
	d := newDirectoryTest(t, db, &network{})
	if err := d.addGroup(t.Context(), "ldap:g1", "", by, first("ldap:g1")); !errors.Is(err, directory.ErrNoAnswer) {
		t.Errorf("no answer: %v", err)
	}
	d.ids = both
	if err := d.addGroup(t.Context(), "ldap:Admins", "", by, first("ldap:Admins")); err == nil || !strings.Contains(err.Error(), `no group "ldap:Admins". Use ldap: and its permanent ID`) {
		t.Errorf("a name: %v", err)
	}
	failed := errors.New("later")
	if err := d.addGroup(t.Context(), "ldap:g1", "", by, func(pgx.Tx) error { return failed }); !errors.Is(err, failed) {
		t.Errorf("an error after it: %v", err)
	}
	if groups, err := access.Groups(t.Context(), db, []string{"ldap:g1"}); err != nil || len(groups) != 0 {
		t.Errorf("an error leaves the group behind: %+v, %v", groups, err)
	}

	// Before the first start of the server.
	if err := d.addGroup(t.Context(), "ldap:g1", "", by, first("ldap:g1")); err != nil {
		t.Fatal(err)
	}
	if groups, err := access.Groups(t.Context(), db, []string{"ldap:g1"}); err != nil || len(groups) != 1 || groups[0].DisplayName == nil || *groups[0].DisplayName != "Admins" {
		t.Errorf("groups: %+v, %v", groups, err)
	}
	if err := d.sources(t.Context(), "d1"); err != nil {
		t.Errorf("the start after it: %v", err)
	}
	// It is there now, so the directory is not needed.
	auditor := func(tx pgx.Tx) error {
		_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "auditor", Group: "ldap:g1"}, by)
		return err
	}
	if err := withGroup(t.Context(), config.Config{}, db, "ldap:g1", "", by, auditor); err != nil {
		t.Errorf("a group that was added: %v", err)
	}
	if err := withGroup(t.Context(), config.Config{}, db, "ldap:g2", "", by, first("ldap:g2")); err == nil {
		t.Error("a second first admin")
	}
	other := func(tx pgx.Tx) error {
		_, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "auditor", Group: "ldap:g2"}, by)
		return err
	}
	if err := withGroup(t.Context(), config.Config{}, db, "ldap:g2", "", by, other); !errors.Is(err, access.ErrNotAdded) || !strings.Contains(err.Error(), "auth.ldap is not set") {
		t.Errorf("without a directory: %v", err)
	}

	taken := newDirectoryTest(t, dbtest.New(t), &network{ids: both})
	if err := pgx.BeginFunc(t.Context(), taken.db, func(tx pgx.Tx) error { _, err := access.Init(t.Context(), tx, "Admins", by); return err }); err != nil {
		t.Fatal(err)
	}
	if err := taken.addGroup(t.Context(), "ldap:g1", "", by, auditor); !errors.Is(err, access.ErrDisplayNameTaken) || !strings.Contains(err.Error(), "--group-name") {
		t.Errorf("the name is taken: %v", err)
	}
	for _, name := range []string{"Finance\u3164", "local:x", " Finance"} {
		if err := taken.addGroup(t.Context(), "ldap:g1", name, by, auditor); !errors.Is(err, access.ErrDisplayName) || !strings.HasPrefix(err.Error(), "--group-name: ") || !strings.Contains(err.Error(), "visible characters") {
			t.Errorf("with the name %+q: %v", name, err)
		}
	}
	if groups, err := access.Groups(t.Context(), taken.db, []string{"ldap:g1"}); err != nil || len(groups) != 0 {
		t.Errorf("a wrong name leaves the group behind: %+v, %v", groups, err)
	}
	if err := taken.addGroup(t.Context(), "ldap:g1", "Other admins", by, auditor); err != nil {
		t.Errorf("with another name: %v", err)
	}
	if groups, err := access.Groups(t.Context(), taken.db, []string{"ldap:g1"}); err != nil || len(groups) != 1 || groups[0].DisplayName == nil || *groups[0].DisplayName != "Other admins" {
		t.Errorf("groups: %+v, %v", groups, err)
	}

	replaced := newDirectoryTest(t, db, &network{ids: map[string]string{"ldaps://a": "d2", "ldaps://b": "d2"}})
	if err := replaced.addGroup(t.Context(), "ldap:g1", "", by, auditor); err == nil || !strings.Contains(err.Error(), "another LDAP directory than before") {
		t.Errorf("another directory: %v", err)
	}
	for _, d := range []*directoryTest{d, taken, replaced} {
		for id, n := range d.network.open {
			if n != 0 {
				t.Errorf("%d connections to the directory %q stay open", n, id)
			}
		}
	}
}

func TestRetrySearchAccountCommand(t *testing.T) {
	db := dbtest.New(t)
	t.Setenv("PACKSTATION_DATABASE_URL", db.Config().ConnString())
	dir := t.TempDir()
	file := filepath.Join(dir, "packstation.yaml")
	write := func(settings string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	retry := func(want string) {
		t.Helper()
		if out, err := run(t, "retry-search-account", "--config", file); err != nil || !strings.Contains(out, want) {
			t.Errorf("got %q, %v, want %q", out, err, want)
		}
	}
	write("{}")
	if out, err := run(t, "retry-search-account", "--config", file); err == nil || err.Error() != "auth.ldap is not set" {
		t.Errorf("without a directory: %q, %v", out, err)
	}
	// The command reads neither the password file nor the directory.
	write("auth: {ldap: {type: activeDirectory, addresses: ['ldaps://127.0.0.1:1'], searchAccount: search@example.org, searchPasswordFile: /missing, baseDn: 'dc=example,dc=org'}}")
	retry("the search account was not refused, nothing was changed")
	r := attempts.SearchAccounts{DB: db, Quiet: time.Hour}
	if _, err := r.Refused(t.Context(), []string{"127.0.0.1:1"}, "search@example.org", "geheim"); err != nil {
		t.Fatal(err)
	}
	retry(`the server tries the search account "search@example.org" again within 30 seconds (127.0.0.1:1)`)
	retry("nothing was changed")
}
