package signin

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/directory"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/session"
)

const (
	base     = "dc=example,dc=test"
	password = "Only-for-tests-3" //nolint:gosec // for containers that end with the test
)

// real is a directory in a container, and its administrator.
type real struct {
	*testing.T
	admin   *ldap.Conn
	address string
	roots   *x509.CertPool
}

func (r real) connect(name, password string) (*ldap.Conn, error) {
	c, err := ldap.DialURL(r.address, ldap.DialWithTLSConfig(&tls.Config{RootCAs: r.roots, MinVersion: tls.VersionTLS12}))
	if err != nil {
		r.Fatal(err)
	}
	r.Cleanup(func() { _ = c.Close() })
	return c, c.Bind(name, password)
}

func realServer(t *testing.T, variable, admin string) (real, directory.Settings) {
	t.Helper()
	address, ca := os.Getenv(variable), os.Getenv("PACKSTATION_TEST_LDAP_CA")
	if address == "" {
		t.Skip(variable + " is not set. Run it with make test-ldap")
	}
	b, err := os.ReadFile(ca) //nolint:gosec // from the script
	if err != nil {
		t.Fatal(err)
	}
	r := real{T: t, address: address, roots: x509.NewCertPool()}
	r.roots.AppendCertsFromPEM(b)
	if r.admin, err = r.connect(admin, os.Getenv("PACKSTATION_TEST_LDAP_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	return r, directory.Settings{Addresses: []string{address}, CAFile: ca, BaseDN: base}
}

func (r real) add(dn string, attributes map[string][]string) {
	r.Helper()
	a := ldap.NewAddRequest(dn, nil)
	for name, values := range attributes {
		a.Attribute(name, values)
	}
	if err := r.admin.Add(a); err != nil {
		r.Fatalf("%s: %v", dn, err)
	}
}

func (r real) read(dn, attribute string) string {
	r.Helper()
	got, err := r.admin.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false, "(objectClass=*)", []string{attribute}, nil))
	if err != nil || len(got.Entries) != 1 {
		r.Fatal(got, err)
	}
	return got.Entries[0].GetEqualFoldAttributeValue(attribute)
}

// guess tries wrong passwords for a long time, with correct ones in between. Each one comes just before all attempts would be
// back, after a restart, and from another network, so only the count in the database is left. wrong is the number of wrong
// passwords that have reached the directory.
func (r real) guess(settings directory.Settings, claim, groups string, quiet time.Duration, check func(wrong int)) {
	r.Helper()
	d, err := directory.New(settings)
	if err != nil {
		r.Fatal(err)
	}
	r.Cleanup(d.Close)
	d.SetPassword(password)
	id, err := d.Identity(r.Context())
	if err != nil {
		r.Fatal(err)
	}
	p := newPlace(r.T)
	source := access.Provider{Issuer: id, Claim: claim, Prefix: "ldap:", Directory: true}
	for range 2 { // the second start sees the directory as the successor of the one in newPlace
		if _, err := access.UseProviders(r.Context(), p.db, nil, operator, source); err != nil {
			r.Fatal(err)
		}
	}
	log := slog.New(slog.NewTextHandler(p.log, nil))
	restart := func() {
		p.Users = New(Settings{
			DB: p.db, Directory: d, Provider: source, OwnGroups: settings.ActiveDirectory, Key: []byte("key"), Name: "default", Errors: &metrics.Counter{}, Log: log,
			Sessions: &session.Sessions{Store: session.Database{Pool: p.db}, Idle: time.Hour, Max: time.Hour, Directory: func(string) bool { return true }, Log: log},
			Domain:   &attempts.Domain{Configured: attempts.Rules{Attempts: 6, Quiet: 10 * time.Minute}, Lockout: d.Lockout, Log: log},
		})
		p.step = 50 * time.Millisecond
	}
	restart()
	known := p.want("the first sign-in", "guessed", password, "", "192.0.2.1", "ok").Known
	if got := p.text("SELECT cardinality(token_groups)::text FROM users WHERE issuer = $1", id); got != groups {
		r.Errorf("%s groups", got)
	}
	var results []string
	wrong := 0
	for i := range 24 {
		restart()
		try, cookie := "wrong", ""
		if i%3 == 1 {
			try = password
		}
		if i%2 == 1 {
			cookie = known
		}
		_, got := p.signIn("guessed", try, cookie, fmt.Sprintf("198.51.%d.1", i))
		results = append(results, got)
		if got == wrongPassword {
			wrong++
		}
		check(wrong)
		if _, err := p.db.Exec(r.Context(), "UPDATE directory_attempts SET until = clock_timestamp() - make_interval(secs => $1)", (quiet - 10*time.Second).Seconds()); err != nil {
			r.Fatal(err)
		}
	}
	if !slices.Contains(results, "ok") || wrong < 2 || results[len(results)-1] != attempts.ErrNoneLeft.Error() {
		r.Errorf("%d wrong passwords, results: %q", wrong, results)
	}
	if _, err := p.db.Exec(r.Context(), "UPDATE directory_attempts SET until = clock_timestamp() - make_interval(secs => $1)", quiet.Seconds()); err != nil {
		r.Fatal(err)
	}
	restart()
	p.want("after the quiet time", "guessed", password, "", "192.0.2.1", "ok")
}

func TestActiveDirectoryNeverLocks(t *testing.T) {
	r, settings := realServer(t, "PACKSTATION_TEST_AD", "administrator@example.test")
	settings.ActiveDirectory, settings.SearchDN = true, "searching@example.test"
	const ou, threshold = "ou=sign-in," + base, 5
	r.add(ou, map[string][]string{"objectClass": {"organizationalUnit"}})
	for _, name := range []string{"searching", "guessed", "control"} {
		var secret []byte
		for _, c := range utf16.Encode([]rune(`"` + password + `"`)) {
			secret = binary.LittleEndian.AppendUint16(secret, c)
		}
		r.add("cn="+name+","+ou, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {name}, "userPrincipalName": {name + "@example.test"}, "unicodePwd": {string(secret)}, "userAccountControl": {"512"}})
	}
	r.add("cn=guessers,"+ou, map[string][]string{"objectClass": {"group"}, "sAMAccountName": {"guessers"}, "groupType": {"-2147483646"}, "member": {"cn=guessed," + ou}})
	set := func(n int) {
		m := ldap.NewModifyRequest(base, nil)
		m.Replace("lockoutThreshold", []string{fmt.Sprint(n)})
		if err := r.admin.Modify(m); err != nil {
			t.Fatal(err)
		}
	}
	set(threshold)
	defer set(0)
	locked := func(name string) bool {
		at := r.read("cn="+name+","+ou, "lockoutTime")
		return at != "" && at != "0"
	}
	for range threshold { // so the server really counts
		if _, err := r.connect("control@example.test", "wrong"); err == nil {
			t.Fatal("a wrong password was accepted")
		}
	}
	if !locked("control") {
		t.Fatal("the server does not lock accounts, so this test shows nothing")
	}

	r.guess(settings, "objectGUID", "2", 31*time.Minute, func(wrong int) { // everybody is in Domain Users too, and the window is 30 minutes
		if wrong > threshold-2 || locked("guessed") {
			t.Fatalf("after %d wrong passwords, locked: %v", wrong, locked("guessed"))
		}
	})
	if _, err := r.connect("guessed@example.test", password); err != nil {
		t.Errorf("the user cannot sign in elsewhere: %v", err)
	}
}

func TestSignInWithOpenLDAP(t *testing.T) {
	r, settings := realServer(t, "PACKSTATION_TEST_OPENLDAP", "cn=admin,"+base)
	const ou = "ou=sign-in," + base
	settings.SearchDN = "cn=searching," + ou
	r.add(ou, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {"sign-in"}}) // the tests of the directory have made the entry above it
	r.add(settings.SearchDN, map[string][]string{"objectClass": {"applicationProcess", "simpleSecurityObject"}, "cn": {"searching"}, "userPassword": {password}})
	r.add("uid=guessed,"+ou, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"guessed"}, "cn": {"Guessed"}, "sn": {"G"}, "userPassword": {password}})
	r.add("cn=guessers,"+ou, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"guessers"}, "member": {"uid=guessed," + ou}})
	r.guess(settings, "entryUUID", "1", 10*time.Minute, func(wrong int) { // it does not say when it locks, so the configured values apply
		if wrong > 6 {
			t.Fatalf("%d wrong passwords", wrong)
		}
	})
	if _, err := r.connect("uid=guessed,"+ou, password); err != nil {
		t.Errorf("the user cannot sign in elsewhere: %v", err)
	}
}
