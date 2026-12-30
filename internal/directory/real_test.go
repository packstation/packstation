package directory_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"

	"github.com/packstation/packstation/internal/directory"
)

// setup changes the directory as its administrator.
type setup struct {
	*testing.T
	*ldap.Conn
}

func realServer(t *testing.T, variable, admin string) (setup, directory.Settings) {
	t.Helper()
	address, ca := os.Getenv(variable), os.Getenv("PACKSTATION_TEST_LDAP_CA")
	if address == "" {
		t.Skip(variable + " is not set. Run it with make test-ldap")
	}
	b, err := os.ReadFile(ca) //nolint:gosec // from the script
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(b)
	c, err := ldap.DialURL(address, ldap.DialWithTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Bind(admin, os.Getenv("PACKSTATION_TEST_LDAP_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	return setup{t, c}, directory.Settings{Addresses: []string{address}, CAFile: ca, BaseDN: base}
}

func (s setup) add(dn string, a map[string][]string) {
	s.Helper()
	r := ldap.NewAddRequest(dn, nil)
	for name, values := range a {
		r.Attribute(name, values)
	}
	if err := s.Add(r); err != nil {
		s.Fatalf("%s: %v", dn, err)
	}
}

func (s setup) set(dn, name string, values ...string) {
	s.Helper()
	r := ldap.NewModifyRequest(dn, nil)
	r.Replace(name, values)
	if err := s.Modify(r); err != nil {
		s.Fatalf("%s, %s: %v", dn, name, err)
	}
}

func (s setup) rename(dn, rdn, parent string) {
	s.Helper()
	if err := s.ModifyDN(ldap.NewModifyDNRequest(dn, rdn, true, parent)); err != nil {
		s.Fatal(err)
	}
}

func (s setup) remove(dn string) {
	s.Helper()
	if err := s.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		s.Fatal(err)
	}
}

func unicodePassword(s string) string {
	var b []byte
	for _, c := range utf16.Encode([]rune(`"` + s + `"`)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return string(b)
}

const (
	password = "Only-for-tests-2" //nolint:gosec // for containers that end with the test
	people   = "ou=people," + base
	groups   = "ou=groups," + base
)

func TestActiveDirectory(t *testing.T) {
	admin, settings := realServer(t, "PACKSTATION_TEST_AD", "administrator@example.test")
	settings.ActiveDirectory = true
	settings.SearchDN = "search@example.test"
	user := func(name string) string {
		dn := "cn=" + ldap.EscapeDN(name) + "," + people
		admin.add(dn, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {name}, "userPrincipalName": {name + "@example.test"}, "displayName": {"The " + name}, "mail": {name + "@example.com"}, "unicodePwd": {unicodePassword(password)}, "userAccountControl": {"512"}})
		return dn
	}
	group := func(name, kind string, members ...string) string {
		dn := "cn=" + name + "," + groups
		a := map[string][]string{"objectClass": {"group"}, "sAMAccountName": {name}, "groupType": {kind}}
		if len(members) > 0 {
			a["member"] = members
		}
		admin.add(dn, a)
		return dn
	}
	const global, local, universal, forEmail = "-2147483646", "-2147483644", "-2147483640", "2"
	admin.add(people, map[string][]string{"objectClass": {"organizationalUnit"}})
	admin.add(groups, map[string][]string{"objectClass": {"organizationalUnit"}})
	user("search")
	janeDN := user("jane")
	staff := group("staff", global, janeDN)
	outer := group("outer", local, staff)
	group("universal", universal, janeDN)
	group("newsletter", forEmail, janeDN)

	d, err := directory.New(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetPassword(password)
	u, err := d.Find(t.Context(), "JANE")
	if err != nil || u.Name != "The jane" || !slices.Equal(u.Emails, []string{"jane@example.com"}) || !strings.EqualFold(u.DN, janeDN) || u.Disabled || u.Expired || u.MustChange || u.OwnPolicy || time.Since(u.PasswordChanged).Abs() > 10*time.Minute {
		t.Fatalf("%+v, %v", u, err)
	}
	missingBases(t, settings, false)
	if err := send(t.Context(), d, u.ID, password); err != nil {
		t.Error(err)
	}
	if err := send(t.Context(), d, u.ID, "wrong"); !errors.Is(err, directory.ErrPassword) {
		t.Error(err)
	}
	names := func() (names []string) {
		t.Helper()
		_, ids, err := d.Read(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			g, err := d.ReadGroup(t.Context(), id)
			if err != nil || g.ID != id {
				t.Fatalf("%s: %+v, %v", id, g, err)
			}
			names = append(names, g.Name)
		}
		slices.Sort(names)
		return names
	}
	if got := names(); !slices.Equal(got, []string{"Domain Users", "outer", "staff", "universal"}) {
		t.Errorf("%q", got)
	}

	found, more, err := d.SearchGroups(t.Context(), "sta")
	if err != nil || more || len(found) != 1 || found[0].Name != "staff" || !strings.HasPrefix(found[0].ID, "S-1-5-21-") {
		t.Fatalf("%+v, %v, %v", found, more, err)
	}
	for _, text := range []string{"newsletter", "*", "Administrators)", "Backup Operators"} { // for email, special characters, built in
		if found, _, err := d.SearchGroups(t.Context(), text); err != nil || len(found) != 0 {
			t.Errorf("%s: %+v, %v", text, found, err)
		}
	}
	if got, err := d.ReadGroups(t.Context(), []string{"S-1-5-32-544", found[0].ID, "S-1-5-21-1-2-3-4", "staff"}); err != nil || !slices.Equal(got, found) {
		t.Errorf("%+v, %v; want %+v", got, err, found)
	}
	for _, id := range []string{"S-1-5-32-544", "S-1-5-21-1-2-3-4", "S-1-5-21-01-2-3-4", "staff", ""} {
		if _, err := d.ReadGroup(t.Context(), id); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}

	// A moved and renamed group is the same one. A new one in its old place is not.
	admin.rename(staff, "cn=team", people)
	admin.set("cn=team,"+people, "sAMAccountName", "team")
	group("staff", global)
	if g, err := d.ReadGroup(t.Context(), found[0].ID); err != nil || g.Name != "team" {
		t.Errorf("%+v, %v", g, err)
	}
	again, _, err := d.SearchGroups(t.Context(), "staff")
	if err != nil || len(again) != 1 || again[0].ID == found[0].ID {
		t.Errorf("%+v, %v", again, err)
	}
	if got := names(); !slices.Equal(got, []string{"Domain Users", "outer", "team", "universal"}) {
		t.Errorf("%q", got)
	}
	admin.remove("cn=team," + people)
	if got := names(); !slices.Equal(got, []string{"Domain Users", "universal"}) {
		t.Errorf("%q", got)
	}
	_ = outer

	// The same for a user.
	admin.rename(janeDN, "cn=Jane Miller", groups)
	moved := "cn=Jane Miller," + groups
	if v, _, err := d.Read(t.Context(), u.ID); err != nil || !strings.EqualFold(v.DN, moved) || v.ID != u.ID {
		t.Errorf("%+v, %v", v, err)
	}
	state := func(name, value string) directory.User {
		t.Helper()
		admin.set(moved, name, value)
		v, _, err := d.Read(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := state("userAccountControl", "514"); !v.Disabled {
		t.Errorf("%+v", v)
	}
	if v := state("userAccountControl", "512"); v.Disabled {
		t.Errorf("%+v", v)
	}
	filetime := func(d time.Duration) string {
		return strconv.FormatInt((time.Now().Add(d).Unix()+11644473600)*1e7, 10)
	}
	for value, want := range map[string]bool{filetime(-time.Hour): true, filetime(time.Hour): false, "0": false, "9223372036854775807": false} {
		if v := state("accountExpires", value); v.Expired != want {
			t.Errorf("expires %s: %+v", value, v)
		}
	}
	admin.set(moved, "accountExpires", "0")
	if v := state("pwdLastSet", "0"); !v.MustChange || !v.PasswordChanged.IsZero() {
		t.Errorf("%+v", v)
	}
	u.DN = moved
	if err := send(t.Context(), d, u.ID, password); !errors.Is(err, directory.ErrPassword) {
		t.Errorf("a password that must be changed: %v", err)
	}
	if v := state("pwdLastSet", "-1"); v.MustChange || v.PasswordChanged.IsZero() {
		t.Errorf("%+v", v)
	}

	user(`o'neil #1 (x)`)
	if v, err := d.Find(t.Context(), `o'neil #1 (x)`); err != nil || v.Name != `The o'neil #1 (x)` {
		t.Errorf("%+v, %v", v, err)
	} else if err := send(t.Context(), d, v.ID, password); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"*", "o'neil*", "jane)(cn=*", "nobody", "staff"} {
		if _, err := d.Find(t.Context(), name); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// From the top of the domain, a search has references to other partitions.
	id, err := d.Identity(t.Context())
	if err != nil || !strings.HasPrefix(id, "S-1-5-21-") || !strings.HasPrefix(found[0].ID, id+"-") {
		t.Errorf("%s, %v", id, err)
	}
	for threshold, want := range map[string]directory.Lockout{"0": {Threshold: 0, Window: 30 * time.Minute}, "5": {Threshold: 5, Window: 30 * time.Minute}} {
		admin.set(base, "lockoutThreshold", threshold)
		if got, err := d.Lockout(t.Context()); err != nil || got != want {
			t.Errorf("%+v, %v; want %+v", got, err, want)
		}
		if got, err := d.Answers(t.Context()); err != nil || got == nil || *got != want {
			t.Errorf("answers: %+v, %v; want %+v", got, err, want)
		}
	}
	admin.set(base, "lockoutThreshold", "0")

	filtered := settings
	filtered.Addresses = []string{os.Getenv("PACKSTATION_TEST_AD_STARTTLS")}
	filtered.Filter = "(mail=o*)"
	filtered.BaseDN = groups // the ID is still the one of the domain
	f, err := directory.New(filtered)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.SetPassword(password)
	if _, _, err := f.Read(t.Context(), u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("outside the filter: %v", err)
	}
	if got, err := f.Identity(t.Context()); err != nil || got != id {
		t.Errorf("%s, %v", got, err)
	}
	admin.remove(moved)
	if _, _, err := d.Read(t.Context(), u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("removed: %v", err)
	}
	f.SetPassword("wrong")
	if _, err := f.Identity(t.Context()); !errors.Is(err, directory.ErrSearchAccount) {
		t.Error(err)
	}
}

// missingBases starts with a base DN that is not there, as an operator does after a typing mistake.
func missingBases(t *testing.T, good directory.Settings, groupsStop bool) {
	t.Helper()
	identities := func(s directory.Settings) (int, error, error) {
		d, err := directory.New(s)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		d.SetPassword(password)
		found, silent, err := d.Identities(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(found), errors.Join(silent...), d.GroupBase(t.Context())
	}
	good.BaseDN, good.GroupBaseDN = people, groups
	if found, silent, warning := identities(good); found != 1 || silent != nil || warning != nil {
		t.Errorf("both are there: %d, %v, %v", found, silent, warning)
	}
	about := func(err error, setting, dn string) bool {
		var no *directory.BaseError
		return errors.As(err, &no) && *no == directory.BaseError{Setting: setting, DN: dn}
	}
	wrong := good
	wrong.BaseDN = "ou=poeple," + base
	if found, silent, _ := identities(wrong); found != 0 || !about(silent, "baseDn", wrong.BaseDN) {
		t.Errorf("baseDn: %d, %v", found, silent)
	}
	wrong = good
	wrong.GroupBaseDN = "ou=gruops," + base
	found, silent, warning := identities(wrong)
	if groupsStop && (found != 0 || !about(silent, "groupBaseDn", wrong.GroupBaseDN)) || !groupsStop && (found != 1 || silent != nil || !about(warning, "groupBaseDn", wrong.GroupBaseDN)) {
		t.Errorf("groupBaseDn: %d, %v, %v", found, silent, warning)
	}
}

func TestOpenLDAP(t *testing.T) {
	admin, settings := realServer(t, "PACKSTATION_TEST_OPENLDAP", "cn=admin,"+base)
	settings.SearchDN = "cn=search," + base
	admin.add(base, map[string][]string{"objectClass": {"domain"}, "dc": {"example"}})
	for _, ou := range []string{"people", "groups", "policies"} {
		admin.add("ou="+ou+","+base, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {ou}})
	}
	admin.add("cn=default,ou=policies,"+base, map[string][]string{"objectClass": {"device", "pwdPolicy"}, "cn": {"default"}, "pwdAttribute": {"userPassword"}, "pwdMustChange": {"TRUE"}, "pwdLockout": {"TRUE"}, "pwdMaxFailure": {"20"}})
	admin.add(settings.SearchDN, map[string][]string{"objectClass": {"applicationProcess", "simpleSecurityObject"}, "cn": {"search"}, "userPassword": {password}})
	admin.add(jane, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"jane"}, "cn": {"Jane"}, "sn": {"Miller"}, "mail": {"miller@example.com", "jane@example.com"}, "userPassword": {password}})
	group := func(name string, members ...string) string {
		dn := "cn=" + name + "," + groups
		admin.add(dn, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {name}, "member": members})
		return dn
	}
	staff := group("staff", jane)
	group("outer", staff)
	group("other", "cn=search,"+base)

	d, err := directory.New(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetPassword(password)
	u, err := d.Find(t.Context(), "jane")
	if err != nil || u.Name != "Jane" || !slices.Equal(u.Emails, []string{"jane@example.com", "miller@example.com"}) || u.DN != jane || u.MustChange {
		t.Fatalf("%+v, %v", u, err)
	}
	if err := send(t.Context(), d, u.ID, password); err != nil {
		t.Error(err)
	}
	if err := send(t.Context(), d, u.ID, "wrong"); !errors.Is(err, directory.ErrPassword) {
		t.Error(err)
	}
	check := func(want ...string) (ids []string) {
		t.Helper()
		_, ids, err := d.Read(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, id := range ids {
			g, err := d.ReadGroup(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, g.Name)
		}
		if slices.Sort(names); !slices.Equal(names, want) {
			t.Errorf("%q", names)
		}
		return ids
	}
	before := check("outer", "staff")
	if found, more, err := d.SearchGroups(t.Context(), "ta"); err != nil || more || len(found) != 1 || !slices.Contains(before, found[0].ID) {
		t.Errorf("%+v, %v, %v", found, more, err)
	}
	admin.rename(staff, "cn=team", "")
	admin.set("cn=outer,"+groups, "member", "cn=team,"+groups)
	if after := check("outer", "team"); !slices.Equal(before, after) {
		t.Errorf("%q, %q", before, after)
	}
	admin.set("cn=outer,"+groups, "member", "cn=search,"+base)
	check("team")
	for i := range 201 {
		group("many "+strconv.Itoa(i), jane)
	}
	if found, more, err := d.SearchGroups(t.Context(), "many"); err != nil || !more || len(found) != 200 {
		t.Errorf("%d, %v, %v", len(found), more, err)
	}
	if id, err := d.Identity(t.Context()); err != nil || len(id) != 36 {
		t.Errorf("%s, %v", id, err)
	}

	// A search account that may not read the members sees the groups, and a search for members finds nothing.
	hidden := settings
	hidden.SearchDN = "cn=no-members," + base
	admin.add(hidden.SearchDN, map[string][]string{"objectClass": {"applicationProcess", "simpleSecurityObject"}, "cn": {"no-members"}, "userPassword": {password}})
	h, err := directory.New(hidden)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.SetPassword(password)
	var missing *directory.AttributeError
	if _, _, err := h.Read(t.Context(), u.ID); !errors.As(err, &missing) || missing.Name != "member" {
		t.Errorf("hidden members: %v", err)
	}

	hidden.SearchDN = "cn=no-groups," + base
	admin.add(hidden.SearchDN, map[string][]string{"objectClass": {"applicationProcess", "simpleSecurityObject"}, "cn": {"no-groups"}, "userPassword": {password}})
	n, err := directory.New(hidden)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.SetPassword(password)
	if v, none, err := n.Read(t.Context(), u.ID); err != nil || len(none) != 0 || !v.NoGroupsVisible {
		t.Errorf("hidden groups: %+v, %q, %v", v, none, err)
	}
	hidden.GroupBaseDN = groups // it is there, but this account may not know that
	m, err := directory.New(hidden)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.SetPassword(password)
	if found, silent, err := m.Identities(t.Context()); err != nil || len(found) != 0 || len(silent) != 1 || !errors.As(silent[0], new(*directory.BaseError)) {
		t.Errorf("hidden groupBaseDn: %v, %v, %v", found, silent, err)
	}
	missingBases(t, settings, true)
	if v, _, err := d.Read(t.Context(), u.ID); err != nil || v.NoGroupsVisible {
		t.Errorf("%+v, %v", v, err)
	}

	// The other class of groups has its members in another attribute. Both settings are needed for it.
	unique := func(name, member string) string {
		dn := "cn=" + name + "," + groups
		admin.add(dn, map[string][]string{"objectClass": {"groupOfUniqueNames"}, "cn": {name}, "uniqueMember": {member}})
		return dn
	}
	unique("unique outer", unique("unique inner", jane))
	other := settings
	other.GroupFilter, other.MemberAttribute = "(objectClass=groupOfUniqueNames)", "uniqueMember"
	o, err := directory.New(other)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	o.SetPassword(password)
	found, _, err := o.SearchGroups(t.Context(), "unique")
	if err != nil || len(found) != 2 {
		t.Fatalf("%+v, %v", found, err)
	}
	ids := []string{found[0].ID, found[1].ID}
	slices.Sort(ids)
	if _, got, err := o.Read(t.Context(), u.ID); err != nil || !slices.Equal(got, ids) {
		t.Errorf("%q, %v; want %q", got, err, ids)
	}
	if none, _, err := d.SearchGroups(t.Context(), "unique"); err != nil || len(none) != 0 {
		t.Errorf("%+v, %v", none, err)
	}
	for _, id := range ids {
		if g, err := o.ReadGroup(t.Context(), id); err != nil || g.ID != id {
			t.Errorf("%+v, %v", g, err)
		}
		if g, err := d.ReadGroup(t.Context(), id); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%+v, %v", g, err)
		}
	}
	if got, err := o.ReadGroups(t.Context(), append(ids, "cccccccc-2222-3333-4444-555555555555")); err != nil || len(got) != 2 {
		t.Errorf("two of three IDs: %+v, %v", got, err)
	}
	if got, err := d.ReadGroups(t.Context(), ids); err != nil || len(got) != 0 {
		t.Errorf("groups that the filter leaves out: %+v, %v", got, err)
	}
	none := func([]string) {}
	if id, err := o.AnyGroup(t.Context(), []string{"cccccccc-2222-3333-4444-555555555555", ids[1]}, none); err != nil || id != ids[1] {
		t.Errorf("one of two IDs: %q, %v", id, err)
	}
	if id, err := d.AnyGroup(t.Context(), ids, none); err != nil || id != "" {
		t.Errorf("groups that the filter leaves out: %q, %v", id, err)
	}

	// A reset by an administrator: the password works once, and only to change it.
	admin.set(jane, "userPassword", "Only-for-tests-3")
	admin.set(jane, "pwdReset", "TRUE")
	if err := send(t.Context(), d, u.ID, "Only-for-tests-3"); !errors.Is(err, directory.ErrPassword) {
		t.Errorf("a password that must be changed: %v", err)
	}
	if v, _, err := d.Read(t.Context(), u.ID); err != nil || !v.MustChange || !v.PasswordChanged.After(u.PasswordChanged.Add(-time.Second)) {
		t.Errorf("%+v, %v", v, err)
	}
	admin.remove(jane)
	if _, _, err := d.Read(t.Context(), u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("removed: %v", err)
	}
	// Another user in the same place is another one.
	admin.add(jane, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"jane"}, "cn": {"Jane"}, "sn": {"Smith"}})
	if v, err := d.Find(t.Context(), "jane"); err != nil || v.ID == u.ID {
		t.Errorf("%+v, %v", v, err)
	}
	settings.Addresses = []string{os.Getenv("PACKSTATION_TEST_OPENLDAP_STARTTLS")}
	s, err := directory.New(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetPassword(password)
	if _, err := s.Find(t.Context(), "jane"); err != nil {
		t.Error(err)
	}
}
