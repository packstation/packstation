package directory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/packstation/packstation/internal/directory"
)

const (
	base   = "dc=example,dc=test"
	jane   = "uid=jane,ou=people," + base
	janeID = "11111111-2222-3333-4444-555555555555"
	secret = "correct horse"
)

// certificate returns one for a host name, and the file with its CA.
func certificate(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, file
}

type attributes map[string][]string

type entry struct {
	dn string
	attributes
}

// reply is what the server says to a request.
type reply struct {
	code       int
	entries    []entry
	references []string
	control    []byte // of the password policy
	hangUp     bool
	silent     bool
}

// server is a small LDAP server that says what a test tells it to.
type server struct {
	address, ca string

	mu          sync.Mutex
	binds       []string // name and password
	searches    []string // base and filter
	connections int
	listener    net.Listener
	down        bool // It takes no new connection.
	open        []net.Conn
	bind        func(name, password string) reply
	search      func(base, filter string) reply
}

func (s *server) locked(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *server) cut() {
	s.locked(func() {
		for _, c := range s.open {
			_ = c.Close()
		}
	})
}

func (s *server) got() (binds, searches []string, connections int) {
	s.locked(func() { binds, searches, connections = slices.Clone(s.binds), slices.Clone(s.searches), s.connections })
	return binds, searches, connections
}

// passwords returns what was sent for people, without the search account.
func (s *server) passwords() []string {
	binds, _, _ := s.got()
	return slices.DeleteFunc(binds, func(b string) bool { return strings.HasPrefix(b, "cn=search|") })
}

func (s *server) count(part string) (n int) {
	_, searches, _ := s.got()
	for _, f := range searches {
		if strings.Contains(f, part) {
			n++
		}
	}
	return n
}

// serve starts a server that has the user jane in the group staff, which is in the group everybody.
func serve(t *testing.T, scheme, name string) *server {
	t.Helper()
	cert, ca := certificate(t, name)
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	s := &server{address: scheme + "://localhost:" + port, ca: ca, listener: l}
	s.bind = func(name, password string) reply {
		if (name == "cn=search" && password == "search password") || (name == jane && password == secret) {
			return reply{}
		}
		return reply{code: 49}
	}
	s.search = func(b, filter string) reply {
		one := func(dn string, a attributes) reply { return reply{entries: []entry{{dn, a}}} }
		switch {
		case b == "":
			return one("", attributes{"namingContexts": {"cn=config", base}})
		case b == base && filter == "(objectClass=*)":
			return one(base, attributes{"entryUUID": {"99999999-2222-3333-4444-555555555555"}})
		case b == jane, strings.Contains(filter, "(uid=jane)"), strings.Contains(filter, "(entryUUID="+janeID+")"):
			return one(jane, attributes{"entryUUID": {janeID}, "cn": {"J\xff", "Jane"}, "uid": {"miller", "a\x00", "jane"}, "mail": {"a\xff@example.com", "miller@example.com", "jane@example.com", "", "miller@example.com"}, "pwdChangedTime": {"20261201120000Z"}})
		case strings.Contains(filter, "(member="+jane+")"):
			return one("cn=staff,"+base, attributes{"entryUUID": {"aaaaaaaa-2222-3333-4444-555555555555"}})
		case strings.Contains(filter, "(member=cn=staff,"+base+")"):
			return one("cn=everybody,"+base, attributes{"entryUUID": {"bbbbbbbb-2222-3333-4444-555555555555"}})
		}
		return reply{}
	}
	var all sync.WaitGroup
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	all.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			down := false
			s.locked(func() { s.connections++; s.open = append(s.open, c); down = s.down })
			if down {
				_ = c.Close()
				continue
			}
			all.Go(func() {
				defer func() { _ = c.Close() }()
				if scheme == "ldaps" {
					c = tls.Server(c, config)
				}
				s.talk(c, config)
			})
		}
	})
	t.Cleanup(func() { _ = l.Close(); s.cut(); all.Wait() })
	return s
}

func text(p *ber.Packet) string { return ber.DecodeString(p.Data.Bytes()) }

func (s *server) talk(c net.Conn, config *tls.Config) {
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		send := func(tag ber.Tag, control []byte, children ...*ber.Packet) {
			m := ber.NewSequence("")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			for _, child := range children {
				op.AppendChild(child)
			}
			m.AppendChild(op)
			if control != nil {
				all, one := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, ""), ber.NewSequence("")
				one.AppendChild(str(ldap.ControlTypeBeheraPasswordPolicy))
				one.AppendChild(str(string(control)))
				all.AppendChild(one)
				m.AppendChild(all)
			}
			_, _ = c.Write(m.Bytes())
		}
		result := func(code int) []*ber.Packet {
			return []*ber.Packet{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""), str(""), str("text from the server")}
		}
		op := p.Children[1]
		var r reply
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			name, password := text(op.Children[1]), text(op.Children[2])
			s.locked(func() { s.binds = append(s.binds, name+"|"+password); r = s.bind(name, password) })
		case ldap.ApplicationSearchRequest:
			filter, _ := ldap.DecompileFilter(op.Children[6])
			s.locked(func() {
				s.searches = append(s.searches, text(op.Children[0])+"|"+filter)
				r = s.search(text(op.Children[0]), filter)
			})
		case ldap.ApplicationExtendedRequest:
			if config == nil {
				return
			}
			send(ldap.ApplicationExtendedResponse, nil, result(0)...)
			c = tls.Server(c, config)
			continue
		default:
			return
		}
		if r.silent {
			continue
		}
		if r.hangUp {
			return
		}
		if op.Tag == ldap.ApplicationBindRequest {
			send(ldap.ApplicationBindResponse, r.control, result(r.code)...)
			continue
		}
		for _, e := range r.entries {
			list := ber.NewSequence("")
			for name, values := range e.attributes {
				a, set := ber.NewSequence(""), ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
				for _, v := range values {
					set.AppendChild(str(v))
				}
				a.AppendChild(str(name))
				a.AppendChild(set)
				list.AppendChild(a)
			}
			send(ldap.ApplicationSearchResultEntry, nil, str(e.dn), list)
		}
		for _, u := range r.references {
			send(ldap.ApplicationSearchResultReference, nil, str(u))
		}
		send(ldap.ApplicationSearchResultDone, nil, result(r.code)...)
	}
}

func str(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func open(t *testing.T, change func(*directory.Settings), servers ...*server) *directory.Directory {
	t.Helper()
	s := directory.Settings{CAFile: servers[0].ca, SearchDN: "cn=search", BaseDN: base}
	for _, v := range servers {
		s.Addresses = append(s.Addresses, v.address)
	}
	if change != nil {
		change(&s)
	}
	d, err := directory.New(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	d.SetPassword("search password")
	return d
}

func TestSettings(t *testing.T) {
	good := directory.Settings{Addresses: []string{"ldaps://dc1.example.com", "ldap://dc2.example.com:1389"}, SearchDN: "cn=search", BaseDN: base}
	if _, err := directory.New(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*directory.Settings){
		"no address":                 func(s *directory.Settings) { s.Addresses = nil },
		"http":                       func(s *directory.Settings) { s.Addresses = []string{"http://dc1"} },
		"no host":                    func(s *directory.Settings) { s.Addresses = []string{"ldaps://:636"} },
		"password in it":             func(s *directory.Settings) { s.Addresses = []string{"ldaps://a:b@dc1"} },
		"base in it":                 func(s *directory.Settings) { s.Addresses = []string{"ldaps://dc1/dc=example"} },
		"global catalog":             func(s *directory.Settings) { s.Addresses = []string{"ldap://dc1:3268"} },
		"global catalog, TLS":        func(s *directory.Settings) { s.Addresses = []string{"ldaps://dc1:3269"} },
		"no such CA":                 func(s *directory.Settings) { s.CAFile = filepath.Join(t.TempDir(), "none") },
		"CA without content":         func(s *directory.Settings) { s.CAFile = os.DevNull },
		"no search account":          func(s *directory.Settings) { s.SearchDN = "" },
		"no base":                    func(s *directory.Settings) { s.BaseDN = "" },
		"base is not a DN":           func(s *directory.Settings) { s.BaseDN = "example.com" },
		"attribute":                  func(s *directory.Settings) { s.UsernameAttribute = "uid=*)(cn" },
		"filter without ()":          func(s *directory.Settings) { s.Filter = "objectClass=person" },
		"filter ends early":          func(s *directory.Settings) { s.Filter = "(a=b))(|(c=d)" },
		"members with AD":            func(s *directory.Settings) { s.ActiveDirectory = true; s.MemberAttribute = "member" },
		"members of the other class": func(s *directory.Settings) { s.GroupFilter = "(objectClass=groupOfUniqueNames)" },
		"members of both classes": func(s *directory.Settings) {
			s.GroupFilter = "(|(objectClass=groupOfNames)(objectClass=GROUPOFUNIQUENAMES))"
			s.MemberAttribute = "uniqueMember"
		},
		"unique members only":  func(s *directory.Settings) { s.MemberAttribute = "uniquemember" },
		"group filter with AD": func(s *directory.Settings) { s.ActiveDirectory = true; s.GroupFilter = "(cn=a)" },
	} {
		s := good
		change(&s)
		if _, err := directory.New(s); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUser(t *testing.T) {
	for _, scheme := range []string{"ldaps", "ldap"} {
		s := serve(t, scheme, "localhost")
		d := open(t, nil, s)
		want := directory.User{ID: janeID, DN: jane, Name: "Jane", Username: "jane", Emails: []string{"jane@example.com", "miller@example.com"}, PasswordChanged: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
		u, err := d.Find(t.Context(), "jane")
		if err != nil || !reflect.DeepEqual(u, want) {
			t.Fatalf("%s: %+v, %v", scheme, u, err)
		}
		if err := send(t.Context(), d, u.ID, secret); err != nil {
			t.Error(err)
		}
		if err := send(t.Context(), d, u.ID, "wrong"); !errors.Is(err, directory.ErrPassword) {
			t.Error(err)
		}
		u, groups, err := d.Read(t.Context(), janeID)
		if err != nil || !reflect.DeepEqual(u, want) || !slices.Equal(groups, []string{"aaaaaaaa-2222-3333-4444-555555555555", "bbbbbbbb-2222-3333-4444-555555555555"}) {
			t.Errorf("%s: %+v, %v, %v", scheme, u, groups, err)
		}
		if id, err := d.Identity(t.Context()); err != nil || id != "99999999-2222-3333-4444-555555555555" {
			t.Errorf("%s, %v", id, err)
		}
		if _, err := d.Lockout(t.Context()); !errors.Is(err, directory.ErrLockoutUnknown) {
			t.Error(err)
		}
		// One connection for users, one for Read, and a new one for each password.
		if _, _, n := s.got(); n != 4 {
			t.Errorf("%d connections", n)
		}
	}
}

func TestPasswordsThatAreNotSent(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	s.bind = func(string, string) reply { return reply{} } // it says yes to everything, as many do to an empty password
	d := open(t, nil, s)
	u := directory.User{ID: janeID, DN: jane}
	for _, password := range []string{"", " ", " \t\n", "a\x00b", "\x00"} {
		if err := send(t.Context(), d, u.ID, password); !errors.Is(err, directory.ErrPassword) || !errors.Is(err, directory.ErrNotSent) {
			t.Errorf("%q: %v", password, err)
		}
	}
	if err := send(t.Context(), d, "jane", secret); !errors.Is(err, directory.ErrNotFound) || !errors.Is(err, directory.ErrNotSent) {
		t.Errorf("without an ID: %v", err)
	}
	if binds, _, n := s.got(); len(binds) != 0 || n != 0 {
		t.Errorf("%q, %d connections", binds, n)
	}
}

func TestUsernames(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	d := open(t, nil, s)
	for _, name := range []string{"", " ", "ja\x00ne", "jane\n", "ja\u200bne", "jane\xff", strings.Repeat("a", 257)} {
		if _, err := d.Find(t.Context(), name); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, searches, _ := s.got(); len(searches) != 0 {
		t.Errorf("%q", searches)
	}
	for _, name := range []string{"*", "j*", "jane)(uid=*", `ja\6ee`, "jane)", "(", jane} {
		if _, err := d.Find(t.Context(), name); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%q: %v", name, err)
		}
		_, searches, _ := s.got()
		if last := searches[len(searches)-1]; last != base+"|(&(objectClass=person)(uid="+ldap.EscapeFilter(name)+"))" {
			t.Errorf("%q: %s", name, last)
		}
	}
}

// Nothing may be sent to a server that is not checked.
func TestServerThatIsNotChecked(t *testing.T) {
	other := serve(t, "ldaps", "localhost")
	for _, scheme := range []string{"ldaps", "ldap"} {
		for name, change := range map[string]func(*directory.Settings){
			"wrong CA":  func(s *directory.Settings) { s.CAFile = other.ca },
			"system CA": func(s *directory.Settings) { s.CAFile = "" },
			"other name": func(s *directory.Settings) {
				s.Addresses[0] = strings.Replace(s.Addresses[0], "localhost", "127.0.0.1", 1)
			},
		} {
			s := serve(t, scheme, "localhost")
			d := open(t, change, s)
			if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) {
				t.Errorf("%s, %s: %v", scheme, name, err)
			}
			if err := send(t.Context(), d, janeID, secret); !errors.Is(err, directory.ErrNoAnswer) {
				t.Errorf("%s, %s: %v", scheme, name, err)
			}
			if binds, searches, n := s.got(); len(binds)+len(searches) != 0 || n != 2 {
				t.Errorf("%s, %s: %q, %q, %d connections", scheme, name, binds, searches, n)
			}
		}
	}
	// A server without TLS, at an address with it and the other way round
	s := serve(t, "ldap", "localhost")
	d := open(t, func(c *directory.Settings) { c.Addresses[0] = strings.Replace(c.Addresses[0], "ldap:", "ldaps:", 1) }, s)
	if err := send(t.Context(), d, janeID, secret); !errors.Is(err, directory.ErrNoAnswer) {
		t.Error(err)
	}
	if binds, _, _ := s.got(); len(binds) != 0 {
		t.Errorf("%q", binds)
	}
}

func send(ctx context.Context, d *directory.Directory, id, password string) error {
	_, err := d.CheckPassword(ctx, id, password)
	return err
}

// One server can have a newer password than another one. So the date is from the server that has checked the password, and from
// before that.
func TestTheDateOfThePassword(t *testing.T) {
	first, second := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
	var events []string
	date := "20261202120000Z"
	normal, bind := second.search, second.bind
	second.search = func(b, f string) reply {
		r := normal(b, f)
		if strings.Contains(f, janeID) {
			events = append(events, "read")
			r.entries[0].attributes["pwdChangedTime"] = []string{date}
		}
		return r
	}
	second.bind = func(name, password string) reply {
		if name == jane {
			events = append(events, "sent")
			date = "20261203120000Z"
		}
		return bind(name, password)
	}
	d := open(t, func(c *directory.Settings) { c.CAFile = together(t, first, second) }, first, second)
	u, err := d.Find(t.Context(), "jane")
	if err != nil || u.PasswordChanged.Day() != 1 {
		t.Fatalf("%+v, %v", u, err)
	}
	first.locked(func() { first.down = true })
	changed, err := d.CheckPassword(t.Context(), u.ID, secret)
	if want := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC); err != nil || !changed.Equal(want) {
		t.Errorf("%v, %v, want %v", changed, err, want)
	}
	if got := strings.Join(events, " "); got != "read sent" {
		t.Error(got)
	}
	if changed, err := d.CheckPassword(t.Context(), u.ID, "wrong"); !errors.Is(err, directory.ErrPassword) || !changed.IsZero() {
		t.Errorf("a wrong password: %v, %v", changed, err)
	}

	// The entry was moved since Find, or it is gone.
	const moved = "uid=jane,ou=old," + base
	second.search = func(b, f string) reply {
		r := normal(b, f)
		if strings.Contains(f, janeID) {
			r.entries[0].dn = moved
		}
		return r
	}
	second.bind = func(name, password string) reply {
		if name == moved {
			name = jane
		}
		return bind(name, password)
	}
	if err := send(t.Context(), d, u.ID, secret); err != nil {
		t.Errorf("moved: %v", err)
	}
	second.search = func(b, f string) reply {
		if strings.Contains(f, janeID) {
			return reply{}
		}
		return normal(b, f)
	}
	if err := send(t.Context(), d, u.ID, secret); !errors.Is(err, directory.ErrNotFound) || !errors.Is(err, directory.ErrNotSent) {
		t.Errorf("gone: %v", err)
	}
}

// An attempt that got no answer may count in the directory. So no server gets the password again.
func TestAPasswordIsSentOnce(t *testing.T) {
	for name, r := range map[string]reply{"hangs up": {hangUp: true}, "busy": {code: 51}, "unavailable": {code: 52}, "referral": {code: 10}, "not allowed": {code: 53}, "silent": {silent: true}} {
		first, second := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
		normal := first.bind
		first.bind = func(name, password string) reply {
			if name == jane {
				return r
			}
			return normal(name, password)
		}
		d := open(t, nil, first, second)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := send(ctx, d, janeID, secret)
		cancel()
		if !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrPassword) || errors.Is(err, directory.ErrNotSent) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "text from the server") {
			t.Errorf("%s: %v", name, err)
		}
		if sent := first.passwords(); len(sent) != 1 {
			t.Errorf("%s: %q", name, sent)
		}
		if _, _, n := second.got(); n != 0 {
			t.Errorf("%s: the second server had %d connections", name, n)
		}
	}
}

func TestNextServer(t *testing.T) {
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	s := serve(t, "ldaps", "localhost")
	d := open(t, func(c *directory.Settings) {
		c.Addresses = append([]string{"ldaps://localhost:" + port}, c.Addresses...)
	}, s)
	if err := send(t.Context(), d, janeID, secret); err != nil {
		t.Error(err)
	}
}

// Then the attempt does not count for the person.
func TestAPasswordThatWasNotSent(t *testing.T) {
	for name, change := range map[string]func(*server){
		"busy":           func(s *server) { s.bind = func(string, string) reply { return reply{code: 51} } },
		"search account": func(s *server) { s.bind = func(string, string) reply { return reply{code: 49} } },
		"no top":         func(s *server) { s.search = func(string, string) reply { return reply{} } },
		"hangs up":       func(s *server) { s.search = func(string, string) reply { return reply{hangUp: true} } },
	} {
		s := serve(t, "ldaps", "localhost")
		s.locked(func() { change(s) })
		if err := send(t.Context(), open(t, nil, s), janeID, secret); !errors.Is(err, directory.ErrNotSent) || errors.Is(err, directory.ErrPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s := serve(t, "ldaps", "localhost")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := send(ctx, open(t, nil, s), janeID, secret); !errors.Is(err, directory.ErrNotSent) {
		t.Errorf("no time left: %v", err)
	}
	s.bind = func(name, _ string) reply {
		if name == jane {
			return reply{code: 49}
		}
		return reply{}
	}
	if err := send(t.Context(), open(t, nil, s), janeID, secret); !errors.Is(err, directory.ErrPassword) || errors.Is(err, directory.ErrNotSent) {
		t.Errorf("a wrong password: %v", err)
	}
}

func TestSearchAccountIsRefusedOnce(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	d := open(t, nil, s)
	d.SetPassword("old password")
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
				t.Error(err)
			}
		})
		all.Go(func() {
			if _, _, err := d.Read(t.Context(), janeID); !errors.Is(err, directory.ErrSearchAccount) {
				t.Error(err)
			}
		})
	}
	all.Wait()
	binds, _, before := s.got()
	if len(binds) != 1 {
		t.Errorf("%q", binds)
	}
	if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
		t.Error(err)
	}
	if _, _, n := s.got(); n != before {
		t.Error("a new connection, although nothing can be sent")
	}
	d.SetPassword("search password")
	if _, err := d.Find(t.Context(), "jane"); err != nil {
		t.Error(err)
	}
}

// Only "invalid credentials" is a refusal. With anything else the password stays, and works when the directory is back.
func TestSearchAccountWithoutAnswer(t *testing.T) {
	for _, code := range []int{1, 3, 8, 10, 51, 52, 53, 80} {
		s := serve(t, "ldaps", "localhost")
		d := open(t, nil, s)
		good := s.bind
		s.bind = func(string, string) reply { return reply{code: code} }
		if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrSearchAccount) {
			t.Errorf("%d: %v", code, err)
		}
		s.locked(func() { s.bind = good })
		if _, err := d.Find(t.Context(), "jane"); err != nil {
			t.Errorf("%d: %v", code, err)
		}
	}
}

// changed returns a server whose answer to a search is changed.
func changed(t *testing.T, change func(base, filter string, r reply) reply) *server {
	t.Helper()
	s := serve(t, "ldaps", "localhost")
	normal := s.search
	s.search = func(b, filter string) reply { return change(b, filter, normal(b, filter)) }
	return s
}

// Each step of Read gets each kind of answer that is not complete. None of them may look like "no".
func TestReadWithoutACompleteAnswer(t *testing.T) {
	steps := map[string]func(base, filter string) bool{
		"user":            func(_, f string) bool { return strings.Contains(f, "(entryUUID=") },
		"groups":          func(_, f string) bool { return strings.Contains(f, "(member=uid=jane") },
		"groups of those": func(_, f string) bool { return strings.Contains(f, "(member=cn=staff") },
		"user again":      func(b, _ string) bool { return b == jane },
	}
	for step, is := range steps {
		for name, bad := range map[string]func(reply) reply{
			"time limit":          func(r reply) reply { r.code = 3; return r },
			"size limit":          func(r reply) reply { r.code = 4; return r },
			"referral":            func(reply) reply { return reply{code: 10} },
			"administrator limit": func(r reply) reply { r.code = 11; return r },
			"no such object":      func(reply) reply { return reply{code: 32} },
			"no right":            func(reply) reply { return reply{code: 50} },
			"busy":                func(reply) reply { return reply{code: 51} },
			"other":               func(r reply) reply { r.code = 80; return r },
			"hangs up":            func(reply) reply { return reply{hangUp: true} },
			"no ID": func(r reply) reply {
				r.entries = slices.Clone(r.entries)
				for i, e := range r.entries {
					r.entries[i].attributes = maps.Clone(e.attributes)
					delete(r.entries[i].attributes, "entryUUID")
				}
				return r
			},
		} {
			d := open(t, nil, changed(t, func(b, f string, r reply) reply {
				if is(b, f) {
					return bad(r)
				}
				return r
			}))
			u, groups, err := d.Read(t.Context(), janeID)
			var attribute *directory.AttributeError
			if (!errors.Is(err, directory.ErrNoAnswer) && !errors.As(err, &attribute)) || errors.Is(err, directory.ErrNotFound) || u.ID != "" || groups != nil {
				t.Errorf("%s, %s: %+v, %v, %v", step, name, u, groups, err)
			}
		}
	}
}

// Without the ID of a user, only this user cannot sign in. Without the one of the top entry, nobody can.
func TestFindWithoutAnID(t *testing.T) {
	for part, all := range map[string]bool{"(uid=jane)": false, "(objectClass=*)": true} {
		d := open(t, nil, changed(t, func(_, f string, r reply) reply {
			if strings.Contains(f, part) {
				for i := range r.entries {
					delete(r.entries[i].attributes, "entryUUID")
				}
			}
			return r
		}))
		_, err := d.Find(t.Context(), "jane")
		if !errors.As(err, new(*directory.AttributeError)) || errors.Is(err, directory.ErrNoAnswer) != all {
			t.Errorf("%s: %v", part, err)
		}
	}
}

func TestReadSaysNo(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		gone := false
		s := changed(t, func(b, f string, r reply) reply {
			if gone && (strings.Contains(f, "(entryUUID=") || (hidden && b == base)) {
				return reply{}
			}
			return r
		})
		d := open(t, nil, s)
		if _, _, err := d.Read(t.Context(), janeID); err != nil {
			t.Fatal(err)
		}
		s.locked(func() { gone = true })
		// hidden: the search account cannot see anything any more.
		_, _, err := d.Read(t.Context(), janeID)
		if errors.Is(err, directory.ErrNotFound) == hidden || errors.Is(err, directory.ErrNoAnswer) != hidden {
			t.Errorf("hidden %v: %v", hidden, err)
		}
	}
	d := open(t, nil, serve(t, "ldaps", "localhost"))
	for _, id := range []string{"", "*", "jane", strings.ToUpper("aaaaaaaa-2222-3333-4444-555555555555")} {
		if _, _, err := d.Read(t.Context(), id); !errors.Is(err, directory.ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestMovedWhileItIsRead(t *testing.T) {
	for name, r := range map[string]reply{"gone": {}, "somebody else": {entries: []entry{{jane, attributes{"entryUUID": {"77777777-2222-3333-4444-555555555555"}}}}}} {
		d := open(t, nil, changed(t, func(b, _ string, normal reply) reply {
			if b == jane {
				return r
			}
			return normal
		}))
		if _, _, err := d.Read(t.Context(), janeID); !errors.Is(err, directory.ErrNoAnswer) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTwoEntries(t *testing.T) {
	for _, code := range []int{0, 4} {
		d := open(t, nil, changed(t, func(_, f string, r reply) reply {
			if strings.Contains(f, "(uid=") {
				r.entries, r.code = append(slices.Clone(r.entries), r.entries...), code
			}
			return r
		}))
		if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrAmbiguous) {
			t.Errorf("%d: %v", code, err)
		}
	}
}

func TestReferencesAreNotFollowed(t *testing.T) {
	other := serve(t, "ldaps", "localhost")
	d := open(t, nil, changed(t, func(_, _ string, r reply) reply {
		r.references = []string{other.address + "/DC=ForestDnsZones," + base}
		return r
	}))
	if _, _, err := d.Read(t.Context(), janeID); err != nil {
		t.Error(err)
	}
	if _, _, n := other.got(); n != 0 {
		t.Errorf("%d connections to the other server", n)
	}
}

func TestGroupsInACircleAndTooDeep(t *testing.T) {
	circle := open(t, nil, changed(t, func(_, f string, r reply) reply {
		if strings.Contains(f, "(member=cn=everybody") {
			return reply{entries: []entry{{"cn=staff," + base, attributes{"entryUUID": {"aaaaaaaa-2222-3333-4444-555555555555"}}}}}
		}
		return r
	}))
	if _, groups, err := circle.Read(t.Context(), janeID); err != nil || len(groups) != 2 {
		t.Errorf("%v, %v", groups, err)
	}
	n := 0
	deep := open(t, nil, changed(t, func(_, f string, r reply) reply {
		if strings.Contains(f, "(member=") {
			n++
			id := fmt.Sprintf("aaaaaaaa-2222-3333-4444-%012x", n)
			return reply{entries: []entry{{"cn=" + id + "," + base, attributes{"entryUUID": {id}}}}}
		}
		return r
	}))
	if _, _, err := deep.Read(t.Context(), janeID); !errors.Is(err, directory.ErrNoAnswer) || n != 10 {
		t.Errorf("%v after %d levels", err, n)
	}
}

func TestPasswordPolicyOfOpenLDAP(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	d := open(t, nil, s)
	for name, tt := range map[string]struct {
		control []byte
		want    error
	}{
		"nothing to say":  {[]byte{0x30, 0}, nil},
		"expires soon":    {[]byte{0x30, 5, 0xa0, 3, 0x80, 1, 60}, nil},
		"must be changed": {[]byte{0x30, 3, 0x81, 1, 2}, directory.ErrPassword},
		"expired":         {[]byte{0x30, 3, 0x81, 1, 0}, directory.ErrPassword},
	} {
		s.locked(func() { s.bind = func(string, string) reply { return reply{control: tt.control} } })
		if err := send(t.Context(), d, janeID, secret); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDeadConnection(t *testing.T) {
	dead := false
	s := changed(t, func(_, _ string, r reply) reply {
		if dead {
			dead = false
			return reply{hangUp: true}
		}
		return r
	})
	d := open(t, nil, s)
	for range 3 {
		if _, _, err := d.Read(t.Context(), janeID); err != nil {
			t.Fatal(err)
		}
		s.locked(func() { dead = true }) // as after a restart of the directory
	}
}

func TestTheFormCannotStopTheLook(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	d := open(t, nil, s)
	normal := s.search
	s.search = func(b, f string) reply {
		if strings.Contains(f, "(uid=") {
			return reply{silent: true}
		}
		return normal(b, f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			if _, err := d.Find(ctx, "jane"); !errors.Is(err, directory.ErrNoAnswer) {
				t.Error(err)
			}
		})
	}
	for range 5000 { // until all connections of the form wait for an answer
		if s.count("(uid=") == 4 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, _, err := d.Read(t.Context(), janeID); err != nil {
		t.Error(err)
	}
	if _, _, n := s.got(); n != 5 {
		t.Errorf("%d connections", n)
	}
	short, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	if _, _, err := d.ReadForSignIn(short, janeID); !errors.Is(err, directory.ErrNoAnswer) {
		t.Errorf("a sign-in takes a connection of the looks: %v", err)
	}
	again, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stop()
	if _, err := d.ReadGroups(again, []string{janeID}); !errors.Is(err, directory.ErrNoAnswer) {
		t.Errorf("a test takes a connection of the looks: %v", err)
	}
	start := time.Now()
	cancel()
	all.Wait()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the end of the request took %s", d)
	}
}

// Active Directory leaves out what the search account may not read, and says that all went well.
func TestAttributesThatAreMissing(t *testing.T) {
	sid := func(numbers ...byte) string { // S-1-5-21-... or S-1-5-32-...
		b := []byte{1, byte(len(numbers)), 0, 0, 0, 0, 0, 5} //nolint:gosec // a few
		for _, n := range numbers {
			b = append(b, n, 0, 0, 0)
		}
		return string(b)
	}
	const id, guid = "04030201-0605-0807-090a-0b0c0d0e0f10", "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
	read := func(change func(user, groups, top attributes)) (*directory.Directory, directory.User, []string, error) {
		user := attributes{"objectGUID": {guid}, "objectSid": {sid(21, 1, 2, 3, 9)}, "userAccountControl": {"512"}, "accountExpires": {"0"}, "pwdLastSet": {"134000000000000000"}}
		groups := attributes{"objectGUID": {guid}, "tokenGroups": {sid(21, 1, 2, 3, 8), sid(32, 7), sid(21, 1, 2, 3, 7), sid(21, 1, 2, 30, 7), sid(21, 1, 2, 3), sid(21, 1, 2, 3, 7, 7), sid(21, 9, 2, 3, 7)}}
		top := attributes{"objectSid": {sid(21, 1, 2, 3)}, "lockoutThreshold": {"5"}, "lockOutObservationWindow": {"-18000000000"}}
		change(user, groups, top)
		s := serve(t, "ldaps", "localhost")
		s.search = func(b, _ string) reply {
			switch b {
			case "":
				return reply{entries: []entry{{"", attributes{"defaultNamingContext": {base}}}}}
			case jane:
				return reply{entries: []entry{{jane, groups}}}
			case "ou=people," + base:
				return reply{entries: []entry{{jane, user}}}
			}
			return reply{entries: []entry{{base, top}}}
		}
		d := open(t, func(c *directory.Settings) { c.ActiveDirectory = true; c.BaseDN = "ou=people," + base }, s)
		u, list, err := d.Read(t.Context(), id)
		return d, u, list, err
	}
	d, u, groups, err := read(func(_, _, _ attributes) {})
	if err != nil || u.ID != id || !slices.Equal(groups, []string{"S-1-5-21-1-2-3-7", "S-1-5-21-1-2-3-8"}) {
		t.Errorf("%+v, %v, %v", u, groups, err)
	}
	if l, err := d.Lockout(t.Context()); err != nil || l != (directory.Lockout{Threshold: 5, Window: 30 * time.Minute}) {
		t.Errorf("%+v, %v", l, err)
	}
	if l, err := d.Answers(t.Context()); err != nil || l == nil || *l != (directory.Lockout{Threshold: 5, Window: 30 * time.Minute}) {
		t.Errorf("answers: %+v, %v", l, err)
	}
	for name, values := range map[string][]string{"objectGUID": {"short"}, "objectSid": {"x"}, "userAccountControl": {"x"}, "accountExpires": {"", "-1"}, "tokenGroups": {"x", sid(21, 1)[:11]}} {
		for _, value := range append(values, "missing") {
			_, u, groups, err := read(func(user, groups, _ attributes) {
				for _, a := range []attributes{user, groups} {
					if _, ok := a[name]; ok && (name != "objectGUID" || a["objectSid"] != nil) {
						if a[name] = []string{value}; value == "missing" {
							delete(a, name)
						}
					}
				}
			})
			var e *directory.AttributeError
			if !errors.As(err, &e) || e.Name != name || u.ID != "" || groups != nil {
				t.Errorf("%s %q: %+v, %v, %v", name, value, u, groups, err)
			}
		}
	}
	for name, change := range map[string]func(top attributes){
		"no threshold": func(top attributes) { delete(top, "lockoutThreshold") }, "no window": func(top attributes) { delete(top, "lockOutObservationWindow") },
		"negative": func(top attributes) { top["lockoutThreshold"] = []string{"-1"} }, "text": func(top attributes) { top["lockoutThreshold"] = []string{"never"} },
	} {
		d, _, _, _ := read(func(_, _, top attributes) { change(top) })
		if l, err := d.Lockout(t.Context()); !errors.Is(err, directory.ErrLockoutUnknown) {
			t.Errorf("%s: %+v, %v", name, l, err)
		}
		if l, err := d.Answers(t.Context()); err != nil || l != nil {
			t.Errorf("%s: answers %+v, %v", name, l, err)
		}
	}
	d, _, _, _ = read(func(_, _, top attributes) { top["lockOutObservationWindow"] = []string{"-9223372036854775808"} })
	if l, err := d.Lockout(t.Context()); err != nil || l.Window != directory.ForEver {
		t.Errorf("a window that never ends: %+v, %v", l, err)
	}
}

func TestGroupsWithoutACompleteAnswer(t *testing.T) {
	for _, code := range []int{3, 10, 11, 32, 51} {
		d := open(t, nil, changed(t, func(b, f string, r reply) reply {
			if b == base && f != "(objectClass=*)" {
				r = reply{code: code, entries: []entry{{"cn=staff," + base, attributes{"cn": {"staff"}, "entryUUID": {janeID}}}}}
			}
			return r
		}))
		if groups, more, err := d.SearchGroups(t.Context(), "staff"); !errors.Is(err, directory.ErrNoAnswer) || groups != nil || more {
			t.Errorf("%d: %v, %v, %v", code, groups, more, err)
		}
		if g, err := d.ReadGroup(t.Context(), janeID); !errors.Is(err, directory.ErrNoAnswer) || g.ID != "" {
			t.Errorf("%d: %+v, %v", code, g, err)
		}
		if id, err := d.AnyGroup(t.Context(), []string{janeID}, func([]string) { t.Errorf("%d: progress", code) }); !errors.Is(err, directory.ErrNoAnswer) || id != "" {
			t.Errorf("%d: %q, %v", code, id, err)
		}
	}
}

func TestIdentities(t *testing.T) {
	const first, second = "99999999-2222-3333-4444-555555555555", "88888888-2222-3333-4444-555555555555"
	other := func() *server {
		return changed(t, func(b, f string, r reply) reply {
			if b == base && f == "(objectClass=*)" {
				r.entries[0].attributes = attributes{"entryUUID": {second}}
			}
			return r
		})
	}
	down := func() *server {
		s := serve(t, "ldaps", "localhost")
		s.locked(func() { s.down = true })
		return s
	}
	refuses := func() *server {
		s := serve(t, "ldaps", "localhost")
		s.locked(func() { s.bind = func(string, string) reply { return reply{code: 49} } })
		return s
	}
	same := func() *server { return serve(t, "ldaps", "localhost") }
	for name, tt := range map[string]struct {
		servers []*server
		first   []int // which of them have this ID
		second  []int
		silent  int
		refused bool
		binds   []int
	}{
		"the same":              {servers: []*server{same(), same()}, first: []int{0, 1}, binds: []int{1, 1}},
		"different":             {servers: []*server{same(), other(), same()}, first: []int{0, 2}, second: []int{1}, binds: []int{1, 1, 1}},
		"one is down":           {servers: []*server{down(), other()}, second: []int{1}, silent: 1, binds: []int{0, 1}},
		"all are down":          {servers: []*server{down(), down()}, silent: 2, binds: []int{0, 0}},
		"refused":               {servers: []*server{refuses(), same()}, refused: true, binds: []int{1, 0}},
		"refused after another": {servers: []*server{same(), refuses(), same()}, first: []int{0, 2}, silent: 1, binds: []int{1, 1, 1}},
		"refused by two":        {servers: []*server{same(), refuses(), refuses(), same()}, refused: true, binds: []int{1, 1, 1, 0}},
	} {
		d := open(t, func(c *directory.Settings) { c.CAFile = together(t, tt.servers...) }, tt.servers...)
		found, silent, err := d.Identities(t.Context())
		if errors.Is(err, directory.ErrSearchAccount) != tt.refused || (err == nil) == tt.refused || len(silent) != tt.silent {
			t.Errorf("%s: %v, silent: %v", name, err, silent)
		}
		for id, want := range map[string][]int{first: tt.first, second: tt.second} {
			var addresses []string
			for _, i := range want {
				addresses = append(addresses, tt.servers[i].address)
			}
			if !slices.Equal(found[id], addresses) {
				t.Errorf("%s: %s is at %q, want %q", name, id, found[id], addresses)
			}
		}
		for i, s := range tt.servers {
			if binds, _, _ := s.got(); len(binds) != tt.binds[i] {
				t.Errorf("%s: server %d got the password %d times, want %d", name, i, len(binds), tt.binds[i])
			}
		}
	}
}

// The top entry is there, but one of the DNs in the settings is not, or the search account may not know about it.
func TestABaseThatIsMissing(t *testing.T) {
	const missing = "ou=poeple," + base
	for _, code := range []int{32, 50} {
		for setting, change := range map[string]func(*directory.Settings){
			"baseDn":      func(s *directory.Settings) { s.BaseDN = missing },
			"groupBaseDn": func(s *directory.Settings) { s.GroupBaseDN = missing },
		} {
			d := open(t, change, changed(t, func(b, _ string, r reply) reply {
				if b == missing {
					return reply{code: code}
				}
				return r
			}))
			about := func(what string, err error) {
				t.Helper()
				var no *directory.BaseError
				if !errors.As(err, &no) || !errors.Is(err, directory.ErrNoAnswer) || !strings.Contains(err.Error(), setting+` "`+missing+`" is not in the directory, or the search account cannot read it`) {
					t.Errorf("%s, code %d, %s: %v", setting, code, what, err)
				}
			}
			found, silent, err := d.Identities(t.Context())
			if len(found) != 0 || len(silent) != 1 || err != nil {
				t.Fatalf("%s: %v, %v, %v", setting, found, silent, err)
			}
			about("start", silent[0])
			_, _, err = d.Read(t.Context(), janeID)
			about("read", err)
			_, _, err = d.SearchGroups(t.Context(), "a")
			about("groups", err)
			_, err = d.ReadGroup(t.Context(), janeID)
			about("group", err)
			_, err = d.ReadGroups(t.Context(), []string{janeID})
			about("some groups", err)
			_, err = d.AnyGroup(t.Context(), []string{janeID}, func([]string) {})
			about("any group", err)
			if _, err := d.Find(t.Context(), "jane"); setting == "baseDn" {
				about("find", err)
			} else if err != nil {
				t.Error(err)
			}
		}
	}

	// An account that may only read what is below the entry gets nothing, and no error. Such a directory works.
	d := open(t, func(s *directory.Settings) { s.BaseDN = missing }, serve(t, "ldaps", "localhost"))
	if found, silent, err := d.Identities(t.Context()); len(found) != 1 || len(silent) != 0 || err != nil {
		t.Errorf("without the entry: %v, %v, %v", found, silent, err)
	}
	d = open(t, func(s *directory.Settings) { s.BaseDN = "dc=example,dc=org" }, serve(t, "ldaps", "localhost"))
	if _, silent, _ := d.Identities(t.Context()); len(silent) != 1 || !strings.Contains(silent[0].Error(), `baseDn "dc=example,dc=org"`) {
		t.Errorf("another domain: %v", silent)
	}
}

func TestAnUnknownCA(t *testing.T) {
	for _, scheme := range []string{"ldaps", "ldap"} {
		other := serve(t, scheme, "localhost")
		d := open(t, func(s *directory.Settings) { s.CAFile = other.ca }, serve(t, scheme, "localhost"))
		_, silent, _ := d.Identities(t.Context())
		if len(silent) != 1 || strings.Count(silent[0].Error(), `certificate signed by unknown authority`) != 1 || !strings.HasSuffix(silent[0].Error(), `. Add its CA, see "Trust a private CA" in the guide`) {
			t.Errorf("%s: %v", scheme, silent)
		}
		if _, err := d.Find(t.Context(), "jane"); err == nil || strings.Count(err.Error(), "Trust a private CA") != 1 {
			t.Errorf("%s: %v", scheme, err)
		}
	}
}

func TestAnyGroup(t *testing.T) {
	var ids []string
	for i := range 120 {
		ids = append(ids, fmt.Sprintf("cccccccc-2222-3333-4444-%012x", i))
	}
	for name, tt := range map[string]struct {
		has      []string // the IDs of the groups in the directory
		hidden   bool     // the search account cannot read the top entry any more
		ids      []string
		want     string
		wantErr  error
		searches int
		progress int
	}{
		"none":                {ids: ids, searches: 3, progress: 120},
		"in the first part":   {has: []string{ids[49]}, ids: ids, want: ids[49], searches: 1},
		"in the last part":    {has: []string{ids[119]}, ids: ids, want: ids[119], searches: 3, progress: 100},
		"two entries":         {has: []string{ids[50], ids[50]}, ids: ids, want: ids[50], searches: 2, progress: 50},
		"hidden":              {hidden: true, ids: ids, wantErr: directory.ErrNoAnswer, searches: 1},
		"IDs of another kind": {ids: []string{"S-1-5-21-1-2-3-4", "x)(cn=*", ""}, progress: 3},
		"one of them":         {ids: []string{"S-1-5-21-1-2-3-4", ids[0]}, has: []string{ids[0]}, want: ids[0], searches: 1},
		"no IDs":              {},
	} {
		searches := 0
		d := open(t, nil, changed(t, func(b, f string, r reply) reply {
			switch {
			case tt.hidden && searches > 0 && b == base && f == "(objectClass=*)":
				return reply{}
			case !strings.Contains(f, "(entryUUID="):
				return r
			}
			searches++
			r = reply{}
			if !strings.HasPrefix(f, "(&(objectClass=groupOfNames)(|(entryUUID=") || strings.Count(f, "(entryUUID=") > 50 {
				t.Errorf("%s: filter %s", name, f)
			}
			for i, id := range tt.has {
				if strings.Contains(f, "(entryUUID="+id+")") {
					r.entries = append(r.entries, entry{fmt.Sprintf("cn=%d,%s", i, base), attributes{"cn": {"staff"}, "entryUUID": {id}}})
				}
			}
			return r
		}))
		progress := 0
		id, err := d.AnyGroup(t.Context(), tt.ids, func(none []string) { progress += len(none) })
		if id != tt.want || !errors.Is(err, tt.wantErr) || (err == nil) != (tt.wantErr == nil) || searches != tt.searches || progress != tt.progress {
			t.Errorf("%s: %q, %v after %d searches, %d without a group", name, id, err, searches, progress)
		}
	}
}

func TestReadGroups(t *testing.T) {
	var ids []string
	for i := range 120 {
		ids = append(ids, fmt.Sprintf("cccccccc-2222-3333-4444-%012x", i))
	}
	for name, tt := range map[string]struct {
		ids      []string
		fails    int // from this search on, no answer is complete
		want     int
		searches int
	}{
		"three searches":      {ids: ids, want: 119, searches: 3},
		"the last one fails":  {ids: ids, fails: 3, searches: 4}, // once more with a new connection
		"IDs of another kind": {ids: []string{"S-1-5-21-1-2-3-4", "x)(cn=*", "", ids[1]}, want: 1, searches: 1},
		"only those":          {ids: []string{"S-1-5-21-1-2-3-4", ""}},
		"no IDs":              {},
	} {
		searches := 0
		d := open(t, nil, changed(t, func(_, f string, r reply) reply {
			if !strings.Contains(f, "(entryUUID=") {
				return r
			}
			searches++
			r = reply{}
			if !strings.HasPrefix(f, "(&(objectClass=groupOfNames)(|(entryUUID=") || strings.Count(f, "(entryUUID=") > 50 {
				t.Errorf("%s: filter %s", name, f)
			}
			for i, id := range ids {
				if i != 7 && strings.Contains(f, "(entryUUID="+id+")") { // the search account cannot see number 7
					r.entries = append(r.entries, entry{fmt.Sprintf("cn=%d,%s", i, base), attributes{"cn": {fmt.Sprint("group ", i)}, "entryUUID": {id}}})
				}
			}
			if tt.fails > 0 && searches >= tt.fails {
				r.code = 11
			}
			return r
		}))
		groups, err := d.ReadGroups(t.Context(), tt.ids)
		if len(groups) != tt.want || errors.Is(err, directory.ErrNoAnswer) != (tt.fails > 0) || (err != nil) != (tt.fails > 0) || searches != tt.searches {
			t.Errorf("%s: %d groups, %v after %d searches", name, len(groups), err, searches)
		}
		if tt.want > 0 && (groups[0].Place() != base || !strings.HasPrefix(groups[0].Name, "group ") || groups[0].ID == "") {
			t.Errorf("%s: %+v", name, groups[0])
		}
	}
}

// together writes the CAs of several servers to one file.
func together(t *testing.T, servers ...*server) string {
	t.Helper()
	var all []byte
	for _, s := range servers {
		b, err := os.ReadFile(s.ca)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	file := filepath.Join(t.TempDir(), "all.pem")
	if err := os.WriteFile(file, all, 0o600); err != nil { //nolint:gosec // in the directory of the test
		t.Fatal(err)
	}
	return file
}

// otherDirectory has the same names, another password for jane, and another top entry.
func otherDirectory(t *testing.T) *server {
	t.Helper()
	s := changed(t, func(b, f string, r reply) reply {
		if b == base && f == "(objectClass=*)" {
			return reply{entries: []entry{{base, attributes{"entryUUID": {"88888888-2222-3333-4444-555555555555"}}}}}
		}
		return r
	})
	s.bind = func(name, password string) reply {
		if name == "cn=search" || (name == jane && password == "test") {
			return reply{}
		}
		return reply{code: 49}
	}
	return s
}

func TestAServerOfAnotherDirectory(t *testing.T) {
	right, wrong := serve(t, "ldaps", "localhost"), otherDirectory(t)
	d := open(t, func(c *directory.Settings) { c.CAFile = together(t, right, wrong) }, right, wrong)
	u, err := d.Find(t.Context(), "jane")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Read(t.Context(), janeID); err != nil {
		t.Fatal(err)
	}
	_ = right.listener.Close() // The connections that are open go on.
	err = send(t.Context(), d, u.ID, "test")
	var other *directory.OtherError
	if !errors.Is(err, directory.ErrNoAnswer) || !errors.As(err, &other) || !strings.HasSuffix(wrong.address, other.Address) {
		t.Errorf("%v", err)
	}
	if sent := wrong.passwords(); len(sent) != 0 {
		t.Errorf("%q", sent)
	}
	if n := wrong.count("(uid=") + wrong.count("(entryUUID="); n != 0 {
		t.Errorf("%d searches for people", n)
	}
	if _, _, err := d.Read(t.Context(), janeID); err != nil {
		t.Errorf("the open connection: %v", err)
	}
}

// A server that is starting or hangs takes a connection and does not answer. The next one has to be used.
func TestAServerWithoutAnAnswer(t *testing.T) {
	directory.SetAnswerTimeout(t, time.Second)
	for name, change := range map[string]func(*server){
		"busy":     func(s *server) { s.bind = func(string, string) reply { return reply{code: 51} } },
		"hangs up": func(s *server) { s.bind = func(string, string) reply { return reply{hangUp: true} } },
		"silent":   func(s *server) { s.bind = func(string, string) reply { return reply{silent: true} } },
		"no top":   func(s *server) { s.search = func(string, string) reply { return reply{} } },
		"no right": func(s *server) { s.search = func(string, string) reply { return reply{code: 50} } },
	} {
		first, second := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
		first.locked(func() { change(first) })
		d := open(t, func(c *directory.Settings) { c.CAFile = together(t, first, second) }, first, second)
		if err := send(t.Context(), d, janeID, secret); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, _, err := d.Read(t.Context(), janeID); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if a, b := first.passwords(), second.passwords(); len(a) != 0 || len(b) != 1 {
			t.Errorf("%s: %q, %q", name, a, b)
		}
		if _, _, n := first.got(); n != 1 {
			t.Errorf("%s: %d connections to the first server, although it did not answer", name, n)
		}
	}
}

func TestTheServerThatRefusesTheSearchAccount(t *testing.T) {
	first, second := serve(t, "ldaps", "localhost"), serve(t, "ldaps", "localhost")
	first.bind = func(string, string) reply { return reply{code: 49} }
	var log strings.Builder
	d := open(t, func(c *directory.Settings) {
		c.CAFile = together(t, first, second)
		c.Log = slog.New(slog.NewTextHandler(&log, nil))
	}, first, second)
	_, err := d.Find(t.Context(), "jane")
	for _, text := range []string{err.Error(), log.String()} {
		if !errors.Is(err, directory.ErrSearchAccount) || !strings.Contains(text, strings.TrimPrefix(first.address, "ldaps://")) || strings.Contains(text, "search password") {
			t.Error(text)
		}
	}
	if _, _, n := second.got(); n != 0 {
		t.Errorf("%d connections to the second server", n)
	}
}

// The second address belongs to another directory, which refuses the search account. A short outage of the right server must
// not turn off the directory for longer.
func TestARefusalDuringAnOutage(t *testing.T) {
	right, wrong := serve(t, "ldaps", "localhost"), otherDirectory(t)
	wrong.bind = func(string, string) reply { return reply{code: 49} }
	d := open(t, func(c *directory.Settings) { c.CAFile = together(t, right, wrong) }, right, wrong)
	u, err := d.Find(t.Context(), "jane")
	if err != nil {
		t.Fatal(err)
	}
	right.locked(func() { right.down = true })
	right.cut()
	var all sync.WaitGroup
	for range 8 {
		all.Go(func() {
			if err := send(t.Context(), d, u.ID, secret); !errors.Is(err, directory.ErrNoAnswer) {
				t.Error(err)
			}
		})
	}
	all.Wait()
	_, _, before := wrong.got()
	for range 5 {
		_, err := d.Find(t.Context(), "jane")
		_, _, err2 := d.Read(t.Context(), janeID)
		for _, err := range []error{err, err2, send(t.Context(), d, u.ID, secret)} {
			if !errors.Is(err, directory.ErrNoAnswer) || errors.Is(err, directory.ErrSearchAccount) || !strings.Contains(err.Error(), strings.TrimPrefix(wrong.address, "ldaps://")) {
				t.Error(err)
			}
		}
	}
	right.locked(func() { right.down = false })
	if _, err := d.Find(t.Context(), "jane"); err != nil {
		t.Error(err)
	}
	if err := send(t.Context(), d, u.ID, secret); err != nil {
		t.Error(err)
	}
	if binds, _, n := wrong.got(); len(binds) != 1 || n != before {
		t.Errorf("%q, %d connections, %d of them at the start", binds, n, before)
	}
}

// The password of the search account is changed in the directory while Packstation has the old one.
func TestAChangedPasswordOfTheSearchAccount(t *testing.T) {
	for servers, want := range map[int]int{1: 1, 2: 2, 3: 2} {
		var all []*server
		for range servers {
			all = append(all, serve(t, "ldaps", "localhost"))
		}
		d := open(t, func(c *directory.Settings) { c.CAFile = together(t, all...) }, all...)
		u, err := d.Find(t.Context(), "jane")
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range all {
			s.locked(func() {
				s.binds = nil
				s.bind = func(name, password string) reply {
					if name == "cn=search" && password == "new password" {
						return reply{}
					}
					return reply{code: 49}
				}
			})
			s.cut()
		}
		attempts := func() (n int) {
			for _, s := range all {
				binds, _, _ := s.got()
				n += len(binds)
			}
			return n
		}
		var wait sync.WaitGroup
		for range 8 {
			wait.Go(func() {
				if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrSearchAccount) {
					t.Errorf("%d servers: %v", servers, err)
				}
			})
			wait.Go(func() {
				if err := send(t.Context(), d, u.ID, secret); !errors.Is(err, directory.ErrSearchAccount) {
					t.Errorf("%d servers: %v", servers, err)
				}
			})
		}
		wait.Wait()
		if n := attempts(); n != want {
			t.Errorf("%d servers: %d attempts", servers, n)
		}
		d.SetPassword("new password")
		if _, err := d.Find(t.Context(), "jane"); err != nil {
			t.Errorf("%d servers: %v", servers, err)
		}
	}
}

func TestWithoutAPassword(t *testing.T) {
	s := serve(t, "ldaps", "localhost")
	var log strings.Builder
	d := open(t, func(c *directory.Settings) { c.Log = slog.New(slog.NewTextHandler(&log, nil)) }, s)
	d.SetPassword("")
	_, err := d.Find(t.Context(), "jane")
	err2 := send(t.Context(), d, janeID, secret)
	if !errors.Is(err, directory.ErrSearchAccount) || !errors.Is(err2, directory.ErrSearchAccount) || strings.Contains(err.Error(), "localhost") {
		t.Errorf("%v, %v", err, err2)
	}
	if _, _, n := s.got(); n != 0 || log.Len() != 0 {
		t.Errorf("%d connections, %s", n, log.String())
	}
}

func TestTheIDInTheSettings(t *testing.T) {
	right, wrong := serve(t, "ldaps", "localhost"), otherDirectory(t)
	var log strings.Builder
	d := open(t, func(c *directory.Settings) {
		c.CAFile, c.ID = together(t, right, wrong), "99999999-2222-3333-4444-555555555555"
		c.Log = slog.New(slog.NewTextHandler(&log, nil))
	}, wrong, right)
	u, err := d.Find(t.Context(), "jane")
	if err != nil {
		t.Fatal(err)
	}
	if err := send(t.Context(), d, u.ID, secret); err != nil {
		t.Error(err)
	}
	if sent := wrong.passwords(); len(sent) != 0 {
		t.Errorf("%q", sent)
	}
	if s := log.String(); !strings.Contains(s, strings.TrimPrefix(wrong.address, "ldaps://")) || strings.Contains(s, "password") {
		t.Error(s)
	}
}

// One name can have several servers behind it, so another connection can end at another directory.
func TestAnotherDirectoryAtTheSameAddress(t *testing.T) {
	moved := false
	s := changed(t, func(b, f string, r reply) reply {
		if moved && b == base && f == "(objectClass=*)" {
			return reply{entries: []entry{{base, attributes{"entryUUID": {"88888888-2222-3333-4444-555555555555"}}}}}
		}
		return r
	})
	d := open(t, nil, s)
	u, err := d.Find(t.Context(), "jane")
	if err != nil {
		t.Fatal(err)
	}
	s.locked(func() { moved = true })
	if err := send(t.Context(), d, u.ID, secret); !errors.Is(err, directory.ErrNoAnswer) {
		t.Error(err)
	}
	if sent := s.passwords(); len(sent) != 0 {
		t.Errorf("%q", sent)
	}
}

func TestMembersThatAreHidden(t *testing.T) {
	const staff = "cn=staff," + base
	group := reply{entries: []entry{{staff, attributes{"entryUUID": {"aaaaaaaa-2222-3333-4444-555555555555"}}}}}
	for name, tt := range map[string]struct {
		groups, members reply
		want            string
	}{
		"no groups at all":            {reply{}, reply{}, ""},
		"no groups for this user":     {group, group, ""},
		"many groups":                 {group, reply{code: 4, entries: group.entries}, ""},
		"no members":                  {group, reply{}, "member"},
		"many groups without members": {reply{code: 4, entries: group.entries}, reply{}, "member"},
		"no answer about the members": {group, reply{code: 3}, "no answer"},
		"no answer about the groups":  {reply{code: 51}, reply{}, "no answer"},
		"no answer, and no groups":    {reply{}, reply{code: 10}, "no answer"},
	} {
		d := open(t, nil, changed(t, func(_, f string, r reply) reply {
			switch {
			case strings.Contains(f, "(member=*)"):
				return tt.members
			case strings.Contains(f, "(member="):
				return reply{}
			case f == "(objectClass=groupOfNames)":
				return tt.groups
			}
			return r
		}))
		u, groups, err := d.Read(t.Context(), janeID)
		var missing *directory.AttributeError
		switch got := ""; {
		case errors.As(err, &missing):
			got = missing.Name
			fallthrough
		case errors.Is(err, directory.ErrNoAnswer):
			if got == "" {
				got = "no answer"
			}
			if got != tt.want || u.ID != "" {
				t.Errorf("%s: %+v, %v", name, u, err)
			}
		case err != nil || tt.want != "" || len(groups) != 0 || u.ID != janeID || u.NoGroupsVisible != (name == "no groups at all"):
			t.Errorf("%s: %+v, %v, %v", name, u, groups, err)
		}
	}
}

// Somebody on the line can answer before TLS starts. The packet says that it has 2 GB.
func TestALargePacketBeforeTLS(t *testing.T) {
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = c.Read(make([]byte, 100))
		n, _ := c.Write([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0x00})
		for part := []byte(strings.Repeat("\x05\x00", 1<<15)); err == nil && n < 64<<20; {
			var m int
			m, err = c.Write(part)
			n += m
		}
		_ = c.Close()
		sent <- n
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	d, err := directory.New(directory.Settings{Addresses: []string{"ldap://localhost:" + port}, SearchDN: "cn=search", BaseDN: base})
	if err != nil {
		t.Fatal(err)
	}
	d.SetPassword("search password")
	if _, err := d.Find(t.Context(), "jane"); !errors.Is(err, directory.ErrNoAnswer) {
		t.Error(err)
	}
	_ = l.Close()
	if n := <-sent; n > 16<<20 {
		t.Errorf("it took %d MB", n>>20)
	}
}

func TestPlaceOfAGroup(t *testing.T) {
	for dn, want := range map[string]string{
		"CN=Lab,OU=Groups,DC=example":           "OU=Groups,DC=example",
		`CN=Lab\, night,OU=Groups,DC=example`:   "OU=Groups,DC=example",
		`CN=Lab\\,OU=Groups,DC=example`:         "OU=Groups,DC=example",
		`CN=Lab\2C night, OU=Groups,DC=example`: "OU=Groups,DC=example",
		"CN=Lab":                                "",
		`CN=Lab\`:                               "",
		"":                                      "",
	} {
		if got := (directory.Group{DN: dn}).Place(); got != want {
			t.Errorf("%s: got %q, want %q", dn, got, want)
		}
	}
}
