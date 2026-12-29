package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	start  = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	silent = slog.New(slog.DiscardHandler)
	worker = Identity{ID: "cmp_1", Number: 7, Join: 5}
)

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

func newCA(t *testing.T) *CA {
	t.Helper()
	ca, err := Create(filepath.Join(t.TempDir(), "ca.pem"), start)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func newKey(t *testing.T, p mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (ca *CA) client(t *testing.T, i Identity, now time.Time) *tls.Certificate {
	t.Helper()
	key := newKey(t, mldsa.MLDSA65())
	cert, err := ca.Issue(i, key.PublicKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}
}

// foreign is a certificate that Issue would refuse to make.
func (ca *CA) foreign(t *testing.T, use x509.ExtKeyUsage, dns string, key crypto.Signer) *tls.Certificate {
	t.Helper()
	cert, err := sign(&x509.Certificate{
		Subject: worker.name(), DNSNames: []string{dns}, NotBefore: start.Add(-time.Hour), NotAfter: start.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use},
	}, ca.Certificate, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{cert.Raw, ca.Certificate.Raw}, PrivateKey: key, Leaf: cert}
}

func TestCAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "ca.pem")
	ca, err := Create(path, start)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("files left behind: %v", files)
	}
	loaded, err := Load(path)
	if err != nil || !loaded.Certificate.Equal(ca.Certificate) || !loaded.key.Equal(ca.key) {
		t.Fatalf("loaded another CA: %v", err)
	}
	before, _ := os.ReadFile(path) //nolint:gosec // a file of this test
	if _, err := Create(path, start); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second CA: %v", err)
	}
	after, _ := os.ReadFile(path) //nolint:gosec // as above
	if string(after) != string(before) {
		t.Error("the CA was replaced")
	}
	for _, mode := range []fs.FileMode{0o640, 0o604, 0o620} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("%v: %v", mode, err)
		}
	}
	if _, err := Load(path + "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
}

func TestUnusableCA(t *testing.T) {
	a, b := newCA(t), newCA(t)
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	private := func(key any) string {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return block("PRIVATE KEY", der)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := a.client(t, worker, start)
	cert := block("CERTIFICATE", a.Certificate.Raw)
	small := newKey(t, mldsa.MLDSA44())
	smallCA, err := sign(&x509.Certificate{NotAfter: start, IsCA: true, BasicConstraintsValid: true}, nil, small.Public(), small)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"empty":           "",
		"no key":          cert,
		"no certificate":  private(a.key),
		"something after": cert + private(a.key) + "x",
		"key of another":  cert + private(b.key),
		"another kind":    cert + private(ec),
		"a smaller key":   block("CERTIFICATE", smallCA.Raw) + private(small),
		"not a CA":        block("CERTIFICATE", leaf.Certificate[0]) + private(leaf.PrivateKey),
		"broken key":      cert + block("PRIVATE KEY", []byte("secret")),
	} {
		if _, err := parse([]byte(content)); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := parse([]byte(cert + private(a.key))); err != nil {
		t.Errorf("the good one: %v", err)
	}
}

func TestParseRequest(t *testing.T) {
	request := func(key crypto.Signer) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "somebody else"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	key := newKey(t, mldsa.MLDSA65())
	good := request(key)
	if got, err := ParseRequest(good); err != nil || !got.Equal(key.PublicKey()) {
		t.Errorf("good: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, der := range map[string][]byte{"ECDSA": request(ec), "ML-DSA-44": request(newKey(t, mldsa.MLDSA44())), "ML-DSA-87": request(newKey(t, mldsa.MLDSA87()))} {
		if _, err := ParseRequest(der); !errors.Is(err, ErrKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	forged := append([]byte{}, good...)
	forged[len(forged)-1] ^= 1
	for name, der := range map[string][]byte{"forged": forged, "empty": nil} {
		if _, err := ParseRequest(der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseRequest(make([]byte, maxRequest+1)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("too large: %v", err)
	}
}

func TestIssue(t *testing.T) {
	ca := newCA(t)
	cert := ca.client(t, worker, start).Leaf
	if got := cert.NotAfter.Sub(start); got != Lifetime {
		t.Errorf("valid for %v", got)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.IsCA || len(cert.DNSNames) != 0 {
		t.Errorf("can do more than it should: %v %v %v", cert.ExtKeyUsage, cert.IsCA, cert.DNSNames)
	}
	if got, err := identity(cert); err != nil || got != worker {
		t.Errorf("identity %+v, %v", got, err)
	}
	end := ca.Certificate.NotAfter
	if got := ca.client(t, worker, end.Add(-time.Hour)).Leaf.NotAfter; !got.Equal(end) {
		t.Errorf("a certificate until %v outlives the CA", got)
	}
	if _, err := ca.Issue(worker, newKey(t, mldsa.MLDSA65()).PublicKey(), end); err == nil {
		t.Error("an expired CA issues")
	}
	if _, err := ca.Issue(worker, newKey(t, mldsa.MLDSA87()).PublicKey(), start); !errors.Is(err, ErrKey) {
		t.Errorf("another key: %v", err)
	}
	for _, number := range []string{"", "5", "5.", ".7", "a.7", "5.7.1"} {
		if _, err := identity(&x509.Certificate{Subject: pkix.Name{CommonName: "cmp_1", SerialNumber: number}}); err == nil {
			t.Errorf("%q is accepted as a number", number)
		}
	}
	if _, err := identity(&x509.Certificate{Subject: pkix.Name{SerialNumber: "5.7"}}); err == nil {
		t.Error("a certificate without an ID is accepted")
	}
	if !ca.Certificate.MaxPathLenZero || ca.Certificate.MaxPathLen != 0 {
		t.Error("the CA permits other CAs below it")
	}
}

// These settings change nothing that the other tests can see, because each has a second protection.
func TestSettings(t *testing.T) {
	ca := newCA(t)
	server := ca.ServerTLS(time.Now, silent)
	if !server.SessionTicketsDisabled {
		t.Error("a connection can start without a certificate, with a ticket")
	}
	for _, c := range []*tls.Config{server, ClientTLS(ca.Certificate, nil, time.Now), JoinTLS(Fingerprint(ca.Certificate), time.Now)} {
		if c.MinVersion != tls.VersionTLS13 {
			t.Errorf("TLS version %x", c.MinVersion)
		}
	}
}

// port serves with the given settings. It answers with the ID of the client.
func port(t *testing.T, c *tls.Config, now func() time.Time) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, _, err := Component(r.TLS, now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, i.ID+" "+r.TLS.CurveID.String()) //nolint:gosec // not a page
	}))
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	s.TLS = c
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func ask(t *testing.T, address string, c *tls.Config) (string, error) {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	return askWith(t, address, tr)
}

func askWith(t *testing.T, address string, tr *http.Transport) (string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+address, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	return strings.TrimSpace(string(body)), err
}

func showing(c *tls.Certificate) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) { return c, nil }
}

func TestClientsOfTheInternalPort(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	now := at(start)
	address := port(t, ca.ServerTLS(now, silent), now)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := ca.client(t, worker, start)

	if got, err := ask(t, address, ClientTLS(ca.Certificate, showing(good), now)); err != nil || got != "cmp_1 X25519MLKEM768" {
		t.Errorf("good: %q, %v", got, err)
	}
	if got, err := ask(t, address, ClientTLS(ca.Certificate, showing(&tls.Certificate{}), now)); err != nil || got != ErrNoCertificate.Error() {
		t.Errorf("without a certificate: %q, %v", got, err)
	}
	with := func(change func(*tls.Config)) *tls.Config {
		c := ClientTLS(ca.Certificate, showing(good), now)
		change(c)
		return c
	}
	show := func(cert *tls.Certificate) *tls.Config {
		return with(func(c *tls.Config) {
			c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		})
	}
	for name, c := range map[string]*tls.Config{
		"of another CA":          show(other.client(t, worker, start)),
		"expired":                show(ca.client(t, worker, start.Add(-Lifetime-time.Second))),
		"not valid yet":          show(ca.client(t, worker, start.Add(time.Hour))),
		"an ECDSA key":           show(ca.foreign(t, x509.ExtKeyUsageClientAuth, "", ec)),
		"a smaller key":          show(ca.foreign(t, x509.ExtKeyUsageClientAuth, "", newKey(t, mldsa.MLDSA44()))),
		"for servers":            show(ca.foreign(t, x509.ExtKeyUsageServerAuth, CentralName, newKey(t, mldsa.MLDSA65()))),
		"classical key exchange": with(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }),
		"other hybrid exchange":  with(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768} }),
		"TLS 1.2":                with(func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }),
	} {
		if got, err := ask(t, address, c); err == nil {
			t.Errorf("%s: answered %q", name, got)
		}
	}
}

func TestCentralPackstationsThatAComponentRefuses(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	now := at(start)
	mine := ClientTLS(ca.Certificate, showing(ca.client(t, worker, start)), now)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	with := func(change func(*tls.Config)) *tls.Config {
		c := ca.ServerTLS(now, silent)
		change(c)
		return c
	}
	show := func(cert *tls.Certificate) *tls.Config {
		return with(func(c *tls.Config) {
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }
		})
	}
	component := ca.client(t, worker, start)
	component.Certificate = append(component.Certificate, ca.Certificate.Raw)
	servers := map[string]*tls.Config{
		"another CA":             other.ServerTLS(now, silent),
		"a component":            show(component),
		"another name":           show(ca.foreign(t, x509.ExtKeyUsageServerAuth, "somebody", newKey(t, mldsa.MLDSA65()))),
		"an ECDSA key":           show(ca.foreign(t, x509.ExtKeyUsageServerAuth, CentralName, ec)),
		"for clients, same name": show(ca.foreign(t, x509.ExtKeyUsageClientAuth, CentralName, newKey(t, mldsa.MLDSA65()))),
		"expired": with(func(c *tls.Config) {
			c.GetCertificate = ca.ServerTLS(at(start.Add(-Lifetime-time.Hour)), silent).GetCertificate
		}),
		"classical key exchange": with(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }),
		"TLS 1.2":                with(func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }),
	}
	for name, c := range servers {
		address := port(t, c, now)
		if got, err := ask(t, address, mine); err == nil {
			t.Errorf("%s: a component got %q", name, got)
		}
		if got, err := ask(t, address, JoinTLS(Fingerprint(ca.Certificate), now)); err == nil {
			t.Errorf("%s: a component that joins got %q", name, got)
		}
	}
	address := port(t, ca.ServerTLS(now, silent), now)
	conn, err := (&tls.Dialer{Config: JoinTLS(Fingerprint(ca.Certificate), now)}).DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if peers := conn.(*tls.Conn).ConnectionState().PeerCertificates; !peers[len(peers)-1].Equal(ca.Certificate) {
		t.Error("a component that joins does not get the CA")
	}
}

// Only the leaf is from this CA. The CA beside it is the right one, so the fingerprint alone would be satisfied.
func TestJoinChecksTheChain(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	now := at(start)
	fake, err := other.issueCentral(start)
	if err != nil {
		t.Fatal(err)
	}
	fake.Certificate[1] = ca.Certificate.Raw
	c := ca.ServerTLS(now, silent)
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return fake, nil }
	if got, err := ask(t, port(t, c, now), JoinTLS(Fingerprint(ca.Certificate), now)); err == nil {
		t.Errorf("answered %q", got)
	}
}

func TestCertificateExpiresOnAnOpenConnection(t *testing.T) {
	ca := newCA(t)
	var now = start
	clock := func() time.Time { return now }
	address := port(t, ca.ServerTLS(at(start), silent), clock)
	dials := 0
	tr := &http.Transport{TLSClientConfig: ClientTLS(ca.Certificate, showing(ca.client(t, worker, start)), at(start)), ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}}
	defer tr.CloseIdleConnections()
	if got, err := askWith(t, address, tr); err != nil || !strings.HasPrefix(got, "cmp_1") {
		t.Fatalf("before: %q, %v", got, err)
	}
	now = start.Add(Lifetime + time.Second)
	if got, err := askWith(t, address, tr); err != nil || !strings.Contains(got, "expired") {
		t.Errorf("after: %q, %v", got, err)
	}
	if dials != 1 {
		t.Errorf("%d connections, so the test shows nothing", dials)
	}
}

func TestCentralCertificateRenewsItself(t *testing.T) {
	ca := newCA(t)
	now := start
	m := &centralCertificate{ca: ca, now: func() time.Time { return now }, log: silent, issue: ca.issueCentral}
	get := func() *tls.Certificate {
		t.Helper()
		c, err := m.get()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := get()
	now = first.Leaf.NotBefore.Add(-time.Hour) // the clock was ahead when it was issued, and is right again
	if early := get(); early == first || early.Leaf.NotBefore.After(now) {
		t.Errorf("a certificate that is not valid yet is used: from %v, now %v", early.Leaf.NotBefore, now)
	}
	now, m.cert = start, nil
	first = get()
	now = start.Add(Lifetime - RenewBefore - time.Second)
	if get() != first {
		t.Error("renewed too early")
	}
	now = now.Add(2 * time.Second)
	fail, calls := errors.New("no"), 0
	m.issue = func(time.Time) (*tls.Certificate, error) { calls++; return nil, fail }
	get()
	if get() != first || calls != 1 {
		t.Errorf("after a failed renewal: %d attempts", calls)
	}
	now = now.Add(2 * time.Minute)
	if get() != first || calls != 2 {
		t.Errorf("no second attempt: %d", calls)
	}
	now = start.Add(Lifetime)
	if _, err := m.get(); !errors.Is(err, fail) {
		t.Errorf("an expired certificate is used: %v", err)
	}
	m.issue = ca.issueCentral
	second := get()
	if second == first || !second.Leaf.NotAfter.Equal(now.Add(Lifetime)) {
		t.Errorf("not renewed: %v", second.Leaf.NotAfter)
	}
	now = ca.Certificate.NotAfter.Add(-time.Hour)
	last := get()
	if !last.Leaf.NotAfter.Equal(ca.Certificate.NotAfter) || get() != last {
		t.Error("close to the end of the CA, every connection makes a new certificate")
	}
	now = ca.Certificate.NotAfter
	if _, err := m.get(); err == nil {
		t.Error("an expired CA serves")
	}
}
