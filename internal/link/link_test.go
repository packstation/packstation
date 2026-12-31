package link

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/gate"
	"github.com/packstation/packstation/internal/pki"
)

// centralPackstation issues certificates for every request, or gives another answer.
type centralPackstation struct {
	*httptest.Server
	answer atomic.Pointer[string]
	renews atomic.Int32
	nextCA atomic.Pointer[[]byte] // in the answer to a renewal
	log    bytes.Buffer           // read it after Run has ended
	dir    string
	waits  chan struct{}
}

func newCentral(t *testing.T) (*centralPackstation, *Link) {
	t.Helper()
	ca, err := pki.Create(filepath.Join(t.TempDir(), pki.File), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m := &centralPackstation{dir: t.TempDir(), waits: make(chan struct{})}
	issue := func(request []byte) []byte {
		key, err := pki.ParseRequest(request)
		if err != nil {
			t.Error(err)
			return nil
		}
		cert, err := ca.Issue(pki.Identity{ID: "cmp_1", Number: 1, Join: 1}, key, time.Now().Add(pki.RenewBefore-pki.Lifetime))
		if err != nil {
			t.Error(err)
			return nil
		}
		return cert.Raw
	}
	m.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := m.answer.Load(); a != nil {
			m.renews.Add(1)
			status, body, _ := strings.Cut(*a, " ")
			var code int
			_, _ = fmt.Sscan(status, &code)
			w.Header().Set("Location", "/internal/v1/other")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
			return
		}
		switch r.URL.Path {
		case "/large":
			_, _ = w.Write(bytes.Repeat([]byte("x"), 2*maxAnswer))
			return
		case "/none":
			w.WriteHeader(http.StatusNoContent)
			return
		case "/wait":
			m.waits <- struct{}{}
			<-m.waits
			fallthrough
		case "/who":
			_ = json.NewEncoder(w).Encode(r.TLS.PeerCertificates[0].Raw)
			return
		}
		var in struct {
			Request []byte `json:"certificate_request"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		if r.URL.Path == "/internal/v1/renew" {
			m.renews.Add(1)
		}
		out := map[string]any{"component_id": "cmp_1", "name": "a", "certificate": issue(in.Request), "key": []byte("x")}
		if ca := m.nextCA.Load(); ca != nil {
			out["ca"] = *ca
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	}))
	m.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	m.TLS = ca.ServerTLS(time.Now, slog.New(slog.DiscardHandler))
	m.StartTLS()
	t.Cleanup(m.Close)
	l, err := Open(t.Context(), Options{URL: m.URL, Dir: m.dir, Token: tokenFor(ca), Log: slog.New(slog.NewTextHandler(&m.log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return m, l
}

func tokenFor(ca *pki.CA) string {
	f := pki.Fingerprint(ca.Certificate)
	return component.TokenPrefix + base64.RawURLEncoding.EncodeToString(append(f[:], make([]byte, 32)...))
}

func TestRunRetries(t *testing.T) {
	m, l := newCentral(t)
	every, first := checkEvery, firstRetry
	checkEvery, firstRetry = 40*time.Millisecond, 10*time.Millisecond
	defer func() { checkEvery, firstRetry = every, first }()
	bad := `500 {"code":"internal","message":"It broke.","correlation_id":"C1"}`
	m.answer.Store(&bad)
	var running sync.WaitGroup
	ctx, stop := context.WithCancel(t.Context())
	began := time.Now()
	running.Go(func() { l.Run(ctx) })
	for m.renews.Load() < 5 {
		time.Sleep(time.Millisecond)
	}
	if took := time.Since(began); took < 110*time.Millisecond { // 10 + 20 + 40 + 40
		t.Errorf("five attempts within %s", took)
	}
	m.answer.Store(nil)
	before := l.current()
	for l.current() == before {
		time.Sleep(time.Millisecond)
	}
	stop()
	running.Wait()
	log := m.log.String()
	_, failed, _ := strings.Cut(log, "level=ERROR")
	failed, _, _ = strings.Cut(failed, "\n")
	if !strings.Contains(failed, "C1") || !strings.Contains(failed, "certificate_expires=") || !strings.Contains(log, `msg="certificate renewed"`) {
		t.Errorf("the log has %s", log)
	}
}

// A long request keeps its connection. The next one shows the new certificate anyway, because the old one ends soon.
func TestRenewalDuringARequest(t *testing.T) {
	m, l := newCentral(t)
	old := l.current().Certificate
	var long []byte
	done := make(chan error)
	go func() { done <- l.Call(t.Context(), http.MethodPost, "/wait", nil, &long) }()
	<-m.waits
	if err := l.Renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	var next []byte
	if err := l.Call(t.Context(), http.MethodPost, "/who", nil, &next); err != nil || !bytes.Equal(next, l.current().Certificate) || bytes.Equal(next, old) {
		t.Errorf("the next request does not show the new certificate (%v)", err)
	}
	if leaf, err := x509.ParseCertificate(next); err != nil || !l.Expires().Equal(leaf.NotAfter) {
		t.Errorf("it expires on %v (%v)", l.Expires(), err)
	}
	m.waits <- struct{}{}
	if err := <-done; err != nil || !bytes.Equal(long, old) {
		t.Errorf("the long request: %v", err)
	}
}

// A new certificate of the CA is only taken for the key and the name that the component trusts already.
func TestRenewalWithTheCA(t *testing.T) {
	other, _ := newCentral(t)
	otherFile, err := load(filepath.Join(other.dir, File))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		ca    func(of *x509.Certificate) []byte
		taken bool
	}{
		"none":              {func(*x509.Certificate) []byte { return nil }, false},
		"not a certificate": {func(*x509.Certificate) []byte { return []byte("x") }, false},
		"another key":       {func(*x509.Certificate) []byte { return otherFile.CA }, false},
		"another name":      {func(of *x509.Certificate) []byte { return signed(t, pkix.Name{CommonName: "b"}, nil, of, signer) }, false},
		"the same name in another encoding": {func(of *x509.Certificate) []byte {
			text, err := asn1.MarshalWithParams(of.Subject.CommonName, "utf8")
			if err != nil {
				t.Fatal(err)
			}
			name, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{FullBytes: text}}}})
			if err != nil || bytes.Equal(name, of.RawSubject) {
				t.Fatalf("%x, %v", name, err)
			}
			return signed(t, pkix.Name{}, name, of, signer)
		}, false},
		"the same CA": {func(of *x509.Certificate) []byte { return signed(t, pkix.Name{}, of.RawSubject, of, signer) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			m, l := newCentral(t)
			before := l.current().CA
			next := test.ca(l.current().ca)
			m.nextCA.Store(&next)
			if err := l.Renew(t.Context()); err != nil {
				t.Fatal(err)
			}
			want := before
			if test.taken {
				want = next
			}
			stored, err := load(filepath.Join(m.dir, File))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(l.current().CA, want) || !bytes.Equal(stored.CA, want) {
				t.Error("it trusts the wrong certificate")
			}
			if !l.connections().TLSClientConfig.RootCAs.Equal(pki.ClientTLS(stored.ca, nil, nil).RootCAs) {
				t.Error("the connections use another one")
			}
			var shown []byte
			if err := l.Call(t.Context(), http.MethodPost, "/who", nil, &shown); err != nil || !bytes.Equal(shown, l.current().Certificate) {
				t.Errorf("the next request: %v", err)
			}
		})
	}
}

// signed returns another certificate for the key of a CA. Whoever has signed it does not matter to a component.
func signed(t *testing.T, name pkix.Name, raw []byte, of *x509.Certificate, by *mldsa.PrivateKey) []byte {
	t.Helper()
	c := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: name, RawSubject: raw, NotBefore: of.NotBefore, NotAfter: of.NotAfter.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, &x509.Certificate{Subject: pkix.Name{CommonName: "Example Root"}}, of.PublicKey, by)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestBadAnswerKeepsTheCertificate(t *testing.T) {
	m, l := newCentral(t)
	file := filepath.Join(m.dir, File)
	before, err := os.ReadFile(file) //nolint:gosec // from the test
	if err != nil {
		t.Fatal(err)
	}
	old := l.current()
	other, _ := json.Marshal(map[string][]byte{"certificate": old.Certificate}) // for another key
	for answer, want := range map[string]string{
		"502 <html>":                 "status 502",
		`307 {"certificate":"eA=="}`: "status 307",
		"201 {":                      "the answer of Central Packstation",
		"201 {}":                     "the certificate",
		"201 " + string(other):       "does not belong",
		`403 {"code":"certificate_replaced","message":"M","correlation_id":"C"}`: "certificate_replaced",
	} {
		m.answer.Store(&answer)
		if err := l.Renew(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", answer, err)
		}
	}
	now, _ := os.ReadFile(file) //nolint:gosec // from the test
	if !bytes.Equal(now, before) || l.current() != old {
		t.Error("the certificate has changed")
	}

	// The disk is full or read-only: the new certificate is not used.
	m.answer.Store(nil)
	if err := os.Chmod(m.dir, 0o500); err != nil { //nolint:gosec // a directory
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(m.dir, 0o700) }() //nolint:gosec // as above
	if err := l.Renew(t.Context()); os.Getuid() != 0 && (err == nil || l.current() != old) {
		t.Errorf("a certificate that is not stored is used: %v", err)
	}
}

func TestDamagedFile(t *testing.T) {
	m, l := newCentral(t)
	file := filepath.Join(m.dir, File)
	good, err := os.ReadFile(file) //nolint:gosec // from the test
	if err != nil {
		t.Fatal(err)
	}
	change := func(f func(s *state)) string {
		s := *l.current()
		f(&s)
		content, _ := json.Marshal(s)
		return string(content)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	otherCentral, _ := newCentral(t)
	otherFile, err := load(filepath.Join(otherCentral.dir, File))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"empty": "", "cut off": string(good[:len(good)/2]),
		"no CA": change(func(s *state) { s.CA = nil }), "no certificate": change(func(s *state) { s.Certificate = nil }), "no key": change(func(s *state) { s.Key = nil }),
		"another key": change(func(s *state) { s.Key = otherFile.Key }), "another CA": change(func(s *state) { s.CA = otherFile.CA }),
	} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		// With a new token too: joining would hide what happened.
		if _, err := Open(t.Context(), Options{URL: m.URL, Dir: m.dir, Token: "pkj_new"}); err == nil || !strings.Contains(err.Error(), File+" is damaged") || !strings.Contains(err.Error(), "delete the file and set a new join token") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(file, good, 0o600); err != nil { //nolint:gosec // from the test
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o640); err != nil { //nolint:gosec // that is the test
		t.Fatal(err)
	}
	if _, err := load(file); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a file that others can read: %v", err)
	}
}

func TestGet(t *testing.T) {
	m, l := newCentral(t)
	content, err := l.Get(t.Context(), "/large")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, content); err != nil || n != 2*maxAnswer {
		t.Errorf("%d bytes, %v", n, err)
	}
	_ = content.Close()
	lost := `409 {"code":"not_held","message":"No.","correlation_id":"C1"}`
	m.answer.Store(&lost)
	if _, err := l.Get(t.Context(), "/large"); err == nil || err.Error() != "No. (not_held, correlation ID C1)" {
		t.Errorf("refused: %v", err)
	}
}

func TestAnswerWithoutContent(t *testing.T) {
	_, l := newCentral(t)
	out := "unchanged"
	if err := l.Call(t.Context(), http.MethodPost, "/none", nil, &out); err != nil || out != "unchanged" {
		t.Errorf("%q, %v", out, err)
	}
	if err := l.Call(t.Context(), http.MethodPost, "/none", nil, nil); err != nil {
		t.Error(err)
	}
}

func TestOneProcessForEachDirectory(t *testing.T) {
	m, l := newCentral(t)
	again := func() (*Link, error) {
		return Open(t.Context(), Options{URL: m.URL, Dir: m.dir, Log: slog.New(slog.DiscardHandler)})
	}
	if _, err := again(); err == nil || !strings.Contains(err.Error(), m.dir) || !strings.Contains(err.Error(), "another process uses this directory") {
		t.Errorf("while it is in use: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := again()
	if err != nil {
		t.Fatalf("after that: %v", err)
	}
	_ = next.Close()
}

// Through a gate, the name in the URL is another one than that of Central Packstation.
func TestGate(t *testing.T) {
	m, _ := newCentral(t)
	other, _ := newCentral(t)
	file, err := load(filepath.Join(m.dir, File))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(file.CA)
	if err != nil {
		t.Fatal(err)
	}
	f := pki.Fingerprint(ca)
	token := component.TokenPrefix + base64.RawURLEncoding.EncodeToString(append(f[:], make([]byte, 32)...))
	for name, test := range map[string]struct {
		central *centralPackstation
		want    string
	}{"to Central Packstation": {m, ""}, "to another server": {other, "another CA"}} {
		t.Run(name, func(t *testing.T) {
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			target, err := Host(test.central.URL)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(t.Context())
			var running sync.WaitGroup
			defer running.Wait()
			defer stop()
			running.Go(func() {
				if err := gate.Run(ctx, l, target, slog.New(slog.DiscardHandler)); err != nil {
					t.Error(err)
				}
			})
			_, port, _ := net.SplitHostPort(l.Addr().String())
			worker, err := Open(ctx, Options{URL: "https://localhost:" + port, Dir: t.TempDir(), Token: token, Log: slog.New(slog.DiscardHandler)})
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				_ = worker.Close()
			} else if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("the worker says %v", err)
			}
		})
	}
}

func TestHost(t *testing.T) {
	for url, want := range map[string]string{"https://a:9443": "a:9443", "https://a:9443/": "a:9443", "https://a": "a:443", "https://[::1]:9443": "[::1]:9443", "https://[::1]": "[::1]:443", "http://a:9443": "", "https://a/x": ""} {
		if got, err := Host(url); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", url, got, err)
		}
	}
}

func TestURL(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://a:9443": true, "https://a:9443/": true, "https://[::1]:9443": true,
		"": false, "a:9443": false, "http://a:9443": false, "https://": false, "https://a/x": false, "https://a?x": false, "https://u:p@a": false,
	} {
		_, err := Open(t.Context(), Options{URL: url, Dir: t.TempDir()})
		if got := !strings.Contains(err.Error(), "the URL"); got != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}
