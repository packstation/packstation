package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newCertificate returns a certificate for 127.0.0.1 and its key. name tells it apart from others.
func newCertificate(t *testing.T, name string, ends time.Time) (cert, key []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: ends, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
}

func writeFiles(t *testing.T, dir string, cert, key []byte) (certFile, keyFile string) {
	t.Helper()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for name, data := range map[string][]byte{certFile: cert, keyFile: key} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

// serveTLS runs a server and returns its address.
func serveTLS(t *testing.T, secure *tls.Config, handler http.Handler) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	done := make(chan error, 1)
	go func() { done <- Run(ctx, ln, secure, handler, slog.New(slog.DiscardHandler)) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return ln.Addr().String()
}

func TestTLS(t *testing.T) {
	cert, key := newCertificate(t, "a", time.Now().Add(time.Hour))
	certFile, keyFile := writeFiles(t, t.TempDir(), cert, key)
	secure, err := TLS(certFile, keyFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	addr := serveTLS(t, secure, Handler(Options{Log: slog.New(slog.DiscardHandler)}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent || res.ProtoMajor != 2 || res.TLS.Version != tls.VersionTLS13 || res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("got %s with %s, TLS %x and %v", res.Status, res.Proto, res.TLS.Version, res.TLS.CurveID)
	}

	for _, tt := range []struct {
		name string
		max  uint16
		ok   bool
	}{{"TLS 1.2", tls.VersionTLS12, true}, {"TLS 1.1", tls.VersionTLS11, false}} {
		d := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS10, MaxVersion: tt.max}} // #nosec G402 -- what the server must refuse
		conn, err := d.DialContext(t.Context(), "tcp", addr)
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err == nil {
			_ = conn.Close()
		}
	}
}

func TestUnusableCertificate(t *testing.T) {
	cert, key := newCertificate(t, "a", time.Now().Add(time.Hour))
	_, other := newCertificate(t, "b", time.Now().Add(time.Hour))
	log := slog.New(slog.DiscardHandler)
	for name, files := range map[string][2][]byte{"the key of another one": {cert, other}, "no certificate": {[]byte("x"), key}, "empty": {nil, nil}} {
		certFile, keyFile := writeFiles(t, t.TempDir(), files[0], files[1])
		if _, err := TLS(certFile, keyFile, log); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	certFile, keyFile := writeFiles(t, t.TempDir(), cert, key)
	if _, err := TLS(certFile+"x", keyFile, log); err == nil {
		t.Error("no certificate file: no error")
	}
	if _, err := TLS(certFile, keyFile+"x", log); err == nil {
		t.Error("no key file: no error")
	}
}

func TestRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	cert, key := newCertificate(t, "first", time.Now().Add(time.Hour))
	certFile, keyFile := writeFiles(t, dir, cert, key)
	var logs bytes.Buffer
	c := &certificate{certFile: certFile, keyFile: keyFile, log: slog.New(slog.NewTextHandler(&logs, nil))}
	if err := c.read(); err != nil {
		t.Fatal(err)
	}
	// want checks which certificate three connections get, and how many errors were logged for all of them.
	want := func(what, name string, errors int) {
		t.Helper()
		logs.Reset()
		for range 3 {
			got, err := c.config().GetCertificate(nil)
			if err != nil || got.Leaf.Subject.CommonName != name {
				t.Errorf("%s: got %v, %v, want %s", what, got, err, name)
			}
		}
		if n := strings.Count(logs.String(), "level=ERROR"); n != errors {
			t.Errorf("%s: %d errors, want %d:\n%s", what, n, errors, logs.String())
		}
	}
	want("at the start", "first", 0)
	if logs.Len() > 0 {
		t.Errorf("the same files: logged %s", logs.String())
	}

	second, secondKey := newCertificate(t, "second", time.Now().Add(time.Hour))
	writeFiles(t, dir, second, key) // half of the renewal
	want("only the certificate is new", "first", 1)
	want("still", "first", 0)
	writeFiles(t, dir, second, secondKey)
	want("both are new", "second", 0)
	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	want("no file", "second", 1)
	want("still no file", "second", 0)

	expired, expiredKey := newCertificate(t, "expired", time.Now().Add(-time.Hour))
	writeFiles(t, dir, expired, expiredKey)
	want("expired", "expired", 0)
	if !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("no warning: %s", logs.String())
	}

	// The files are not read for every connection.
	c.interval = time.Hour
	writeFiles(t, dir, cert, key)
	want("too early", "expired", 0)
}

// A file goes both ways with HTTP/2 and with HTTP/1.1, and slow reading on one side does not fill the memory.
func TestFilesOverTLS(t *testing.T) {
	cert, key := newCertificate(t, "a", time.Now().Add(time.Hour))
	certFile, keyFile := writeFiles(t, t.TempDir(), cert, key)
	secure, err := TLS(certFile, keyFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	const size = 20 << 20
	addr := serveTLS(t, secure, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err != nil || r.Method == http.MethodPut && n != size {
			t.Errorf("received %d bytes, %v", n, err)
		}
		if r.Method == http.MethodGet {
			_, _ = io.CopyN(w, zeros{}, size)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	for _, http2 := range []bool{true, false} {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: http2}}
		for _, method := range []string{http.MethodPut, http.MethodGet} {
			var body io.Reader
			if method == http.MethodPut {
				body = io.LimitReader(zeros{}, size)
			}
			req, err := http.NewRequestWithContext(t.Context(), method, "https://"+addr, body)
			if err != nil {
				t.Fatal(err)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			n, err := io.Copy(io.Discard, res.Body)
			if err != nil || method == http.MethodGet && n != size || (res.ProtoMajor == 2) != http2 {
				t.Errorf("%s with %s: %d bytes, %v", method, res.Proto, n, err)
			}
			_ = res.Body.Close()
		}
		client.CloseIdleConnections()
	}
}

// With HTTP/2, the server says how much a client may send before it has read any of it.
func TestUploadWindow(t *testing.T) {
	cert, key := newCertificate(t, "a", time.Now().Add(time.Hour))
	certFile, keyFile := writeFiles(t, t.TempDir(), cert, key)
	secure, err := TLS(certFile, keyFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	addr := serveTLS(t, secure, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })) // reads nothing
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	enough := make(chan struct{})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+addr, io.MultiReader(io.LimitReader(zeros{}, 3<<20), readFunc(func([]byte) (int, error) {
		close(enough)
		return 0, io.EOF
	})))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if res, err := client.Do(req); err == nil {
			_ = res.Body.Close()
		}
	}()
	select {
	case <-enough:
	case <-time.After(5 * time.Second):
		t.Error("the client had to wait before it could send 3 MB")
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
