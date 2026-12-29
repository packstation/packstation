package auth

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A proxy as in a company: it needs a password, and passes on what it cannot read.
func TestProxy(t *testing.T) {
	p := newProvider(t)
	secure := httptest.NewTLSServer(p.Config.Handler)
	defer secure.Close()
	const address = "https://sso.example.org"
	p.URL = address // what the provider calls itself

	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		login := &http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}
		name, password, _ := login.BasicAuth()
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host+" "+name+" "+password)
		mu.Unlock()
		if password != "a#b c%" {
			http.Error(w, "wrong", http.StatusProxyAuthRequired)
			return
		}
		to, err := new(net.Dialer).DialContext(r.Context(), "tcp", secure.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = to.Close() }()
		w.WriteHeader(http.StatusOK)
		from, rest, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = from.Close() }()
		go func() { _, _ = io.Copy(to, rest) }()
		_, _ = io.Copy(from, to)
	}))
	defer proxy.Close()

	through := func(password string) (*Verifier, *http.Transport) {
		cfg := p.config()
		cfg.Issuer, cfg.AllowHTTP, cfg.Proxy = address, false, strings.Replace(proxy.URL, "://", "://scan:"+password+"@", 1)
		v := New(cfg)
		transport := v.http.Transport.(onlyHTTPS).RoundTripper.(*http.Transport)
		roots := x509.NewCertPool()
		roots.AddCert(secure.Certificate())
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12} // the name in the certificate of httptest
		return v, transport
	}
	v, transport := through("a%23b%20c%25")
	defer transport.CloseIdleConnections()
	if err := v.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, ", "); got != "CONNECT sso.example.org:443 scan a#b c%" {
		t.Errorf("the proxy has seen %q", got)
	}

	seen = nil
	v, _ = through("geheim")
	if err := v.Connect(t.Context()); err == nil || strings.Contains(err.Error(), "geheim") || len(seen) != 1 {
		t.Errorf("a wrong password: %v, the proxy has seen %q", err, seen)
	}

	seen = nil
	t.Setenv("NO_PROXY", "example.org")
	v, _ = through("a%23b%20c%25")
	_ = v.Connect(t.Context()) // there is no such server
	if len(seen) != 0 {
		t.Errorf("in spite of NO_PROXY, the proxy has seen %q", seen)
	}
}
