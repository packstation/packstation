package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The date comes from every certificate, also from one that the check refuses.
func TestPublicCertificateUntrusted(t *testing.T) {
	future, past := time.Now().Add(time.Hour).Truncate(time.Second), time.Now().Add(-time.Hour).Truncate(time.Second)
	for name, tt := range map[string]struct {
		host    string
		end     time.Time
		trusted bool
		refusal any // nil: the check accepts it
	}{
		"trusted":    {"127.0.0.1", future, true, nil},
		"private CA": {"127.0.0.1", future, false, new(x509.UnknownAuthorityError)},
		"expired":    {"127.0.0.1", past, true, new(x509.CertificateInvalidError)},
		"other name": {"127.0.0.2", future, true, new(x509.HostnameError)},
	} {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP(tt.host)}, NotBefore: past.Add(-time.Hour), NotAfter: tt.end, IsCA: true, BasicConstraintsValid: true}
			der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			s := httptest.NewUnstartedServer(http.NotFoundHandler())
			s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
			s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
			s.StartTLS()
			defer s.Close()
			c := newPublicCertificate(s.URL)
			if c.roots = x509.NewCertPool(); tt.trusted {
				c.roots.AddCert(cert)
			}

			conn, err := tls.Dial("tcp", c.address, &tls.Config{ServerName: c.host, RootCAs: c.roots, MinVersion: tls.VersionTLS12}) //nolint:noctx // it ends with the test
			if err == nil {
				_ = conn.Close()
			}
			if tt.refusal == nil && err != nil || tt.refusal != nil && !errors.As(err, tt.refusal) {
				t.Fatalf("the certificate is not the one for this test: %v", err)
			}
			if end, err := c.read(t.Context()); err != nil || !end.Equal(tt.end) {
				t.Errorf("got %v, %v, want %v", end, err, tt.end)
			}
		})
	}
}

// The certificate is one that nobody trusts, and the server gets no request.
func TestPublicCertificate(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer s.Close()
	c := newPublicCertificate(s.URL + "/some/path")
	end, err := c.read(t.Context())
	if err != nil || !end.Equal(s.Certificate().NotAfter) {
		t.Errorf("got %v, %v, want %v", end, err, s.Certificate().NotAfter)
	}
	s.Close()
	if requests.Load() != 0 {
		t.Error("it has sent a request")
	}
	if _, err := c.read(t.Context()); err == nil {
		t.Error("no error without a server")
	}
}

func TestPublicCertificateAddress(t *testing.T) {
	for address, want := range map[string]string{
		"https://files.example.org": "files.example.org:443", "https://files.example.org:8443/x": "files.example.org:8443", "https://[::1]": "[::1]:443",
		"http://files.example.org": "", "": "",
	} {
		got := ""
		if c := newPublicCertificate(address); c != nil {
			got = c.address
		}
		if got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
}

// A server that accepts the connection and then says nothing must not hold it for long.
func TestPublicCertificateSilent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // it ends with the test
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // nothing to lose
	start := time.Now()
	if _, err := newPublicCertificate("https://" + ln.Addr().String()).read(t.Context()); err == nil {
		t.Error("no error")
	}
	if took := time.Since(start); took > 2*publicLimit {
		t.Errorf("it took %s", took)
	}
}

// The address answers only from the 4th to the 8th minute. Without an answer, the next attempts come after 1, 2 and 4 minutes, and
// otherwise after an hour.
func TestWatchPublicCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 69*time.Minute)
		defer stop()
		var log bytes.Buffer
		var tries []string
		start, end := time.Now(), time.Now().Add(100*time.Hour)
		c := &publicCertificate{}
		c.watchWith(ctx, slog.New(slog.NewTextHandler(&log, nil)), func(context.Context) (time.Time, error) {
			after := time.Since(start)
			tries = append(tries, fmt.Sprint(after.Minutes(), " ", c.End().Equal(end)))
			if after < 4*time.Minute || after > 8*time.Minute {
				return time.Time{}, net.ErrClosed
			}
			return end, nil
		})
		if got, want := strings.Join(tries, ", "), "0 false, 1 false, 3 false, 7 false, 67 true, 68 false"; got != want {
			t.Errorf("attempts, and whether the end was known before: got %s, want %s", got, want)
		}
		if !c.End().IsZero() || strings.Count(log.String(), "cannot read") != 2 { // once each time that the answers stop
			t.Errorf("end %v, log %s", c.End(), &log)
		}
	})
}

// A network in which nothing inside can reach the public address: the attempts never come more often than once an hour again.
func TestWatchPublicCertificateForDays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 10*24*time.Hour)
		defer stop()
		var tries []time.Time
		(&publicCertificate{}).watchWith(ctx, slog.New(slog.DiscardHandler), func(context.Context) (time.Time, error) {
			if tries = append(tries, time.Now()); len(tries) > 1000 { // without a pause, the time stands still here
				stop()
			}
			return time.Time{}, net.ErrClosed
		})
		for i, want := range []time.Duration{1, 2, 4, 8, 16, 32} {
			if got := tries[i+1].Sub(tries[i]); got != want*time.Minute {
				t.Errorf("pause %d is %s, want %s", i+1, got, want*time.Minute)
			}
		}
		for i := 7; i < len(tries); i++ {
			if got := tries[i].Sub(tries[i-1]); got != time.Hour {
				t.Fatalf("pause %d is %s, want an hour", i, got)
			}
		}
		if len(tries) != 245 { // 7 in the first 63 minutes, and then one each hour
			t.Errorf("%d attempts", len(tries))
		}
	})
}
