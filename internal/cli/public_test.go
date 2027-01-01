package cli

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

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
