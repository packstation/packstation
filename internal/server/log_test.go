package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Texts from outside stay short in the log.
func TestShortLines(t *testing.T) {
	log := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(log, nil))
	s := httptest.NewUnstartedServer(nil)
	s.Config = newServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("on purpose")
		}
	}), logger, time.Second)
	s.StartTLS()
	defer s.Close()

	var many []string
	for range 200 {
		many = append(many, strings.Repeat("\x01", 255))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: many}} //nolint:gosec // only the message of the server counts
	if c, err := d.DialContext(ctx, "tcp", s.Listener.Addr().String()); err == nil {
		_ = c.Close()
		t.Error("the server speaks these protocols")
	}
	waitFor(t, log, "unsupported application protocols")
	if n := len(log.String()); n > 1000 {
		t.Errorf("%d bytes", n)
	}

	if res, err := s.Client().Get(s.URL + "/panic"); err == nil { //nolint:noctx // it ends at once
		_ = res.Body.Close()
	}
	waitFor(t, log, "on purpose")
	if !strings.Contains(log.String(), "log_test.go") {
		t.Errorf("the place in the code is missing: %s", log)
	}

	before := len(log.String())
	a := &api{Options{Log: logger}}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/"+strings.Repeat("a", 100_000), nil)
	a.fail(httptest.NewRecorder(), r, errors.New("a mistake"))
	if n := len(log.String()) - before; n > 1000 || !strings.Contains(log.String(), "path=/aaa") {
		t.Errorf("%d bytes for a path", n)
	}
}

func waitFor(t *testing.T, log *lockedBuffer, text string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !strings.Contains(log.String(), text); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%q is not in the log: %.2000s", text, log.String())
		}
	}
}
