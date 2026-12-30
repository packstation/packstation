package server

import (
	"log/slog"
	"slices"
	"testing"
	"time"
)

func TestHSTS(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "data", toStaff, "")
	for name, tt := range map[string]struct {
		age  *time.Duration
		want []string
	}{"not set": {nil, nil}, "a day": {new(24 * time.Hour), []string{"max-age=86400"}}, "off": {new(time.Duration(0)), []string{"max-age=0"}}} {
		h := Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), HSTSMaxAge: tt.age})
		for _, r := range []struct {
			who, method, path string
			status            int
		}{
			{"", "GET", "/healthz", 204},
			{"", "GET", "/api/v1/me", 401},
			{"eve:staff", "GET", "/api/v1/me", 200},
			{"eve:staff", "GET", "/api/v1/grants", 403},
			{"eve:staff", "GET", "/nothing", 404},
			{"eve:staff", "DELETE", "/api/v1/me", 405},
			{"eve:staff", "GET", download(id), 200},
		} {
			a := call(t, h, r.who, r.method, r.path, "")
			if got := a.Header().Values("Strict-Transport-Security"); a.Code != r.status || !slices.Equal(got, tt.want) {
				t.Errorf("%s: %s %s: got %d and %q, want %d and %q", name, r.method, r.path, a.Code, got, r.status, tt.want)
			}
		}
	}
}
