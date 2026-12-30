package server

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/ui"
)

// The pages and the API have to agree about somebody who can reject files and scan them again, but not release them.
func TestShipmentsOfANightShift(t *testing.T) {
	s := newScanning(t)
	made := call(t, s, admin, "POST", "/api/v1/roles", `{"name":"Night shift","permissions":["submissions:read","submissions:reject","submissions:retry"]}`)
	expect(t, "role", made, 201, "")
	s.grant(text(made, "id"), "night", "")
	s.grant(text(made, "id"), "late", `,"uploads_from":{"groups":["finance"]}`)
	failed := s.stored()
	s.scan("")
	s.scan("")
	waiting := s.waiting("CLEAN")

	pages := ui.Handler(s, ui.Options{Zone: time.UTC, Log: slog.New(slog.DiscardHandler)})
	visit := func(who, method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Authorization", "Bearer "+who)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		pages.ServeHTTP(w, r)
		return w
	}
	shows := func(who, path string, want ...string) {
		t.Helper()
		w := visit(who, "GET", path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s for %s: %d %s", path, who, w.Code, w.Body)
		}
		for _, id := range []string{failed, waiting} {
			if got, listed := strings.Contains(w.Body.String(), `href="/files/`+id+`"`), strings.Contains(strings.Join(want, " "), id); got != listed {
				t.Errorf("%s for %s: %s is listed: %t", path, who, id, got)
			}
		}
	}
	shows("nia:night", "/queue", waiting)
	shows("nia:night", "/queue/retry", failed)
	shows("nia:night", "/queue/all", waiting, failed)
	shows("lou:late", "/queue/all") // both files are of staff
	if w := visit("lou:late", "GET", "/files/"+waiting, nil); w.Code != http.StatusNotFound {
		t.Errorf("a file outside of the limit: %d", w.Code)
	}

	expect(t, "release", s.release("nia:night", waiting, toStaff, ""), 403, "forbidden")
	if w := visit("nia:night", "POST", "/files/"+waiting+"/reject", url.Values{"reason": {"Not ours"}}); w.Code != http.StatusSeeOther || s.state(waiting) != "REJECTED" {
		t.Errorf("reject: %d %s, state %s", w.Code, w.Body, s.state(waiting))
	}
	if w := visit("nia:night", "POST", "/files/"+failed+"/retry", nil); w.Code != http.StatusSeeOther || s.state(failed) == "INSPECTION_FAILED" {
		t.Errorf("scan again: %d %s, state %s", w.Code, w.Body, s.state(failed))
	}
	shows("nia:night", "/queue")
	shows("nia:night", "/queue/retry")
}
