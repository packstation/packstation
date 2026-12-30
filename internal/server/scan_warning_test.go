package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/inspection"
)

// Everybody who can see a release sees whether the file was clean when it was released. A later scan never changes that.
func TestScanWarning(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	shows := func(when, release string, want any) {
		t.Helper()
		for _, who := range []string{"eve:staff", "bob:leads"} { // a receiver and a releaser
			one := call(t, s, who, "GET", releases+"/"+release, "")
			expect(t, when, one, 200, "")
			lists := []string{"?received=true"}
			if who == "bob:leads" {
				lists = []string{"", "?submission_id=" + fmt.Sprint(one.body["submission_id"])}
			}
			found := []any{one.body}
			for _, list := range lists {
				for _, r := range call(t, s, who, "GET", releases+list, "").items() {
					if r.(map[string]any)["id"] == release {
						found = append(found, r)
					}
				}
			}
			if len(found) != 1+len(lists) {
				t.Errorf("%s: %s sees it %d times", when, who, len(found))
			}
			for _, r := range found {
				if got, there := r.(map[string]any)["scan_warning"]; !there || got != want {
					t.Errorf("%s: %s sees %v, want %v", when, who, got, want)
				}
			}
			if _, there := one.body["reason"]; there != (who == "bob:leads") {
				t.Errorf("%s: %s sees the reason: %t", when, who, there)
			}
		}
		expect(t, when+", outside of the audience", call(t, s, "kim:other", "GET", releases+"/"+release, ""), 404, "not_found")
	}
	released := func(id string) string {
		t.Helper()
		s.copied(id, "RELEASED")
		return s.newest(id)
	}
	for verdict, want := range map[string]any{"CLEAN": nil, "SUSPICIOUS": "suspicious", "UNKNOWN": "unknown", "UNSUPPORTED": "unsupported"} {
		id := s.waiting(verdict)
		expect(t, verdict, s.release("bob:leads", id, toStaff, ""), 202, "")
		shows(verdict, released(id), want)
	}

	// A new scan finds more, and the older result still counts. Then the file is both.
	id := s.waiting("UNKNOWN")
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
	first := released(id)
	s.over(id)
	if n, err := s.releases.Expire(t.Context()); n != 1 || err != nil {
		t.Fatalf("%d expired, %v", n, err)
	}
	shows("expired", first, "unknown")
	expect(t, "new scan", s.retry("bob:leads", id), 200, "")
	s.scan("SUSPICIOUS", inspection.Finding{Code: "Heuristics.Phishing"})
	shows("after a new scan", first, "unknown")
	expect(t, "second release", s.again("bob:leads", id, toStaff, ""), 202, "")
	second := released(id)
	shows("the first one", first, "unknown")
	shows("the second one", second, "suspicious")
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+second+"/revoke", `{"reason":"No"}`), 200, "")
	shows("revoked", second, "suspicious")
	if got := call(t, s, "eve:staff", "GET", releases+"/"+second, "").Body.String(); strings.Contains(got, "Heuristics") || strings.Contains(got, "clamav") {
		t.Errorf("a receiver sees the finding: %s", got)
	}
}
