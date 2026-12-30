package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

// hours is a policy in which the results of clamav and second are good for these times.
func hours(clamav, second string) string {
	return "scanners:\n  clamav: {maxSignatureAge: 48h, maxResultAge: " + clamav + ", suspicious: review, unknown: review}\n" +
		"  second: {maxSignatureAge: 48h, maxResultAge: " + second + ", suspicious: review, unknown: review}\ndefault: review\nexpireAfter: 24h\n"
}

// scanned scans the file that is next with these scanners, and nothing else may wait for one.
func (s scanning) scanned(scanners ...string) {
	s.Helper()
	for _, scanner := range scanners {
		if err := s.submit(s.take(scanner), "CLEAN"); err != nil {
			s.Fatal(err)
		}
	}
	if n := s.value("SELECT count(*) FROM jobs WHERE kind = 'scan' AND status = 'waiting'"); n != "0" {
		s.Fatalf("%s scans still wait", n)
	}
}

func (s scanning) older(scanner string) {
	s.Helper()
	dbtest.AsOwner(s.T, s.db, "UPDATE evidence SET finished_at = finished_at - interval '2 hours' WHERE job_id IN (SELECT id FROM jobs WHERE scanner = $1)", scanner)
}

// now is the state of a file, and which scanners still have to scan it.
func (s scanning) now(when, id, want string) {
	s.Helper()
	if got := s.value("SELECT concat_ws(' ', state, (SELECT string_agg(scanner, ' ' ORDER BY scanner) FROM jobs WHERE submission_id = $1 AND kind = 'scan' AND status = 'waiting')) FROM submissions WHERE id = $1", id); got != want {
		s.Errorf("%s: %s, want %s", when, got, want)
	}
}

// Somebody releases a file and one of two results is too old. The evaluation for the release does not count as a round.
func TestAReleaseWithOneOldResult(t *testing.T) {
	s := newScanning(t)
	s.policy(hours("1h", "1h"))
	id := s.stored()
	s.scanned("clamav", "second")
	for range 3 { // each time, it is the first round
		s.older("second")
		seen := s.evaluation(id)
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
		s.now("after the refusal", id, "QUARANTINED second")
		expect(t, "meanwhile", s.release("bob:leads", id, toStaff, ""), 409, "state_conflict")
		s.scanned("second")
		s.now("after the scan", id, "PENDING_RELEASE")
		if s.evaluation(id) == seen {
			t.Error("there is no new decision")
		}
	}
	s.older("clamav")
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	s.older("second")
	s.scan("CLEAN")
	s.now("the other one ended meanwhile", id, "QUARANTINED second") // the first round that nobody has asked for
	s.older("clamav")
	if err := s.submit(s.take("second"), "CLEAN"); err != nil {
		t.Fatal(err)
	}
	s.now("and the first one again", id, "QUARANTINED clamav second")
	s.scanned("second", "clamav")
	s.store.put(s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id), []byte("evil"), time.Now())
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASE_FAILED")
	s.older("clamav")
	expect(t, "retry", s.retry("bob:leads", id), 409, "evaluation_outdated")
	s.now("after a retry", id, "QUARANTINED clamav")
	s.older("second")
	s.scan("CLEAN")
	s.now("the two rounds from before the last decision do not count", id, "QUARANTINED second")
}

// A new policy only starts the scans that it needs. The preview says how many files that are.
func TestANewPolicyForOldResults(t *testing.T) {
	fast := "rules: [{name: fast, to: {groups: [staff], destinations: [central]}, action: release}]\n"
	for _, tt := range []struct{ name, before, after, preview, want string }{
		{"a limit for one", hours("any", "any"), hours("any", "1h"), "0 1", "QUARANTINED second"},
		{"a longer one for the other", hours("any", "any"), hours("3h", "1h"), "0 1", "QUARANTINED second"},
		{"a limit for both", hours("any", "any"), hours("1h", "1h"), "0 1", "QUARANTINED clamav second"},
		{"any for all", hours("3h", "3h"), hours("any", "any"), "0 0", "PENDING_RELEASE"},
		{"any for all, and a rule", hours("3h", "3h"), strings.Replace(hours("any", "any"), "default", fast+"default", 1), "1 0", "RELEASING"},
		{"one more scanner", strings.Replace(byHand, "72h", "any", 1), hours("any", "1h"), "0 1", "QUARANTINED second"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanning(t)
			expect(t, "save", s.save(tt.before), 200, "")
			id := s.upload("ada:staff", "x", toStaff)
			s.scanned(strings.Fields(map[bool]string{true: "clamav second", false: "clamav"}[strings.Contains(tt.before, "second")])...)
			s.older("clamav")
			s.older("second")
			a := call(t, s, admin, "POST", policyPath+"/preview", tt.after)
			outcomes, _ := a.body["outcomes"].(map[string]any)
			if got := fmt.Sprint(outcomes["ALLOW_AUTOMATIC"], " ", a.body["scan_again"]); got != tt.preview {
				t.Errorf("the preview says %s, want %s", got, tt.preview)
			}
			expect(t, "save", s.save(tt.after), 200, "")
			s.apply(1)
			s.now("after the save", id, tt.want)
		})
	}
}
