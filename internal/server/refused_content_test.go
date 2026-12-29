package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

const refusedBefore = "The same content was refused before, so a person decides."

// upload stores a file with this content.
func (s scanning) upload(who, content, audience string) (id string) {
	s.Helper()
	call(s.T, s, who, "GET", "/api/v1/me", "")
	a := call(s.T, s, who, "POST", submissions, fmt.Sprintf(`{"filename":"a.zip","requested_audience":%s}`, audience))
	expect(s.T, "create", a, 201, "")
	id = text(a, "id")
	expect(s.T, "upload", call(s.T, s, who, "PUT", contentOf(id), content), 200, "")
	return id
}

// A rule does not release content that was refused before, whoever uploads it again.
func TestRefusedContentAgain(t *testing.T) {
	const toLeads = `{"groups":["leads"]}` // needs a person
	for name, tt := range map[string]struct {
		before func(s scanning)
		want   bool // the rule releases the next one
	}{
		"revoked": {func(s scanning) {
			id := s.upload("ada:staff", "the content", toStaff)
			s.scan("CLEAN")
			s.copied(id, "RELEASED")
			expect(s.T, "revoke", call(s.T, s, "bob:leads", "POST", releases+"/"+s.newest(id)+"/revoke", `{"reason":"It must not be out"}`), 200, "")
		}, false},
		"rejected": {func(s scanning) {
			id := s.upload("ada:staff", "the content", toLeads)
			s.scan("CLEAN")
			expect(s.T, "reject", s.reject("bob:leads", id), 200, "")
		}, false},
		"malware": {func(s scanning) {
			s.upload("ada:staff", "the content", toStaff)
			s.scan("MALICIOUS")
		}, false},
		"suspicious": {func(s scanning) {
			s.upload("ada:staff", "the content", toStaff)
			s.scan("SUSPICIOUS")
		}, true},
		"released": {func(s scanning) {
			id := s.upload("ada:staff", "the content", toStaff)
			s.scan("CLEAN")
			s.copied(id, "RELEASED")
		}, true},
		"denied by a rule": {func(s scanning) {
			id := s.upload("ada:staff", "the content", `{"groups":["guests"]}`)
			s.scan("CLEAN")
			if got := s.state(id); got != "REJECTED" {
				t.Errorf("the first one: %s", got)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.policy(byHand + "rules: [{name: fast, audienceGroups: [staff], users: true, uploader: true, destinations: [central], release: automatic}, {name: never, audienceGroups: [guests], release: deny}]\n")
			call(t, s, "gus:guests", "GET", "/api/v1/me", "")
			tt.before(s)
			for _, who := range []string{"ada:staff", "eve:staff"} {
				id := s.upload(who, "the content", toStaff)
				s.scan("CLEAN")
				if tt.want {
					s.copied(id, "RELEASED")
					continue
				}
				for reader, reason := range map[string]any{who: nil, "bob:leads": refusedBefore} {
					if f := s.read(reader, id); f["state"] != "PENDING_RELEASE" || f["state_reason"] != reason {
						t.Errorf("a file of %s for %s: %v, %v", who, reader, f["state"], f["state_reason"])
					}
				}
			}
			other := s.upload("eve:staff", "the content.", toStaff)
			s.scan("CLEAN")
			s.copied(other, "RELEASED")
			if tt.want {
				return
			}

			// A person can release it, but the next one needs a person again.
			waiting := s.value("SELECT id FROM submissions WHERE state = 'PENDING_RELEASE' ORDER BY created_at LIMIT 1")
			expect(t, "release", s.release("bob:leads", waiting, toStaff, ""), 202, "")
			s.copied(waiting, "RELEASED")
			next := s.upload("eve:staff", "the content", toStaff)
			s.scan("CLEAN")
			if got := s.state(next); got != "PENDING_RELEASE" {
				t.Errorf("after a release by a person: %s", got)
			}
		})
	}
}

// Otherwise the time or the answer would tell an uploader what others have uploaded.
func TestUploadDoesNotLookForRefusedContent(t *testing.T) {
	s := newScanning(t)
	dbtest.AsOwner(t, s.db, "INSERT INTO refused_contents SELECT encode(sha256('data'), 'hex')")
	role := s.value("SELECT current_user")
	dbtest.AsOwner(t, s.db, "REVOKE SELECT ON refused_contents FROM "+strings.ReplaceAll(role, `"`, ""))
	id := s.stored()
	if f := s.read("ada:staff", id); f["state"] != "QUARANTINED" || f["state_reason"] != nil {
		t.Errorf("%v, %v", f["state"], f["state_reason"])
	}
}

// The copy of a release fails, and before somebody tries it again, the same content is refused elsewhere.
func TestRetryAfterTheContentWasRefused(t *testing.T) {
	for name, byRule := range map[string]bool{"released by a rule": true, "released by a person": false} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			if byRule {
				s.policy(fastPolicy)
			}
			id := s.upload("ada:staff", "the content", toStaff)
			s.scan("CLEAN")
			if !byRule {
				call(t, s, "bob:leads", "GET", "/api/v1/me", "")
				expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
			}
			key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
			s.store.put(key, []byte("damaged"), time.Now())
			s.copied(id, "RELEASE_FAILED")
			s.store.put(key, []byte("the content"), time.Now())
			s.upload("eve:staff", "the content", toStaff)
			s.scan("MALICIOUS")

			a := s.retry("bob:leads", id)
			if !byRule {
				expect(t, "retry", a, 200, "")
				s.copied(id, "RELEASED")
				return
			}
			expect(t, "retry", a, 409, "evaluation_outdated")
			if f := s.read("bob:leads", id); f["state"] != "PENDING_RELEASE" || f["state_reason"] != refusedBefore {
				t.Errorf("%v, %v", f["state"], f["state_reason"])
			}
			expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
			s.copied(id, "RELEASED")
		})
	}
}
