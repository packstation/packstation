package server

import (
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

// With a policy that always asks a person, this is all that tells them about it.
func TestReleaserSeesThatTheContentWasRefused(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	for _, who := range []string{"bob:leads", "ada:staff", "eve:staff"} {
		call(t, s, who, "GET", "/api/v1/me", "")
	}
	want := func(what, who, id string, want any) {
		t.Helper()
		if got, ok := s.read(who, id)["refused_before"]; got != want || ok != (want != nil) {
			t.Errorf("%s, for %s: %v, want %v", what, who, got, want)
		}
		if who != "bob:leads" {
			return
		}
		for _, item := range call(t, s, who, "GET", submissions, "").items() {
			if f := item.(map[string]any); f["id"] == id && f["refused_before"] != want {
				t.Errorf("%s, in the list: %v, want %v", what, f["refused_before"], want)
			}
		}
	}

	first, other := s.upload("ada:staff", "the content", toStaff), s.upload("ada:staff", "another one", toStaff)
	s.scan("CLEAN")
	s.scan("CLEAN")
	want("the first one", "bob:leads", first, false)
	expect(t, "reject", s.reject("bob:leads", first), 200, "")
	want("refused itself, and not before", "bob:leads", first, nil)
	want("other content", "bob:leads", other, false)

	again := s.upload("eve:staff", "the content", toStaff)
	want("before the scan", "bob:leads", again, true)
	s.scan("CLEAN")
	want("the same content", "bob:leads", again, true)
	want("the same content", "eve:staff", again, nil)
	if f := s.read("bob:leads", again); f["state"] != "PENDING_RELEASE" || f["state_reason"] == refusedBefore {
		t.Errorf("%v, %v", f["state"], f["state_reason"])
	}
	expect(t, "release", s.release("bob:leads", again, toStaff, ""), 202, "")
	s.copied(again, "RELEASED")
	want("after the release", "bob:leads", again, true)
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+s.newest(again)+"/revoke", `{"reason":"It must not be out"}`), 200, "")
	want("revoked itself", "bob:leads", again, nil)

	cancelled := s.upload("eve:staff", "the content", toStaff)
	expect(t, "cancel", call(t, s, "eve:staff", "POST", submissions+"/"+cancelled+"/cancel", ""), 200, "")
	want("cancelled", "bob:leads", cancelled, true)

	// Somebody who can release their own uploads is still the uploader.
	own := s.upload("bob:leads,staff", "the content", toStaff)
	s.scan("CLEAN")
	want("an own upload", "bob:leads", own, nil)
	dbtest.AsOwner(t, s.db, "INSERT INTO grants (id, role, group_name) VALUES ('grt_own', 'self_release', 'leads')")
	s.replaced(s.user("eve:staff")) // so eve can have another account now, also bob's
	want("a file that can be an own one", "bob:leads", cancelled, nil)
	if f := s.read("bob:leads", own); f["own_upload"] != true || f["refused_before"] != nil {
		t.Errorf("with the role: %v, %v", f["own_upload"], f["refused_before"])
	}
}
