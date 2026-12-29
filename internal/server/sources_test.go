package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

// replaced makes the uploader of these files somebody from a provider that is not configured any more.
func (s scanning) replaced(uploader string) {
	s.Helper()
	s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('https://old', 'old:', NULL)")
	dbtest.AsOwner(s.T, s.db, "UPDATE users SET issuer = 'https://old' WHERE id = $1", uploader)
}

func (s scanning) source(claim any) { // of the replaced provider
	s.Helper()
	s.exec("UPDATE sources SET claim = $1 WHERE issuer = 'https://old'", claim)
}

// Everybody needs the role for own uploads for the file of somebody whose provider was replaced, also the same person
// with the new account.
func TestReleaseAfterAnotherProvider(t *testing.T) {
	s := newScanning(t)
	s.grant("self_release", "self", "")
	s.reasonOptional()
	first, second := s.waiting("CLEAN"), s.waiting("CLEAN")
	paused, _ := s.publish("paused", "data", toStaff, noReason)
	old := s.user("ada:leads")
	s.replaced(old)
	if s.user("ada:leads") == old {
		t.Fatal("still the old account")
	}

	const leads = "/api/v1/submissions?releasable=true&state=PENDING_RELEASE"
	for _, who := range []string{"ada:leads", "bob:leads"} {
		if f := s.read(who, first); f["own_upload"] != true || f["own_upload_reason"] != "source_not_in_use" {
			t.Errorf("%s: %v %v", who, f["own_upload"], f["own_upload_reason"])
		}
		if n := len(call(t, s, who, "GET", leads, "").items()); n != 0 {
			t.Errorf("%s can release %d files", who, n)
		}
		a := s.release(who, first, toStaff, `,"reason":"Checked"`)
		expect(t, who, a, 403, "own_upload")
		if !strings.Contains(a.Body.String(), "isn't in use any more. Releasing this file requires the `self_release` role.") {
			t.Errorf("%s: %s", who, a.Body)
		}
		event := call(t, s, admin, "GET", "/api/v1/events?result=refused&submission_id="+first+"&limit=1", "").items()[0].(map[string]any)
		if fmt.Sprint(event["details"]) != "map[own_upload:true own_upload_reason:source_not_in_use]" {
			t.Errorf("%s: event %v", who, event)
		}
	}
	if n := len(call(t, s, "bob:leads,self", "GET", leads, "").items()); n != 2 {
		t.Errorf("with the role: %d files, want 2", n)
	}
	if a := s.release("bob:leads,self", first, toStaff, noReason); a.Code != 422 || fieldsOf(a) != "reason" {
		t.Errorf("without a reason: %d %s", a.Code, a.Body)
	}
	expect(t, "with the role and a reason", s.release("bob:leads,self", first, toStaff, `,"reason":"Checked"`), 202, "")
	if got := s.value("SELECT details->>'own_upload_reason' FROM audit_events WHERE action = 'submission.release' AND result = 'ok' AND submission_id = $1", first); got != "source_not_in_use" {
		t.Errorf("event: %q", got)
	}

	// The rules after a restore are those for a release.
	s.exec("UPDATE releases SET status = 'paused' WHERE id = $1", paused)
	confirm := func(who string) answer {
		return call(t, s, who, "POST", releases+"/"+paused+"/confirm", `{"reason":"Checked"}`)
	}
	expect(t, "confirm", confirm("bob:leads"), 403, "own_upload")

	s.source("")
	if f := s.read("bob:leads", second); f["own_upload"] != false || f["own_upload_reason"] != nil {
		t.Errorf("the provider is back: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	expect(t, "the provider is back", s.release("bob:leads", second, toStaff, noReason), 202, "")
	s.source(nil)
	expect(t, "confirm with the role", confirm("bob:leads,self"), 200, "")
	if got := s.value("SELECT details->>'own_upload_reason' FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'"); got != "source_not_in_use" {
		t.Errorf("event of the confirmation: %q", got)
	}
}

// No rule releases such a file.
func TestNoAutomaticReleaseAfterAnotherProvider(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, audienceGroups: [staff], users: true, destinations: [main], release: automatic}]\ndefault:", 1))
	id := s.stored()
	s.replaced(s.user("ada:staff"))
	s.scan("CLEAN")
	if got := s.value("SELECT state || ': ' || state_reason FROM submissions WHERE id = $1", id); got != "PENDING_RELEASE: The identity provider of the uploader is not in use any more, so a person has to release it." {
		t.Error(got)
	}
	s.source("")
	next := s.stored()
	s.scan("CLEAN")
	if got := s.state(next); got != "RELEASING" {
		t.Errorf("with the new account: %s", got)
	}
}

// Who only retries a release has not decided about it. A rule has not decided about such a file either, but a person has.
func TestRetryAfterAnotherProvider(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, audienceGroups: [staff], users: true, destinations: [main], release: automatic}]\ndefault:", 1))
	byRule, byPerson := s.stored(), s.stored()
	s.scan("CLEAN")
	s.scan("CLEAN")
	for _, id := range []string{byRule, byPerson} {
		if got := s.state(id); got != "RELEASING" {
			t.Fatal(got)
		}
	}
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET policy_rule = NULL, releaser = $2 WHERE id = (SELECT authorization_id FROM jobs WHERE submission_id = $1 AND kind = 'release')", byPerson, s.user("bob:leads"))
	s.exec("UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	s.exec("UPDATE submissions SET state = 'RELEASE_FAILED'")
	s.replaced(s.user("ada:staff"))
	expect(t, "by a rule", s.retry(admin, byRule), 409, "evaluation_outdated")
	if got := s.state(byRule); got != "PENDING_RELEASE" {
		t.Errorf("by a rule: %s", got)
	}
	expect(t, "by a person", s.retry(admin, byPerson), 200, "")
}

// Another server was started with another configuration, and this one still runs.
func TestTokenAfterTheProviderWasTurnedOff(t *testing.T) {
	s, j := newSite(t), jar{}
	session := signedInBrowser(t, s)
	o := s.options
	o.Tokens = tokens{} // of "i", another provider
	h := Handler(o)
	expect(t, "token of another provider", call(t, h, "ada:admins", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	callback := j.start(t, s, "/sign-in")
	if _, err := s.db.Exec(t.Context(), "UPDATE sources SET claim = NULL"); err != nil {
		t.Fatal(err)
	}
	expect(t, "sign in", j.call(t, s, "GET", callback), 400, "sign_in_failed")
	expect(t, "session", session.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
	if !strings.Contains(s.log.String(), "the identity provider is not in use") || s.count(t) != 1 {
		t.Errorf("%d sessions, log %s", s.count(t), s.log)
	}
	if _, err := s.db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('i', 'i:', '')"); err != nil {
		t.Fatal(err)
	}
	expect(t, "in use", call(t, h, "ada:admins", "GET", "/api/v1/me", ""), 200, "")
	if _, err := s.db.Exec(t.Context(), "UPDATE sources SET claim = NULL"); err != nil {
		t.Fatal(err)
	}
	expect(t, "turned off", call(t, h, "ada:admins", "GET", "/api/v1/me", ""), 401, "unauthenticated")
}
