package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/session"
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
	signIn(t, s.db, "ada", "ada@example.org")
	signIn(t, s.db, "bob", "bob@example.org")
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
		if !strings.Contains(a.Body.String(), "since the identity provider was removed or changed. Releasing this file requires the `self_release` role.") {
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

// A user whose connected account is not in use needs the role for own uploads for each file. Others do not.
func TestReleaseWithAnOldConnection(t *testing.T) {
	s := newScanning(t)
	s.grant("self_release", "self", "")
	s.reasonOptional()
	id := s.waiting("CLEAN")
	paused, _ := s.publish("paused", "data", toStaff, noReason)
	s.exec("UPDATE releases SET status = 'paused' WHERE id = $1", paused)
	bob, old := s.user("bob:leads"), s.user("old:staff")
	s.replaced(old)
	s.exec("INSERT INTO local_users (user_id, password, secret) VALUES ($1, 'x', 'x')", bob)
	s.exec("INSERT INTO same_persons (local_user, user_id, since) VALUES ($1, $2, now())", bob, old)

	if f := s.read("bob:leads", id); f["own_upload"] != true || f["own_upload_reason"] != "connection_not_in_use" {
		t.Errorf("%v %v", f["own_upload"], f["own_upload_reason"])
	}
	if f := s.read("eve:leads", id); f["own_upload"] != false {
		t.Errorf("somebody else: %v %v", f["own_upload"], f["own_upload_reason"])
	}
	for who, want := range map[string]int{"bob:leads": 0, "eve:leads": 1, "bob:leads,self": 1} {
		if n := len(call(t, s, who, "GET", "/api/v1/submissions?releasable=true&state=PENDING_RELEASE", "").items()); n != want {
			t.Errorf("%s can release %d files, want %d", who, n, want)
		}
	}
	a := s.release("bob:leads", id, toStaff, `,"reason":"Checked"`)
	expect(t, "release", a, 403, "own_upload")
	if !strings.Contains(a.Body.String(), "Ask an admin to connect your new account.") {
		t.Errorf("release: %s", a.Body)
	}
	event := call(t, s, admin, "GET", "/api/v1/events?result=refused&submission_id="+id+"&limit=1", "").items()[0].(map[string]any)
	if fmt.Sprint(event["details"]) != "map[own_upload:true own_upload_reason:connection_not_in_use]" {
		t.Errorf("event %v", event)
	}
	confirm := func(who string) answer {
		return call(t, s, who, "POST", releases+"/"+paused+"/confirm", `{"reason":"Checked"}`)
	}
	expect(t, "confirm", confirm("bob:leads"), 403, "own_upload")
	expect(t, "confirm with the role", confirm("bob:leads,self"), 200, "")
	if a := s.release("bob:leads,self", id, toStaff, noReason); a.Code != 422 || fieldsOf(a) != "reason" {
		t.Errorf("without a reason: %d %s", a.Code, a.Body)
	}
	expect(t, "with the role and a reason", s.release("bob:leads,self", id, toStaff, `,"reason":"Checked"`), 202, "")
}

// No rule releases such a file.
func TestNoAutomaticReleaseAfterAnotherProvider(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, uploaderGroups: [staff], audienceGroups: [staff], users: true, destinations: [central], release: automatic}]\ndefault:", 1))
	id := s.stored()
	s.replaced(s.user("ada:staff"))
	s.scan("CLEAN")
	if got := s.value("SELECT state || ': ' || state_reason FROM submissions WHERE id = $1", id); got != "PENDING_RELEASE: The identity provider of the uploader was removed or changed, so a person has to release it." {
		t.Error(got)
	}
	s.source("")
	next := s.stored()
	s.scan("CLEAN")
	if got := s.state(next); got != "RELEASING" {
		t.Errorf("with the new account: %s", got)
	}
}

// With a second provider, a rule releases files only of certain groups. The second one can be turned off because of a mistake, or
// nobody has signed in with it yet.
func TestNoAutomaticReleaseForEveryone(t *testing.T) {
	s := newScanning(t)
	rules := func(uploaders string) string {
		return strings.Replace(byHand, "default:", "rules: [{name: fast, "+uploaders+"audienceGroups: [staff], users: true, destinations: [central], release: automatic}]\ndefault:", 1)
	}
	s.policy(rules(""))
	upload := func() string {
		t.Helper()
		id := s.stored()
		s.scan("CLEAN")
		return id
	}
	if got := s.state(upload()); got != "RELEASING" {
		t.Errorf("one provider: %s", got)
	}
	waits := func(what string) {
		t.Helper()
		if f := s.read(admin, upload()); f["state"] != "PENDING_RELEASE" || fmt.Sprint(f["evaluation"].(map[string]any)["reason"]) != "map[code:rule_for_everyone message:With several identity providers, only a rule for certain groups releases a file. The policy requires a person to release the file. rule:fast scanner:<nil>]" {
			t.Errorf("%s: %v", what, f)
		}
	}
	several := func(yes bool) { dbtest.AsOwner(t, s.db, "UPDATE instance SET several_sources = $1", yes) }
	several(true)
	waits("the second provider has no row")
	several(false)
	if got := s.state(upload()); got != "RELEASING" {
		t.Errorf("one provider again: %s", got)
	}
	s.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('second', 'second:', '')")
	waits("two providers")
	s.exec("UPDATE sources SET claim = NULL WHERE issuer = 'second'")
	several(true)
	waits("the second provider is turned off")
	s.policy(rules("uploaderGroups: [staff], "))
	if got := s.state(upload()); got != "RELEASING" {
		t.Errorf("a rule for a group: %s", got)
	}
}

// Who only retries a release has not decided about it. A rule has not decided about such a file either, but a person has.
func TestRetryAfterAnotherProvider(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, audienceGroups: [staff], users: true, destinations: [central], release: automatic}]\ndefault:", 1))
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
	o.Tokens = tokens{"i:"} // of "i", another provider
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

// The server still runs with the old address after the move. A session for it would count as one for the new address, and
// the refresh token would go there.
func TestSignInAfterTheMove(t *testing.T) {
	s, j := newSite(t), jar{}
	signedInBrowser(t, s)
	const to = "https://new.example"
	var user string
	if err := s.db.QueryRow(t.Context(), "SELECT id FROM users WHERE issuer = $1", s.provider.URL).Scan(&user); err != nil {
		t.Fatal(err)
	}
	callback := j.start(t, s, "/sign-in")
	if err := pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
		_, err := access.Move(t.Context(), tx, s.provider.URL, to, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, "sign in", j.call(t, s, "GET", callback), 400, "sign_in_failed")
	if !strings.Contains(s.log.String(), access.ErrNoSource.Error()) || j[sessionCookie] != "" || s.count(t) != 0 {
		t.Errorf("cookies %v, %d sessions, log %s", j, s.count(t), s.log)
	}
	o := s.options
	o.Tokens = tokens{} // of "i", which is not in use
	expect(t, "token", call(t, Handler(o), "ada", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	// The sign-in had read the user before the move.
	now := time.Now()
	late := session.Session{UserID: user, Token: auth.Token{Issuer: s.provider.URL, IssuedAt: now, Expires: now}, Created: now, Seen: now}
	if err := (session.Database{Pool: s.db}).Add(t.Context(), late, nil, now.Add(-time.Hour), now.Add(-time.Hour), nil, operator); !errors.Is(err, access.ErrNoSource) || s.count(t) != 0 {
		t.Errorf("late session: %v, %d sessions", err, s.count(t))
	}
}
