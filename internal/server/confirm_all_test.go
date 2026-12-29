package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

const confirmAll = releases + "/confirm"

// after is the body of a request about the releases that a restore has paused.
func after(at string) string { return fmt.Sprintf(`{"reason":" Compared ","restored_at":%q}`, at) }

func (s scanning) confirmAll(who, at, want string) {
	s.Helper()
	a := call(s.T, s, who, "POST", confirmAll, after(at))
	if got := fmt.Sprint(a.body["confirmed"], a.body["missing"], a.body["own"]); a.Code != 200 || got != want {
		s.Errorf("%d %s, want confirmed, missing, own: %s", a.Code, a.Body, want)
	}
}

// confirmed are the releases with an event about their confirmation.
func (s scanning) confirmed() string {
	s.Helper()
	return s.value("SELECT string_agg(concat_ws(' ', release_id, actor_name, reason, details->>'own_upload'), ', ' ORDER BY release_id) FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'")
}

func TestConfirmAll(t *testing.T) {
	s := newScanning(t)
	s.grant("releaser", "staff-leads", `,"uploads_from":{"groups":["staff"]}`)
	root := s.user(admin)
	ids := map[string]string{}
	for _, name := range []string{"good", "missing", "own", "over", "revoked"} {
		ids[name], _ = s.publish(name, name, toStaff, "")
	}
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET uploader = $1 WHERE id = (SELECT submission_id FROM releases WHERE id = $2)", root, ids["own"])
	expect(t, "without a restore", call(t, s, admin, "POST", confirmAll, after("2026-01-01T00:00:00Z")), 409, "state_conflict")
	at := s.restore()
	expect(t, "in restore mode", call(t, s, admin, "POST", confirmAll, after(at)), 503, "restore_mode")
	expect(t, "revoke", call(t, s, admin, "POST", releases+"/"+ids["revoked"]+"/revoke", `{"reason":"Revoked before"}`), 200, "")
	s.finish(at)
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id = (SELECT authorization_id FROM releases WHERE id = $1)", ids["over"])
	if err := s.releases.Store.Delete(t.Context(), s.value("SELECT storage_key FROM releases WHERE id = $1", ids["missing"])); err != nil {
		t.Fatal(err)
	}

	for _, who := range []string{"bob:leads", "kim:staff-leads", "ada:staff", "eve:other"} {
		expect(t, who, call(t, s, who, "POST", confirmAll, after(at)), 403, "forbidden")
	}
	robot := newAccount(t, s, "robot")
	expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"admin","user_id":%q}`, robot)), 201, "")
	_, token := newToken(t, s, robot, "")
	expect(t, "a service account", call(t, s, token, "POST", confirmAll, after(at)), 403, "forbidden")
	expect(t, "with a key", call(t, s, admin, "POST", confirmAll, after(at), "Idempotency-Key", "k"), 400, "bad_request")
	for body, want := range map[string]string{
		`{}`: "reason restored_at", `{"reason":"x"}`: "restored_at", `{"reason":" ","restored_at":"2026-01-01T00:00:00Z"}`: "reason",
	} {
		if a := call(t, s, admin, "POST", confirmAll, body); a.Code != 422 || fieldsOf(a) != want {
			t.Errorf("%s: %d %s, want %s", body, a.Code, a.Body, want)
		}
	}
	if got := s.confirmed(); got != "" {
		t.Errorf("nobody has confirmed anything: %s", got)
	}

	s.confirmAll(admin, at, "1 1 1")
	if got := s.confirmed(); got != ids["good"]+" root Compared false" {
		t.Errorf("events: %s", got)
	}
	for name, want := range map[string]string{"good": "active RELEASED", "missing": "paused RELEASED", "own": "paused RELEASED", "over": "paused RELEASED", "revoked": "revoked REVOKED"} {
		if got := s.status(ids[name]); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	expect(t, "download", call(t, s, "eve:staff", "GET", download(ids["good"]), ""), 200, "")

	// Again: only what is left. An own upload needs the same permission as always.
	s.confirmAll(admin, at, "0 1 1")
	s.grant("self_release", "self", "")
	s.confirmAll(admin+",self", at, "1 1 0")
	if got := s.confirmed(); !strings.Contains(got, ids["own"]+" root Compared true") {
		t.Errorf("events: %s", got)
	}
}

// Something changes while the first file is looked for. Every release is checked again by itself.
func TestChangesDuringConfirmAll(t *testing.T) {
	for name, tt := range map[string]struct {
		change         func(s scanning)
		code           int
		problem        string
		confirmed      int
		status, second string
	}{
		"another restore": {func(s scanning) { s.finish(s.restore()) }, 409, "state_conflict", 0, "paused", "paused"},
		"the role ends":   {func(s scanning) { s.exec("DELETE FROM grants WHERE group_name = 'temps'") }, 403, "forbidden", 0, "paused", "paused"},
		"the role becomes releaser": {func(s scanning) {
			s.exec("DELETE FROM grants WHERE group_name = 'temps'")
			s.exec("INSERT INTO grants (id, role, group_name) VALUES ('grt_new', 'releaser', 'temps')")
		}, 403, "forbidden", 0, "paused", "paused"},
		"blocked":      {func(s scanning) { s.exec("UPDATE users SET blocked_at = now() WHERE name = 'kim'") }, 401, "unauthenticated", 0, "paused", "paused"},
		"restore mode": {func(s scanning) { s.exec("UPDATE instance SET restored_at = now(), finished_at = NULL") }, 503, "restore_mode", 0, "paused", "paused"},
		"own upload": {func(s scanning) {
			dbtest.AsOwner(s.T, s.db, "UPDATE submissions SET responsible_users = ARRAY(SELECT id FROM users WHERE name = 'kim')")
		}, 200, "", 0, "paused", "paused"},
		"revoked":         {func(s scanning) { s.revokeFirst() }, 200, "", 1, "revoked", "active"},
		"nothing happens": {func(scanning) {}, 200, "", 2, "active", "active"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.grant("admin", "temps", "")
			s.user("kim:temps")
			s.publish("a", "1", toStaff, "")
			s.publish("b", "2", toStaff, "")
			at := s.restore()
			s.finish(at)
			opened := 0
			s.releases.Store = asked{s.releases.Store, func(context.Context) {
				if opened++; opened == 1 {
					tt.change(s)
				}
				if n := s.db.Stat().AcquiredConns(); n != 0 {
					t.Errorf("%d connections wait for the store", n)
				}
			}}
			a := call(t, s, "kim:temps", "POST", confirmAll, after(at))
			expect(t, name, a, tt.code, tt.problem)
			if tt.code == 200 && a.body["confirmed"] != float64(tt.confirmed) {
				t.Errorf("%s, want %d confirmed", a.Body, tt.confirmed)
			}
			if own := a.body["own"]; name == "own upload" && own != 2.0 {
				t.Errorf("%v own uploads, want 2", own)
			}
			if got := s.value("SELECT string_agg(status, ' ' ORDER BY id) FROM releases"); got != tt.status+" "+tt.second {
				t.Errorf("after it: %s, want %s %s", got, tt.status, tt.second)
			}
			if got := s.value("SELECT count(*) FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'"); got != fmt.Sprint(tt.confirmed) {
				t.Errorf("%s events, want %d", got, tt.confirmed)
			}
		})
	}
}

func (s scanning) revokeFirst() {
	s.Helper()
	id := s.value("SELECT min(id) FROM releases")
	expect(s.T, "revoke", call(s.T, s.plain, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`), 200, "")
}

// The store stops to answer after the first file. What is done stays done, and the next request goes on.
func TestConfirmAllGoesOn(t *testing.T) {
	s := newScanning(t)
	for i := range 3 {
		s.publish(fmt.Sprint(i), fmt.Sprint(i), toStaff, "")
	}
	at := s.restore()
	s.finish(at)
	whole := s.releases.Store
	opened := 0
	s.releases.Store = asked{whole, func(context.Context) {
		if opened++; opened == 2 {
			s.releases.Store = brokenList{whole}
		}
	}}
	expect(t, "the store breaks off", call(t, s, admin, "POST", confirmAll, after(at)), 503, "unavailable")
	if got := s.value("SELECT string_agg(status, ' ' ORDER BY id) FROM releases"); got != "active active paused" {
		t.Errorf("after it: %s", got)
	}
	s.releases.Store = whole
	s.confirmAll(admin, at, "1 0 0")
	if got := s.value("SELECT count(DISTINCT release_id) || ' ' || count(*) FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'"); got != "3 3" {
		t.Errorf("events: %s", got)
	}
}

func TestConfirmAllAndRevokeAtTheSameMoment(t *testing.T) {
	s := newScanning(t)
	const n = 12
	var ids []string
	for i := range n {
		id, _ := s.publish(fmt.Sprint(i), fmt.Sprint(i), toStaff, "")
		ids = append(ids, id)
	}
	slices.Sort(ids)
	slices.Reverse(ids) // so that both meet in the middle
	s.user(admin)
	at := s.restore()
	s.finish(at)
	revoked := make(chan answer, n)
	for i, id := range ids {
		go func() {
			time.Sleep(time.Duration(i) * 4 * time.Millisecond)
			revoked <- call(t, s.plain, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`)
		}()
	}
	a := call(t, s.plain, admin, "POST", confirmAll, after(at))
	expect(t, "confirm all", a, 200, "")
	for range n {
		expect(t, "revoke", <-revoked, 200, "")
	}
	if got := s.value("SELECT string_agg(DISTINCT r.status || ' ' || s.state, ', ') FROM releases r JOIN submissions s ON s.id = r.submission_id"); got != "revoked REVOKED" {
		t.Errorf("after it: %s", got)
	}
	events := s.value("SELECT count(*) FILTER (WHERE action = 'release.confirm') || ' ' || count(*) FILTER (WHERE action = 'release.revoke') FROM audit_events WHERE result = 'ok'")
	if want := fmt.Sprintf("%v %d", a.body["confirmed"], n); events != want {
		t.Errorf("events of both: %s, want %s", events, want)
	}
	if got := s.value("SELECT count(*) FROM audit_events c JOIN audit_events r ON r.release_id = c.release_id AND r.action = 'release.revoke' AND r.seq < c.seq WHERE c.action = 'release.confirm'"); got != "0" {
		t.Errorf("%s releases were confirmed after they were revoked", got)
	}
	t.Logf("%v of %d were confirmed first", a.body["confirmed"], n)
}

// A backup from the time between two restores: its releases are paused already, and keep their time. One of them was revoked
// after this backup. Whoever has looked before the second restore does not know that it is back.
func TestConfirmAllAfterTwoRestores(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "1", toStaff, "")
	first := s.restore()
	s.finish(first)
	backup := s.value("SELECT status_changed_at FROM releases")
	expect(t, "revoke", call(t, s, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"Wrong file"}`), 200, "")
	dbtest.AsOwner(t, s.db, "UPDATE releases SET status = 'paused', status_changed_at = $1", backup)
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET state = 'RELEASED' WHERE id = $1", submission)
	second := s.restore()
	s.finish(second)
	if got := s.value("SELECT status_changed_at FROM releases"); got != backup {
		t.Fatalf("the second restore has changed the time from %s to %s", backup, got)
	}
	expect(t, "with the first restore", call(t, s, admin, "POST", confirmAll, after(first)), 409, "state_conflict")
	if got := s.status(id); got != "paused RELEASED" {
		t.Errorf("after it: %s", got)
	}
	s.confirmAll(admin, second, "1 0 0")
}
