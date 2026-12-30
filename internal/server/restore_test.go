package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/restore"
)

// restored turns restore mode on and returns its time as the API shows it.
func restored(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := restore.Begin(t.Context(), tx, operator)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	m, err := restore.Read(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return m.RestoredAt.Format(time.RFC3339Nano)
}

// A new endpoint that changes files has to be in one of the two lists.
func TestPausedRoutes(t *testing.T) {
	paused := map[string]bool{
		"POST /api/v1/submissions":              true,
		"POST /api/v1/submissions/{id}/retry":   true,
		"PUT /api/v1/submissions/{id}/content":  true,
		"POST /api/v1/submissions/{id}/cancel":  false,
		"POST /api/v1/submissions/{id}/reject":  false, // an admin repeats it
		"POST /api/v1/submissions/{id}/release": true,
		"GET /api/v1/releases/{id}/content":     true,
		"HEAD /api/v1/releases/{id}/content":    true,
		"POST /api/v1/releases/confirm":         true,
		"POST /api/v1/releases/{id}/confirm":    true,
		"POST /api/v1/releases/{id}/revoke":     false, // an admin repeats it
	}
	for _, r := range (&api{}).routes() {
		want, listed := paused[r.pattern]
		method, path, _ := strings.Cut(r.pattern, " ")
		aboutFiles := strings.HasPrefix(path, "/api/v1/submissions") || strings.HasPrefix(path, "/api/v1/releases")
		if !listed && aboutFiles && (method != http.MethodGet || strings.HasSuffix(path, "/content")) {
			t.Errorf("does %s work in restore mode?", r.pattern)
		}
		if r.paused != want || r.paused && r.public != nil {
			t.Errorf("%s: paused is %v, want %v", r.pattern, r.paused, want)
		}
	}
}

func TestRestoreMode(t *testing.T) {
	h, db := newAPI(t)
	bot := call(t, h, admin, "POST", services, `{"name":"bot","responsible":{"groups":["admins"],"users":[]}}`)
	expect(t, "a service account", bot, 201, "")
	expect(t, "with the admin role", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"admin","user_id":"`+text(bot, "id")+`"}`), 201, "")
	token := call(t, h, admin, "POST", services+"/"+text(bot, "id")+"/tokens", `{"name":"t","expires_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`)
	expect(t, "its token", token, 201, "")
	expect(t, "a releaser", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"staff"}`), 201, "")
	most, all := []string{}, call(t, h, admin, "GET", "/api/v1/roles", "").body["permissions"].([]any)
	for _, p := range all {
		if id := p.(map[string]any)["id"]; id != "access:manage" {
			most = append(most, fmt.Sprintf("%q", id))
		}
	}
	role := call(t, h, admin, "POST", "/api/v1/roles", `{"name":"Nearly everything","permissions":[`+strings.Join(most, ",")+`]}`)
	expect(t, "a custom role", role, 201, "")
	expect(t, "a user with it", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+text(role, "id")+`","group":"night"}`), 201, "")
	restored(t, db)

	callers := map[string]string{"a user": "ada", "a releaser": "ada:staff", "a user with a custom role": "ada:night", "a service account with the admin role": text(token, "value")}
	for _, r := range (&api{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		if r.public != nil {
			continue
		}
		path = strings.NewReplacer("{id}", "sub_1", "{member}", "mem_1", "{token}", "tok_1").Replace(path)
		for who, token := range callers {
			a := call(t, h, token, method, path, "{}")
			expect(t, who+", "+r.pattern, a, 503, "restore_mode")
			if a.Header().Get("Retry-After") != "60" {
				t.Errorf("%s: Retry-After %q", r.pattern, a.Header().Get("Retry-After"))
			}
		}
		if a := call(t, h, admin, method, path, "{}"); (a.body["code"] == "restore_mode") != r.paused {
			t.Errorf("an admin, %s: %d %s", r.pattern, a.Code, a.Body)
		}
	}
	expect(t, "nobody", call(t, h, "", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	if me := call(t, h, admin, "GET", "/api/v1/me", ""); me.body["restoring"] != true {
		t.Errorf("me: %s", me.Body)
	}
}

func TestFinishRestore(t *testing.T) {
	_, db := newAPIWithoutContract(t)
	var down error
	h := checkContract(t, Handler(Options{DB: db, Releases: &release.Releases{DB: db, Store: &memory{}}, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Ready: func(context.Context) error { return down }}))
	const path = "/api/v1/restore/finish"
	if a := call(t, h, admin, "GET", "/api/v1/restore", ""); a.Code != 200 || a.body["restoring"] != false || a.body["restored_at"] != nil {
		t.Errorf("before a restore: %d %s", a.Code, a.Body)
	}
	expect(t, "without a restore", call(t, h, admin, "POST", path, `{"restored_at":"2026-01-01T00:00:00Z"}`), 409, "state_conflict")
	expect(t, "read by a user", call(t, h, "ada", "GET", "/api/v1/restore", ""), 403, "forbidden")
	expect(t, "finished by a user", call(t, h, "ada", "POST", path, `{}`), 403, "forbidden")

	at := restored(t, db)
	if a := call(t, h, admin, "GET", "/api/v1/restore", ""); a.body["restoring"] != true || a.body["restored_at"] != at || a.body["finished_at"] != nil {
		t.Errorf("in restore mode: %s, want %s", a.Body, at)
	}
	expect(t, "without a time", call(t, h, admin, "POST", path, `{}`), 422, "invalid")
	expect(t, "another time", call(t, h, admin, "POST", path, `{"restored_at":"2026-01-01T00:00:00Z"}`), 409, "state_conflict")
	down = errors.New("no store")
	expect(t, "without a store", call(t, h, admin, "POST", path, `{"restored_at":"`+at+`"}`), 503, "unavailable")
	down = nil
	expect(t, "a user", call(t, h, "ada", "GET", "/api/v1/me", ""), 503, "restore_mode")
	a := call(t, h, admin, "POST", path, `{"restored_at":"`+at+`"}`)
	if expect(t, "the end", a, 200, ""); a.body["restoring"] != false || a.body["restored_at"] != at || a.body["finished_at"] == nil {
		t.Errorf("the end: %s", a.Body)
	}
	expect(t, "again", call(t, h, admin, "POST", path, `{"restored_at":"`+at+`"}`), 409, "state_conflict")
	if me := call(t, h, "ada", "GET", "/api/v1/me", ""); me.Code != 200 || me.body["restoring"] != false {
		t.Errorf("a user after it: %d %s", me.Code, me.Body)
	}
	if n := count(t, db, "SELECT count(*) FROM audit_events WHERE action = 'instance.finish_restore' AND result = 'ok' AND actor_name = 'root' AND details ? 'restored_at'"); n != 1 {
		t.Errorf("%d events", n)
	}
}

// Releases that were not complete before a restore: two are stopped, and one has failed already. An admin can reject them in
// restore mode. After it, a retry needs a new decision by a person, also if a rule would release the file now. The
// authorization from before is never used.
func TestUnfinishedReleaseAfterARestore(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	failed := s.waiting("CLEAN")
	key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", failed)
	s.store.put(key, []byte("evil"), time.Now())
	expect(t, "release", s.release("bob:leads", failed, toStaff, ""), 202, "")
	s.copied(failed, "RELEASE_FAILED")
	s.store.put(key, []byte("data"), time.Now())
	same := s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", same, toStaff, ""), 202, "")
	id, bad := s.waiting("CLEAN"), s.waiting("CLEAN")
	for _, file := range []string{id, bad} {
		expect(t, "release", s.release("bob:leads", file, toStaff, ""), 202, "")
	}
	old := s.value("SELECT string_agg(id, ' ') FROM authorizations")
	restored(t, s.db)

	path := func(file, action string) string { return submissions + "/" + file + "/" + action }
	if a := call(t, s, admin, "GET", submissions+"/"+id, ""); a.body["state"] != "RELEASE_FAILED" || a.body["state_reason"] != "The database was restored." {
		t.Errorf("in restore mode: %s", a.Body)
	}
	expect(t, "retry in restore mode", call(t, s, admin, "POST", path(id, "retry"), ""), 503, "restore_mode")
	expect(t, "reject in restore mode", call(t, s, admin, "POST", path(bad, "reject"), `{"reason":"It was revoked"}`), 200, "")
	s.exec("UPDATE instance SET finished_at = clock_timestamp()")
	expect(t, "retry with the same policy", call(t, s, "bob:leads", "POST", path(same, "retry"), ""), 409, "evaluation_outdated")
	if s.state(same) != "PENDING_RELEASE" {
		t.Errorf("with the same policy: %s", s.state(same))
	}
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, audienceGroups: [staff], users: true, destinations: [central], release: automatic}]\ndefault:", 1))

	expect(t, "retry", call(t, s, "bob:leads", "POST", path(id, "retry"), ""), 409, "evaluation_outdated")
	expect(t, "retry of the failed one", call(t, s, "bob:leads", "POST", path(failed, "retry"), ""), 409, "evaluation_outdated")
	if s.state(id) != "PENDING_RELEASE" || s.state(failed) != "PENDING_RELEASE" || s.state(bad) != "REJECTED" || s.value("SELECT count(*) FROM jobs WHERE kind = 'release' AND status IN ('waiting', 'running')") != "0" {
		t.Errorf("states %s, %s and %s", s.state(id), s.state(failed), s.state(bad))
	}
	expect(t, "a new decision", s.release("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASED")
	if used := s.value("SELECT string_agg(authorization_id, ' ') FROM releases"); used == "" || strings.Contains(old, used) {
		t.Errorf("released with %q, the ones from before are %q", used, old)
	}
}

// The identity is not the one in the table, and nobody has told Packstation.
func TestRestoreNotAnnounced(t *testing.T) {
	p := newPort(t)
	w := p.joined("w")
	if _, err := p.db.Exec(t.Context(), "UPDATE instance SET table_id = 1"); err != nil {
		t.Fatal(err)
	}
	p.users.Reset()
	expect(t, "an admin", call(t, p.public, admin, "GET", "/api/v1/me", ""), 503, "restore_mode")
	expect(t, "a worker", p.send(w.cert, "POST", "/internal/v1/jobs", "{}"), 503, "restore_mode")
}

func TestInternalPortInRestoreMode(t *testing.T) {
	p := newPort(t)
	w := p.joined("w")
	_, token := newWorker(t, p.public, "next")
	at := restored(t, p.users)
	for _, r := range (&internal{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		path = strings.NewReplacer("{id}", "job_1", "{attempt}", "1").Replace(path)
		for who, cert := range map[string]*tls.Certificate{"a worker": w.cert, "a stranger": nil} {
			a := p.send(cert, method, path, "{}")
			if expect(t, who+", "+r.pattern, a, 503, "restore_mode"); a.Header().Get("Retry-After") != "60" {
				t.Errorf("Retry-After %q", a.Header().Get("Retry-After"))
			}
		}
	}
	expect(t, "the join", p.join(token, p.key()), 503, "restore_mode")
	if strings.Contains(p.log.String(), "request failed") {
		t.Errorf("a worker that asks again and again fills the log:\n%s", p.log)
	}
	if _, err := p.users.Exec(t.Context(), "UPDATE instance SET finished_at = $1", at); err != nil {
		t.Fatal(err)
	}
	expect(t, "a join token from before", p.join(token, p.key()), 403, "join_refused")
	w.use("the certificate from before", w.cert, "")
}

// A restore ends all setup codes, whatever their end is. New ones work.
func TestSetupCodesAfterARestore(t *testing.T) {
	s := newLocalSite(t)
	ends := func(user, in string) {
		t.Helper()
		if _, err := s.db.Exec(t.Context(), "UPDATE local_users SET setup_expires_at = clock_timestamp() + $2::interval WHERE user_id = $1", user, in); err != nil {
			t.Fatal(err)
		}
	}
	valid, first := newLocalUser(t, s, "jane", "")
	late, second := newLocalUser(t, s, "kim", "")
	ends(late, "-30 minutes")
	restored(t, s.db)
	if _, err := s.db.Exec(t.Context(), "UPDATE instance SET finished_at = clock_timestamp()"); err != nil {
		t.Fatal(err)
	}
	for user, code := range map[string]string{valid: first, late: second} {
		ends(user, "30 minutes")
		expect(t, "setup", call(t, s, "", "POST", setup, fmt.Sprintf(`{"setup_code":%q}`, code)), 400, "sign_in_failed")
		expect(t, "finish", call(t, s, "", "POST", finish, fmt.Sprintf(`{"setup_code":%q,"password":%q,"code":"123456"}`, code, password)), 400, "sign_in_failed")
		next := call(t, s, admin, "POST", localUsers+"/"+user+"/setup-code", "")
		expect(t, "new code", next, 201, "")
		setUp(t, s, text(next, "setup_code"))
	}
}
