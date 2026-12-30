package server

import (
	"fmt"
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

// Somebody who is no longer responsible for a service account can still know its token. Then they cannot release alone what is
// uploaded with it, in whatever order it was created and filled.
func TestReleaseByFormerResponsible(t *testing.T) {
	s := newScanning(t)
	me := func(who string) string { return text(call(t, s, who, "GET", "/api/v1/me", ""), "id") }
	ada, ben := me("ada:staff"), me("ben:leads")
	account := newAccount(t, s, "build")
	expect(t, "role", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"submitter","user_id":%q}`, account)), 201, "")
	_, token := newToken(t, s, account, "")
	g := call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`)
	expect(t, "group", g, 201, "")
	members := "/api/v1/groups/" + text(g, "id") + "/members"

	responsible := func(who string) {
		t.Helper()
		expect(t, "change", call(t, s, admin, "PATCH", services+"/"+account, `{"responsible":`+who+`}`), 200, "")
	}
	both, onlyAda := fmt.Sprintf(`{"users":[%q,%q]}`, ada, ben), fmt.Sprintf(`{"users":[%q]}`, ada)
	start := func() string {
		t.Helper()
		a := call(t, s, token, "POST", submissions, `{"filename":"build.tar"}`)
		expect(t, "create", a, 201, "")
		return text(a, "id")
	}
	content := func(id string) {
		t.Helper()
		expect(t, "content", call(t, s, token, "PUT", contentOf(id), "data "+id), 200, "")
		s.scan("CLEAN")
	}
	for _, tt := range []struct {
		name string
		do   func() string
	}{
		{"created after the removal", func() string {
			responsible(both)
			responsible(onlyAda)
			id := start()
			content(id)
			return id
		}},
		{"created before, content while responsible", func() string {
			id := start()
			responsible(both)
			content(id)
			responsible(onlyAda)
			return id
		}},
		{"created before, content after the removal", func() string {
			id := start()
			responsible(both)
			responsible(onlyAda)
			content(id)
			return id
		}},
		{"left the group after the upload", func() string {
			m := call(t, s, admin, "POST", members, fmt.Sprintf(`{"user_id":%q}`, ben))
			expect(t, "member", m, 201, "")
			responsible(`{"groups":["local:team"]}`)
			id := start()
			content(id)
			expect(t, "leave", call(t, s, admin, "DELETE", members+"/"+text(m, "id"), ""), 204, "")
			return id
		}},
	} {
		// The table is empty again, so that each case shows its own removal.
		dbtest.AsOwner(t, s.db, "DELETE FROM former_responsible")
		id := tt.do()
		expect(t, tt.name, s.release("ben:leads", id, toStaff, ""), 403, "own_upload")
		expect(t, tt.name+", somebody else", s.release("bob:leads", id, toStaff, ""), 202, "")
	}
}

// All tokens of an account can end together with a change of it, or without one.
func TestRevokeAllTokens(t *testing.T) {
	s := newScanning(t)
	me := func(who string) string { return text(call(t, s, who, "GET", "/api/v1/me", ""), "id") }
	ada, ben := me("ada:staff"), me("ben:leads")
	account, other := newAccount(t, s, "build"), newAccount(t, s, "other")
	path := services + "/" + account
	expect(t, "role", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"submitter","user_id":%q}`, account)), 201, "")
	_, others := newToken(t, s, other, "")
	expired, _ := newToken(t, s, account, "")
	dbtest.AsOwner(t, s.db, "UPDATE service_tokens SET expires_at = created_at WHERE id = $1", expired)
	works := func(token string, want int) {
		t.Helper()
		if a := call(t, s, token, "GET", "/api/v1/me", ""); a.Code != want {
			t.Errorf("a request with the token: %d, want %d", a.Code, want)
		}
	}
	events := func(action, want string) {
		t.Helper()
		if got := s.value("SELECT count(*)::text FROM audit_events WHERE action = $1 AND result = 'ok' AND details->>'user_id' = $2", action, account); got != want {
			t.Errorf("%s events of %s, want %s", got, action, want)
		}
	}

	_, first := newToken(t, s, account, "")
	_, second := newToken(t, s, account, "")
	a := call(t, s, second, "POST", submissions, `{"filename":"build.tar"}`)
	expect(t, "create", a, 201, "")
	expect(t, "add Ben", call(t, s, admin, "PATCH", path, fmt.Sprintf(`{"responsible":{"users":[%q,%q]}}`, ada, ben)), 200, "")
	expect(t, "content", call(t, s, first, "PUT", contentOf(text(a, "id")), "data"), 200, "")
	s.scan("CLEAN")

	expect(t, "false changes nothing", call(t, s, admin, "PATCH", path, `{"revoke_tokens":false}`), 422, "invalid")
	expect(t, "with a change that fails", call(t, s, admin, "PATCH", path, `{"revoke_tokens":true,"responsible":{"users":["usr_none"]}}`), 422, "invalid")
	expect(t, "without the permission", call(t, s, "ben:leads", "PATCH", path, `{"revoke_tokens":true}`), 403, "forbidden")
	works(first, 200)
	events("token.revoke", "0")
	events("service_account.update", "1")

	a2 := call(t, s, admin, "PATCH", path, fmt.Sprintf(`{"revoke_tokens":true,"responsible":{"users":[%q]}}`, ada))
	expect(t, "with a removal", a2, 200, "")
	if a2.body["next_expiry"] != nil {
		t.Errorf("a token is still valid: %s", a2.Body)
	}
	works(first, 401)
	works(second, 401)
	works(others, 200)
	events("token.revoke", "2") // not for the one that has expired
	events("service_account.update", "2")
	if got := s.value("SELECT (revoked_at IS NULL)::text FROM service_tokens WHERE id = $1", expired); got != "true" {
		t.Error("a token that has expired was revoked")
	}
	expect(t, "Ben", s.release("ben:leads", text(a, "id"), toStaff, ""), 403, "own_upload")

	_, third := newToken(t, s, account, "")
	works(third, 200)
	for range 2 {
		expect(t, "without another change", call(t, s, admin, "PATCH", path, `{"revoke_tokens":true}`), 200, "")
	}
	works(third, 401)
	events("token.revoke", "3")
	events("service_account.update", "2")
}
