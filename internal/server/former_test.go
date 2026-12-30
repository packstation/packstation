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
