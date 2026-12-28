package server

import (
	"fmt"
	"testing"
)

func TestEventShowsWhomItIsAbout(t *testing.T) {
	s := newLocalSite(t)
	ada := text(call(t, s, "ada:staff", "GET", "/api/v1/me", ""), "id")
	jane, _ := newLocalUser(t, s, "jane", "")
	robot := newAccount(t, s, "robot")
	for _, user := range []string{ada, jane, robot} {
		expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","user_id":%q}`, user)), 201, "")
	}
	expect(t, "grant to a group", call(t, s, admin, "POST", "/api/v1/grants", `{"role":"auditor","group":"staff"}`), 201, "")
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:desk"}`), "id")
	expect(t, "member", call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", fmt.Sprintf(`{"user_id":%q}`, ada)), 201, "")
	expect(t, "rename", call(t, s, admin, "PATCH", localUsers+"/"+jane, `{"name":"Jane Later"}`), 200, "")

	about := func(e any) string {
		u, _ := e.(map[string]any)["about"].(map[string]any)
		return fmt.Sprint(u["id"], " ", u["name"], " ", u["source"], " ", u["username"])
	}
	for action, want := range map[string][]string{ // newest first
		"grant.create":           {"<nil> <nil> <nil> <nil>", robot + " robot service <nil>", jane + " Jane Later local jane", ada + " ada i <nil>"},
		"group.add_member":       {ada + " ada i <nil>"},
		"local_user.create":      {jane + " Jane Later local jane"},
		"service_account.create": {robot + " robot service <nil>"},
	} {
		items := call(t, s, admin, "GET", "/api/v1/events?action="+action, "").items()
		for i := range want {
			if i >= len(items) || about(items[i]) != want[i] {
				t.Errorf("%s %d: %v, want %s", action, i, items, want[i])
				continue
			}
			id := items[i].(map[string]any)["id"].(string)
			one := call(t, s, admin, "GET", "/api/v1/events/"+id, "")
			expect(t, "read", one, 200, "")
			if fmt.Sprint(one.body) != fmt.Sprint(items[i]) {
				t.Errorf("alone: %v\nin the list: %v", one.body, items[i])
			}
			expect(t, "without the permission", call(t, s, "eve", "GET", "/api/v1/events/"+id, ""), 403, "forbidden")
		}
	}
	for _, id := range []string{"evt_x", ada} {
		expect(t, id, call(t, s, admin, "GET", "/api/v1/events/"+id, ""), 404, "not_found")
	}
}
