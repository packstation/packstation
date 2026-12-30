package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/audit"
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

func TestEventNamesTheUsersInItsDetails(t *testing.T) {
	s := newLocalSite(t)
	ada, bob := text(call(t, s, "ada:staff", "GET", "/api/v1/me", ""), "id"), text(call(t, s, "bob:staff", "GET", "/api/v1/me", ""), "id")
	jane, _ := newLocalUser(t, s, "jane", "")
	for _, tt := range []struct {
		what    string
		details map[string]any
		want    string
	}{
		{"nothing", nil, ""},
		{"nobody", map[string]any{"policy_version": "policy-2", "same_address_as": nil, "audience": nil}, ""},
		{"a release", map[string]any{"audience": map[string]any{"uploader": true, "users": []string{jane, ada}, "groups": []string{bob}}, "destination": "central"}, "Jane Doe ada"},
		{"a release for groups", map[string]any{"audience": map[string]any{"uploader": false, "users": []string{}, "groups": []string{"staff"}}}, ""},
		{"the limit of a releaser", map[string]any{"group": "staff", "role": "releaser", "uploads_from": map[string]any{"groups": []string{bob}, "users": []string{jane, ada}}}, "Jane Doe ada"},
		{"a deleted group", map[string]any{"group": "local:desk", "member_user_ids": []string{ada, bob}, "member_groups": []string{}}, "ada bob"},
		{"a member", map[string]any{"group": "local:desk", "member_user_id": ada}, "ada"},
		{"a service account", map[string]any{"user_id": jane, "responsible_user_ids": []string{bob, ada, bob}}, "Jane Doe bob ada"},
		{"a replaced provider", map[string]any{"users": 3, "blocked_user_ids": []string{bob}}, "bob"},
		{"a blocked address", map[string]any{"user_id": ada, "same_address_as": bob}, "ada bob"},
		{"names that look like an ID", map[string]any{"group": ada, "display_name": bob, "name": jane}, ""},
		{"an unknown ID", map[string]any{"user_id": "usr_NONE", "same_address_as": ada}, "ada"},
	} {
		if err := audit.Record(t.Context(), s.db, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}, Action: "test." + strings.ReplaceAll(tt.what, " ", "_"), Result: audit.OK, Details: tt.details}); err != nil {
			t.Fatal(err)
		}
		items := call(t, s, admin, "GET", "/api/v1/events?limit=2", "").items()
		e, _ := items[0].(map[string]any)
		var names []string
		users, ok := e["users"].([]any)
		for _, u := range users {
			names = append(names, fmt.Sprint(u.(map[string]any)["name"]))
		}
		if got := strings.Join(names, " "); !ok || got != tt.want {
			t.Errorf("%s: %q, want %q, in %v", tt.what, got, tt.want, e)
		}
		if one := call(t, s, admin, "GET", "/api/v1/events/"+fmt.Sprint(e["id"]), ""); fmt.Sprint(one.body) != fmt.Sprint(e) {
			t.Errorf("alone: %v\nin the list: %v", one.body, e)
		}
	}
}

// An event keeps the username from the time of the event. The people in its details have the one of today.
func TestEventsKeepTheUsername(t *testing.T) {
	s := newLocalSite(t)
	if me := call(t, s, admin, "GET", "/api/v1/me", ""); me.body["username"] != nil || !strings.Contains(me.Body.String(), `"username":null`) {
		t.Errorf("without a username: %s", me.Body)
	}
	root := text(call(t, s, admin, "GET", "/api/v1/me", ""), "id")
	for _, username := range []string{"root.old", "root.new"} {
		if _, err := s.db.Exec(t.Context(), "UPDATE users SET username = $2 WHERE id = $1", root, username); err != nil {
			t.Fatal(err)
		}
		if me := call(t, s, admin, "GET", "/api/v1/me", ""); me.body["username"] != username {
			t.Errorf("%s: %s", username, me.Body)
		}
		expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","user_id":%q}`, root)), 201, "")
		if _, err := s.db.Exec(t.Context(), "DELETE FROM grants WHERE user_id = $1", root); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, item := range call(t, s, admin, "GET", "/api/v1/events?action=grant.create", "").items()[:2] {
		e := item.(map[string]any)
		got = append(got, fmt.Sprint(e["actor"].(map[string]any)["username"], " about ", e["about"].(map[string]any)["username"]))
	}
	if want := "root.new about root.new, root.old about root.new"; strings.Join(got, ", ") != want {
		t.Errorf("the events show %q, want %q", got, want)
	}
}
