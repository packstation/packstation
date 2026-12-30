package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const nightShift = `{"name":"Night shift","description":"Rejects files","permissions":["submissions:read","submissions:reject"]}`

func TestCustomRoles(t *testing.T) {
	h, _ := newAPI(t)
	made := call(t, h, admin, "POST", "/api/v1/roles", nightShift)
	expect(t, "create", made, 201, "")
	id, _ := made.body["id"].(string)
	path := "/api/v1/roles/" + id
	expect(t, "the same name", call(t, h, admin, "POST", "/api/v1/roles", nightShift), 422, "invalid")
	all := call(t, h, admin, "POST", "/api/v1/roles", `{"name":"admin","description":"a\nb","permissions":["submissions:release","access:manage","x"]}`)
	expect(t, "everything wrong", all, 422, "invalid")
	var fields []string
	for _, f := range all.body["fields"].([]any) {
		fields = append(fields, fmt.Sprint(f.(map[string]any)["field"]))
	}
	if got := strings.Join(fields, " "); got != "name description permissions" {
		t.Errorf("fields: %s", got)
	}

	// Custom roles are only for admins, also their names.
	ids := func(who string) string {
		var all []string
		a := call(t, h, who, "GET", "/api/v1/roles", "")
		expect(t, who, a, 200, "")
		for _, r := range a.items() {
			if r.(map[string]any)["custom"] == true {
				all = append(all, fmt.Sprint(r.(map[string]any)["id"]))
			}
		}
		return strings.Join(all, " ")
	}
	if a, b := ids(admin), ids("bob:releaser"); a != id || b != "" {
		t.Errorf("custom roles: an admin sees %q, somebody else %q", a, b)
	}
	for _, method := range []string{"GET", "DELETE"} {
		expect(t, method+" by somebody else", call(t, h, "bob:releaser", method, path, ""), 403, "forbidden")
	}
	expect(t, "create by somebody else", call(t, h, "bob:releaser", "POST", "/api/v1/roles", nightShift), 403, "forbidden")
	expect(t, "change by somebody else", call(t, h, "bob:releaser", "PUT", path+"?replaces=1", nightShift), 403, "forbidden")
	expect(t, "read", call(t, h, admin, "GET", path, ""), 200, "")
	expect(t, "read none", call(t, h, admin, "GET", "/api/v1/roles/rol_none", ""), 404, "not_found")

	// Grants.
	expect(t, "without a limit", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+id+`","role_version":1,"group":"night"}`), 201, "")
	limited := call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+id+`","group":"lab","uploads_from":{"groups":["lab"]}}`)
	expect(t, "with a limit", limited, 201, "")
	expect(t, "for everyone", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+id+`","group":"local:everyone"}`), 422, "invalid")
	expect(t, "no such role", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"rol_none","group":"night"}`), 422, "invalid")
	expect(t, "the version of a default role", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","role_version":1,"group":"night"}`), 422, "invalid")
	if got := fmt.Sprint(call(t, h, "ada:night", "GET", "/api/v1/me", "").body["permissions"]); got != "[submissions:read submissions:reject]" {
		t.Errorf("permissions: %s", got)
	}

	// Changes.
	audits := `{"name":"Auditors 2","permissions":["audit:read"]}`
	expect(t, "without a version", call(t, h, admin, "PUT", path, nightShift), 400, "bad_request")
	expect(t, "an old version", call(t, h, admin, "PUT", path+"?replaces=7", audits), 409, "role_outdated")
	way := call(t, h, admin, "PUT", path+"?replaces=1", audits)
	expect(t, "a limit in the way", way, 409, "grant_in_the_way")
	if g, _ := way.body["grant"].(map[string]any); g["id"] != limited.body["id"] || way.body["reason"] != "limit" {
		t.Errorf("in the way: %v", way.body)
	}
	expect(t, "delete the limited grant", call(t, h, admin, "DELETE", "/api/v1/grants/"+limited.body["id"].(string), ""), 204, "")
	changed := call(t, h, admin, "PUT", path+"?replaces=1", audits)
	expect(t, "change", changed, 200, "")
	if changed.body["version"] != 2.0 || changed.body["name"] != "Auditors 2" || changed.body["description"] != "" || changed.body["updated_by"] == nil {
		t.Errorf("changed: %v", changed.body)
	}
	expect(t, "events with the new role", call(t, h, "ada:night", "GET", "/api/v1/events", ""), 200, "")
	expect(t, "grant an old version", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+id+`","role_version":1,"group":"day"}`), 409, "role_outdated")
	expect(t, "change a default role", call(t, h, admin, "PUT", "/api/v1/roles/releaser?replaces=1", audits), 404, "not_found")

	// Deletion.
	expect(t, "delete an assigned role", call(t, h, admin, "DELETE", path, ""), 409, "role_assigned")
	for _, g := range call(t, h, admin, "GET", "/api/v1/grants", "").items() {
		if g := g.(map[string]any); g["role"] == id {
			expect(t, "delete its grant", call(t, h, admin, "DELETE", "/api/v1/grants/"+g["id"].(string), ""), 204, "")
		}
	}
	expect(t, "delete", call(t, h, admin, "DELETE", path, ""), 204, "")
	expect(t, "delete again", call(t, h, admin, "DELETE", path, ""), 404, "not_found")
	expect(t, "change after that", call(t, h, admin, "PUT", path+"?replaces=2", audits), 404, "not_found")
	expect(t, "delete a default role", call(t, h, admin, "DELETE", "/api/v1/roles/admin", ""), 404, "not_found")

	var actions []string
	for _, e := range call(t, h, admin, "GET", "/api/v1/events?limit=200", "").items() {
		if action := fmt.Sprint(e.(map[string]any)["action"]); strings.HasPrefix(action, "role.") && e.(map[string]any)["result"] == "ok" {
			actions = append(actions, action)
		}
	}
	slices.Reverse(actions)
	if got := strings.Join(actions, " "); got != "role.create role.update role.delete" {
		t.Errorf("events: %s", got)
	}
}

// Whoever loses access:manage does not keep it with a role that they define before.
func TestNoCustomRoleManagesAccess(t *testing.T) {
	h, _ := newAPI(t)
	expect(t, "access:manage", call(t, h, admin, "POST", "/api/v1/roles", `{"name":"Second admin","permissions":["access:manage"]}`), 422, "invalid")
	var most []string
	for _, p := range call(t, h, admin, "GET", "/api/v1/roles", "").body["permissions"].([]any) {
		if id := p.(map[string]any)["id"]; id != "access:manage" {
			most = append(most, fmt.Sprintf("%q", id))
		}
	}
	made := call(t, h, admin, "POST", "/api/v1/roles", `{"name":"Nearly everything","permissions":[`+strings.Join(most, ",")+`]}`)
	expect(t, "all others", made, 201, "")
	id, _ := made.body["id"].(string)
	expect(t, "assign it", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"`+id+`","group":"night"}`), 201, "")
	expect(t, "assign another role", call(t, h, "ada:night", "POST", "/api/v1/grants", `{"role":"admin","group":"night"}`), 403, "forbidden")
	expect(t, "change the own role", call(t, h, "ada:night", "PUT", "/api/v1/roles/"+id+"?replaces=1", nightShift), 403, "forbidden")
}
