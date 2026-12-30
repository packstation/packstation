package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/pki"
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

// A security officer decides about files of others like a releaser, and changes the policy and the forms. A limit is for the files
// only.
func TestSecurityOfficer(t *testing.T) {
	const who, limited, releaser = "olga:officers", "liv:few", "bob:leads"
	const staff, others = `,"uploads_from":{"groups":["staff"]}`, `,"uploads_from":{"groups":["finance"]}`
	s := newScanning(t)
	s.grant("security_officer", "officers", "")
	s.grant("security_officer", "few", others)
	seen := func(who string) int { t.Helper(); return len(call(t, s, who, "GET", submissions, "").items()) }

	released, ofReleased := s.publish("a", "data", toStaff, "")
	waits, wrong := s.waiting("CLEAN"), s.waiting("CLEAN")
	own := s.upload("olga:staff", "mine", toStaff)
	s.scan("CLEAN")
	failed := s.stored()
	for s.state(failed) != "INSPECTION_FAILED" {
		s.scan("")
	}
	revoke := func(who string) answer {
		t.Helper()
		return call(t, s, who, "POST", releases+"/"+released+"/revoke", `{"reason":"No"}`)
	}

	expect(t, "release outside of the limit", s.release(limited, waits, toStaff, ""), 404, "not_found")
	expect(t, "reject outside of the limit", s.reject(limited, wrong), 404, "not_found")
	expect(t, "retry outside of the limit", s.retry(limited, failed), 404, "not_found")
	expect(t, "revoke outside of the limit", revoke(limited), 404, "not_found")
	expect(t, "read outside of the limit", call(t, s, limited, "GET", submissions+"/"+ofReleased, ""), 404, "not_found")
	if a, b := seen(who), seen(limited); a != 5 || b != 0 {
		t.Errorf("an officer sees %d files, one with a limit to others %d", a, b)
	}

	expect(t, "release an own upload", s.release(who, own, toStaff, ""), 403, "own_upload")
	expect(t, "download", call(t, s, who, "GET", download(released), ""), 403, "forbidden") // it was released to others
	expect(t, "reject", s.reject(who, wrong), 200, "")
	expect(t, "retry", s.retry(who, failed), 200, "")
	expect(t, "revoke", revoke(who), 200, "")
	s.grant("security_officer", "few", staff)
	expect(t, "release within the limit", s.release(limited, waits, toStaff, ""), 202, "")

	version := func(path string) string { t.Helper(); return text(call(t, s, admin, "GET", path, ""), "version") }
	const auto = "rules: [{name: yes, from: {groups: [staff]}, to: {groups: [staff], destinations: [central]}, action: release}]\n"
	for _, tt := range []struct{ path, body string }{{policyPath, byHand + "# why\n"}, {formPath, ticket}, {approvalPath, `{"reason_required":true,"fields":[]}`}} {
		put := func(who, body string) answer {
			t.Helper()
			return call(t, s, who, "PUT", tt.path+"?replaces="+version(tt.path), body)
		}
		expect(t, "a releaser changes "+tt.path, put(releaser, tt.body), 403, "forbidden")
		expect(t, "an officer changes "+tt.path, put(who, tt.body), 200, "")
		expect(t, "an officer with a limit changes "+tt.path, put(limited, tt.body+"\n"), 200, "")
		if tt.path == policyPath {
			expect(t, "an automatic rule", put(who, byHand+auto), 403, "automatic_release")
		}
	}
}

// Every request that changes something succeeds for somebody who has only the permission for it, and what the list says that this
// one needs. Only success counts: a server that lacks a right for its answer fails after everything else was fine.
func TestTheSmallestRoleIsEnough(t *testing.T) {
	const (
		who     = "kim:small"
		staff   = "kim:staff" // the same user, for what they need before
		toStaff = `{"groups":["staff"]}`
	)
	send := func(s scanning, method, path, body string) answer { return call(s.T, s, who, method, path, body) }
	version := func(s scanning, path string) string {
		return path + "?replaces=" + text(call(s.T, s, admin, "GET", path, ""), "version")
	}
	paused := func(s scanning) (id, at string) {
		id, _ = s.publish("a", "data", toStaff, "")
		at = s.restore()
		s.finish(at)
		return id, at
	}
	worker := func(s scanning) (id string) {
		ca, err := pki.Create(filepath.Join(s.TempDir(), pki.File), time.Now())
		if err != nil {
			s.Fatal(err)
		}
		s.Handler = checkContract(s.T, Handler(Options{DB: s.db, Submissions: s.files, CA: ca, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)}))
		a := call(s.T, s, admin, "POST", components, `{"kind":"worker","name":"scan-1","scanners":["clamav"]}`)
		expect(s.T, "add a worker", a, 201, "")
		return text(a, "id")
	}
	requests := map[string]func(s scanning) answer{
		"POST /api/v1/submissions": func(s scanning) answer { return send(s, "POST", submissions, `{"filename":"a"}`) },
		"PUT /api/v1/submissions/{id}/content": func(s scanning) answer {
			return send(s, "PUT", contentOf(create(s.T, s, staff, "a")), "data")
		},
		"POST /api/v1/submissions/{id}/cancel": func(s scanning) answer {
			return send(s, "POST", submissions+"/"+create(s.T, s, staff, "a")+"/cancel", "")
		},
		"POST /api/v1/submissions/{id}/retry": func(s scanning) answer {
			id := s.stored()
			s.scan("")
			s.scan("")
			return s.retry(who, id)
		},
		"POST /api/v1/submissions/{id}/release": func(s scanning) answer { return s.release(who, s.waiting("CLEAN"), toStaff, "") },
		"POST /api/v1/submissions/{id}/reject":  func(s scanning) answer { return s.reject(who, s.waiting("CLEAN")) },
		"POST /api/v1/releases/{id}/confirm": func(s scanning) answer {
			id, _ := paused(s)
			return send(s, "POST", releases+"/"+id+"/confirm", "{}")
		},
		"POST /api/v1/releases/confirm": func(s scanning) answer {
			_, at := paused(s)
			return send(s, "POST", confirmAll, after(at))
		},
		"POST /api/v1/releases/{id}/revoke": func(s scanning) answer {
			id, _ := s.publish("a", "data", toStaff, "")
			return send(s, "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`)
		},
		"PUT /api/v1/compliance-form": func(s scanning) answer { return send(s, "PUT", version(s, formPath), `{"fields":[]}`) },
		"PUT /api/v1/approval-form": func(s scanning) answer {
			return send(s, "PUT", version(s, approvalPath), `{"reason_required":true,"fields":[]}`)
		},
		"PUT /api/v1/policy":          func(s scanning) answer { return send(s, "PUT", version(s, policyPath), byHand) },
		"POST /api/v1/policy/preview": func(s scanning) answer { return send(s, "POST", policyPath+"/preview", byHand) },
		"POST /api/v1/components": func(s scanning) answer {
			worker(s)
			return send(s, "POST", components, `{"kind":"worker","name":"scan-2","scanners":["clamav"]}`)
		},
		"DELETE /api/v1/components/{id}": func(s scanning) answer { return send(s, "DELETE", components+"/"+worker(s), "") },
		"POST /api/v1/components/{id}/join-token": func(s scanning) answer {
			return send(s, "POST", components+"/"+worker(s)+"/join-token", "")
		},
	}

	needs := map[access.Permission][]access.Permission{}
	for _, p := range access.Permissions() {
		needs[p.ID] = p.Needs
	}
	var with func(p access.Permission) []string // the permission and all that it needs
	with = func(p access.Permission) []string {
		all := []string{fmt.Sprintf("%q", p)}
		for _, needed := range needs[p] {
			all = append(all, with(needed)...)
		}
		return all
	}
	for _, r := range (&api{}).routes() {
		method, _, _ := strings.Cut(r.pattern, " ")
		if r.public != nil || method == http.MethodGet || method == http.MethodHead || slices.Equal(r.needs, []access.Permission{access.AccessManage}) { // no custom role has that one
			continue
		}
		request := requests[r.pattern]
		delete(requests, r.pattern)
		if request == nil {
			t.Errorf("%s: which request succeeds?", r.pattern)
			continue
		}
		for _, p := range r.needs { // one of them is enough
			t.Run(fmt.Sprintf("%s with %s", r.pattern, p), func(t *testing.T) {
				s := newScanning(t)
				made := call(t, s, admin, "POST", "/api/v1/roles", fmt.Sprintf(`{"name":"Small","permissions":[%s]}`, strings.Join(with(p), ",")))
				expect(t, "create the role", made, 201, "")
				s.grant(text(made, "id"), "small", "")
				if a := request(s); a.Code < 200 || a.Code > 299 {
					t.Errorf("%d %.300s", a.Code, a.Body)
				}
			})
		}
	}
	for pattern := range requests {
		t.Errorf("%s: no such request", pattern)
	}
}
