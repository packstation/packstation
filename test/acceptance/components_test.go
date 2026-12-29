package acceptance

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const components = "/api/v1/components"

func worker(name string, scanners ...string) map[string]any {
	return map[string]any{"kind": "worker", "name": name, "scanners": append([]string{}, scanners...)}
}

func newWorker(t *testing.T) (id, name, token string) {
	t.Helper()
	need(t, "createComponent")
	name = unique("worker")
	r := call(t, admin, "POST", components, worker(name, "clamav")).want(t, http.StatusCreated)
	return r.str("id"), name, r.str("join_token.value")
}

// Whoever has a join token that was not used can take the place of the component.
func TestAJoinTokenIsShownOnce(t *testing.T) {
	id, _, first := newWorker(t)
	again := call(t, admin, "POST", components+"/"+id+"/join-token", nil).want(t, http.StatusCreated)
	_, _, other := newWorker(t)
	tokens := []string{first, again.str("value"), other}
	var secrets []string
	for _, token := range tokens {
		// The first half is the fingerprint of the CA, which is not secret.
		content, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "pkj_"))
		if err != nil || len(content) != 64 {
			t.Fatalf("the token has %d bytes, want 64 (%v)", len(content), err)
		}
		secrets = append(secrets, string(content[32:]))
	}
	slices.Sort(secrets)
	if len(slices.Compact(secrets)) != len(tokens) {
		t.Error("two tokens have the same secret")
	}
	for _, path := range []string{components + "/" + id, components + "?limit=200", "/api/v1/events?limit=200"} {
		body := string(call(t, admin, "GET", path, nil).want(t, http.StatusOK).body)
		for _, token := range tokens {
			if strings.Contains(body, token) || strings.Contains(body, token[len(token)-40:]) {
				t.Errorf("%s shows a join token", path)
			}
		}
	}
	for path, body := range map[string]any{components: worker(unique("worker"), "clamav"), components + "/" + id + "/join-token": nil} {
		call(t, admin, "POST", path, body, "Idempotency-Key", unique("key")).want(t, http.StatusBadRequest)
	}
	end, err := time.Parse(time.RFC3339, again.str("expires_at"))
	if left := time.Until(end); err != nil || left > time.Hour+time.Minute || left < 50*time.Minute {
		t.Errorf("the token lasts %v, want one hour (%v)", left, err)
	}
}

// A component gets its rights from its certificate, on another port. Here it is nobody.
func TestAComponentIsNoUser(t *testing.T) {
	id, name, token := newWorker(t)
	for _, path := range []string{"/api/v1/me", components, "/api/v1/submissions"} {
		send(t, token, "GET", path, nil).want(t, http.StatusUnauthorized)
	}
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "admin", "user_id": id}).want(t, http.StatusUnprocessableEntity)
	group, _ := localGroup(t)
	if r := call(t, admin, "POST", "/api/v1/groups/"+group+"/members", map[string]any{"user_id": id}); r.status != http.StatusUnprocessableEntity && r.status != http.StatusNotFound {
		t.Errorf("a component as a member: got %d %.200s", r.status, r.body)
	}
	if n := len(call(t, admin, "GET", "/api/v1/users?q="+name, nil).want(t, http.StatusOK).items()); n != 0 {
		t.Errorf("the search for users finds %d components", n)
	}
}

func TestARemovedComponentIsGone(t *testing.T) {
	id, name, _ := newWorker(t)
	other, _, _ := newWorker(t)
	path := components + "/" + id
	for range 2 {
		call(t, admin, "DELETE", path, nil).want(t, http.StatusNoContent)
	}
	call(t, admin, "GET", path, nil).want(t, http.StatusNotFound)
	call(t, admin, "POST", path+"/join-token", nil).want(t, http.StatusNotFound)
	call(t, admin, "DELETE", components+"/cmp_DoesNotExist", nil).want(t, http.StatusNotFound)

	next := call(t, admin, "POST", components, worker(name, "clamav")).want(t, http.StatusCreated).str("id")
	if next == id {
		t.Error("the ID was used again, so an old certificate would work for the new component")
	}
	call(t, admin, "GET", path, nil).want(t, http.StatusNotFound)
	all := every(t, admin, components+"?limit=200")
	if slices.Contains(all, id) || !slices.Contains(all, next) || !slices.Contains(all, other) {
		t.Errorf("the list has the wrong components: %q", all)
	}
}

func TestANameOfAComponentIsUsedOnce(t *testing.T) {
	id, name, _ := newWorker(t)
	call(t, admin, "POST", components, worker(name, "yara")).want(t, http.StatusConflict, "already_exists")
	if got := call(t, admin, "GET", components+"/"+id, nil).want(t, http.StatusOK).texts("scanners"); !slices.Equal(got, []string{"clamav"}) {
		t.Errorf("the refused request changed the scanners to %q", got)
	}
	same, n := unique("same"), 0
	for _, r := range together(8, func(int) reply { return call(t, admin, "POST", components, worker(same, "clamav")) }) {
		switch r.status {
		case http.StatusCreated:
			n++
		case http.StatusConflict:
		default:
			t.Errorf("at the same time: got %d %.200s", r.status, r.body)
		}
	}
	if n != 1 {
		t.Errorf("%d components have the same name", n)
	}
}

// A worker without a scanner, or with a name that no policy can have, would wait forever.
func TestAComponentIsCheckedBeforeItIsRegistered(t *testing.T) {
	need(t, "createComponent")
	many := make([]string, 21)
	for i := range many {
		many[i] = "scanner-" + string(rune('a'+i))
	}
	with := func(key string, value any) map[string]any {
		w := worker(unique("worker"), "clamav")
		w[key] = value
		return w
	}
	bad := map[string]map[string]any{
		"no scanners": worker(unique("worker")), "too many scanners": worker(unique("worker"), many...), "a scanner twice": worker(unique("worker"), "clamav", "clamav"),
		"a kind that does not exist": with("kind", "central"), "a kind that is not built": with("kind", "substation"), "a field that does not exist": with("permissions", []string{"submissions:release"}),
	}
	for _, name := range []string{"", "ClamAV", "cl am", "-clamav", "clam\u00e4v", "clamav\n", strings.Repeat("a", 65)} {
		bad["the name "+name] = worker(name, "clamav")
		bad["the scanner "+name] = worker(unique("worker"), "clamav", name)
	}
	for what, body := range bad {
		if r := call(t, admin, "POST", components, body); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s: got %d %.200s, want 422", what, r.status, r.body)
		}
	}
}

func TestChangesOfComponentsAreAudited(t *testing.T) {
	id, name, _ := newWorker(t)
	call(t, admin, "POST", components+"/"+id+"/join-token", nil).want(t, http.StatusCreated)
	for range 2 {
		call(t, admin, "DELETE", components+"/"+id, nil).want(t, http.StatusNoContent)
	}
	auditor := newPerson(t, "auditor")
	for _, action := range []string{"component.create", "component.token", "component.delete"} {
		n := 0
		for _, e := range call(t, auditor, "GET", "/api/v1/events?limit=200&action="+action, nil).want(t, http.StatusOK).items() {
			e := e.(map[string]any)
			if d, _ := e["details"].(map[string]any); d["component_id"] == id {
				n++
				if d["name"] != name || e["actor"].(map[string]any)["id"] != admin.id(t) {
					t.Errorf("%s does not say who changed what: %v", action, e)
				}
			}
		}
		if n != 1 {
			t.Errorf("%d events %s, want 1", n, action)
		}
	}
}
