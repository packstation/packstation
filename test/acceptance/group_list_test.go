package acceptance

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
)

// usedBy returns what prevents the deletion of a group, and false if the group cannot be deleted at all.
func usedBy(t *testing.T, id string) (by []string, managed bool) {
	t.Helper()
	list, managed := call(t, admin, "GET", "/api/v1/groups/"+id, nil).want(t, http.StatusOK).at("used_by").([]any)
	for _, what := range list {
		by = append(by, what.(string))
	}
	return by, managed
}

func groupID(t *testing.T, name string) string {
	t.Helper()
	for _, g := range call(t, admin, "GET", "/api/v1/groups?q="+url.QueryEscape(name), nil).want(t, http.StatusOK).at("items").([]any) {
		if g := g.(map[string]any); g["name"] == name {
			return g["id"].(string)
		}
	}
	t.Fatalf("no group %q", name)
	return ""
}

// The names of all groups say how a company is organized. Whoever chooses an audience can search, but not read the whole list.
func TestOnlyAnAdminListsAllGroups(t *testing.T) {
	need(t, "getGroup")
	id, name := localGroup(t)
	gone, goneName := localGroup(t)
	call(t, admin, "DELETE", "/api/v1/groups/"+gone, nil).want(t, http.StatusNoContent)

	for _, role := range []string{"", "submitter", "releaser", "auditor"} {
		p := newPerson(t)
		if role != "" {
			p = newPerson(t, role)
		}
		for _, path := range []string{"/api/v1/groups", "/api/v1/groups?limit=1", "/api/v1/groups/" + id} {
			if r := call(t, p, "GET", path, nil); r.status != http.StatusForbidden {
				t.Errorf("role %q, %s: got %d %.200s, want 403", role, path, r.status, r.body)
			}
		}
	}
	// A search that went wrong must not turn into the whole list.
	for _, q := range []string{"?q=", "?q=a", "?limit=5&q="} {
		call(t, admin, "GET", "/api/v1/groups"+q, nil).want(t, http.StatusBadRequest)
	}

	seen, cursor := map[string]int{}, ""
	for range 1000 {
		r := call(t, admin, "GET", "/api/v1/groups?limit=100"+cursor, nil).want(t, http.StatusOK)
		for _, n := range r.names("items") {
			seen[n]++
		}
		next, more := r.at("next_cursor").(string)
		if !more {
			break
		}
		cursor = "&cursor=" + url.QueryEscape(next)
	}
	if seen[name] != 1 || seen["local:everyone"] != 1 || seen[goneName] != 0 {
		t.Errorf("the list has the new group %d times, local:everyone %d times and the deleted group %d times, want 1, 1 and 0", seen[name], seen["local:everyone"], seen[goneName])
	}
	call(t, admin, "GET", "/api/v1/groups/"+gone, nil).want(t, http.StatusNotFound)
}

// The page shows it before the deletion, so it has to match what the deletion checks.
func TestAGroupSaysWhatUsesIt(t *testing.T) {
	need(t, "getGroup")
	id, name := localGroup(t)
	if r := call(t, admin, "GET", "/api/v1/groups/"+id, nil).want(t, http.StatusOK); r.str("id") != id || r.str("name") != name {
		t.Errorf("got another group: %s", r.body)
	}
	if by, managed := usedBy(t, id); !managed || len(by) > 0 {
		t.Errorf("a new group is used by %q", by)
	}

	grant := grantTo(t, "auditor", name)
	newRobot(t, responsible(nil, name))
	if by, _ := usedBy(t, id); !slices.Contains(by, "grant") || !slices.Contains(by, "service_account") || len(by) != 2 {
		t.Errorf("used by %q, want a grant and a service account", by)
	}
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
	if by, _ := usedBy(t, id); !slices.Equal(by, []string{"service_account"}) {
		t.Errorf("used by %q, want only a service account", by)
	}
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusConflict, "in_use")

	directory := unique("directory")
	grantTo(t, "auditor", directory)
	for _, name := range []string{"local:everyone", directory} {
		if by, managed := usedBy(t, groupID(t, name)); managed {
			t.Errorf("%s can never be deleted, but says used_by %q", name, by)
		}
	}
}

func TestAGroupSaysThatAReleaseUsesIt(t *testing.T) {
	need(t, "getGroup")
	id, name := localGroup(t)
	release := released(t, newPerson(t, "submitter"), newPerson(t, "releaser"), content(verdictClean), audience(name))
	if by, _ := usedBy(t, id); !slices.Equal(by, []string{"release"}) {
		t.Errorf("used by %q, want a release", by)
	}
	call(t, admin, "POST", "/api/v1/releases/"+release+"/revoke", map[string]any{"reason": "Over"}).want(t, http.StatusOK)
	if by, managed := usedBy(t, id); !managed || len(by) > 0 {
		t.Errorf("used by %q after the release was revoked, want nothing", by)
	}
}
