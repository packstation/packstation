package acceptance

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

func (r reply) texts(field string) []string {
	var all []string
	list, _ := r.at(field).([]any)
	for _, v := range list {
		all = append(all, v.(string))
	}
	slices.Sort(all)
	return all
}

func overview(t *testing.T, id string) reply {
	t.Helper()
	return call(t, admin, "GET", "/api/v1/users/"+id+"/access", nil).want(t, http.StatusOK)
}

// An admin who checks the access of somebody relies on this page to be complete.
func TestTheAccessOfAUserIsWhatTheyCanDo(t *testing.T) {
	p := newPerson(t, "submitter")
	leads := unique("leads")
	p.groups = append(p.groups, leads)
	id := p.id(t)
	local, name := localGroup(t)
	membership := addTo(t, local, "group", leads)
	auditor := grantTo(t, "auditor", name)
	finance := unique("finance")
	limit := limitTo(t, leads, from(finance))
	ended := "/api/v1/grants/" + call(t, admin, "POST", "/api/v1/grants", map[string]any{
		"role": "security_officer", "group": leads, "expires_at": time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano),
	}).want(t, http.StatusCreated).str("id")
	other := grantTo(t, "admin", unique("group"))
	eventually(t, "the grant ended", func() bool { return !p.can(t, "forms:manage") })

	check := func(what string) (grants []string) {
		t.Helper()
		o, me := overview(t, id), call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
		if a, b := o.texts("permissions"), me.texts("permissions"); !slices.Equal(a, b) {
			t.Errorf("%s: the overview has the permissions %q, the user %q", what, a, b)
		}
		a, b := o.names("groups"), me.names("groups")
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(a, b) {
			t.Errorf("%s: groups are %q in the overview and %q for the user", what, a, b)
		}
		if a, b := o.limits(t), me.limits(t); !slices.Equal(a, b) {
			t.Errorf("%s: the limits are %q in the overview and %q for the user", what, a, b)
		}
		list, _ := o.at("grants").([]any)
		for _, g := range list {
			grants = append(grants, "/api/v1/grants/"+g.(map[string]any)["id"].(string))
		}
		return grants
	}
	grants := check("with all grants")
	if len(grants) != 3 || !slices.Contains(grants, auditor) || !slices.Contains(grants, limit) || slices.Contains(grants, ended) || slices.Contains(grants, other) {
		t.Errorf("the grants are %q, want the submitter grant, %s and %s", grants, auditor, limit)
	}
	if got, want := overview(t, id).limits(t), []string{releaserLimit(finance)}; !slices.Equal(got, want) {
		t.Errorf("the overview has the limits %q, want %q", got, want)
	}
	call(t, admin, "DELETE", membership, nil).want(t, http.StatusNoContent)
	if o := overview(t, id); slices.Contains(o.texts("permissions"), "audit:read") {
		t.Error("a former member still has the role of the group in the overview")
	}
	if grants := check("without the membership"); slices.Contains(grants, auditor) {
		t.Error("the grant of a group that the user left is listed")
	}
}

func TestOnlyAnAdminSeesTheAccessOfUsers(t *testing.T) {
	other := newPerson(t, "submitter").id(t)
	for _, role := range []string{"submitter", "releaser", "auditor", "security_officer", ownReleaser(t)} {
		p := newPerson(t, role)
		for _, id := range []string{other, p.id(t)} {
			call(t, p, "GET", "/api/v1/users/"+id+"/access", nil).want(t, http.StatusForbidden, "forbidden")
		}
	}
}

// Packstation remembers the groups of the newest token to show them. They must not give rights to another token.
func TestRememberedGroupsGiveNoRights(t *testing.T) {
	p := newPerson(t, "auditor")
	id := p.id(t)
	old := p.claims()
	old["groups"], old["iat"] = []string{}, time.Now().Add(-10*time.Minute).Unix()
	me := send(t, idp.token(old), "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	if got := me.texts("permissions"); len(got) != 0 {
		t.Errorf("a token without groups has the permissions %q", got)
	}
	send(t, idp.token(old), "GET", "/api/v1/events", nil).want(t, http.StatusForbidden)
	if got := overview(t, id).names("groups"); !slices.Contains(got, p.groups[0]) {
		t.Errorf("an older token replaced the groups: %q", got)
	}
}

func TestTheRolesAreListedAsTheyWork(t *testing.T) {
	got := map[string][]string{}
	for _, item := range call(t, newPerson(t), "GET", "/api/v1/roles", nil).want(t, http.StatusOK).items() {
		role := item.(map[string]any)
		for _, p := range role["permissions"].([]any) {
			got[role["id"].(string)] = append(got[role["id"].(string)], p.(string))
		}
	}
	for name := range got { // whoever lists them cannot see custom roles
		if _, ok := roles[name]; !ok {
			t.Errorf("there is a default role %q", name)
		}
	}
	for name, want := range roles {
		slices.Sort(got[name])
		if want = slices.Sorted(slices.Values(want)); !slices.Equal(got[name], want) {
			t.Errorf("role %q is listed with %q, want %q", name, got[name], want)
		}
	}
}
