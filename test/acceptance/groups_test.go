package acceptance

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func (r reply) names(field string) []string {
	var all []string
	list, _ := r.at(field).([]any)
	for _, g := range list {
		all = append(all, g.(map[string]any)["name"].(string))
	}
	return all
}

func (p person) can(t *testing.T, permission string) bool {
	t.Helper()
	all, _ := call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).at("permissions").([]any)
	return slices.Contains(all, any(permission))
}

// localGroup creates a group of Packstation.
func localGroup(t *testing.T) (id, name string) {
	t.Helper()
	name = "local:" + unique("group")
	return call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": name}).want(t, http.StatusCreated).str("id"), name
}

// addTo adds a member, named by user_id or group, and returns its path.
func addTo(t *testing.T, group, by, member string) string {
	t.Helper()
	path := "/api/v1/groups/" + group + "/members"
	return path + "/" + call(t, admin, "POST", path, map[string]any{by: member}).want(t, http.StatusCreated).str("id")
}

func grantTo(t *testing.T, role, group string) (path string) {
	t.Helper()
	return "/api/v1/grants/" + call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": role, "group": group}).want(t, http.StatusCreated).str("id")
}

// Otherwise whoever manages the groups of the provider could put someone into a group of Packstation.
func TestATokenCannotNameAGroupOfPackstation(t *testing.T) {
	_, name := localGroup(t)
	grantTo(t, "auditor", name)
	for _, claim := range []string{name, strings.ToUpper(name), " " + name, "Local" + strings.TrimPrefix(name, "local"), "service:" + unique("x")} {
		other := unique("group")
		p := person{sub: unique("person"), name: "P", groups: []string{claim, other}}
		if p.can(t, "audit:read") {
			t.Errorf("%q in a token gives the role of the group", claim)
		}
		if got := call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).names("groups"); slices.ContainsFunc(got, func(g string) bool { return g != other && g != "local:everyone" }) {
			t.Errorf("%q: the groups are %q, want only %q", claim, got, other)
		}
	}
	for _, unknown := range []string{"local:" + unique("unknown"), "service:" + unique("x"), strings.ToUpper(name)} {
		call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": unknown}).want(t, http.StatusUnprocessableEntity)
	}
}

func TestAMemberHasTheRolesOfTheGroupUntilRemoved(t *testing.T) {
	id, name := localGroup(t)
	grantTo(t, "auditor", name)
	user, inDirectory, stranger := newPerson(t), member(unique("directory")), newPerson(t)
	for _, c := range []struct {
		who       person
		by, value string
	}{{user, "user_id", user.id(t)}, {inDirectory, "group", inDirectory.groups[0]}} {
		if c.who.can(t, "audit:read") {
			t.Errorf("%s: has the role before joining", c.by)
		}
		path := addTo(t, id, c.by, c.value)
		if !c.who.can(t, "audit:read") {
			t.Errorf("%s: a member does not have the role", c.by)
		}
		call(t, admin, "DELETE", path, nil).want(t, http.StatusNoContent)
		if c.who.can(t, "audit:read") {
			t.Errorf("%s: a former member still has the role", c.by)
		}
	}
	addTo(t, id, "user_id", user.id(t))
	if stranger.can(t, "audit:read") {
		t.Error("somebody who is not a member has the role")
	}
}

func TestAFormerMemberCannotDownload(t *testing.T) {
	id, name := localGroup(t)
	p := newPerson(t)
	path := addTo(t, id, "user_id", p.id(t))
	release := released(t, newPerson(t, "submitter"), newPerson(t, "releaser"), content(verdictClean), audience(name))
	download(t, p, release).want(t, http.StatusOK)
	call(t, admin, "DELETE", path, nil).want(t, http.StatusNoContent)
	download(t, p, release).want(t, http.StatusNotFound)
}

// Otherwise nobody could tell who is in a group.
func TestAGroupOfPackstationIsNoMember(t *testing.T) {
	id, _ := localGroup(t)
	_, other := localGroup(t)
	for _, name := range []string{other, "local:everyone"} {
		call(t, admin, "POST", "/api/v1/groups/"+id+"/members", map[string]any{"group": name}).want(t, http.StatusUnprocessableEntity)
	}
}

func TestEveryoneCanOnlySubmit(t *testing.T) {
	anyone := newPerson(t)
	if anyone.can(t, "submissions:create") {
		t.Error("a new user can upload before anyone allowed it")
	}
	for role := range roles {
		if role != "submitter" {
			call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": role, "group": "local:everyone"}).want(t, http.StatusUnprocessableEntity)
		}
	}
	grant := grantTo(t, "submitter", "local:everyone")
	can := anyone.can(t, "submissions:create")
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent) // before anything can stop the test: it is for all users
	if !can {
		t.Error("the default role has no effect")
	}
	if anyone.can(t, "submissions:create") {
		t.Error("the default role stays after it was removed")
	}

	found := call(t, admin, "GET", "/api/v1/groups?q=local:everyone", nil).want(t, http.StatusOK).at("items").([]any)
	if len(found) != 1 {
		t.Fatalf("got %v, want the group of everyone", found)
	}
	path := "/api/v1/groups/" + found[0].(map[string]any)["id"].(string)
	call(t, admin, "DELETE", path, nil).want(t, http.StatusConflict)
	call(t, admin, "POST", path+"/members", map[string]any{"user_id": anyone.id(t)}).want(t, http.StatusConflict)
}

func TestAGroupInUseCannotBeDeleted(t *testing.T) {
	id, name := localGroup(t)
	p := newPerson(t)
	addTo(t, id, "user_id", p.id(t))
	path := "/api/v1/groups/" + id
	grant := grantTo(t, "auditor", name)
	call(t, admin, "DELETE", path, nil).want(t, http.StatusConflict, "in_use")
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
	call(t, admin, "DELETE", path, nil).want(t, http.StatusNoContent)

	if got := call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).names("groups"); slices.Contains(got, name) {
		t.Errorf("still in the deleted group: %q", got)
	}
	// An old release or event may name it, and must not mean another group.
	call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": name}).want(t, http.StatusUnprocessableEntity)
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": name}).want(t, http.StatusUnprocessableEntity)
}

func TestAGroupOfAReleaseCannotBeDeleted(t *testing.T) {
	id, name := localGroup(t)
	releaser := newPerson(t, "releaser")
	release := released(t, newPerson(t, "submitter"), releaser, content(verdictClean), audience(name))
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusConflict, "in_use")
	call(t, releaser, "POST", "/api/v1/releases/"+release+"/revoke", map[string]any{"reason": "Over"}).want(t, http.StatusOK)
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusNoContent)
}

func TestMembersAreAudited(t *testing.T) {
	boss, p := newPerson(t, "admin"), newPerson(t)
	id, name := localGroup(t)
	path := "/api/v1/groups/" + id + "/members"
	member := call(t, boss, "POST", path, map[string]any{"user_id": p.id(t)}).want(t, http.StatusCreated).str("id")
	call(t, boss, "DELETE", path+"/"+member, nil).want(t, http.StatusNoContent)
	var got []string
	for _, e := range call(t, admin, "GET", "/api/v1/events?actor_id="+boss.id(t), nil).want(t, http.StatusOK).at("items").([]any) {
		e := e.(map[string]any)
		details, _ := e["details"].(map[string]any)
		if details["group"] == name && details["member_user_id"] == p.id(t) {
			got = append(got, e["action"].(string))
		}
	}
	if !slices.Equal(got, []string{"group.remove_member", "group.add_member"}) {
		t.Errorf("events %q", got)
	}
}

// Otherwise a denied group gets a file through another group.
func TestADeniedGroupIsNotReachedThroughAnother(t *testing.T) {
	id, local := localGroup(t)
	_, unrelated := localGroup(t)
	denied, allowed := unique("denied"), unique("allowed")
	addTo(t, id, "group", denied)
	for _, rule := range []struct {
		group string
		no    []string
		yes   []string
	}{
		{denied, []string{denied, local, "local:everyone"}, []string{unrelated, allowed}},
		{local, []string{denied, local, "local:everyone"}, []string{unrelated, allowed}},
	} {
		t.Run(rule.group, func(t *testing.T) {
			setPolicy(t, policyHead+"rules:\n  - name: never\n    audienceGroups: [\""+rule.group+"\"]\n    release: deny\ndefault: approval\n")
			by := newPerson(t, "submitter")
			for _, group := range rule.no {
				settle(t, ask(t, by, audience(allowed, group), content(verdictClean)), "REJECTED")
			}
			settle(t, ask(t, by, audience(rule.yes...), content(verdictClean)), "PENDING_RELEASE")
		})
	}
}

// A rule that permits a group says nothing about the other groups its members are in.
func TestAPermittedGroupDoesNotPermitAnother(t *testing.T) {
	id, local := localGroup(t)
	permitted := unique("permitted")
	addTo(t, id, "group", permitted)
	setPolicy(t, policyHead+"rules:\n  - name: free\n    audienceGroups: ["+permitted+"]\n    destinations: [central]\n    release: automatic\ndefault: approval\n")
	by := newPerson(t, "submitter")
	settle(t, ask(t, by, audience(permitted), content(verdictClean)), "RELEASED")
	settle(t, ask(t, by, audience(local), content(verdictClean)), "PENDING_RELEASE")
}

// Only the name in the token decides who is in a group.
func TestADisplayNameGivesNoRole(t *testing.T) {
	name, shown := unique("id"), "Team "+unique("x")
	id := call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": name, "display_name": shown}).want(t, http.StatusCreated).str("id")
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": name}).want(t, http.StatusCreated)
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": shown}).want(t, http.StatusUnprocessableEntity)
	for _, taken := range []string{shown, strings.ToUpper(shown), name} {
		call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": unique("id"), "display_name": taken}).want(t, http.StatusUnprocessableEntity)
	}

	stranger := person{sub: unique("person"), name: "S", groups: []string{shown}}
	if stranger.can(t, "audit:read") {
		t.Error("a group that is called like the display name of another one has its role")
	}
	if got := call(t, admin, "GET", "/api/v1/groups?q="+name, nil).want(t, http.StatusOK).at("items").([]any); len(got) != 1 || got[0].(map[string]any)["display_name"] != nil {
		t.Errorf("two groups are shown with the same name: %v", got)
	}

	if got := call(t, admin, "PATCH", "/api/v1/groups/"+id, map[string]any{"display_name": "Other " + unique("x")}).want(t, http.StatusOK).str("name"); got != name {
		t.Errorf("another display name changed the name to %q", got)
	}
	if member := (person{sub: unique("person"), name: "M", groups: []string{name}}); !member.can(t, "audit:read") {
		t.Error("another display name took the role from the members")
	}
}

// An admin finds a typing error by it.
func TestAGroupIsSeenWithTheFirstToken(t *testing.T) {
	name := unique("group")
	call(t, admin, "POST", "/api/v1/groups", map[string]any{"name": name}).want(t, http.StatusCreated)
	for _, want := range []bool{false, true} {
		got := call(t, admin, "GET", "/api/v1/groups?q="+name, nil).want(t, http.StatusOK).at("items").([]any)
		if len(got) != 1 || got[0].(map[string]any)["seen"] != want {
			t.Errorf("got %v, want one group with seen %v", got, want)
		}
		call(t, member(name), "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	}
}

// The provider sends the name, so it can pretend to be a user of another source.
func TestTheSourceOfAUserIsNotTheirName(t *testing.T) {
	p := person{sub: unique("person"), name: "local:" + unique("admin"), email: "local@example.org"}
	if got := call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).at("source"); got != idp.server.URL {
		t.Errorf("me: the source is %v, want the issuer", got)
	}
	found := call(t, admin, "GET", "/api/v1/users?q="+p.name, nil).want(t, http.StatusOK).at("items").([]any)
	if len(found) != 1 || found[0].(map[string]any)["source"] != idp.server.URL {
		t.Errorf("search: got %v, want one user with the issuer as the source", found)
	}
}

// An ID in the field for a name would be saved as a group that never exists, for example as the group responsible for an account.
func TestAnIDIsNoGroupName(t *testing.T) {
	id, _ := localGroup(t)
	other, _ := localGroup(t)
	for path, body := range map[string]map[string]any{
		"/api/v1/grants":                       {"role": "auditor", "group": id},
		"/api/v1/groups/" + other + "/members": {"group": id},
		"/api/v1/service-accounts":             {"name": unique("robot"), "responsible": responsible([]string{}, id)},
	} {
		call(t, admin, "POST", path, body).want(t, http.StatusUnprocessableEntity)
	}
	limited := map[string]any{"role": "releaser", "group": unique("team"), "uploads_from": map[string]any{"groups": []string{id}, "users": []string{}}}
	call(t, admin, "POST", "/api/v1/grants", limited).want(t, http.StatusUnprocessableEntity)
	// A directory can have a group with such a name.
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": "grp_" + unique("ops")}).want(t, http.StatusCreated)
}
