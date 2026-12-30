package acceptance

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// robot is a service account with one token.
type robot struct{ id, name, token, tokenID string }

func responsible(users []string, groups ...string) map[string]any {
	return map[string]any{"users": users, "groups": append([]string{}, groups...)}
}

func newRobot(t *testing.T, who map[string]any) robot {
	t.Helper()
	name := unique("robot")
	id := call(t, admin, "POST", "/api/v1/service-accounts", map[string]any{"name": name, "responsible": who}).want(t, http.StatusCreated).str("id")
	r := robot{id: id, name: name}
	r.token, r.tokenID = newToken(t, id)
	return r
}

func newToken(t *testing.T, account string, more ...any) (value, id string) {
	t.Helper()
	body := map[string]any{"name": "pipeline"}
	for pair := range slices.Chunk(more, 2) {
		body[pair[0].(string)] = pair[1]
	}
	r := call(t, admin, "POST", "/api/v1/service-accounts/"+account+"/tokens", body).want(t, http.StatusCreated)
	return r.str("value"), r.str("id")
}

func (r robot) call(t *testing.T, method, path string, body any, headers ...string) reply {
	t.Helper()
	return send(t, r.token, method, path, body, headers...)
}

func (r robot) can(t *testing.T, permission string) bool {
	t.Helper()
	return slices.Contains(r.call(t, "GET", "/api/v1/me", nil).want(t, http.StatusOK).texts("permissions"), permission)
}

func (r robot) grant(t *testing.T, role string) {
	t.Helper()
	call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": role, "user_id": r.id}).want(t, http.StatusCreated)
}

func TestAServiceAccountIsItsOwnUser(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	me := r.call(t, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	if me.str("id") != r.id || me.str("source") != "service" || me.str("name") != r.name || len(me.texts("permissions")) != 0 {
		t.Errorf("a new service account is %s", me.body)
	}
	// Someone at the provider with this name is somebody else.
	for _, p := range []person{{sub: r.name, name: r.name}, {sub: "service:" + r.name, name: "service:" + r.name}, {sub: r.id, name: r.name}} {
		if p.id(t) == r.id {
			t.Errorf("the user %q of the provider is the service account", p.sub)
		}
	}

	r.grant(t, "auditor")
	if !r.can(t, "audit:read") {
		t.Error("a grant to the account has no effect")
	}
	group, name := localGroup(t)
	grantTo(t, "submitter", name)
	membership := addTo(t, group, "user_id", r.id)
	if !r.can(t, "submissions:create") {
		t.Error("the account does not have the role of its group")
	}
	call(t, admin, "DELETE", membership, nil).want(t, http.StatusNoContent)
	if r.can(t, "submissions:create") {
		t.Error("the account keeps the role of a group that it left")
	}
	r.call(t, "GET", "/api/v1/session", nil).want(t, http.StatusNotFound)
}

// What every person may do is not meant for a build job.
func TestAServiceAccountIsNotEveryone(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	grant := grantTo(t, "submitter", "local:everyone")
	can, groups := r.can(t, "submissions:create"), r.call(t, "GET", "/api/v1/me", nil).names("groups")
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
	if can || slices.Contains(groups, "local:everyone") {
		t.Errorf("the account has the default role: %v, groups %q", can, groups)
	}
}

// Otherwise a person could upload a file and release it with the token of an account they look after.
func TestAServiceAccountCannotRelease(t *testing.T) {
	for _, role := range []string{"releaser", "admin"} {
		r := newRobot(t, responsible(nil, unique("team")))
		r.grant(t, role)
		if r.can(t, "submissions:release") || !r.can(t, "submissions:reject") || !r.can(t, "releases:revoke") {
			t.Errorf("a service account with the role %s has the wrong permissions", role)
		}
		if a := r.call(t, "POST", "/api/v1/submissions/sub_DoesNotExist/release", map[string]any{}); a.status != http.StatusForbidden && a.status != http.StatusNotFound {
			t.Errorf("%s: the attempt to release gives %d", role, a.status)
		}
	}
	r := newRobot(t, responsible(nil, unique("team")))
	r.grant(t, ownReleaser(t))
	r.grant(t, customRole(t, "policy:manage", "policy:automatic-release"))
	if r.can(t, "submissions:release-own") || r.can(t, "submissions:release") || r.can(t, "policy:automatic-release") {
		t.Error("the account can release with a custom role")
	}
	r = newRobot(t, responsible(nil, unique("team")))
	group, name := localGroup(t)
	p := newPerson(t)
	addTo(t, group, "user_id", r.id)
	addTo(t, group, "user_id", p.id(t))
	grantTo(t, ownReleaser(t), name)
	if r.can(t, "submissions:release-own") || r.can(t, "submissions:release") {
		t.Error("the account can release through a group")
	}
	if !r.can(t, "submissions:reject") || !p.can(t, "submissions:release-own") {
		t.Error("the other rights of the group are missing")
	}
	if got := overview(t, r.id).texts("permissions"); slices.Contains(got, "submissions:release-own") || slices.Contains(got, "submissions:release") {
		t.Error("the overview shows a right that the account does not have")
	}
}

// The value appears once. Whoever can read lists, events or repeated answers later must not find it.
func TestATokenIsShownOnce(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	tokens := "/api/v1/service-accounts/" + r.id + "/tokens"
	r.grant(t, "auditor")
	r.call(t, "GET", "/api/v1/events", nil).want(t, http.StatusOK)
	secret := strings.TrimPrefix(r.token, "pks_")
	for _, path := range []string{tokens, "/api/v1/service-accounts/" + r.id, "/api/v1/service-accounts?limit=200", "/api/v1/users/" + r.id + "/access", "/api/v1/events?limit=200"} {
		if body := string(call(t, admin, "GET", path, nil).want(t, http.StatusOK).body); strings.Contains(body, secret) || strings.Contains(body, secret[:12]) {
			t.Errorf("%s shows the token", path)
		}
	}
	call(t, admin, "POST", tokens, map[string]any{"name": "again"}, "Idempotency-Key", unique("key")).want(t, http.StatusBadRequest)
	other, _ := newToken(t, r.id)
	if other == r.token || len(secret) < 43 {
		t.Errorf("the tokens %q and %q are not random enough", r.token, other)
	}
}

func TestARefusedTokenDoesNotSayWhy(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	account := "/api/v1/service-accounts/" + r.id
	revoked, revokedID := newToken(t, r.id)
	call(t, admin, "DELETE", account+"/tokens/"+revokedID, nil).want(t, http.StatusNoContent)
	call(t, admin, "DELETE", account+"/tokens/"+revokedID, nil).want(t, http.StatusNoContent)
	expired, _ := newToken(t, r.id, "expires_at", time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano))
	elsewhere, _ := newToken(t, r.id, "networks", []string{"192.0.2.0/24", "2001:db8::/32"})
	here, _ := newToken(t, r.id, "networks", []string{"192.0.2.0/24", "127.0.0.0/8", "::1/128"})
	off := newRobot(t, responsible(nil, unique("team")))
	turn := func(disabled bool) {
		call(t, admin, "PATCH", "/api/v1/service-accounts/"+off.id, map[string]any{"disabled": disabled}).want(t, http.StatusOK)
	}
	send(t, off.token, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	turn(true)
	time.Sleep(time.Second)

	var first string
	for what, token := range map[string]string{
		"unknown": "pks_" + strings.Repeat("A", 43), "changed": r.token[:len(r.token)-2] + "xx", "longer": r.token + "A", "in capitals": strings.ToUpper(r.token), "only the prefix": "pks_",
		"without the prefix": strings.TrimPrefix(r.token, "pks_"), "revoked": revoked, "expired": expired, "from another network": elsewhere, "of an account that is off": off.token,
	} {
		a := send(t, token, "GET", "/api/v1/me", nil, "X-Forwarded-For", "192.0.2.7")
		answer := a.str("code") + a.str("message") + a.header.Get("WWW-Authenticate")
		if first == "" {
			first = answer
		}
		if a.status != http.StatusUnauthorized || answer != first {
			t.Errorf("a token that is %s: got %d %q, want 401 %q", what, a.status, answer, first)
		}
	}
	send(t, here, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
	r.call(t, "GET", "/api/v1/me", nil).want(t, http.StatusOK) // the others are not concerned
	turn(false)
	send(t, off.token, "GET", "/api/v1/me", nil).want(t, http.StatusOK)
}

func TestATokenEndsWithinAYear(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	path := "/api/v1/service-accounts/" + r.id + "/tokens"
	for what, more := range map[string]map[string]any{
		"two years":       {"expires_at": time.Now().AddDate(2, 0, 0).UTC().Format(time.RFC3339)},
		"in the past":     {"expires_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
		"another place":   {"destination": "nowhere"},
		"no network":      {"networks": []string{"everywhere"}},
		"an empty list":   {"networks": []string{}},
		"a wrong network": {"networks": []string{"10.0.0.0/33"}},
	} {
		more["name"] = "x"
		if a := call(t, admin, "POST", path, more); a.status != http.StatusUnprocessableEntity {
			t.Errorf("%s: got %d %.200s, want 422", what, a.status, a.body)
		}
	}
	end, err := time.Parse(time.RFC3339, call(t, admin, "GET", path, nil).want(t, http.StatusOK).items()[0].(map[string]any)["expires_at"].(string))
	if days := time.Until(end).Hours() / 24; err != nil || days < 89 || days > 91 {
		t.Errorf("without a date, a token lasts %.1f days, want 90 (%v)", days, err)
	}
}

func TestSomebodyIsResponsible(t *testing.T) {
	other := newRobot(t, responsible(nil, unique("team")))
	account := "/api/v1/service-accounts/" + other.id
	for what, who := range map[string]any{
		"nobody": map[string]any{}, "empty lists": responsible([]string{}), "an unknown user": responsible([]string{"usr_DoesNotExist"}), "an unknown local group": responsible(nil, "local:"+unique("unknown")),
		"everyone": responsible(nil, "local:everyone"), "a service account": responsible([]string{other.id}), "a service account and a person": responsible([]string{other.id, admin.id(t)}),
	} {
		if r := call(t, admin, "POST", "/api/v1/service-accounts", map[string]any{"name": unique("robot"), "responsible": who}); r.status != http.StatusUnprocessableEntity {
			t.Errorf("%s: got %d %.200s, want 422", what, r.status, r.body)
		}
		if r := call(t, admin, "PATCH", account, map[string]any{"responsible": who}); r.status != http.StatusUnprocessableEntity {
			t.Errorf("a change to %s: got %d %.200s, want 422", what, r.status, r.body)
		}
	}
	id, name := localGroup(t)
	call(t, admin, "PATCH", account, map[string]any{"responsible": responsible(nil, name)}).want(t, http.StatusOK)
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusConflict, "in_use")
}

func TestANameOfAServiceAccountIsUsedOnce(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	create := func(name string) reply {
		return call(t, admin, "POST", "/api/v1/service-accounts", map[string]any{"name": name, "responsible": responsible(nil, unique("team"))})
	}
	create(r.name).want(t, http.StatusConflict, "already_exists")
	call(t, admin, "PATCH", "/api/v1/service-accounts/"+r.id, map[string]any{"disabled": true}).want(t, http.StatusOK)
	create(r.name).want(t, http.StatusConflict, "already_exists")
	for _, name := range []string{"", "Robot", "ro bot", "-robot", "service:robot", "r\u00f6bot", "robot\n", strings.Repeat("a", 65)} {
		if a := create(name); a.status != http.StatusUnprocessableEntity {
			t.Errorf("the name %q: got %d, want 422", name, a.status)
		}
	}
}

func TestWhatAServiceAccountDoesIsAudited(t *testing.T) {
	r := newRobot(t, responsible(nil, unique("team")))
	r.grant(t, "admin")
	group := r.call(t, "POST", "/api/v1/groups", map[string]any{"name": "local:" + unique("group")}).want(t, http.StatusCreated).str("name")
	call(t, admin, "DELETE", "/api/v1/service-accounts/"+r.id+"/tokens/"+r.tokenID, nil).want(t, http.StatusNoContent)
	r.call(t, "GET", "/api/v1/me", nil).want(t, http.StatusUnauthorized)
	call(t, admin, "PATCH", "/api/v1/service-accounts/"+r.id, map[string]any{"disabled": true}).want(t, http.StatusOK)

	auditor := newPerson(t, "auditor")
	found := false
	for _, e := range call(t, auditor, "GET", "/api/v1/events?action=group.create&actor_id="+r.id, nil).want(t, http.StatusOK).items() {
		e := e.(map[string]any)
		d, _ := e["details"].(map[string]any)
		found = found || d["group"] == group && e["client_id"] == r.tokenID && e["actor"].(map[string]any)["source"] == "service"
	}
	if !found {
		t.Error("the event does not name the account and its token")
	}
	for action, key := range map[string][2]string{
		"service_account.create": {"user_id", r.id}, "service_account.disable": {"user_id", r.id}, "token.create": {"token_id", r.tokenID}, "token.revoke": {"token_id", r.tokenID},
	} {
		if !slices.ContainsFunc(call(t, auditor, "GET", "/api/v1/events?limit=200&action="+action, nil).want(t, http.StatusOK).items(), func(e any) bool {
			d, _ := e.(map[string]any)["details"].(map[string]any)
			return d[key[0]] == key[1]
		}) {
			t.Errorf("%s is not audited", action)
		}
	}
}

// Otherwise a releaser could upload through automation and release the file alone.
func TestAnUploadOfAutomationCountsAsOwn(t *testing.T) {
	need(t, "uploadContent", "releaseSubmission")
	team, later := unique("team"), unique("later")
	inTeam, inLater, stranger, named := newPerson(t, "releaser"), newPerson(t, "releaser"), newPerson(t, "releaser"), newPerson(t, "releaser")
	inTeam.groups, inLater.groups = append(inTeam.groups, team), append(inLater.groups, later)
	alone := newPerson(t)
	alone.groups = []string{team}
	r := newRobot(t, responsible([]string{named.id(t)}, team))
	r.grant(t, "submitter")
	file := func() string {
		id := r.call(t, "POST", "/api/v1/submissions", map[string]any{"filename": "build.tar"}).want(t, http.StatusCreated).str("id")
		r.call(t, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
		reach(t, stranger, id, "PENDING_RELEASE")
		return id
	}
	call(t, stranger, "GET", "/api/v1/submissions", nil).want(t, http.StatusOK) // skips while there are no uploads
	first := file()
	releasable := func(p person) bool {
		return slices.Contains(every(t, p, "/api/v1/submissions?releasable=true&limit=200"), first)
	}
	refused := func(what string, p person) {
		t.Helper()
		if a := release(t, p, first, audience("everyone"), "reason", "Urgent"); a.status != http.StatusForbidden || a.str("code") != "own_upload" {
			t.Errorf("%s: got %d %.200s, want 403 own_upload", what, a.status, a.body)
		}
		if releasable(p) {
			t.Errorf("%s: the file is listed as releasable", what)
		}
	}
	refused("a responsible user", named)
	refused("a member of a responsible group", inTeam)
	call(t, admin, "PATCH", "/api/v1/service-accounts/"+r.id, map[string]any{"responsible": responsible(nil, later)}).want(t, http.StatusOK)
	refused("a user who was responsible at the upload", named)
	refused("a member of the group at the upload", inTeam)
	refused("a member of the group of now", inLater)

	// Being responsible gives no rights.
	call(t, alone, "GET", "/api/v1/submissions/"+first, nil).want(t, http.StatusNotFound)
	call(t, alone, "POST", "/api/v1/submissions/"+first+"/cancel", nil).want(t, http.StatusNotFound)

	group := unique("break-glass")
	inTeam.groups = append(inTeam.groups, group)
	grantTo(t, ownReleaser(t), group)
	if !releasable(inTeam) || !releasable(stranger) {
		t.Error("the file is not releasable for those who can release it")
	}
	release(t, inTeam, first, audience("everyone"), "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid") // no reason
	release(t, inTeam, first, audience("everyone"), "reason", "Outage").want(t, http.StatusAccepted)
	release(t, stranger, file(), audience("everyone")).want(t, http.StatusAccepted)
}
