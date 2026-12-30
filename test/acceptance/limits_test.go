package acceptance

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func from(groups ...string) map[string]any { return map[string]any{"groups": groups} }

// limitTo makes the group a releaser for these uploads only and returns the path of the grant.
func limitTo(t *testing.T, group string, uploads map[string]any) string {
	t.Helper()
	body := map[string]any{"role": "releaser", "group": group, "uploads_from": uploads}
	return "/api/v1/grants/" + call(t, admin, "POST", "/api/v1/grants", body).want(t, http.StatusCreated).str("id")
}

// limited returns a releaser for these uploads only.
func limited(t *testing.T, uploads map[string]any, roles ...string) person {
	t.Helper()
	p := newPerson(t, roles...)
	group := unique("leads")
	limitTo(t, group, uploads)
	p.groups = append(p.groups, group)
	return p
}

func uploaderIn(t *testing.T, group string) person {
	t.Helper()
	p := newPerson(t, "submitter")
	p.groups = append(p.groups, group)
	return p
}

// openStates are the states of files that somebody or something still has to work on. Only these can be counted.
var openStates = []string{"RECEIVING", "QUARANTINED", "INSPECTING", "INSPECTION_FAILED", "EVALUATING", "PENDING_RELEASE", "RELEASING", "RELEASE_FAILED"}

// sees tells whether a file exists for a person. The file, the lists and the counts must agree.
func sees(t *testing.T, who person, id string) bool {
	t.Helper()
	r := call(t, who, "GET", "/api/v1/submissions/"+id, nil)
	listed := every(t, who, "/api/v1/submissions?limit=200")
	if is := slices.Contains(listed, id); is != (r.status == http.StatusOK) {
		t.Errorf("%s: listed %v, but reading it gives %d", id, is, r.status)
	}
	compare := func() (n, open int) {
		return counted(t, who, ""), len(every(t, who, "/api/v1/submissions?limit=200&state="+strings.Join(openStates, "&state=")))
	}
	n, open := compare()
	if n != open { // a file can leave the open states between the two requests
		n, open = compare()
	}
	if n != open {
		t.Errorf("counted %d open files, but %d are listed", n, open)
	}
	return r.status == http.StatusOK
}

// A large site has millions of closed files. Counting them would take too long for some people, so nobody can.
func TestOnlyOpenFilesAreCounted(t *testing.T) {
	releaser := newPerson(t, "releaser")
	for _, releasable := range []string{"", "&releasable=true"} {
		for _, closed := range []string{"RELEASED", "REJECTED", "CANCELLED", "REVOKED", "EXPIRED"} {
			for _, query := range []string{"?state=" + closed, "?state=PENDING_RELEASE&state=" + closed} {
				if r := call(t, releaser, "GET", "/api/v1/submissions/counts"+query+releasable, nil); r.status != http.StatusBadRequest {
					t.Errorf("%s%s: %d %.200s, want 400", query, releasable, r.status, r.body)
				}
			}
		}
		counts, _ := call(t, releaser, "GET", "/api/v1/submissions/counts?"+strings.TrimPrefix(releasable, "&"), nil).want(t, http.StatusOK).at("counts").(map[string]any)
		if got := slices.Sorted(maps.Keys(counts)); !slices.Equal(got, slices.Sorted(slices.Values(openStates))) {
			t.Errorf("without a state%s: %v, want all open ones", releasable, got)
		}
	}
}

func counted(t *testing.T, who person, query string) int {
	t.Helper()
	counts, _ := call(t, who, "GET", "/api/v1/submissions/counts"+query, nil).want(t, http.StatusOK).at("counts").(map[string]any)
	sum := 0.0
	for _, n := range counts {
		sum += n.(float64)
	}
	return int(sum)
}

func TestAFileOutsideTheLimitDoesNotExist(t *testing.T) {
	finance, lab := unique("finance"), unique("lab")
	releaser, everyones := limited(t, from(finance)), newPerson(t, "releaser")
	inside, waiting := upload(t, uploaderIn(t, finance), content(verdictClean)), upload(t, uploaderIn(t, lab), content(verdictClean))
	rel := released(t, uploaderIn(t, lab), everyones, content(verdictClean), audience(unique("group")))
	reach(t, everyones, waiting, "PENDING_RELEASE")

	for _, op := range operations() {
		real := strings.NewReplacer("sub_DoesNotExist", waiting, "rel_DoesNotExist", rel).Replace(op.path)
		if real == op.path || !isBuilt(t, op) {
			continue
		}
		hidden, missing := call(t, releaser, op.method, real, map[string]any{}), call(t, releaser, op.method, op.path, map[string]any{})
		if hidden.status != http.StatusNotFound || hidden.str("code") != missing.str("code") || hidden.str("message") != missing.str("message") {
			t.Errorf("%s: a file outside the limit gives %d %.200s, a missing one %d %.200s", op.id, hidden.status, hidden.body, missing.status, missing.body)
		}
	}
	if slices.Contains(every(t, releaser, "/api/v1/releases?limit=200"), rel) {
		t.Error("the releases list a file outside the limit")
	}
	digest := reach(t, everyones, waiting, "PENDING_RELEASE").str("object.digest.value")
	if n := len(call(t, releaser, "GET", "/api/v1/submissions?digest="+digest, nil).want(t, http.StatusOK).items()); n != 0 {
		t.Error("the search finds a file outside the limit")
	}
	if sees(t, releaser, waiting) || !sees(t, releaser, inside) || !sees(t, everyones, waiting) {
		t.Error("the limit does not decide who sees a file")
	}

	// The releaser learns nothing, but the attempt is on record.
	events := call(t, newPerson(t, "auditor"), "GET", "/api/v1/events?result=refused&submission_id="+waiting, nil).want(t, http.StatusOK).items()
	if !slices.ContainsFunc(events, func(e any) bool { return e.(map[string]any)["action"] == "submission.release" }) {
		t.Errorf("the attempt to release a file outside the limit is not audited: %v", events)
	}

	reach(t, releaser, inside, "PENDING_RELEASE")
	release(t, releaser, inside, audience("everyone")).want(t, http.StatusAccepted)
}

// Otherwise a file would change hands whenever its uploader changes teams.
func TestALimitUsesTheGroupsAtTheUpload(t *testing.T) {
	finance, lab := unique("finance"), unique("lab")
	inFinance, inLab := limited(t, from(finance)), limited(t, from(lab))
	uploader := uploaderIn(t, finance)
	before := upload(t, uploader, content(verdictClean))
	uploader.groups[1] = lab
	after := upload(t, uploader, content(verdictClean))
	if !sees(t, inFinance, before) || sees(t, inFinance, after) || sees(t, inLab, before) || !sees(t, inLab, after) {
		t.Error("the groups at the time of the upload do not decide")
	}
}

func TestLimitsAddUp(t *testing.T) {
	finance, lab, other := unique("finance"), unique("lab"), unique("other")
	named := newPerson(t, "submitter")
	ids := map[string]string{
		"finance": upload(t, uploaderIn(t, finance), content(verdictClean)), "lab": upload(t, uploaderIn(t, lab), content(verdictClean)),
		"other": upload(t, uploaderIn(t, other), content(verdictClean)), "named": upload(t, named, content(verdictClean)),
	}
	check := func(what string, who person, want ...string) {
		t.Helper()
		for name, id := range ids {
			if got := sees(t, who, id); got != slices.Contains(want, name) {
				t.Errorf("%s: sees the file %q: %v", what, name, got)
			}
		}
	}
	releaser, group := newPerson(t), unique("leads")
	releaser.groups = []string{group}
	limitTo(t, group, from(finance))
	second := limitTo(t, group, from(lab))
	check("two grants", releaser, "finance", "lab")
	limitTo(t, group, map[string]any{"users": []string{named.id(t)}})
	check("a grant for a user", releaser, "finance", "lab", "named")
	call(t, admin, "DELETE", second, nil).want(t, http.StatusNoContent)
	check("one grant deleted", releaser, "finance", "named")
	all := grantTo(t, "releaser", group)
	check("a grant without a limit", releaser, "finance", "lab", "other", "named")
	call(t, admin, "DELETE", all, nil).want(t, http.StatusNoContent)
	check("that one deleted", releaser, "finance", "named")
}

func TestReleasableListsWhatCanBeReleased(t *testing.T) {
	finance := unique("finance")
	p := limited(t, from(finance), "submitter")
	p.groups = append(p.groups, finance)
	own, other := upload(t, p, content(verdictClean)), upload(t, uploaderIn(t, finance), content(verdictClean))
	outside := upload(t, uploaderIn(t, unique("lab")), content(verdictClean))
	check := func(what string, want ...string) {
		t.Helper()
		got := every(t, p, "/api/v1/submissions?releasable=true&limit=200")
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q (own %s, outside the limit %s)", what, got, want, own, outside)
		}
		// Nobody can count files with an end this way. These wait for a release, or are still on their way there.
		if n := counted(t, p, "?releasable=true&state=RECEIVING&state=QUARANTINED&state=INSPECTING&state=INSPECTION_FAILED&state=EVALUATING&state=PENDING_RELEASE&state=RELEASING&state=RELEASE_FAILED"); n != len(want) {
			t.Errorf("%s: counted %d, want %d", what, n, len(want))
		}
	}
	check("a releaser", other)
	group := unique("break-glass")
	p.groups = append(p.groups, group)
	grantTo(t, "self_release", group)
	check("with self_release", other, own)
}

// The permission to release own uploads does not extend whose uploads somebody is responsible for.
func TestSelfReleaseStaysWithinTheLimit(t *testing.T) {
	finance := unique("finance")
	p := limited(t, from(finance), "submitter", "self_release")
	id := upload(t, p, content(verdictClean))
	reach(t, p, id, "PENDING_RELEASE")
	release(t, p, id, audience("everyone"), "reason", "Outage").want(t, http.StatusForbidden)
	if got := every(t, p, "/api/v1/submissions?releasable=true"); len(got) != 0 {
		t.Errorf("%q is listed as releasable", got)
	}
	p.groups = append(p.groups, finance)
	id = upload(t, p, content(verdictClean))
	reach(t, p, id, "PENDING_RELEASE")
	release(t, p, id, audience("everyone"), "reason", "Outage").want(t, http.StatusAccepted)
}

// A limit that has no effect would look like one that does.
func TestALimitThatWouldNotWorkIsRefused(t *testing.T) {
	group := unique("group")
	for what, body := range map[string]map[string]any{
		"admin":          {"role": "admin", "uploads_from": from(group)},
		"auditor":        {"role": "auditor", "uploads_from": from(group)},
		"self_release":   {"role": "self_release", "uploads_from": from(group)},
		"empty":          {"role": "releaser", "uploads_from": map[string]any{}},
		"empty lists":    {"role": "releaser", "uploads_from": map[string]any{"groups": []string{}, "users": []string{}}},
		"unknown user":   {"role": "releaser", "uploads_from": map[string]any{"users": []string{"usr_DoesNotExist"}}},
		"unknown local":  {"role": "releaser", "uploads_from": from(group, "local:"+unique("unknown"))},
		"empty name":     {"role": "releaser", "uploads_from": from("")},
		"reserved group": {"role": "releaser", "uploads_from": from("service:" + unique("x"))},
	} {
		body["group"] = unique("leads")
		call(t, admin, "POST", "/api/v1/grants", body).want(t, http.StatusUnprocessableEntity, "invalid")
		if p := member(body["group"].(string)); p.can(t, "submissions:read") {
			t.Errorf("%s: the refused grant has an effect", what)
		}
	}
}

// limits returns what the answer says about limits, one line for each: the permissions and the names of the groups and users.
func (r reply) limits(t *testing.T) (all []string) {
	t.Helper()
	list, ok := r.at("limits").([]any)
	if !ok {
		t.Fatalf("the answer has no limits: %s", r.body)
	}
	texts := func(v any, key string) string {
		values, ok := v.([]any)
		if !ok {
			t.Fatalf("a limit is not complete: %s", r.body)
		}
		var all []string
		for _, one := range values {
			if m, ok := one.(map[string]any); ok {
				one = m[key]
			}
			all = append(all, one.(string))
		}
		slices.Sort(all)
		return strings.Join(all, " ")
	}
	for _, v := range list {
		limit, _ := v.(map[string]any)
		uploads, _ := limit["uploads_from"].(map[string]any)
		all = append(all, texts(limit["permissions"], "")+", groups "+texts(uploads["groups"], "name")+", users "+texts(uploads["users"], "id"))
	}
	slices.Sort(all)
	return all
}

// releaserLimit is how limits shows the limit of a releaser.
func releaserLimit(groups ...string) string {
	return "releases:read releases:revoke submissions:read submissions:reject submissions:release submissions:retry, groups " + strings.Join(groups, " ") + ", users "
}

func TestAReleaserKnowsTheirLimit(t *testing.T) {
	limit := func(p person) []string {
		return call(t, p, "GET", "/api/v1/me", nil).want(t, http.StatusOK).limits(t)
	}
	finance, lab := unique("finance"), unique("lab")
	for _, role := range []string{"releaser", "admin", "submitter", "auditor", "self_release"} {
		if got := limit(newPerson(t, role)); len(got) != 0 {
			t.Errorf("%s: there is a limit: %q", role, got)
		}
	}
	p := limited(t, from(finance), "submitter")
	limitTo(t, p.groups[len(p.groups)-1], from(lab))
	both := []string{releaserLimit(finance), releaserLimit(lab)}
	slices.Sort(both)
	if got := limit(p); !slices.Equal(got, both) {
		t.Errorf("the limits are %q, want %q", got, both)
	}
	all := grantTo(t, "releaser", p.groups[len(p.groups)-1])
	if got := limit(p); len(got) != 0 {
		t.Errorf("a grant without a limit does not cover all files: %q", got)
	}
	call(t, admin, "DELETE", all, nil).want(t, http.StatusNoContent)
	if got := limit(p); !slices.Equal(got, both) {
		t.Errorf("after the end of that grant the limits are %q, want %q", got, both)
	}
}

// Otherwise it comes back unnoticed with the next releaser grant.
func TestSelfReleaseEndsWithTheLastReleaserGrant(t *testing.T) {
	p, group := newPerson(t), unique("group")
	p.groups = []string{group}
	grantTo(t, "self_release", group)
	first, second := limitTo(t, group, from(unique("finance"))), grantTo(t, "releaser", group)
	call(t, admin, "DELETE", first, nil).want(t, http.StatusNoContent)
	if !p.can(t, "submissions:release-own") {
		t.Error("self_release ended although a releaser grant is left")
	}
	call(t, admin, "DELETE", second, nil).want(t, http.StatusNoContent)
	grantTo(t, "releaser", group)
	if p.can(t, "submissions:release-own") {
		t.Error("self_release came back with a new releaser grant")
	}
	// Two releaser grants and self_release.
	path := "/api/v1/events?action=grant.delete&limit=200"
	n := 0
	for _, e := range call(t, newPerson(t, "auditor"), "GET", path, nil).want(t, http.StatusOK).items() {
		if d, _ := e.(map[string]any)["details"].(map[string]any); d["group"] == group {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d deleted grants are audited, want 3", n)
	}
}

func TestALimitIsAudited(t *testing.T) {
	group, finance := unique("leads"), unique("finance")
	call(t, admin, "DELETE", limitTo(t, group, from(finance)), nil).want(t, http.StatusNoContent)
	for _, action := range []string{"grant.create", "grant.delete"} {
		found := false
		for _, e := range call(t, newPerson(t, "auditor"), "GET", "/api/v1/events?limit=200&action="+action, nil).want(t, http.StatusOK).items() {
			d, _ := e.(map[string]any)["details"].(map[string]any)
			uploads, _ := d["uploads_from"].(map[string]any)
			groups, _ := uploads["groups"].([]any)
			found = found || d["group"] == group && slices.Contains(groups, any(finance))
		}
		if !found {
			t.Errorf("%s does not say whose uploads the grant was for", action)
		}
	}
}

func TestAGroupInALimitCannotBeDeleted(t *testing.T) {
	id, name := localGroup(t)
	grant := limitTo(t, unique("leads"), from(name))
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusConflict, "in_use")
	call(t, admin, "DELETE", grant, nil).want(t, http.StatusNoContent)
	call(t, admin, "DELETE", "/api/v1/groups/"+id, nil).want(t, http.StatusNoContent)
}
