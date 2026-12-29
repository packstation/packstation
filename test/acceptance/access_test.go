package acceptance

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOnlyAValidTokenOpensTheAPI(t *testing.T) {
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims := func(change map[string]any) map[string]any {
		c := admin.claims()
		for k, v := range change {
			c[k] = v
		}
		return c
	}
	tampered := strings.Split(newlyNamed("nobody").token(), ".")
	tampered[1] = strings.Split(admin.token(), ".")[1]
	tokens := map[string]string{
		"none":                       "",
		"not a token":                "secret",
		"expired":                    idp.token(claims(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})),
		"without an expiry":          idp.token(claims(map[string]any{"exp": nil})),
		"from another issuer":        idp.token(claims(map[string]any{"iss": "https://sso.example.net"})),
		"for another application":    idp.token(claims(map[string]any{"aud": "mail"})),
		"without a user":             idp.token(claims(map[string]any{"sub": ""})),
		"signed by someone else":     signRS256(claims(nil), stranger),
		"unsigned":                   unsigned("none", claims(nil)) + ".",
		"an ID token":                idp.token(claims(map[string]any{"typ": "ID"})),
		"signed with the public key": idp.signWithPublicKey(claims(nil)),
		"changed after signing":      strings.Join(tampered, "."),
	}
	several := idp.token(claims(map[string]any{"aud": []string{"account", apiAudience}}))
	tested := 0
	for _, op := range operations() {
		if op.public || !isBuilt(t, op) {
			continue
		}
		tested++
		for name, token := range tokens {
			r := send(t, token, op.method, op.path, nil)
			if r.status != http.StatusUnauthorized {
				t.Errorf("%s with a token that is %s: got %d, want 401", op.id, name, r.status)
				continue
			}
			r.checkContract(t, op.method, op.path)
		}
		for name, token := range map[string]string{"this application": admin.token(), "several applications": several} {
			if r := send(t, token, op.method, op.path, nil); r.status == http.StatusUnauthorized {
				t.Errorf("%s refuses a valid token for %s: %s", op.id, name, r.body)
			}
		}
	}
	if tested == 0 {
		notBuilt(t, "any operation with sign-in")
	}
}

func newlyNamed(name string) person { return person{sub: unique(name), name: name} }

// The roles and what they allow, written down again on purpose: a change has to be made in two places.
var roles = map[string][]string{
	"": {},
	"submitter": {
		"submissions:create", "submissions:read-own", "submissions:cancel-own",
	},
	"releaser": {
		"submissions:read", "submissions:release", "submissions:reject", "submissions:retry", "releases:read", "releases:revoke",
	},
	"auditor":           {"audit:read"},
	"security_officer":  {"policy:manage", "forms:manage"},
	"self_release":      {"submissions:release-own"},
	"automatic_release": {"policy:automatic-release"},
	"admin": {
		"submissions:create", "submissions:read-own", "submissions:cancel-own",
		"submissions:read", "submissions:release", "submissions:reject", "submissions:retry", "releases:read", "releases:revoke",
		"releases:confirm-all", "audit:read", "access:manage", "policy:manage", "policy:automatic-release", "components:manage", "forms:manage",
	},
}

func TestARoleAllowsOnlyWhatItLists(t *testing.T) {
	for role, permissions := range roles {
		who := newPerson(t)
		if role != "" {
			who = newPerson(t, role)
		}
		for _, op := range operations() {
			if len(op.permissions) == 0 || !isBuilt(t, op) {
				continue
			}
			if op.id == "searchGroups" || op.id == "searchUsers" {
				op.path += "?q=ab" // the list without a search needs more
			}
			for _, p := range op.permissions {
				if !slices.Contains(roles["admin"], p) && p != "submissions:release-own" {
					t.Errorf("%s needs %s, which no role in this test has: add it", op.id, p)
				}
			}
			allowed := slices.ContainsFunc(op.permissions, func(p string) bool { return slices.Contains(permissions, p) })
			r := call(t, who, op.method, op.path, map[string]any{}) // rights are checked before the body
			refused := r.status == http.StatusForbidden || op.hasID && r.status == http.StatusNotFound
			if !allowed && !refused {
				t.Errorf("role %q reached %s: got %d %.200s", role, op.id, r.status, r.body)
			}
			if allowed && r.status == http.StatusForbidden {
				t.Errorf("role %q may use %s, but got 403", role, op.id)
			}
		}
	}
}

func TestRightsEndWithTheGroupTheGrantAndItsExpiry(t *testing.T) {
	allowed := func(p person) bool { return call(t, p, "GET", "/api/v1/events", nil).status == http.StatusOK }

	p := newPerson(t, "auditor")
	if !allowed(p) {
		t.Fatal("an auditor cannot read events")
	}
	groups := p.groups
	p.groups = nil
	if allowed(p) {
		t.Error("someone who left the group still has its role")
	}
	p.groups = groups

	group := unique("temporary")
	body := map[string]any{"role": "auditor", "group": group}
	grant := call(t, admin, "POST", "/api/v1/grants", body).want(t, http.StatusCreated).str("id")
	q := person{sub: unique("person"), name: "Q", groups: []string{group}}
	if !allowed(q) {
		t.Fatal("a new grant has no effect")
	}
	call(t, admin, "DELETE", "/api/v1/grants/"+grant, nil).want(t, http.StatusNoContent)
	if allowed(q) {
		t.Error("a deleted grant still has an effect")
	}

	body["expires_at"] = time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano)
	call(t, admin, "POST", "/api/v1/grants", body).want(t, http.StatusCreated)
	time.Sleep(1100 * time.Millisecond)
	if allowed(q) {
		t.Error("an expired grant still has an effect")
	}
}

func TestAnotherPersonWithTheSameNameAndEmailGetsNothing(t *testing.T) {
	p := newPerson(t, "submitter")
	id := create(t, p, "report.pdf")
	twin := p
	twin.sub = unique("twin")
	call(t, twin, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusNotFound)
}

// Whoever may not know about something gets the same answer as for something that does not exist.
func TestNobodyLearnsThatAHiddenFileExists(t *testing.T) {
	releaser, other := newPerson(t, "releaser"), newPerson(t, "submitter")
	rel := released(t, newPerson(t, "submitter"), releaser, content(verdictClean), audience(unique("group")))
	sub := call(t, releaser, "GET", "/api/v1/releases/"+rel, nil).want(t, http.StatusOK).str("submission_id")

	for _, op := range operations() {
		if !op.hasID || !isBuilt(t, op) {
			continue
		}
		real := strings.NewReplacer("sub_DoesNotExist", sub, "rel_DoesNotExist", rel).Replace(op.path)
		if real == op.path {
			continue
		}
		// Also for actions, and before the body is looked at: "you may not cancel this" would say that it exists.
		hidden, missing := call(t, other, op.method, real, map[string]any{}), call(t, other, op.method, op.path, map[string]any{})
		if hidden.status != missing.status || hidden.str("code") != missing.str("code") || hidden.str("message") != missing.str("message") {
			t.Errorf("%s tells a hidden file from a missing one: %d %s and %d %s", op.id, hidden.status, hidden.body, missing.status, missing.body)
		}
	}
	for _, path := range []string{"/api/v1/submissions", "/api/v1/releases"} {
		if n := len(call(t, other, "GET", path, nil).want(t, http.StatusOK).items()); n != 0 {
			t.Errorf("%s lists %d files of other people", path, n)
		}
	}
}

func TestAnUploaderDoesNotLearnWhoDecidedOrByWhichRule(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	rule := unique("secret-rule")
	setPolicy(t, "scanners:\n  required: [clamav]\n  maxEvidenceAge: 72h\n  maxSignatureAge: {clamav: 48h}\nsuspicious: deny\nunknown: deny\nexpireAfter: 24h\n"+
		"rules:\n  - name: "+rule+"\n    uploaderGroups: ["+uploader.groups[0]+"]\n    uploader: true\n    destinations: [central]\n    release: approval\ndefault: approval\n")
	id := upload(t, uploader, content(verdictClean))
	seenByReleaser := reach(t, releaser, id, "PENDING_RELEASE")
	version := seenByReleaser.str("evaluation.policy_version")
	if version == "" || seenByReleaser.str("evaluation.reason.rule") != rule {
		t.Fatalf("a releaser does not see the policy version and the rule: %s", seenByReleaser.body)
	}
	call(t, releaser, "POST", "/api/v1/submissions/"+id+"/reject", map[string]any{"reason": "Wrong version"}).want(t, http.StatusOK)

	seen := ""
	for _, path := range []string{"", "/history", "/inspections"} {
		seen += string(call(t, uploader, "GET", "/api/v1/submissions/"+id+path, nil).want(t, http.StatusOK).body)
	}
	if !strings.Contains(seen, "Wrong version") {
		t.Error("the uploader does not learn why the file was rejected")
	}
	for what, secret := range map[string]string{
		"name of the releaser": releaser.name, "email of the releaser": releaser.email, "ID of the releaser": releaser.id(t),
		"policy rule": rule, "policy version": `"` + version + `"`,
	} {
		if strings.Contains(seen, secret) {
			t.Errorf("the uploader sees the %s", what)
		}
	}
}

func TestARecipientDoesNotLearnWhoElseIsInvolved(t *testing.T) {
	releaser, mine, theirs := newPerson(t, "releaser"), unique("mine"), unique("theirs")
	recipient := member(mine)
	uploader := newPerson(t, "submitter")
	id := released(t, uploader, releaser, content(verdictClean), audience(mine, theirs), "reason", "For the merger")
	seen := string(call(t, recipient, "GET", "/api/v1/releases/"+id, nil).want(t, http.StatusOK).body) +
		string(call(t, recipient, "GET", "/api/v1/releases", nil).want(t, http.StatusOK).body)
	sub := call(t, releaser, "GET", "/api/v1/releases/"+id, nil).want(t, http.StatusOK).str("submission_id")
	call(t, recipient, "GET", "/api/v1/submissions/"+sub, nil).want(t, http.StatusNotFound)
	for _, secret := range []string{
		uploader.email, "download_count", releaser.name, releaser.id(t), theirs, "For the merger",
		"released_by", "self_release", "policy_rule", "policy_version", "evaluation_id", `"audience"`, `"reason"`,
	} {
		if strings.Contains(seen, secret) {
			t.Errorf("a recipient sees %s", secret)
		}
	}
}

// Having a right to a file is not having every right to it.
func TestAnActionNeedsItsOwnPermission(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	recipient := member(group)
	waiting := upload(t, uploader, content(verdictClean))
	reach(t, releaser, waiting, "PENDING_RELEASE")
	rel := released(t, newPerson(t, "submitter"), releaser, content(verdictClean), audience(group))
	temporary := unique("temporary")
	grant := call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": temporary}).want(t, http.StatusCreated).str("id")

	reason := map[string]any{"reason": "Because"}
	for _, c := range []struct {
		what, method, path string
		who                person
		body               any
	}{
		{"an uploader rejects", "POST", "/api/v1/submissions/" + waiting + "/reject", uploader, reason},
		{"an uploader inspects again", "POST", "/api/v1/submissions/" + waiting + "/retry", uploader, nil},
		{"a releaser cancels", "POST", "/api/v1/submissions/" + waiting + "/cancel", releaser, nil},
		{"an admin cancels for someone else", "POST", "/api/v1/submissions/" + waiting + "/cancel", admin, nil},
		{"a recipient revokes", "POST", "/api/v1/releases/" + rel + "/revoke", recipient, reason},
		{"an uploader deletes a grant", "DELETE", "/api/v1/grants/" + grant, uploader, nil},
		{"a releaser deletes a grant", "DELETE", "/api/v1/grants/" + grant, releaser, nil},
	} {
		if r := call(t, c.who, c.method, c.path, c.body); r.status != http.StatusForbidden && r.status != http.StatusNotFound {
			t.Errorf("%s: got %d %.200s", c.what, r.status, r.body)
		}
	}
	reach(t, releaser, waiting, "PENDING_RELEASE")
	download(t, recipient, rel).want(t, http.StatusOK)
	call(t, member(temporary), "GET", "/api/v1/events", nil).want(t, http.StatusOK)
}

func TestSearchingAndCountingShowOnlyOwnFiles(t *testing.T) {
	uploader, other := newPerson(t, "submitter"), newPerson(t, "submitter")
	id := upload(t, uploader, content(verdictClean))
	digest := reach(t, uploader, id, "PENDING_RELEASE").str("object.digest.value")
	for _, q := range []string{"digest=" + digest, "uploader=" + uploader.id(t), "filename=report", "state=PENDING_RELEASE", "uploader_group=" + uploader.groups[0]} {
		path := "/api/v1/submissions?" + q
		if n := len(call(t, uploader, "GET", path, nil).want(t, http.StatusOK).items()); n != 1 {
			t.Errorf("%s finds %d own files, want 1", q, n)
		}
		if n := len(call(t, other, "GET", path, nil).want(t, http.StatusOK).items()); n != 0 {
			t.Errorf("%s finds %d files of someone else", q, n)
		}
	}
	for who, want := range map[*person]float64{&uploader: 1, &other: 0} {
		counts, _ := call(t, *who, "GET", "/api/v1/submissions/counts", nil).want(t, http.StatusOK).at("counts").(map[string]any)
		sum := 0.0
		for _, n := range counts {
			sum += n.(float64)
		}
		if sum != want {
			t.Errorf("counted %v files, want %v", sum, want)
		}
	}
}

// A typing mistake must not release a file to nobody, or to whoever gets that name later.
func TestAReleaseNamesOnlyWhatPackstationKnows(t *testing.T) {
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	evaluation := reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id")
	introduce(t, audience("everyone"))
	for what, body := range map[string]map[string]any{
		"group":       {"audience": audience("everyone", unique("unknown"))},
		"user":        {"audience": map[string]any{"users": []string{"usr_DoesNotExist"}}},
		"destination": {"audience": audience("everyone"), "destination": "nowhere"},
	} {
		body["evaluation_id"], body["reason"] = evaluation, "Asked for"
		if r := call(t, releaser, "POST", "/api/v1/submissions/"+id+"/release", body); r.status != http.StatusUnprocessableEntity || r.str("code") != "invalid" {
			t.Errorf("unknown %s: got %d %.200s, want 422 invalid", what, r.status, r.body)
		}
	}
	reach(t, releaser, id, "PENDING_RELEASE")
}

func TestAnAdminSeesEveryGrant(t *testing.T) {
	group := unique("group")
	id := call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "auditor", "group": group}).want(t, http.StatusCreated).str("id")
	if !slices.Contains(every(t, admin, "/api/v1/grants?limit=200"), id) {
		t.Errorf("grant %s is not listed", id)
	}
}

// every follows a list to its last page and returns the IDs.
func every(t *testing.T, who person, path string) []string {
	t.Helper()
	ids := []string{}
	for next := path; ; {
		r := call(t, who, "GET", next, nil).want(t, http.StatusOK)
		for _, item := range r.items() {
			ids = append(ids, item.(map[string]any)["id"].(string))
		}
		cursor := r.str("next_cursor")
		if cursor == "" {
			return ids
		}
		if len(r.items()) == 0 {
			t.Fatalf("%s: an empty page is not the last one", next)
		}
		next = path + "&cursor=" + url.QueryEscape(cursor)
	}
}

// A list that loses an entry between two pages hides a file or an event.
func TestPagesLoseNothing(t *testing.T) {
	uploader := newPerson(t, "submitter")
	want := []string{}
	for range 5 {
		want = append(want, create(t, uploader, "report.pdf"))
	}
	slices.Sort(want)
	for _, order := range []string{"newest", "oldest"} {
		got := every(t, uploader, "/api/v1/submissions?limit=2&order="+order)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s first: the pages have %v, want %v", order, got, want)
		}
	}
	if n := len(every(t, admin, "/api/v1/events?limit=2&actor_id="+uploader.id(t))); n != len(want) {
		t.Errorf("the pages have %d events, want %d", n, len(want))
	}
}

// Automation often has no groups in its tokens.
func TestAGrantToAUserIsForThatUserOnly(t *testing.T) {
	robot, other := newPerson(t), newPerson(t)
	id := robot.id(t)
	other.id(t)
	group := unique("group")
	for what, body := range map[string]map[string]any{
		"for nobody": {}, "for a group and a user": {"group": group, "user_id": id}, "for an unknown user": {"user_id": "usr_DoesNotExist"},
	} {
		body["role"] = "submitter"
		if r := call(t, admin, "POST", "/api/v1/grants", body); r.status != http.StatusUnprocessableEntity {
			t.Errorf("a grant %s: got %d, want 422", what, r.status)
		}
	}
	grant := call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "submitter", "user_id": id}).want(t, http.StatusCreated)
	if grant.str("user.id") != id || grant.at("group") != nil {
		t.Errorf("the grant does not name the user: %s", grant.body)
	}
	try := func(who person) int {
		return call(t, who, "POST", "/api/v1/submissions", map[string]any{"filename": "a.pdf"}).status
	}
	if s := try(robot); s != http.StatusCreated {
		t.Errorf("the user of the grant: got %d, want 201", s)
	}
	if s := try(other); s != http.StatusForbidden {
		t.Errorf("another user: got %d, want 403", s)
	}
	call(t, robot, "GET", "/api/v1/events", nil).want(t, http.StatusForbidden)
	call(t, admin, "DELETE", "/api/v1/grants/"+grant.str("id"), nil).want(t, http.StatusNoContent)
	if s := try(robot); s != http.StatusForbidden {
		t.Errorf("after the grant is deleted: got %d, want 403", s)
	}
}

func TestOnlyWhoReadsAllSubmissionsSeesTheEmailOfTheUploader(t *testing.T) {
	uploader := newPerson(t, "submitter")
	id := create(t, uploader, "report.pdf")
	if r := call(t, newPerson(t, "releaser"), "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK); r.str("uploader.email") != uploader.email {
		t.Errorf("a releaser cannot ask the uploader: %s", r.body)
	}
	if r := call(t, uploader, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK); strings.Contains(string(r.body), `"email"`) {
		t.Errorf("an uploader sees the field: %s", r.body)
	}
}
