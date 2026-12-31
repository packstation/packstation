package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/workflow"
)

const byHand = "scanners: {clamav: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}}\ndefault: review\nexpireAfter: 24h\n"

// policy puts a document in force, without an evaluation of the files that wait.
func (s scanning) policy(document string) {
	s.Helper()
	s.exec("INSERT INTO policy_versions (version, document) SELECT max(version) + 1, $1 FROM policy_versions", document)
}

func (s scanning) exec(sql string, args ...any) {
	s.Helper()
	if _, err := s.db.Exec(s.Context(), sql, args...); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
}

func (s scanning) value(sql string, args ...any) (v string) {
	s.Helper()
	if err := s.db.QueryRow(s.Context(), "SELECT coalesce(("+sql+")::text, '')", args...).Scan(&v); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return v
}

func (s scanning) grant(role, group, more string) {
	s.Helper()
	expect(s.T, "grant "+role, call(s.T, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q%s}`, role, group, more)), 201, "")
}

// ownRole returns the ID of a new role with the permissions of a releaser and the one for own uploads.
func (s scanning) ownRole() string {
	s.Helper()
	return customRole(s.T, s, access.SubmissionsRead, access.SubmissionsRelease, access.SubmissionsReject, access.SubmissionsReleaseOwn, access.ReleasesRead, access.ReleasesRevoke)
}

// customRole returns the ID of a new custom role with these permissions.
func customRole(t *testing.T, h http.Handler, permissions ...access.Permission) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"name": rand.Text(), "permissions": permissions})
	if err != nil {
		t.Fatal(err)
	}
	a := call(t, h, admin, "POST", "/api/v1/roles", string(body))
	expect(t, "a role", a, 201, "")
	return text(a, "id")
}

// waiting uploads a file of ada that has this verdict.
func (s scanning) waiting(verdict string) (id string) {
	s.Helper()
	id = s.stored()
	s.scan(verdict)
	if got := s.state(id); got != "PENDING_RELEASE" {
		s.Fatalf("after the scan: %s", got)
	}
	return id
}

func (s scanning) state(id string) string {
	s.Helper()
	return s.value("SELECT state FROM submissions WHERE id = $1", id)
}

func (s scanning) evaluation(id string) string {
	s.Helper()
	return s.value("SELECT id FROM evaluations WHERE submission_id = $1 AND NOT for_release ORDER BY seq DESC LIMIT 1", id)
}

// release sends a release of the current evaluation. It has a reason, as every release needs one by default, unless more has the
// field.
func (s scanning) release(who, id, audience, more string) answer {
	s.Helper()
	if !strings.Contains(more, `"reason"`) {
		more += `,"reason":"Checked"`
	}
	return call(s.T, s, who, "POST", submissions+"/"+id+"/release", fmt.Sprintf(`{"evaluation_id":%q,"audience":%s%s}`, s.evaluation(id), audience, more))
}

const noReason = `,"reason":null`

// reasonOptional turns off that every release needs a reason.
func (s scanning) reasonOptional() {
	s.Helper()
	s.exec("INSERT INTO approval_form_versions (version, reason_required, fields) SELECT max(version) + 1, false, '[]' FROM approval_form_versions")
}

// copied lets the copy jobs run until the file is in another state. Nothing else runs, such as the evaluation with a new policy.
func (s scanning) copied(id, want string) {
	s.Helper()
	ctx, stop := context.WithCancel(s.Context())
	var running sync.WaitGroup
	running.Go(func() { s.releases.CopyAll(ctx) })
	for end := time.Now().Add(20 * time.Second); s.state(id) == "RELEASING" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	stop()
	running.Wait()
	if got := s.state(id); got != want {
		s.Fatalf("after the copy: %s, want %s", got, want)
	}
}

func fieldsOf(a answer) string {
	var all []string
	list, _ := a.body["fields"].([]any)
	for _, f := range list {
		all = append(all, fmt.Sprint(f.(map[string]any)["field"]))
	}
	return strings.Join(all, " ")
}

const toStaff = `{"groups":["staff"]}`

func TestRelease(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	end := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	body := fmt.Sprintf(`{"evaluation_id":%q,"audience":{"uploader":true,"groups":["staff","leads","staff"]},"expires_at":%q,"reason":" Asked by the team "}`, s.evaluation(id), end.Format(time.RFC3339))
	path := submissions + "/" + id + "/release"
	a := call(t, s, "bob:leads", "POST", path, body, "Idempotency-Key", "k")
	expect(t, "release", a, 202, "")
	if a.body["state"] != "RELEASING" || a.body["submission_id"] != id || text(a, "authorization_id") == "" {
		t.Errorf("started: %s", a.Body)
	}
	if again := call(t, s, "bob:leads", "POST", path, body, "Idempotency-Key", "k"); again.Code != 202 || again.Body.String() != a.Body.String() {
		t.Errorf("repeated: %d %s", again.Code, again.Body)
	}
	expect(t, "another release", call(t, s, "bob:leads", "POST", path, body), 409, "state_conflict")

	releaser, uploader := s.read("bob:leads", id), s.read("ada:staff", id)
	used, _ := releaser["authorization"].(map[string]any)
	if used["id"] != a.body["authorization_id"] || used["expires_at"] != end.Format(time.RFC3339) || used["destination"] != "central" || len(used["audience"].(map[string]any)["groups"].([]any)) != 2 || releaser["state_reason"] != "Asked by the team" {
		t.Errorf("releaser: %v", releaser)
	}
	if _, there := uploader["authorization"]; there || uploader["state_reason"] != nil || uploader["release_id"] != nil {
		t.Errorf("uploader: %v", uploader)
	}
	if len(s.released.keys()) != 0 {
		t.Error("there is a copy before the job")
	}

	s.copied(id, "RELEASED")
	after := s.read("bob:leads", id)
	if after["authorization"] != nil || after["release_id"] == nil || after["state_reason"] != nil {
		t.Errorf("released: %v", after)
	}
	keys := s.released.keys()
	if len(keys) != 1 || string(s.released.objects[keys[0]]) != "data" || s.released.size != 4 || s.value("SELECT storage_key FROM releases WHERE submission_id = $1 AND status = 'active' AND authorization_id = $2", id, a.body["authorization_id"]) != keys[0] || slices.Contains(s.store.keys(), keys[0]) {
		t.Errorf("released files: %v", keys)
	}

	events := call(t, s, admin, "GET", "/api/v1/events?submission_id="+id+"&limit=2", "").items()
	created, released := events[0].(map[string]any), events[1].(map[string]any)
	details, _ := json.Marshal(released["details"])
	if created["action"] != "release.create" || created["release_id"] != after["release_id"] || created["actor"].(map[string]any)["type"] != "system" ||
		released["action"] != "submission.release" || released["actor"].(map[string]any)["name"] != "bob" || released["reason"] != "Asked by the team" || released["evaluation_id"] == nil ||
		string(details) != `{"audience":{"groups":["staff","leads"],"uploader":true,"users":[]},"destination":"central","expires_at":"`+end.Format(time.RFC3339)+`","own_upload":false}` {
		t.Errorf("events: %v, %s", events, details)
	}
	if h := call(t, s, "ada:staff", "GET", submissions+"/"+id+"/history", ""); strings.Contains(h.Body.String(), "Asked by the team") || names(h, "by")[:13] != "system person" {
		t.Errorf("history: %s", h.Body)
	}
	// It is judged with the final audience, and that does not replace what the releaser saw.
	if got := s.value("SELECT string_agg(for_release || ' ' || outcome, ', ' ORDER BY seq) FROM evaluations WHERE submission_id = $1", id); got != "false REQUIRE_APPROVAL, true REQUIRE_APPROVAL" {
		t.Errorf("evaluations: %s", got)
	}
}

func TestReleaseInvalid(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	many := strings.TrimSuffix(strings.Repeat(`"g",`, 101), ",")
	for body, field := range map[string]string{
		`{"audience":{"uploader":true}}`: "evaluation_id", `{"evaluation_id":"","audience":{"uploader":true}}`: "evaluation_id",
		`{"evaluation_id":"x"}`: "audience", `{"evaluation_id":"x","audience":{}}`: "audience", `{"evaluation_id":"x","audience":null}`: "audience",
		`{"evaluation_id":"x","audience":{"groups":[` + many + `]}}`:                                      "audience.groups",
		`{"evaluation_id":"x","audience":{"groups":["staff","staff","none","none"]}}`:                     "audience.groups[2] audience.groups[3]",
		`{"evaluation_id":"x","audience":{"groups":["staff"],"users":["usr_none"]}}`:                      "audience.users[0]",
		`{"evaluation_id":"x","audience":{"groups":["staff","grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"]}}`:          "audience.groups[1]",
		`{"evaluation_id":"x","audience":{"uploader":true},"destination":"lab"}`:                          "destination",
		`{"evaluation_id":"x","audience":{"uploader":true},"destination":""}`:                             "destination",
		`{"evaluation_id":"x","audience":{"uploader":true},"destination":["central"]}`:                    "destination",
		`{"evaluation_id":"x","audience":{"uploader":true},"destinations":["central"]}`:                   "destinations",
		`{"evaluation_id":"x","audience":{"uploader":true},"expires_at":"2020-01-01T00:00:00Z"}`:          "expires_at",
		`{"evaluation_id":"x","audience":{"uploader":true},"expires_at":"soon"}`:                          "expires_at",
		`{"evaluation_id":"x","audience":{"uploader":true},"reason":"  "}`:                                "reason",
		`{"evaluation_id":"x","audience":{"uploader":true},"reason":"\u200b"}`:                            "reason",
		`{"evaluation_id":"x","audience":{"uploader":true},"reason":"` + strings.Repeat("a", 2001) + `"}`: "reason",
		`{"evaluation_id":"x","audience":{"uploader":true},"state":"RELEASED"}`:                           "state",
	} {
		a := call(t, s, "bob:leads", "POST", submissions+"/"+id+"/release", body)
		expect(t, body[:min(len(body), 100)], a, 422, "invalid")
		if got := fieldsOf(a); got != field {
			t.Errorf("%.100s: %s, want %s", body, got, field)
		}
	}
	// The same numbers for a request of an uploader.
	if a := call(t, s, "ada:staff", "POST", submissions, `{"filename":"a","requested_audience":{"groups":["staff","staff","none"]}}`); fieldsOf(a) != "requested_audience.groups[2]" {
		t.Errorf("requested audience: %s", a.Body)
	}
	if got := s.state(id) + s.value("SELECT count(*) FROM authorizations"); got != "PENDING_RELEASE0" {
		t.Errorf("after the refusals: %s", got)
	}
}

func TestDoubtfulFileNeedsAReason(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.reasonOptional()
	for _, verdict := range []string{"SUSPICIOUS", "UNKNOWN"} {
		id := s.waiting(verdict)
		if a := s.release("bob:leads", id, toStaff, noReason); a.Code != 422 || fieldsOf(a) != "reason" || s.state(id) != "PENDING_RELEASE" {
			t.Errorf("%s: %d %s", verdict, a.Code, a.Body)
		}
		expect(t, verdict, s.release("bob:leads", id, toStaff, `,"reason":"Checked by hand"`), 202, "")
	}
}

// Every part that the policy denies is named by its place in the request.
func TestReleaseDeniedByPolicy(t *testing.T) {
	s := newScanning(t)
	bob := text(call(t, s, "bob:leads", "GET", "/api/v1/me", ""), "id")
	call(t, s, "x:external,partners,press", "GET", "/api/v1/me", "")
	expect(t, "group", call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:mixed"}`), 201, "")
	s.exec("INSERT INTO group_members (id, group_name, member_group) VALUES ('mem_1', 'local:mixed', 'external')")
	rules := func(rules, otherwise string) string {
		return strings.Replace(byHand, "default: review\n", "rules:\n"+rules+"default: "+otherwise+"\n", 1)
	}
	never := `- {name: never, to: {groups: [external]}, action: deny}` + "\n"
	for name, tt := range map[string]struct{ policy, audience, rule, fields string }{
		"a group":              {rules(never, "review"), `{"groups":["staff","external"]}`, "never", "audience.groups[1]"},
		"a group in a group":   {rules(never, "review"), `{"groups":["local:mixed","staff"]}`, "never", "audience.groups[0]"},
		"sent twice":           {rules(never, "review"), `{"groups":["staff","external","staff","external"]}`, "never", "audience.groups[1] audience.groups[3]"},
		"users":                {rules(`- {name: groups-only, to: {users: true}, action: deny}`+"\n", "review"), `{"uploader":true,"groups":["staff"],"users":["` + bob + `"]}`, "groups-only", "audience.users[0]"},
		"the uploader":         {rules(`- {name: not-back, to: {uploader: true}, action: deny}`+"\n", "review"), `{"uploader":true,"groups":["staff"]}`, "not-back", "audience.uploader"},
		"by default":           {rules(`- {name: staff, to: {groups: [staff], destinations: [central]}, action: review}`+"\n", "deny"), `{"groups":["press","staff","partners"]}`, "", "audience.groups[0] audience.groups[2]"},
		"only the combination": {rules(`- {name: a, to: {groups: [staff], destinations: [central]}, action: review}`+"\n"+`- {name: b, to: {groups: [press], destinations: [central]}, action: review}`+"\n", "deny"), `{"groups":["staff","press"]}`, "", "audience"},
	} {
		s.policy(strings.Replace(byHand, "default: review", "default: review # "+name, 1)) // everything can wait
		id := s.waiting("CLEAN")
		s.policy(tt.policy)
		// The change of the policy comes first: the releaser has to look again.
		if tt.rule != "" && tt.rule != "groups-only" {
			expect(t, name, s.release("bob:leads", id, tt.audience, ""), 409, "evaluation_outdated")
		} else {
			// What the uploader asked for is denied now, so ask for something that is not.
			s.exec("INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, reason_scanner, reason_rule, valid_until, evaluated_at, expire_after) SELECT 'evl_' || md5(id), submission_id, false, (SELECT max(version) FROM policy_versions), digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, reason_scanner, reason_rule, valid_until, clock_timestamp(), expire_after FROM evaluations WHERE submission_id = $1", id)
		}
		before := s.evaluation(id)
		a := s.release("bob:leads", id, tt.audience, "")
		expect(t, name, a, 422, "policy_denied")
		rule, there := a.body["rule"]
		if fieldsOf(a) != tt.fields || !there || rule != nil && rule != tt.rule || rule == nil && tt.rule != "" {
			t.Errorf("%s: %s, want %q %q", name, a.Body, tt.rule, tt.fields)
		}
		if s.state(id) != "PENDING_RELEASE" || s.evaluation(id) != before {
			t.Errorf("%s: a refusal changed the submission", name)
		}
		event := call(t, s, admin, "GET", "/api/v1/events?result=refused&submission_id="+id, "").items()
		if len(event) != 1 || event[0].(map[string]any)["action"] != "submission.release" || event[0].(map[string]any)["evaluation_id"] == nil || event[0].(map[string]any)["evaluation_id"] == before {
			t.Errorf("%s: events %v", name, event)
		}
	}
}

// A release is judged with the members of its moment. A change of members alone never rejects a file that waits, because
// a rejection is final.
func TestMembersChangeWhileAFileWaits(t *testing.T) {
	s := newScanning(t)
	members := func(name string) string {
		t.Helper()
		group := call(t, s, admin, "POST", "/api/v1/groups", fmt.Sprintf(`{"name":%q}`, name))
		expect(t, "create "+name, group, 201, "")
		return "/api/v1/groups/" + text(group, "id") + "/members"
	}
	denied, team := members("local:denied"), members("local:team")
	expect(t, "member of the team", call(t, s, admin, "POST", team, `{"group":"partners"}`), 201, "")
	s.policy(strings.Replace(byHand, "default:", `rules: [{name: never, to: {groups: ["local:denied"]}, action: deny}]`+"\ndefault:", 1))

	const toTeam = `{"groups":["local:team"]}`
	call(t, s, "ada:staff", "GET", "/api/v1/me", "")
	a := call(t, s, "ada:staff", "POST", submissions, `{"filename":"a.zip","requested_audience":`+toTeam+`}`)
	expect(t, "create", a, 201, "")
	id := text(a, "id")
	expect(t, "upload", call(t, s, "ada:staff", "PUT", contentOf(id), "data"), 200, "")
	s.scan("CLEAN")
	before := s.evaluation(id)
	waits := func(when string) {
		t.Helper()
		if s.state(id) != "PENDING_RELEASE" || s.evaluation(id) != before {
			t.Fatalf("%s: %s, evaluation %s, want %s", when, s.state(id), s.evaluation(id), before)
		}
	}
	waits("after the scan")

	member := call(t, s, admin, "POST", denied, `{"group":"partners"}`)
	expect(t, "member of the denied group", member, 201, "")
	waits("with a denied member")
	refused := s.release("bob:leads", id, toTeam, "")
	expect(t, "with a denied member", refused, 422, "policy_denied")
	if refused.body["rule"] != "never" || fieldsOf(refused) != "audience.groups[0]" {
		t.Errorf("with a denied member: %s", refused.Body)
	}
	waits("after the refusal")

	expect(t, "remove the member", call(t, s, admin, "DELETE", denied+"/"+text(member, "id"), ""), 204, "")
	expect(t, "the same release", s.release("bob:leads", id, toTeam, ""), 202, "")
	s.copied(id, "RELEASED")
}

func TestReleaseOutdated(t *testing.T) {
	t.Run("another evaluation", func(t *testing.T) {
		s := newScanning(t)
		id, other := s.waiting("CLEAN"), s.waiting("CLEAN")
		for _, evaluation := range []string{"evl_none", s.evaluation(other), "' OR true"} {
			a := call(t, s, "bob:leads", "POST", submissions+"/"+id+"/release", fmt.Sprintf(`{"evaluation_id":%q,"audience":%s}`, evaluation, toStaff))
			expect(t, evaluation, a, 409, "evaluation_outdated")
		}
		if s.state(id) != "PENDING_RELEASE" {
			t.Errorf("state %s", s.state(id))
		}
	})
	t.Run("too old", func(t *testing.T) {
		s := newScanning(t)
		s.policy(strings.Replace(byHand, "72h", "1h", 1))
		id := s.waiting("CLEAN")
		dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = finished_at - interval '1 hour'")
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
		if got := s.state(id) + s.value("SELECT string_agg(kind || ' ' || status, ', ' ORDER BY created_at) FROM jobs WHERE submission_id = $1", id) + s.value("SELECT count(*) FROM authorizations"); got != "QUARANTINEDscan finished, scan waiting0" {
			t.Errorf("after the refusal: %s", got)
		}
		if last := s.read("ada:staff", id); last["state_reason"] != "The result of clamav is too old." {
			t.Errorf("reason: %v", last["state_reason"])
		}
		s.scan("CLEAN")
		if s.state(id) != "PENDING_RELEASE" {
			t.Errorf("after the new scan: %s", s.state(id))
		}
	})
	// The policy has changed, and the file was not evaluated again yet. The new policy decides at once.
	fast := strings.Replace(byHand, "default:", "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\ndefault:", 1)
	for want, document := range map[string]string{"PENDING_RELEASE": byHand, "REJECTED": strings.Replace(byHand, "default: review", "default: deny", 1), "RELEASING": fast, "QUARANTINED": strings.Replace(byHand, "}}", "}, other: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}}", 1)} {
		t.Run("new policy, "+want, func(t *testing.T) {
			s := newScanning(t)
			id := s.waiting("CLEAN")
			before := s.evaluation(id)
			s.policy(document)
			expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
			if s.state(id) != want || s.evaluation(id) == before || s.value("SELECT count(*) FROM authorizations WHERE releaser IS NOT NULL") != "0" {
				t.Errorf("state %s, want %s", s.state(id), want)
			}
			if want == "RELEASING" { // by the policy, to those the uploader asked for
				s.copied(id, "RELEASED")
			}
		})
	}
}

// An own upload is about who uploaded the file, not about who gets it.
func TestReleaseOfAnOwnUpload(t *testing.T) {
	s := newScanning(t)
	s.grant(s.ownRole(), "self", "")
	s.reasonOptional()
	own := s.waiting("CLEAN")
	refused := func(who, id, audience string) {
		t.Helper()
		a := s.release(who, id, audience, `,"reason":"Urgent"`)
		expect(t, who, a, 403, "own_upload")
		event := call(t, s, admin, "GET", "/api/v1/events?result=refused&submission_id="+id+"&limit=1", "").items()[0].(map[string]any)
		if event["action"] != "submission.release" || fmt.Sprint(event["details"]) != "map[own_upload:true own_upload_reason:account]" {
			t.Errorf("%s: event %v", who, event)
		}
	}
	refused("ada:staff,leads", own, toStaff) // they are in the audience, but only through their group
	refused("ada:leads", own, `{"groups":["leads"]}`)
	refused("ada:admins", own, `{"uploader":true}`)
	if a := s.release("ada:leads,self", own, toStaff, noReason); a.Code != 422 || fieldsOf(a) != "reason" {
		t.Errorf("without a reason: %d %s", a.Code, a.Body)
	}
	expect(t, "with a reason", s.release("ada:leads,self", own, toStaff, `,"reason":"Urgent"`), 202, "")
	if got := s.value("SELECT details->>'own_upload' FROM audit_events WHERE action = 'submission.release' AND result = 'ok'"); got != "true" {
		t.Errorf("own_upload in the event: %q", got)
	}

	// Uploads of a service account: those who are responsible now, and those who were at the upload.
	robot := func(name, responsible string) string {
		t.Helper()
		a := call(t, s, admin, "POST", services, fmt.Sprintf(`{"name":%q,"responsible":%s}`, name, responsible))
		expect(t, name, a, 201, "")
		return text(a, "id")
	}
	s.grant("submitter", "robots", "")
	account := robot("build", `{"groups":["ops"]}`)
	expect(t, "role", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"submitter","user_id":%q}`, account)), 201, "")
	_, token := newToken(t, s, account, "")
	file := func() string {
		a := call(t, s, token, "POST", submissions, `{"filename":"build.tar"}`)
		expect(t, "create", a, 201, "")
		expect(t, "upload", call(t, s, token, "PUT", contentOf(text(a, "id")), "data"), 200, "")
		s.scan("CLEAN")
		return text(a, "id")
	}
	first, second := file(), file()
	expect(t, "change", call(t, s, admin, "PATCH", services+"/"+account, `{"responsible":{"groups":["later"]}}`), 200, "")
	refused("kim:leads,ops", first, `{"groups":["ops","leads"]}`)
	refused("kim:leads,later", first, toStaff)
	refused("ada:leads,later", first, `{"uploader":true}`)
	expect(t, "nobody's own", s.release("kim:leads", first, toStaff, noReason), 202, "")
	if a := s.release("kim:leads,ops,self", second, toStaff, noReason); a.Code != 422 || fieldsOf(a) != "reason" {
		t.Errorf("with the permission, without a reason: %d %s", a.Code, a.Body)
	}
	expect(t, "with the permission", s.release("kim:leads,ops,self", second, toStaff, `,"reason":"Urgent"`), 202, "")
}

// late is the body of a request that takes its time: before the rest arrives, something else happens.
type late struct {
	io.Reader
	meanwhile func()
}

func (s *late) Read(p []byte) (int, error) {
	if s.meanwhile != nil {
		s.meanwhile()
		s.meanwhile = nil
	}
	return s.Reader.Read(p)
}

// The rights of the transaction count, and not those from the start of the request.
func TestRightsEndDuringTheRequest(t *testing.T) {
	for name, tt := range map[string]struct {
		who, change string
		status      int
		code        string
	}{
		"nothing happens":            {"kim:some,self", "SELECT", 202, ""},
		"the role ends":              {"kim:some", "DELETE FROM grants WHERE group_name = 'some'", 403, "forbidden"},
		"the limit no longer has it": {"kim:some", "WITH old AS (DELETE FROM grants WHERE group_name = 'some') INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES ('grt_new', 'releaser', 'some', '{finance}', '{}')", 403, "forbidden"},
		"the user is blocked":        {"kim:some", "UPDATE users SET blocked_at = now() WHERE name = 'kim'", 401, "unauthenticated"},
		"own uploads end":            {"ada:some,self", "DELETE FROM grants WHERE group_name = 'self'", 403, "own_upload"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.grant("releaser", "some", `,"uploads_from":{"groups":["staff"]}`)
			s.grant(s.ownRole(), "self", `,"uploads_from":{"groups":["staff"]}`)
			id := s.waiting("CLEAN")
			call(t, s, tt.who, "GET", "/api/v1/me", "")
			body := fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Urgent"}`, s.evaluation(id), toStaff)
			r := httptest.NewRequestWithContext(t.Context(), "POST", submissions+"/"+id+"/release", &late{strings.NewReader(body), func() { s.exec(tt.change) }})
			r.Header.Set("Authorization", "Bearer "+tt.who)
			a := answer{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(a.ResponseRecorder, r)
			_ = json.Unmarshal(a.Body.Bytes(), &a.body)
			expect(t, "release", a, tt.status, tt.code)
			if want := map[bool]string{true: "RELEASING1", false: "PENDING_RELEASE0"}[tt.status == 202]; s.state(id)+s.value("SELECT count(*) FROM authorizations") != want {
				t.Errorf("state %s, want %s", s.state(id), want)
			}
			if refused := s.value("SELECT count(*) FROM audit_events WHERE result = 'refused' AND submission_id = $1 AND action = 'submission.release'", id); tt.status == 403 && refused != "1" {
				t.Errorf("%s refused attempts are recorded, want 1", refused)
			}
		})
	}
	for _, path := range []string{"reject", "retry"} {
		s := newScanning(t)
		s.grant("releaser", "some", `,"uploads_from":{"groups":["staff"]}`)
		id := s.stored()
		s.scan("")
		s.scan("")
		r := httptest.NewRequestWithContext(t.Context(), "POST", submissions+"/"+id+"/"+path, strings.NewReader(`{"reason":"No"}`))
		r.Header.Set("Authorization", "Bearer kim:some")
		// Another transaction has the submission. While the request waits for it, the limit changes.
		tx, err := s.db.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", id); err != nil {
			t.Fatal(err)
		}
		a := httptest.NewRecorder()
		var request sync.WaitGroup
		request.Go(func() { s.ServeHTTP(a, r) })
		for s.value("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") == "0" {
			time.Sleep(5 * time.Millisecond)
		}
		s.exec("WITH old AS (DELETE FROM grants WHERE group_name = 'some') INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES ('grt_new', 'releaser', 'some', '{finance}', '{}')")
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		request.Wait()
		if a.Code != 403 || s.state(id) != "INSPECTION_FAILED" {
			t.Errorf("%s: %d %s, state %s", path, a.Code, a.Body, s.state(id))
		}
	}
}

func TestReject(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	path := submissions + "/" + id + "/reject"
	for _, body := range []string{`{}`, `{"reason":" "}`, `{"reason":"` + strings.Repeat("a", 2001) + `"}`} {
		if a := call(t, s, "bob:leads", "POST", path, body); a.Code != 422 || fieldsOf(a) != "reason" {
			t.Errorf("%.40s: %d %s", body, a.Code, a.Body)
		}
	}
	expect(t, "the uploader", call(t, s, "ada:staff", "POST", path, `{"reason":"No"}`), 403, "forbidden")
	expect(t, "somebody else", call(t, s, "eve:staff", "POST", path, `{"reason":"No"}`), 404, "not_found")
	a := call(t, s, "bob:leads", "POST", path, `{"reason":"Wrong version"}`)
	expect(t, "reject", a, 200, "")
	if a.body["state"] != "REJECTED" || s.read("ada:staff", id)["state_reason"] != "Wrong version" {
		t.Errorf("rejected: %s", a.Body)
	}
	expect(t, "again", call(t, s, "bob:leads", "POST", path, `{"reason":"No"}`), 409, "state_conflict")
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "state_conflict")
	expect(t, "retry", call(t, s, "bob:leads", "POST", submissions+"/"+id+"/retry", ""), 409, "state_conflict")
}

// The clock of the database was ahead for a while when the first release was authorized. The one that was authorized last
// counts, also after a retry.
func TestTheClockStepsBack(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
	s.store.put(key, []byte("evil"), time.Now())
	expect(t, "release to staff", s.release("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASE_FAILED")
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET created_at = created_at + interval '1 hour'")
	dbtest.AsOwner(t, s.db, "UPDATE jobs SET created_at = created_at + interval '1 hour'")
	s.policy(byHand)
	retry := func() answer { return call(t, s, "bob:leads", "POST", submissions+"/"+id+"/retry", "") }
	expect(t, "retry", retry(), 409, "evaluation_outdated")

	expect(t, "release to leads", s.release("bob:leads", id, `{"groups":["leads"]}`, ""), 202, "")
	s.copied(id, "RELEASE_FAILED")
	used, _ := s.read("bob:leads", id)["authorization"].(map[string]any)
	if got := fmt.Sprint(used["audience"]); !strings.Contains(got, "leads") || strings.Contains(got, "staff") {
		t.Errorf("the authorization in use is for %s", got)
	}
	s.store.put(key, []byte("data"), time.Now())
	expect(t, "retry", retry(), 200, "")
	s.copied(id, "RELEASED")
	if got := s.value("SELECT v.audience->>'groups' FROM releases r JOIN authorizations a ON a.id = r.authorization_id JOIN evaluations v ON v.id = a.evaluation_id"); got != `["leads"]` {
		t.Errorf("released to %s", got)
	}
}

// The clock of the database was ahead when a file was evaluated. The next evaluation is the current one all the same.
func TestEvaluationWithAClockThatStepsBack(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	id := s.waiting("CLEAN")
	first := s.evaluation(id)
	dbtest.AsOwner(t, s.db, "UPDATE evaluations SET evaluated_at = evaluated_at + interval '1 day'")
	s.policy(byHand)

	expect(t, "release after a change of the policy", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	current, _ := s.read("bob:leads", id)["evaluation"].(map[string]any)
	if current["id"] == first || current["id"] != s.evaluation(id) {
		t.Errorf("the current evaluation is %v, the first one was %s", current["id"], first)
	}
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
}

// A group is deleted while a file is released to it. The second one waits for the first one, and is refused.
func TestGroupDeletedDuringARelease(t *testing.T) {
	const toTeam = `{"groups":["staff","local:team"]}`
	start := func(t *testing.T) (s scanning, id, group string) {
		s = newScanning(t)
		group = text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`), "id")
		return s, s.waiting("CLEAN"), group
	}
	// second starts a request that has to wait for the open transaction.
	second := func(s scanning, request func() answer) (result chan answer) {
		s.Helper()
		result = make(chan answer, 1)
		go func() { result <- request() }()
		for end := time.Now().Add(20 * time.Second); s.value("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == "0"; time.Sleep(5 * time.Millisecond) {
			if len(result) > 0 || time.Now().After(end) {
				s.Fatal("the second request does not wait")
			}
		}
		return result
	}
	by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}

	t.Run("the release is first", func(t *testing.T) {
		s, id, group := start(t)
		token, err := tokens{}.Verify(t.Context(), "bob:leads")
		if err != nil {
			t.Fatal(err)
		}
		bob, err := access.Identify(t.Context(), s.db, token, false)
		if err != nil {
			t.Fatal(err)
		}
		by := audit.Source{Actor: audit.Actor{Type: audit.User, ID: bob.ID, Name: "bob", Source: "i"}, CorrelationID: "c"}
		var deleted chan answer
		err = pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
			request := release.Request{Evaluation: s.evaluation(id), Audience: workflow.Audience{Groups: []string{"staff", "local:team"}}, Destination: "central", Reason: "Checked"}
			if _, refused, err := s.releases.Release(t.Context(), tx, bob, id, request, by); err != nil || refused != nil {
				return errors.Join(err, refused)
			}
			deleted = second(s, func() answer { return call(t, s, admin, "DELETE", "/api/v1/groups/"+group, "") })
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		expect(t, "delete", <-deleted, 409, "in_use")
		s.copied(id, "RELEASED")
	})
	t.Run("the delete is first", func(t *testing.T) {
		s, id, group := start(t)
		var released chan answer
		err := pgx.BeginFunc(t.Context(), s.db, func(tx pgx.Tx) error {
			if err := access.DeleteGroup(t.Context(), tx, group, nil, by); err != nil {
				return err
			}
			released = second(s, func() answer { return s.release("bob:leads", id, toTeam, "") })
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		a := <-released
		if expect(t, "release", a, 422, "invalid"); fieldsOf(a) != "audience.groups[1]" || s.state(id) != "PENDING_RELEASE" {
			t.Errorf("state %s, %s", s.state(id), a.Body)
		}
	})
}

// A result that is not in the current evaluation counts at the release. The queue does not allow this today.
func TestNewResultWhileAFileWaits(t *testing.T) {
	for verdict, want := range map[string]string{"MALICIOUS": "REJECTED", "SUSPICIOUS": "PENDING_RELEASE"} {
		s := newScanning(t)
		s.policy(byHand)
		s.reasonOptional()
		id := s.waiting("CLEAN")
		s.exec("INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status) SELECT 'job_new', id, uploader, 'scan', 'other', 'finished' FROM submissions WHERE id = $1", id)
		s.exec(`INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, started_at, finished_at)
			SELECT 'evd_new', 'job_new', $1, findings, coverage_gaps, digest, bytes, adapter_version, started_at, clock_timestamp() FROM evidence LIMIT 1`, verdict)
		if a := s.release("bob:leads", id, toStaff, noReason); a.Code < 400 || s.state(id) != want {
			t.Errorf("%s: %d %s, state %s, want %s", verdict, a.Code, a.Body, s.state(id), want)
		}
	}
}

// Whoever cannot see a submission gets the same answer to everything as for one that does not exist.
func TestHiddenIsLikeMissing(t *testing.T) {
	s := newScanning(t)
	s.grant("releaser", "some", `,"uploads_from":{"groups":["finance"]}`)
	s.grant(s.ownRole(), "self", `,"uploads_from":{"groups":["finance"]}`)
	waiting, releasing := s.waiting("CLEAN"), s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", releasing, toStaff, ""), 202, "")
	comparable := func(a answer) string {
		header := a.Header().Clone()
		header.Del("X-Correlation-Id")
		delete(a.body, "correlation_id")
		return fmt.Sprint(a.Code, a.body, header)
	}
	bodies := []string{"", "{", `{"reason":"x"}`, `{"reason":""}`, fmt.Sprintf(`{"evaluation_id":%q,"audience":{"uploader":true}}`, s.evaluation(waiting))}
	for _, who := range []string{"kim:some,self", "eve:staff"} {
		for _, id := range []string{waiting, releasing} {
			for _, request := range []string{"POST /release", "POST /reject", "POST /retry", "POST /cancel", "PUT /content", "GET ", "GET /history", "GET /inspections", "GET /release"} {
				method, path, _ := strings.Cut(request, " ")
				for _, body := range bodies {
					for _, headers := range [][]string{nil, {"Idempotency-Key", "k"}, {"Idempotency-Key", ""}} {
						hidden := comparable(call(t, s.plain, who, method, submissions+"/"+id+path, body, headers...))
						missing := comparable(call(t, s.plain, who, method, submissions+"/sub_K5XJDQ7RZT2WNVH3MBYCPLF6GA"+path, body, headers...))
						if hidden != missing {
							t.Errorf("%s, %s %q %v:\n hidden  %s\n missing %s", who, request, body, headers, hidden, missing)
						}
					}
				}
			}
		}
	}
}

// Every request with an end has the same limits, and the answers are in UTC. In UTC, the first of these times is in a year
// that no answer can contain.
func TestEnds(t *testing.T) {
	s := newScanning(t)
	account := newAccount(t, s, "robot")
	id := s.waiting("CLEAN")
	ends := map[string]func(end string) answer{
		"release": func(end string) answer {
			return s.release("bob:leads", id, toStaff, fmt.Sprintf(`,"expires_at":%q`, end))
		},
		"grant": func(end string) answer {
			return call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","group":"ends","expires_at":%q}`, end))
		},
		"token": func(end string) answer {
			return call(t, s, admin, "POST", services+"/"+account+"/tokens", fmt.Sprintf(`{"name":"a","expires_at":%q}`, end))
		},
	}
	east := time.FixedZone("", 5*3600)
	good := time.Now().AddDate(0, 6, 0).Truncate(time.Second)
	for name, send := range ends {
		for _, end := range []string{"9999-12-31T23:59:59-10:00", "0000-01-01T00:00:00+10:00", time.Now().AddDate(10, 0, 1).Format(time.RFC3339), time.Now().Add(-time.Second).Format(time.RFC3339)} {
			if a := send(end); a.Code != 422 || fieldsOf(a) != "expires_at" {
				t.Errorf("%s, %s: %d %s", name, end, a.Code, a.Body)
			}
		}
		if a := send(good.In(east).Format(time.RFC3339)); a.Code >= 300 || a.body["expires_at"] != nil && a.body["expires_at"] != good.UTC().Format(time.RFC3339) {
			t.Errorf("%s: %d %s", name, a.Code, a.Body)
		}
	}
	used, _ := s.read("bob:leads", id)["authorization"].(map[string]any)
	if used["expires_at"] != good.UTC().Format(time.RFC3339) {
		t.Errorf("release: %v", used)
	}
	if got := s.value("SELECT string_agg(DISTINCT details->>'expires_at', ' ') FROM audit_events WHERE details->>'expires_at' <> ''"); got != good.UTC().Format(time.RFC3339) {
		t.Errorf("events: %s", got)
	}
}

// Every release ends. Without a time from the releaser, the policy says when.
func TestEveryReleaseEnds(t *testing.T) {
	s := newScanning(t)
	two := strings.Replace(byHand, "24h", "2h", 1)
	five := strings.Replace(byHand, "24h", "5h", 1)
	s.policy(two)
	lasts := func(id string) string {
		s.Helper()
		return s.value("SELECT date_trunc('second', a.expires_at - a.created_at) FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = $1 ORDER BY a.created_at DESC LIMIT 1", id)
	}
	check := func(what, id string) (end time.Time) {
		t.Helper()
		expires, _ := s.read("bob:leads", id)["authorization"].(map[string]any)["expires_at"].(string)
		event := s.value("SELECT details->>'expires_at' FROM audit_events WHERE submission_id = $1 AND new_state = 'RELEASING' ORDER BY seq DESC LIMIT 1", id)
		s.copied(id, "RELEASED")
		a := call(t, s, "eve:staff", "GET", releases+"/"+s.newest(id), "")
		if expires == "" || event != expires || a.body["expires_at"] != expires {
			t.Errorf("%s: during the copy %q, in the event %q, of the release %v", what, expires, event, a.body["expires_at"])
		}
		end, _ = time.Parse(time.RFC3339Nano, expires)
		return end
	}
	var first string
	for _, more := range []string{"", `,"expires_at":null`} {
		first = s.waiting("CLEAN")
		expect(t, "release"+more, s.release("bob:leads", first, toStaff, more), 202, "")
		if got := lasts(first); got != "02:00:00" {
			t.Errorf("%q ends after %s", more, got)
		}
		check("release"+more, first)
	}
	for _, after := range []time.Duration{time.Hour, 48 * time.Hour} {
		id := s.waiting("CLEAN")
		want := time.Now().Add(after).UTC().Truncate(time.Second)
		expect(t, "release", s.release("bob:leads", id, toStaff, fmt.Sprintf(`,"expires_at":%q`, want.Format(time.RFC3339))), 202, "")
		if end := check(after.String(), id); !end.Equal(want) {
			t.Errorf("ends at %s, want %s", end, want)
		}
	}

	// The default is for those who may see the policy that was applied.
	id := s.waiting("CLEAN")
	evaluation := func(who string) map[string]any { return s.read(who, id)["evaluation"].(map[string]any) }
	if got := evaluation("bob:leads")["default_expires_after"]; got != float64(7200) {
		t.Errorf("releaser: %v", got)
	}
	if got, there := evaluation("ada:staff")["default_expires_after"]; there {
		t.Errorf("uploader: %v", got)
	}

	// A new policy is for later releases. No releaser gets another end than the page has shown.
	s.policy(five)
	if got := lasts(first); got != "02:00:00" {
		t.Errorf("the active release ends after %s", got)
	}
	expect(t, "after a new policy", s.release("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	if got := evaluation("bob:leads")["default_expires_after"]; got != float64(18000) {
		t.Errorf("after the new evaluation: %v", got)
	}
	expect(t, "again", s.release("bob:leads", id, toStaff, ""), 202, "")
	if got := lasts(id); got != "05:00:00" {
		t.Errorf("ends after %s", got)
	}

	// The store was down for so long that the end of an automatic release has passed. A retry decides again, with a new end.
	s.copied(id, "RELEASED")
	s.policy(strings.Replace(five, "default:", "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\ndefault:", 1))
	auto := s.stored()
	key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", auto)
	s.store.put(key, []byte("evil"), time.Now())
	s.scan("CLEAN")
	s.copied(auto, "RELEASE_FAILED")
	s.store.put(key, []byte("data"), time.Now())
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id IN (SELECT authorization_id FROM jobs WHERE submission_id = $1)", auto)
	expect(t, "retry", s.retry("bob:leads", auto), 409, "evaluation_outdated")
	if got := s.state(auto) + " " + lasts(auto); got != "RELEASING 05:00:00" {
		t.Errorf("retry: %s", got)
	}
	check("the new end", auto)
}

func TestReasons(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	reject := func(reason string) answer {
		return call(t, s, "bob:leads", "POST", submissions+"/"+id+"/reject", `{"reason":"`+reason+`"}`)
	}
	for _, reason := range []string{"", ` \n `, `\u200b`, `\u2060`, `\u3164`, `\u202e`, `\u200d`, `\u200c\n\u200c`, `\u2800`, `\ufe0f`, `\u034f`, `\u180b`, `\u17b4`, `\udb40\udd00`, `\ufe0f\n\u0301`, `fine \u202egnp.exe`, `a\u0007b`} {
		if a := reject(reason); a.Code != 422 || fieldsOf(a) != "reason" {
			t.Errorf("%q: %d %s", reason, a.Code, a.Body)
		}
	}
	const good = `Wrong version.\r\n\nUse \ud83d\udc68\u200d\ud83d\udcbb 2 \u2764\ufe0f, \u0645\u06cc\u200c\u062e`
	expect(t, "reject", reject(good), 200, "")
	if got := s.read("ada:staff", id)["state_reason"]; !strings.HasPrefix(fmt.Sprint(got), "Wrong version.\r\n\nUse \U0001f468\u200d") {
		t.Errorf("stored %q", got)
	}
}

func TestRetryARelease(t *testing.T) {
	// failed returns a file whose copy has failed because its bytes were changed.
	failed := func(s scanning, more string) (id string, repair func()) {
		s.Helper()
		id = s.waiting("CLEAN")
		key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
		s.store.put(key, []byte("evil"), time.Now())
		expect(s.T, "release", s.release("bob:leads", id, toStaff, more), 202, "")
		s.copied(id, "RELEASE_FAILED")
		if len(s.released.keys()) != 0 || s.value("SELECT count(*) FROM releases") != "0" {
			s.Error("something was released")
		}
		return id, func() { s.store.put(key, []byte("data"), time.Now()) }
	}
	retry := func(s scanning, id string) answer {
		return call(s.T, s, "bob:leads", "POST", submissions+"/"+id+"/retry", "")
	}
	t.Run("works", func(t *testing.T) {
		s := newScanning(t)
		id, repair := failed(s, `,"reason":"Needed today"`)
		if f := s.read("bob:leads", id); f["authorization"] == nil || f["state_reason"] != "The file could not be copied for the release." {
			t.Errorf("failed: %v", f)
		}
		used := s.value("SELECT id FROM authorizations")
		expect(t, "retry", retry(s, id), 200, "")
		s.copied(id, "RELEASE_FAILED") // the bytes are still wrong
		repair()
		expect(t, "retry", retry(s, id), 200, "")
		expect(t, "twice", retry(s, id), 409, "state_conflict")
		s.copied(id, "RELEASED")
		if got := s.value("SELECT string_agg(authorization_id, ',') FROM releases"); got != used {
			t.Errorf("released with %s, want %s", got, used)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		s := newScanning(t)
		id, _ := failed(s, "")
		expect(t, "reject", call(t, s, "bob:leads", "POST", submissions+"/"+id+"/reject", `{"reason":"No"}`), 200, "")
	})
	t.Run("new policy", func(t *testing.T) {
		s := newScanning(t)
		id, repair := failed(s, "")
		repair()
		s.policy(byHand)
		expect(t, "retry", retry(s, id), 409, "evaluation_outdated")
		if s.state(id) != "PENDING_RELEASE" || s.read("bob:leads", id)["authorization"] != nil {
			t.Errorf("state %s", s.state(id))
		}
		expect(t, "release", s.release("bob:leads", id, `{"groups":["leads"]}`, ""), 202, "")
		s.copied(id, "RELEASED") // with the new authorization
		if got := s.value("SELECT v.audience->>'groups' FROM releases r JOIN authorizations a ON a.id = r.authorization_id JOIN evaluations v ON v.id = a.evaluation_id"); got != `["leads"]` {
			t.Errorf("released to %s", got)
		}
	})
	// A rule has released the file. Then a group of the identity provider joins a group that needs an approval, and nobody
	// knows if the uploader is in it, because their token did not name the groups. The policy itself is the same.
	t.Run("a person has to decide now", func(t *testing.T) {
		s := newScanning(t)
		call(t, s, "ada:staff", "GET", "/api/v1/me", "") // now the group staff is known
		group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:watched"}`), "id")
		s.policy(strings.Replace(byHand, "default:", `rules:
  - {name: ask, from: {groups: ["local:watched"]}, to: {groups: [staff], destinations: [central]}, action: review}
  - {name: fast, to: {groups: [staff], destinations: [central]}, action: release}
default:`, 1))
		kim := text(call(t, s, "kim:external", "GET", "/api/v1/me", ""), "id")
		expect(t, "role", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"submitter","user_id":%q}`, kim)), 201, "")
		id := text(call(t, s, "kim", "POST", submissions, `{"filename":"a","requested_audience":{"groups":["staff"]}}`), "id")
		expect(t, "upload", call(t, s, "kim", "PUT", contentOf(id), "data"), 200, "")
		key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
		s.store.put(key, []byte("evil"), time.Now())
		s.scan("CLEAN")
		s.copied(id, "RELEASE_FAILED")
		s.store.put(key, []byte("data"), time.Now())

		expect(t, "member", call(t, s, admin, "POST", "/api/v1/groups/"+group+"/members", `{"group":"external"}`), 201, "")
		expect(t, "retry", retry(s, id), 409, "evaluation_outdated")
		if s.state(id) != "PENDING_RELEASE" || s.value("SELECT reason_code FROM evaluations WHERE id = $1", s.evaluation(id)) != "uploader_groups_unknown" {
			t.Errorf("state %s", s.state(id))
		}
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
		s.copied(id, "RELEASED")
	})
	t.Run("expiry has passed", func(t *testing.T) {
		s := newScanning(t)
		id, _ := failed(s, fmt.Sprintf(`,"expires_at":%q`, time.Now().Add(time.Hour).Format(time.RFC3339Nano)))
		dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp()")
		expect(t, "retry", retry(s, id), 409, "evaluation_outdated")
		if s.state(id) != "PENDING_RELEASE" {
			t.Errorf("state %s", s.state(id))
		}
	})
	directory := func(state string) string {
		return "INSERT INTO directory_users (user_id, looked_at, state) SELECT id, now(), '" + state + "' FROM users WHERE id = $1"
	}
	for what, inactive := range map[string]string{
		"blocked": "UPDATE users SET blocked_at = now() WHERE id = $1", "disabled": directory("disabled"), "not_found": directory("not_found"), "expired": directory("expired"),
	} {
		t.Run("the releaser is "+what, func(t *testing.T) {
			s := newScanning(t)
			s.policy(byHand)
			id, repair := failed(s, "")
			repair()
			dbtest.AsOwner(t, s.db, inactive, s.user("bob:leads"))
			expect(t, "retry", s.retry("lea:leads", id), 409, "evaluation_outdated")
			if f := s.read("lea:leads", id); f["state"] != "PENDING_RELEASE" || f["authorization"] != nil {
				t.Errorf("state %v, authorization %v", f["state"], f["authorization"])
			}
			if got := s.value("SELECT concat((SELECT count(*) FROM releases), (SELECT count(*) FROM jobs WHERE kind = 'release' AND status = 'waiting'))"); got != "00" || len(s.released.keys()) != 0 {
				t.Errorf("releases and waiting copies: %s", got)
			}
			expect(t, "another releaser", s.release("lea:leads", id, toStaff, ""), 202, "")
			s.copied(id, "RELEASED")
			if got := s.value("SELECT string_agg(a.releaser, ',') FROM releases r JOIN authorizations a ON a.id = r.authorization_id"); got != s.user("lea:leads") {
				t.Errorf("released by %s", got)
			}
		})
	}
	// must_change: they only need a new password.
	for _, state := range []string{"active", "must_change"} {
		t.Run("the releaser is "+state, func(t *testing.T) {
			s := newScanning(t)
			s.policy(byHand)
			id, repair := failed(s, "")
			repair()
			dbtest.AsOwner(t, s.db, directory(state), s.user("bob:leads"))
			expect(t, "retry", s.retry("lea:leads", id), 200, "")
			s.copied(id, "RELEASED")
		})
	}
	// Nobody has released the file, so nobody can be blocked.
	t.Run("released by a rule", func(t *testing.T) {
		s := newScanning(t)
		s.policy(byHand + fast)
		id := s.upload("ada:staff", "data", toStaff)
		key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
		s.store.put(key, []byte("evil"), time.Now())
		s.scan("CLEAN")
		s.copied(id, "RELEASE_FAILED")
		s.store.put(key, []byte("data"), time.Now())
		dbtest.AsOwner(t, s.db, "UPDATE users SET blocked_at = now() WHERE id = $1", s.user("bob:leads"))
		expect(t, "retry", s.retry("lea:leads", id), 200, "")
		s.copied(id, "RELEASED")
	})
	// Only the block of the releaser counts, and only now. A role that they have lost since then does not.
	t.Run("the releaser is not blocked", func(t *testing.T) {
		s := newScanning(t)
		s.policy(byHand)
		id, repair := failed(s, "")
		repair()
		bob, ada := "/api/v1/users/"+s.user("bob:leads"), "/api/v1/users/"+s.user("ada:staff")
		expect(t, "block", call(t, s, admin, "PATCH", bob, block), 200, "")
		expect(t, "unblock", call(t, s, admin, "PATCH", bob, unblock), 200, "")
		expect(t, "block the uploader", call(t, s, admin, "PATCH", ada, block), 200, "")
		dbtest.AsOwner(t, s.db, directory("disabled"), s.user("eve:staff"))
		s.user("bob:staff")
		expect(t, "bob has no role now", s.retry("bob:staff", id), 404, "not_found")
		expect(t, "retry", s.retry("lea:leads", id), 200, "")
		s.copied(id, "RELEASED")
	})
	t.Run("too old", func(t *testing.T) {
		s := newScanning(t)
		s.policy(byHand)
		id, _ := failed(s, "")
		dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = finished_at - interval '73 hours'")
		expect(t, "retry", retry(s, id), 409, "evaluation_outdated")
		if s.state(id) != "QUARANTINED" || s.value("SELECT count(*) FROM jobs WHERE status = 'waiting' AND kind = 'scan'") != "1" {
			t.Errorf("state %s", s.state(id))
		}
	})
	// Somebody from a group that the policy denies has joined the audience.
	t.Run("denied by now", func(t *testing.T) {
		s := newScanning(t)
		call(t, s, "x:external", "GET", "/api/v1/me", "")
		expect(t, "group", call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`), 201, "")
		s.policy(strings.Replace(byHand, "default:", "rules: [{name: never, to: {groups: [external]}, action: deny}]\ndefault:", 1))
		id := s.waiting("CLEAN")
		key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
		s.store.put(key, []byte("evil"), time.Now())
		expect(t, "release", s.release("bob:leads", id, `{"groups":["local:team"]}`, ""), 202, "")
		s.copied(id, "RELEASE_FAILED")
		s.exec("INSERT INTO group_members (id, group_name, member_group) VALUES ('mem_1', 'local:team', 'external')")
		expect(t, "retry", retry(s, id), 409, "evaluation_outdated")
		if s.state(id) != "PENDING_RELEASE" {
			t.Errorf("state %s", s.state(id))
		}
	})
}

// Whatever happens at the same moment, the file is released once or not at all, and state and records agree. Only a reject can
// also be accepted after a release: it stops the release.
func TestReleaseAtTheSameMoment(t *testing.T) {
	s := newScanning(t)
	s.grant("releaser", "some", "")
	for round := range 12 {
		id := s.waiting("CLEAN")
		evaluation := s.evaluation(id)
		path := submissions + "/" + id
		who := fmt.Sprintf("rob%d:some", round)
		call(t, s, who, "GET", "/api/v1/me", "")
		release := func(who string) func() answer {
			return func() answer {
				return call(t, s, who, "POST", path+"/release", fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Checked"}`, evaluation, toStaff))
			}
		}
		others := map[string]func() answer{
			"release": release("bob:leads"),
			"cancel":  func() answer { return call(t, s, "ada:staff", "POST", path+"/cancel", "") },
			"reject":  func() answer { return call(t, s, "bob:leads", "POST", path+"/reject", `{"reason":"No"}`) },
			"block": func() answer {
				s.exec("UPDATE users SET blocked_at = now() WHERE name = $1", who[:strings.Index(who, ":")])
				return answer{}
			},
			"a new policy": func() answer { s.policy(byHand); return answer{} },
		}
		name := []string{"release", "cancel", "reject", "block", "a new policy"}[round%5]
		start := make(chan struct{})
		answers := make([]answer, 3)
		var all sync.WaitGroup
		for i, f := range []func() answer{release(who), others[name], release(who)} {
			all.Go(func() { <-start; answers[i] = f() })
		}
		close(start)
		all.Wait()
		accepted := 0
		for _, i := range []int{0, 2} {
			switch answers[i].Code {
			case 202:
				accepted++
			case 409, 401:
			default:
				t.Errorf("%s: release answered %d %s", name, answers[i].Code, answers[i].Body)
			}
		}
		state := s.state(id)
		stopped := name == "reject" && accepted == 1 && answers[1].Code == 200 && state == "REJECTED"
		if (name == "release" || name == "cancel" || name == "reject" && !stopped) && answers[1].Code < 300 {
			accepted++
		}
		if accepted > 1 || accepted == 0 && name != "block" && name != "a new policy" {
			t.Errorf("%s: %d were accepted", name, accepted)
		}
		counts := s.value("SELECT count(*) FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = $1", id) + s.value("SELECT count(*) FROM jobs WHERE submission_id = $1 AND kind = 'release'", id)
		if want := map[bool]string{true: "11", false: "00"}[state == "RELEASING" || stopped]; counts != want {
			t.Errorf("%s: state %s with %s authorizations and jobs", name, state, counts)
		}
		if n := s.value("SELECT count(*) FROM jobs WHERE submission_id = $1 AND status IN ('waiting', 'running')", id); state != "RELEASING" && n != "0" {
			t.Errorf("%s: state %s with %s open jobs", name, state, n)
		}
		if state == "RELEASING" {
			s.copied(id, string(workflow.Released))
		}
	}
	if a, b := s.value("SELECT count(*) FROM releases"), s.value("SELECT count(*) FROM submissions WHERE state = 'RELEASED'"); a != b || fmt.Sprint(len(s.released.keys())) != a {
		t.Errorf("%s releases, %s released files, %d copies", a, b, len(s.released.keys()))
	}
}
