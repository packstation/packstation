package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/queue"
)

// scanning is a stand-in for a worker.
type scanning struct {
	*testing.T
	*uploads
	inspections inspection.Inspections
}

func newScanning(t *testing.T) scanning {
	u := newContent(t)
	// Removed, so that most tests have no worker. An attempt at a scan still needs one.
	dbtest.AsOwner(t, u.db, "INSERT INTO components (id, kind, name, scanners, created_at, removed_at) VALUES ('cmp_1', 'worker', 'scan-1', '{clamav}', now(), now())")
	return scanning{t, u, inspection.Inspections{DB: u.db, Queue: queue.New(u.db, queue.Config{Hold: time.Minute, MaxScanTime: time.Hour, Attempts: 2})}}
}

// stored uploads a file of ada, who asks for bob and the group staff.
func (s scanning) stored() (id string) {
	s.Helper()
	bob, _ := call(s.T, s, "bob:leads", "GET", "/api/v1/me", "").body["id"].(string)
	call(s.T, s, "ada:staff", "GET", "/api/v1/me", "")
	a := call(s.T, s, "ada:staff", "POST", submissions, fmt.Sprintf(`{"filename":"a.zip","requested_audience":{"users":[%q],"groups":["staff"]}}`, bob))
	expect(s.T, "create", a, 201, "")
	id = text(a, "id")
	expect(s.T, "upload", call(s.T, s, "ada:staff", "PUT", contentOf(id), "data"), 200, "")
	return id
}

// scan does the next scan. Without a verdict it fails.
func (s scanning) scan(verdict string, findings ...inspection.Finding) {
	s.Helper()
	by := audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_1", Name: "scan-1"}, CorrelationID: "scan"}
	j, err := s.inspections.Queue.TakeScan(s.Context(), []string{"clamav"}, by)
	if err != nil {
		s.Fatal(err)
	}
	if verdict == "" {
		_, err = s.inspections.Queue.Fail(s.Context(), j.Hold, "the scan took too long", by)
	} else {
		o, readErr := s.inspections.Queue.Object(s.Context(), j.Hold)
		if readErr != nil {
			s.Fatal(readErr)
		}
		now := time.Now()
		err = s.inspections.Submit(s.Context(), j.Hold, inspection.Report{Verdict: verdict, Findings: findings, Digest: o.Digest, Bytes: o.Bytes, AdapterVersion: "1", SignatureTime: &now}, by)
	}
	if err != nil {
		s.Fatal(err)
	}
}

func (s scanning) read(who, id string) map[string]any {
	s.Helper()
	a := call(s.T, s, who, "GET", submissions+"/"+id, "")
	expect(s.T, "read", a, 200, "")
	return a.body
}

func TestEvaluation(t *testing.T) {
	s := newScanning(t)
	id := s.stored()
	if v, there := s.read("ada:staff", id)["evaluation"]; v != nil || !there {
		t.Errorf("before the scan: %v", v)
	}
	s.scan("CLEAN")
	releaser, _ := s.read("bob:leads", id)["evaluation"].(map[string]any)
	uploader, _ := s.read("ada:staff", id)["evaluation"].(map[string]any)
	if releaser["outcome"] != "REQUIRE_APPROVAL" || releaser["policy_version"] != "policy-1" || releaser["valid_until"] == nil || len(releaser["evidence_ids"].([]any)) != 1 {
		t.Errorf("releaser: %v", releaser)
	}
	reason := releaser["reason"].(map[string]any)
	if rule, there := reason["rule"]; reason["code"] != "default" || reason["scanner"] != nil || rule != nil || !there || reason["message"] != "No rule matched. The policy requires a person to release the file." {
		t.Errorf("reason: %v", reason)
	}
	if to := fmt.Sprint(releaser["audience"]); !strings.Contains(to, "name:bob") || !strings.Contains(to, "name:staff") || !strings.Contains(to, "uploader:false") {
		t.Errorf("audience: %s", to)
	}
	if _, there := uploader["policy_version"]; there {
		t.Error("the uploader sees the version of the policy")
	}
	if _, there := uploader["reason"].(map[string]any)["rule"]; there {
		t.Error("the uploader sees the rule")
	}
	if uploader["id"] != releaser["id"] {
		t.Errorf("uploader: %v", uploader)
	}
	listed := call(t, s, "bob:leads", "GET", submissions, "").items()
	if got := fmt.Sprint(listed[0].(map[string]any)["evaluation"]); got != fmt.Sprint(releaser) {
		t.Errorf("in the list: %s", got)
	}
	call(t, s, "cleo", "GET", "/api/v1/me", "")
	// A newer evaluation is the current one, also if the clock was set back. The check of a release request is not.
	for _, sql := range []string{
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, audience, destinations, outcome, reason_code, reason_scanner, reason_rule, evaluated_at, expire_after)
			SELECT 'evl_newer', submission_id, false, 1, digest, '{}', '{}', jsonb_build_object('uploader', true, 'users', ARRAY(SELECT id FROM users WHERE name = 'cleo'), 'groups', '{}'::text[]), '{central}', 'DENY', 'rule', NULL, 'secret-rule', evaluated_at - interval '1 hour', 86400 FROM evaluations WHERE NOT for_release`,
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_release', submission_id, true, 1, digest, '{}', '{}', '{}', 'DENY', 'default', evaluated_at + interval '2 hours', 86400 FROM evaluations WHERE id <> 'evl_newer'`,
	} {
		if _, err := s.db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	newer := s.read("bob:leads", id)["evaluation"].(map[string]any)
	if newer["id"] != "evl_newer" || newer["reason"].(map[string]any)["rule"] != "secret-rule" || !strings.Contains(fmt.Sprint(newer["audience"]), "name:cleo") || len(newer["evidence_ids"].([]any)) != 0 {
		t.Errorf("newer: %v", newer)
	}
	if a := call(t, s, "ada:staff", "GET", submissions+"/"+id, ""); strings.Contains(a.Body.String(), "secret-rule") {
		t.Errorf("the uploader sees the rule: %s", a.Body)
	}
}

func TestRetry(t *testing.T) {
	s := newScanning(t)
	id := s.stored()
	retry := submissions + "/" + id + "/retry"
	expect(t, "before the scan", call(t, s, "bob:leads", "POST", retry, ""), 409, "state_conflict")
	s.scan("")
	s.scan("")
	if state := s.read("bob:leads", id)["state"]; state != "INSPECTION_FAILED" {
		t.Fatalf("state %v", state)
	}
	expect(t, "the uploader", call(t, s, "ada:staff", "POST", retry, ""), 403, "forbidden")
	expect(t, "somebody else", call(t, s, "eve:staff", "POST", retry, ""), 404, "not_found")
	expect(t, "somebody else, another ID", call(t, s, "eve:staff", "POST", submissions+"/sub_none/retry", ""), 404, "not_found")
	expect(t, "another ID", call(t, s, "bob:leads", "POST", submissions+"/sub_none/retry", ""), 404, "not_found")
	if state := s.read("bob:leads", id)["state"]; state != "INSPECTION_FAILED" {
		t.Fatalf("after refusals: %v", state)
	}

	first := call(t, s, "bob:leads", "POST", retry, "", "Idempotency-Key", "k")
	expect(t, "retry", first, 200, "")
	if first.body["state"] != "QUARANTINED" || first.body["state_reason"] != nil {
		t.Errorf("after the retry: %s", first.Body)
	}
	if again := call(t, s, "bob:leads", "POST", retry, "", "Idempotency-Key", "k"); again.Code != 200 || again.Body.String() != first.Body.String() {
		t.Errorf("the same request again: %d %s", again.Code, again.Body)
	}
	expect(t, "another request", call(t, s, "bob:leads", "POST", retry, ""), 409, "state_conflict")
	s.scan("CLEAN")
	if state := s.read("bob:leads", id)["state"]; state != "PENDING_RELEASE" {
		t.Errorf("after the scan: %v", state)
	}
	events := call(t, s, admin, "GET", "/api/v1/events?action=submission.retry", "").items()
	var got []string
	for _, e := range events {
		event := e.(map[string]any)
		got = append(got, fmt.Sprint(event["result"], " ", event["actor"].(map[string]any)["name"]))
	}
	if fmt.Sprint(got) != "[ok bob refused eve refused eve refused ada]" {
		t.Errorf("events: %v", got)
	}
}

func TestListInspections(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	id := s.stored()
	path := submissions + "/" + id + "/inspections"
	waiting := call(t, s, "ada:staff", "GET", path, "")
	expect(t, "waiting", waiting, 200, "")
	if got := names(waiting, "status") + names(waiting, "evidence") + names(waiting, "attempts"); got != "waiting<nil>0" {
		t.Errorf("waiting: %s", waiting.Body)
	}
	s.scan("")
	s.scan("")
	expect(t, "retry", call(t, s, "bob:leads", "POST", submissions+"/"+id+"/retry", ""), 200, "")
	s.scan("SUSPICIOUS", inspection.Finding{Code: "Heuristics.Phishing", Summary: "a link", Type: "malware"})

	expect(t, "release", s.release("bob:leads", id, toStaff, `,"reason":"A known link"`), 202, "") // its job is not a scan

	all := call(t, s, "ada:staff", "GET", path, "")
	if got := names(all, "status"); got != "finished failed" {
		t.Fatalf("status: %s", got)
	}
	scan, failed := all.items()[0].(map[string]any), all.items()[1].(map[string]any)
	if failed["error"] != "the scan took too long" || failed["attempts"] != 2.0 || failed["evidence"] != nil {
		t.Errorf("failed: %v", failed)
	}
	evidence := scan["evidence"].(map[string]any)
	digest := s.read("ada:staff", id)["object"].(map[string]any)["digest"]
	if scan["scanner"] != "clamav" || scan["error"] != nil || evidence["verdict"] != "SUSPICIOUS" || fmt.Sprint(evidence["findings"]) != "[map[code:Heuristics.Phishing summary:a link type:malware]]" ||
		fmt.Sprint(evidence["coverage_gaps"]) != "[]" || fmt.Sprint(evidence["digest"]) != fmt.Sprint(digest) || evidence["bytes"] != 4.0 || evidence["engine_version"] != nil || evidence["signature_time"] == nil {
		t.Errorf("scan: %v", scan)
	}

	page := call(t, s, "bob:leads", "GET", path+"?limit=1", "")
	next := call(t, s, "bob:leads", "GET", path+"?limit=1&cursor="+text(page, "next_cursor"), "")
	if got := names(page, "status") + " " + names(next, "status"); got != "finished failed" || next.body["next_cursor"] != nil {
		t.Errorf("pages: %s, then %v", got, next.body["next_cursor"])
	}
	expect(t, "somebody else", call(t, s, "eve:staff", "GET", path, ""), 404, "not_found")
	expect(t, "another ID", call(t, s, "bob:leads", "GET", submissions+"/sub_none/inspections", ""), 404, "not_found")
	expect(t, "a bad cursor", call(t, s, "bob:leads", "GET", path+"?cursor=x", ""), 400, "bad_request")
}

// The uploader sees the attempts and their errors, but not who scanned the file.
func TestAttemptsOfAFile(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	id := s.upload("rob:finance-leads,staff", "1", toStaff) // outside the limit of rob
	history := func(who string) string {
		t.Helper()
		a := call(t, s, who, "GET", submissions+"/"+id+"/inspections", "")
		expect(t, who, a, 200, "")
		var all []string
		for _, one := range a.items()[0].(map[string]any)["history"].([]any) {
			attempt := one.(map[string]any)
			if attempt["started_at"] == nil || (attempt["ended_at"] == nil) != (attempt["outcome"] == nil) {
				t.Errorf("times: %v", attempt)
			}
			all = append(all, strings.TrimSpace(fmt.Sprintln(attempt["attempt"], attempt["outcome"], attempt["error"], attempt["worker"])))
		}
		return strings.Join(all, ", ")
	}
	want := func(what, attempts string) { // with a %s for the worker
		t.Helper()
		for who, worker := range map[string]string{
			"rob:finance-leads,staff": "<nil>", "bob:leads": "map[name:scan-1 removed:true]", admin: "map[id:cmp_1 name:scan-1 removed:true]",
		} {
			if got, want := history(who), strings.ReplaceAll(attempts, "WORKER", worker); got != want {
				t.Errorf("%s, %s: got %s, want %s", what, who, got, want)
			}
		}
	}
	want("waiting", "")
	s.scan("")
	want("failed", "1 failed the scan took too long WORKER")
	h := s.take("clamav")
	want("running", "1 failed the scan took too long WORKER, 2 <nil> <nil> WORKER")
	if err := s.submit(h, "CLEAN"); err != nil {
		t.Fatal(err)
	}
	want("finished", "1 failed the scan took too long WORKER, 2 finished <nil> WORKER")
}

// A releaser with a limit gets the same answer for a file outside it as for one that does not exist.
func TestInspectionsOutsideTheLimit(t *testing.T) {
	s := newScanning(t)
	expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"finance-leads","uploads_from":{"groups":["finance"]}}`), 201, "")
	id := s.stored()
	s.scan("")
	s.scan("")
	expect(t, "scans", call(t, s, "rob:finance-leads", "GET", submissions+"/"+id+"/inspections", ""), 404, "not_found")
	expect(t, "retry", call(t, s, "rob:finance-leads", "POST", submissions+"/"+id+"/retry", ""), 404, "not_found")
}
