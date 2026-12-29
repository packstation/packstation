package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/database/dbtest"
)

const approvalPath = "/api/v1/approval-form"

// approval puts a form for approvers in force and returns its version.
func (s scanning) approval(form string) string {
	s.Helper()
	now := text(call(s.T, s, admin, "GET", approvalPath, ""), "version")
	a := call(s.T, s, admin, "PUT", approvalPath+"?replaces="+now, form)
	expect(s.T, "approval form", a, 200, "")
	return text(a, "version")
}

func TestApprovalForm(t *testing.T) {
	h, db := newForm(t)
	put := func(who, replaces, form string) answer {
		return call(t, h, who, "PUT", approvalPath+"?replaces="+replaces, form)
	}
	first := call(t, h, officer, "GET", approvalPath, "")
	expect(t, "first form", first, 200, "")
	if by, there := first.body["saved_by"]; text(first, "version") != "approval-1" || first.body["reason_required"] != true || len(first.body["fields"].([]any)) != 0 || !there || by != nil {
		t.Errorf("first form: %s", first.Body)
	}
	const next = `{"reason_required":false,"fields":[{"id":"ticket","label":"Ticket","type":"text","required":true}]}`
	for body, fields := range map[string]string{
		`{}`:            "reason_required fields",
		`{"fields":[]}`: "reason_required", `{"reason_required":null,"fields":[]}`: "reason_required",
		`{"reason_required":true}`: "fields", `{"reason_required":true,"fields":null}`: "fields",
		`{"reason_required":"no","fields":[]}`:                                                     "reason_required",
		`{"reason_required":true,"fields":[{"id":"A","label":"L","type":"text","required":true}]}`: "fields[0].id",
		`{"reason_required":true,"fields":[{"id":"a","label":"L","type":"text"}]}`:                 "fields[0].required",
	} {
		if a := put(officer, "approval-1", body); a.Code != 422 || fieldsOf(a) != fields {
			t.Errorf("%s: %d %s, want %s", body, a.Code, a.Body, fields)
		}
	}
	for _, version := range []string{"", "1", "form-1", "approval-", "approval-1x"} {
		expect(t, "replaces "+version, put(officer, version, next), 400, "bad_request")
	}
	expect(t, "a version to come", put(officer, "approval-2", next), 409, "form_outdated")
	for _, who := range []string{"ada:staff", "bob:leads"} {
		expect(t, "save as "+who, put(who, "approval-1", next), 403, "forbidden")
	}

	saved := put(officer, "approval-1", next)
	expect(t, "save", saved, 200, "")
	if text(saved, "version") != "approval-2" || saved.body["reason_required"] != false || len(saved.body["fields"].([]any)) != 1 || saved.body["saved_by"].(map[string]any)["name"] != "olga" {
		t.Errorf("saved: %s", saved.Body)
	}
	expect(t, "outdated", put(officer, "approval-1", next), 409, "form_outdated")
	if a := call(t, h, "bob:leads", "GET", approvalPath, ""); a.Code != 200 || text(a, "version") != "approval-2" || a.body["saved_by"] != nil {
		t.Errorf("a releaser reads: %d %s", a.Code, a.Body)
	}
	for _, who := range []string{"ada:staff", "eve:none"} { // an uploader has the other form
		expect(t, "read as "+who, call(t, h, who, "GET", approvalPath, ""), 403, "forbidden")
	}

	// The forms do not know each other.
	upload := call(t, h, officer, "GET", formPath, "")
	if _, there := upload.body["reason_required"]; there || text(upload, "version") != "form-1" || len(upload.body["fields"].([]any)) != 0 {
		t.Errorf("the form for uploads: %s", upload.Body)
	}
	if a := save(t, h, "form-1", `{"reason_required":false,"fields":[]}`); a.Code != 422 || fieldsOf(a) != "reason_required" {
		t.Errorf("a reason in the form for uploads: %d %s", a.Code, a.Body)
	}
	expect(t, "the version of the other form", save(t, h, "approval-2", ticket), 400, "bad_request")
	var events string
	if err := db.QueryRow(t.Context(), "SELECT string_agg(concat_ws(' ', actor_name, details), ', ' ORDER BY seq) FROM audit_events WHERE action = 'form.save' AND result = 'ok'").Scan(&events); err != nil || events != `olga {"form_version": "approval-2", "reason_required": false}` {
		t.Errorf("events: %s, %v", events, err)
	}
}

func TestApprovalAnswers(t *testing.T) {
	s := newScanning(t)
	version := s.approval(`{"reason_required":true,"fields":[{"id":"ticket","label":"Ticket","type":"text","required":true},{"id":"checked","label":"Checked?","type":"yes_no","required":false}]}`)
	id := s.waiting("CLEAN")
	for more, fields := range map[string]string{
		"": "compliance.answers.ticket", noReason: "reason compliance.answers.ticket", `,"compliance":null`: "compliance.answers.ticket",
		`,"compliance":{}`: "compliance.answers", `,"compliance":{"answers":{"ticket":" ","checked":"yes","colour":1}}`: "compliance.answers.ticket compliance.answers.checked compliance.answers.colour",
		noReason + `,"compliance":{"answers":{"ticket":"T-1"}}`:                    "reason",
		`,"compliance":{"form_version":"form-1","answers":{"ticket":"T-1"}}`:       "compliance.form_version",
		`,"compliance":{"answers":{"ticket":"` + strings.Repeat("a", 2001) + `"}}`: "compliance.answers.ticket",
	} {
		if a := s.release("bob:leads", id, toStaff, more); a.Code != 422 || fieldsOf(a) != fields {
			t.Errorf("%.80s: %d %.300s, want %s", more, a.Code, a.Body, fields)
		}
	}
	expect(t, "outdated", s.release("bob:leads", id, toStaff, noReason+`,"compliance":{"form_version":"approval-1","answers":{}}`), 409, "form_outdated")
	if got := s.state(id) + s.value("SELECT count(*) FROM authorizations") + s.value("SELECT count(*) FROM evaluations"); got != "PENDING_RELEASE01" {
		t.Errorf("after the refusals: %s", got)
	}

	expect(t, "release", s.release("bob:leads", id, toStaff, `,"compliance":{"form_version":"`+version+`","answers":{"ticket":"T-1","checked":false}}`), 202, "")
	const want = "map[answers:[map[field_id:ticket label:Ticket type:text value:T-1] map[field_id:checked label:Checked? type:yes_no value:false]] form_version:approval-2]"
	if got := fmt.Sprint(s.read("bob:leads", id)["authorization"].(map[string]any)["compliance"]); got != want {
		t.Errorf("during the copy: %s", got)
	}
	list := call(t, s, "bob:leads", "GET", submissions, "").items()[0].(map[string]any)["authorization"].(map[string]any)
	if _, there := list["compliance"]; there {
		t.Errorf("the list has the answers: %v", list)
	}
	s.approval(`{"reason_required":false,"fields":[{"id":"ticket","label":"New wording","type":"text","required":false}]}`)

	// A retry continues the same approval.
	dbtest.AsOwner(t, s.db, "UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET state = 'RELEASE_FAILED'")
	expect(t, "retry", s.retry("bob:leads", id), 200, "")
	s.copied(id, "RELEASED")
	first := s.newest(id)
	shown := func(release string) string {
		return fmt.Sprint(call(t, s, "bob:leads", "GET", releases+"/"+release, "").body["compliance"])
	}
	if got := shown(first); got != want {
		t.Errorf("the release: %s", got)
	}

	// The second release has answers of its own.
	s.over(id)
	expect(t, "release again", s.again("bob:leads", id, toStaff, noReason+`,"compliance":{"answers":{"ticket":"T-2"}}`), 202, "")
	s.copied(id, "RELEASED")
	const other = "map[answers:[map[field_id:ticket label:New wording type:text value:T-2]] form_version:approval-3]"
	if one, two := shown(first), shown(s.newest(id)); one != want || two != other {
		t.Errorf("two releases: %s and %s", one, two)
	}
	for _, r := range call(t, s, "bob:leads", "GET", releases, "").items() {
		if _, there := r.(map[string]any)["compliance"]; there {
			t.Errorf("the list has the answers: %v", r)
		}
	}
	if got := s.value("SELECT string_agg(action || ' ' || (compliance->>'form_version') || ' ' || (compliance->'answers'->0->>'value'), ', ' ORDER BY seq) FROM audit_events WHERE submission_id = $1 AND action LIKE '%.release%'", id); got != "submission.release approval-2 T-1, submission.release_again approval-3 T-2" {
		t.Errorf("events: %s", got)
	}

	// Neither the uploader nor a recipient sees them, only those who can read the reason too.
	for _, path := range []string{submissions + "/" + id, submissions + "/" + id + "/history", releases + "/" + s.newest(id), releases} {
		if a := call(t, s, "ada:staff", "GET", path, ""); a.Code != 200 || strings.Contains(a.Body.String(), "T-") || strings.Contains(a.Body.String(), "approval-") {
			t.Errorf("%s: %d %s", path, a.Code, a.Body)
		}
	}
}

// A rule of the policy asks nobody, whatever the form says.
func TestAutomaticReleaseAsksNobody(t *testing.T) {
	s := newScanning(t)
	s.approval(`{"reason_required":true,"fields":[{"id":"ticket","label":"Ticket","type":"text","required":true}]}`)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, audienceGroups: [staff], users: true, destinations: [central], release: automatic}]\ndefault:", 1))
	id := s.stored()
	s.scan("CLEAN")
	if z := s.read("bob:leads", id)["authorization"].(map[string]any); z["compliance"] != nil {
		t.Errorf("authorization: %v", z)
	}
	s.copied(id, "RELEASED")
	a := call(t, s, "bob:leads", "GET", releases+"/"+s.newest(id), "")
	if v, there := a.body["compliance"]; !there || v != nil || a.body["policy_rule"] == nil {
		t.Errorf("release: %s", a.Body)
	}
}
