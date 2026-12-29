package acceptance

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const approvalForm = "/api/v1/approval-form"

// needApprovals skips the test while the contract does not have the form, or the instance does not.
func needApprovals(t *testing.T) {
	t.Helper()
	for _, id := range []string{"getApprovalForm", "replaceApprovalForm"} {
		if !slices.ContainsFunc(operations(), func(o operation) bool { return o.id == id }) {
			notBuilt(t, id)
		}
	}
	need(t, "getApprovalForm", "replaceApprovalForm")
}

// setApproval puts a form for the approver in force for this test and returns its version. Afterwards it asks for a reason only.
func setApproval(t *testing.T, by person, reason bool, fields ...any) string {
	t.Helper()
	needApprovals(t)
	if fields == nil {
		fields = []any{}
	}
	before := call(t, admin, "GET", approvalForm, nil).want(t, http.StatusOK).str("version")
	r := call(t, by, "PUT", approvalForm+"?replaces="+before, map[string]any{"reason_required": reason, "fields": fields}).want(t, http.StatusOK)
	t.Cleanup(func() {
		now := send(t, admin.token(), "GET", approvalForm, nil).str("version")
		if r := send(t, admin.token(), "PUT", approvalForm+"?replaces="+now, map[string]any{"reason_required": true, "fields": []any{}}); r.status != http.StatusOK {
			t.Errorf("restore the form: %d %s", r.status, r.body)
		}
	})
	return r.str("version")
}

func waiting(t *testing.T, uploader person, verdict string) string {
	t.Helper()
	id := upload(t, uploader, content(verdict))
	reach(t, admin, id, "PENDING_RELEASE")
	return id
}

func TestEveryApprovalNeedsAReason(t *testing.T) {
	needApprovals(t)
	if r := call(t, admin, "GET", approvalForm, nil).want(t, http.StatusOK); r.at("reason_required") != true {
		t.Errorf("a new installation does not want a reason: %s", r.body)
	}
	id := waiting(t, newPerson(t, "submitter"), verdictClean)
	for _, who := range []person{admin, newPerson(t, "releaser")} {
		for _, reason := range []any{nil, "", " ", "\u200b"} {
			if r := release(t, who, id, audience("everyone"), "reason", reason); r.status != http.StatusUnprocessableEntity || r.str("code") != "invalid" {
				t.Errorf("a release with the reason %#v: got %d %.200s, want 422 invalid", reason, r.status, r.body)
			}
		}
	}
	if r := reach(t, admin, id, "PENDING_RELEASE"); r.at("release_id") != nil || r.at("authorization") != nil {
		t.Errorf("a refused approval was kept: %s", r.body)
	}
	release(t, admin, id, audience("everyone"), "reason", "Checked").want(t, http.StatusAccepted)
}

// The setting is for clean files of other people. It must never open the way for the cases that always need a reason.
func TestWithoutARequiredReasonAnOwnUploadStillNeedsOne(t *testing.T) {
	setApproval(t, admin, false)
	both := newPerson(t, "submitter", "releaser", "self_release")
	own := waiting(t, both, verdictClean)
	release(t, both, own, audience("everyone"), "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid")
	reach(t, admin, own, "PENDING_RELEASE")
	release(t, newPerson(t, "releaser"), waiting(t, newPerson(t, "submitter"), verdictClean), audience("everyone"), "reason", nil).want(t, http.StatusAccepted)
}

func TestWithoutARequiredReasonADoubtfulFileStillNeedsOne(t *testing.T) {
	setPolicy(t, strings.NewReplacer("suspicious: deny", "suspicious: review", "unknown: deny", "unknown: review").Replace(policyHead)+"default: approval\n")
	setApproval(t, admin, false)
	releaser := newPerson(t, "releaser")
	for _, verdict := range []string{verdictSuspicious, verdictUnknown} {
		id := waiting(t, newPerson(t, "submitter"), verdict)
		if r := release(t, releaser, id, audience("everyone"), "reason", nil); r.status != http.StatusUnprocessableEntity || r.str("code") != "invalid" {
			t.Errorf("a file with the result %s without a reason: got %d %.200s, want 422 invalid", verdict, r.status, r.body)
		}
		reach(t, admin, id, "PENDING_RELEASE")
	}
}

func TestAnApprovalAnswersTheForm(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	old := setApproval(t, admin, true, field("ticket", "text", true), field("checked", "yes_no", false))
	id := waiting(t, uploader, verdictClean)
	try := func(compliance any, more ...any) reply {
		return release(t, releaser, id, audience("everyone"), append([]any{"compliance", compliance}, more...)...)
	}
	for what, compliance := range map[string]any{
		"nothing":                         nil,
		"without a required answer":       map[string]any{"answers": map[string]any{"checked": true}},
		"with a blank required answer":    map[string]any{"answers": map[string]any{"ticket": "  "}},
		"with text for yes or no":         map[string]any{"answers": map[string]any{"ticket": "CHG-1", "checked": "yes"}},
		"with an answer nobody asked for": map[string]any{"answers": map[string]any{"ticket": "CHG-1", "colour": "blue"}},
	} {
		if r := try(compliance); r.status != http.StatusUnprocessableEntity || r.str("code") != "invalid" {
			t.Errorf("an approval %s: got %d %.200s, want 422 invalid", what, r.status, r.body)
		}
	}
	good := map[string]any{"ticket": "CHG-1"}
	try(map[string]any{"answers": good}, "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid")

	now := setApproval(t, admin, true, map[string]any{"id": "ticket", "label": "Something else", "type": "text", "required": true})
	setForm(t, admin, field("class", "text", false)) // the other form: it does not make this one outdated
	try(map[string]any{"form_version": old, "answers": good}).want(t, http.StatusConflict, "form_outdated")
	if r := reach(t, releaser, id, "PENDING_RELEASE"); r.at("authorization") != nil {
		t.Errorf("a refused approval was kept: %s", r.body)
	}
	try(map[string]any{"form_version": now, "answers": good}).want(t, http.StatusAccepted)
}

// What an approver answered stays as it was, with the question they saw.
func TestANewApprovalFormDoesNotChangeEarlierAnswers(t *testing.T) {
	releaser := newPerson(t, "releaser")
	version := setApproval(t, admin, true, field("ticket", "text", true))
	id := waiting(t, newPerson(t, "submitter"), verdictClean)
	body := map[string]any{
		"evaluation_id": reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id"), "audience": map[string]any{"uploader": true}, "reason": "Checked",
		"compliance": map[string]any{"form_version": version, "answers": map[string]any{"ticket": "CHG-1"}},
	}
	post := func() string {
		return call(t, releaser, "POST", "/api/v1/submissions/"+id+"/release", body, "Idempotency-Key", id).want(t, http.StatusAccepted).str("authorization_id")
	}
	first := post()
	rel := reach(t, releaser, id, "RELEASED").str("release_id")
	setApproval(t, admin, true, map[string]any{"id": "ticket", "label": "Something else", "type": "text", "required": true})
	if again := post(); again != first {
		t.Errorf("the repeated request returned %s after %s", again, first)
	}
	r := call(t, releaser, "GET", "/api/v1/releases/"+rel, nil).want(t, http.StatusOK)
	for _, s := range []string{"CHG-1", "Label of ticket", `"` + version + `"`} {
		if !strings.Contains(string(r.body), s) {
			t.Errorf("the release does not show %s any more: %s", s, r.body)
		}
	}
}

// Reason and answers can say something about a scan or about other people.
func TestWhatAnApproverWritesStaysWithThoseWhoDecideAndCheck(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	setApproval(t, admin, true, field("ticket", "text", true))
	id := waiting(t, uploader, verdictClean)
	reason, answer := unique("reason"), unique("CHG")
	release(t, releaser, id, map[string]any{"uploader": true, "groups": []string{group}}, "reason", reason,
		"compliance", map[string]any{"answers": map[string]any{"ticket": answer}}).want(t, http.StatusAccepted)
	rel := reach(t, releaser, id, "RELEASED").str("release_id")

	file, one := "/api/v1/submissions/"+id, "/api/v1/releases/"+rel
	for who, p := range map[string]person{"the uploader": uploader, "a recipient": member(group)} {
		for _, path := range []string{file, file + "/history", "/api/v1/submissions", one, "/api/v1/releases"} {
			r := send(t, p.token(), "GET", path, nil)
			if s := string(r.body); strings.Contains(s, reason) || strings.Contains(s, answer) {
				t.Errorf("%s reads what the approver wrote in %s: %s", who, path, s)
			}
		}
	}
	if s := string(call(t, releaser, "GET", one, nil).want(t, http.StatusOK).body); !strings.Contains(s, reason) || !strings.Contains(s, answer) {
		t.Errorf("a releaser does not see what the approver wrote: %s", s)
	}
	events := string(call(t, newPerson(t, "auditor"), "GET", "/api/v1/events?limit=200&submission_id="+id, nil).want(t, http.StatusOK).body)
	if !strings.Contains(events, reason) || !strings.Contains(events, answer) {
		t.Errorf("the audit trail does not have what the approver wrote: %s", events)
	}
}

func TestOnlyAnOfficerChangesWhatAnApproverIsAsked(t *testing.T) {
	officer, releaser := newPerson(t, "security_officer"), newPerson(t, "releaser")
	current := setApproval(t, officer, true, field("ticket", "text", false))
	whole := map[string]any{"reason_required": false, "fields": []any{}}
	for _, role := range []string{"releaser", "submitter", "auditor"} {
		p := newPerson(t, role)
		call(t, p, "PUT", approvalForm+"?replaces="+current, whole).want(t, http.StatusForbidden)
		if r := call(t, p, "GET", approvalForm, nil); (r.status == http.StatusOK) != (role == "releaser") {
			t.Errorf("a %s reads the form: %d", role, r.status)
		}
	}
	// Turning the reason off by leaving it out would be a mistake that nobody notices.
	for _, key := range slices.Collect(maps.Keys(whole)) {
		part := maps.Clone(whole)
		delete(part, key)
		if r := call(t, officer, "PUT", approvalForm+"?replaces="+current, part); r.status != http.StatusBadRequest && r.status != http.StatusUnprocessableEntity {
			t.Errorf("a form without %s: got %d %.200s, want 400 or 422", key, r.status, r.body)
		}
	}
	call(t, officer, "PUT", approvalForm+"?replaces=approval-999999", whole).want(t, http.StatusConflict, "form_outdated")

	r := call(t, releaser, "GET", approvalForm, nil).want(t, http.StatusOK)
	if r.str("version") != current || r.at("reason_required") != true {
		t.Errorf("a refused form is in force: %s", r.body)
	}
	if r.at("saved_by") != nil || strings.Contains(string(r.body), officer.name) {
		t.Errorf("a releaser sees who saved the form: %s", r.body)
	}
	events := call(t, admin, "GET", "/api/v1/events?actor_id="+officer.id(t), nil).want(t, http.StatusOK)
	if !strings.Contains(string(events.body), `"`+current+`"`) {
		t.Errorf("no event names the saved version %s: %s", current, events.body)
	}
}
