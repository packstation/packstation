package acceptance

import (
	"net/http"
	"strings"
	"testing"
)

func field(id, kind string, required bool, more ...any) map[string]any {
	f := map[string]any{"id": id, "label": "Label of " + id, "type": kind, "required": required}
	if len(more) > 0 {
		f["choices"] = more[0]
	}
	return f
}

func form(t *testing.T) reply {
	t.Helper()
	return call(t, admin, "GET", "/api/v1/compliance-form", nil).want(t, http.StatusOK)
}

// setForm puts a compliance form in force for this test and returns its version. Afterwards the form asks nothing.
func setForm(t *testing.T, by person, fields ...any) string {
	t.Helper()
	before := form(t).str("version")
	r := call(t, by, "PUT", "/api/v1/compliance-form?replaces="+before, map[string]any{"fields": fields}).want(t, http.StatusOK)
	t.Cleanup(func() {
		now := send(t, admin.token(), "GET", "/api/v1/compliance-form", nil).str("version")
		if r := send(t, admin.token(), "PUT", "/api/v1/compliance-form?replaces="+now, map[string]any{"fields": []any{}}); r.status != http.StatusOK {
			t.Errorf("restore the form: %d %s", r.status, r.body)
		}
	})
	return r.str("version")
}

func declare(t *testing.T, by person, answers map[string]any, more ...string) reply {
	t.Helper()
	compliance := map[string]any{"answers": answers}
	if len(more) > 0 {
		compliance["form_version"] = more[0]
	}
	return call(t, by, "POST", "/api/v1/submissions", map[string]any{"filename": "report.pdf", "compliance": compliance})
}

func TestAnUploadAnswersTheComplianceForm(t *testing.T) {
	uploader := newPerson(t, "submitter")
	setForm(t, admin, field("class", "choice", true, []string{"Public", "Internal"}), field("personal", "yes_no", true),
		field("ticket", "text", false), field("until", "date", false))
	answers := func(change map[string]any) map[string]any {
		a := map[string]any{"class": "Internal", "personal": false, "ticket": "CHG-1", "until": "2026-01-31"}
		for k, v := range change {
			if a[k] = v; v == nil {
				delete(a, k)
			}
		}
		return a
	}
	for what, change := range map[string]map[string]any{
		"without a required answer":       {"class": nil},
		"with a blank required answer":    {"class": "  "},
		"with a choice that is not there": {"class": "Secret"},
		"with a choice in capitals":       {"class": "INTERNAL"},
		"with text for yes or no":         {"personal": "false"},
		"with yes or no for text":         {"ticket": true},
		"with a day that does not exist":  {"until": "2026-02-30"},
		"with an answer nobody asked for": {"colour": "blue"},
	} {
		if r := declare(t, uploader, answers(change)); r.status != http.StatusUnprocessableEntity || r.str("code") != "invalid" {
			t.Errorf("an upload %s: got %d %.200s, want 422 invalid", what, r.status, r.body)
		}
	}
	call(t, uploader, "POST", "/api/v1/submissions", map[string]any{"filename": "report.pdf"}).want(t, http.StatusUnprocessableEntity, "invalid")
	if n := len(call(t, uploader, "GET", "/api/v1/submissions", nil).want(t, http.StatusOK).items()); n != 0 {
		t.Errorf("%d refused uploads were kept", n)
	}

	r := declare(t, uploader, answers(map[string]any{"ticket": " ", "until": nil})).want(t, http.StatusCreated)
	want := []map[string]any{
		{"field_id": "class", "label": "Label of class", "value": "Internal"}, {"field_id": "personal", "label": "Label of personal", "value": false},
		{"field_id": "ticket", "label": "Label of ticket", "value": nil}, {"field_id": "until", "label": "Label of until", "value": nil},
	}
	got, _ := r.at("compliance.answers").([]any)
	if len(got) != len(want) {
		t.Fatalf("the submission has %d answers, want %d: %s", len(got), len(want), r.body)
	}
	for i := range want {
		for k, v := range want[i] {
			if got[i].(map[string]any)[k] != v {
				t.Errorf("answer %d: %v, want %v", i, got[i], want[i])
			}
		}
	}
}

// What somebody declared stays as it was, with the question they saw.
func TestANewFormDoesNotChangeEarlierAnswers(t *testing.T) {
	uploader := newPerson(t, "submitter")
	old := setForm(t, admin, field("ticket", "text", true))
	answers, key := map[string]any{"ticket": "CHG-1"}, unique("key")
	body := map[string]any{"filename": "report.pdf", "compliance": map[string]any{"form_version": old, "answers": answers}}
	post := func() string {
		return call(t, uploader, "POST", "/api/v1/submissions", body, "Idempotency-Key", key).want(t, http.StatusCreated).str("id")
	}
	id := post()
	setForm(t, admin, map[string]any{"id": "ticket", "label": "Something else", "type": "text", "required": true})

	seen := string(call(t, uploader, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK).body)
	for _, s := range []string{"CHG-1", "Label of ticket", `"` + old + `"`} {
		if !strings.Contains(seen, s) {
			t.Errorf("the submission does not show %s any more", s)
		}
	}
	declare(t, uploader, answers, old).want(t, http.StatusConflict, "form_outdated")
	declare(t, uploader, answers).want(t, http.StatusCreated)
	if again := post(); again != id {
		t.Errorf("the repeated request created %s after %s", again, id)
	}
}

func TestComplianceAnswersStayWithThoseWhoDecideAndCheck(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	setForm(t, admin, field("ticket", "text", true))
	secret := unique("CHG")
	id := declare(t, uploader, map[string]any{"ticket": secret}).want(t, http.StatusCreated).str("id")
	call(t, uploader, "PUT", "/api/v1/submissions/"+id+"/content", content(verdictClean)).want(t, http.StatusOK)
	if r := reach(t, releaser, id, "PENDING_RELEASE"); !strings.Contains(string(r.body), secret) {
		t.Error("a releaser does not see the answers")
	}
	release(t, releaser, id, audience(group)).want(t, http.StatusAccepted)
	rel := reach(t, releaser, id, "RELEASED").str("release_id")
	if r := call(t, member(group), "GET", "/api/v1/releases/"+rel, nil).want(t, http.StatusOK); strings.Contains(string(r.body), secret) {
		t.Error("a recipient sees the answers")
	}
	with := 0
	for _, e := range call(t, admin, "GET", "/api/v1/events?limit=200&submission_id="+id, nil).want(t, http.StatusOK).items() {
		if e.(map[string]any)["compliance"] != nil {
			with++
		}
	}
	if with != 1 {
		t.Errorf("%d events have the answers, want only the one of the new submission", with)
	}
}

func TestOnlyAValidFormOnTopOfTheCurrentOneIsSaved(t *testing.T) {
	officer := newPerson(t, "security_officer")
	old := form(t).str("version")
	current := setForm(t, officer, field("ticket", "text", false))
	put := func(replaces string, fields ...any) reply {
		return call(t, officer, "PUT", "/api/v1/compliance-form?replaces="+replaces, map[string]any{"fields": fields})
	}
	put(old, field("ticket", "text", true)).want(t, http.StatusConflict, "form_outdated")
	for what, fields := range map[string][]any{
		"the same ID twice":       {field("a", "text", false), field("a", "date", false)},
		"a choice without any":    {field("a", "choice", false)},
		"the same choice twice":   {field("a", "choice", false, []string{"x", "x"})},
		"choices for text":        {field("a", "text", false, []string{"x"})},
		"a type nobody knows":     {field("a", "file", false)},
		"an ID with a capital":    {field("A", "text", false)},
		"a field without a label": {map[string]any{"id": "a", "label": "", "type": "text", "required": false}},
	} {
		if r := put(current, fields...); r.status != http.StatusUnprocessableEntity && r.status != http.StatusBadRequest {
			t.Errorf("a form with %s: got %d, want 400 or 422", what, r.status)
		}
	}
	if now := form(t).str("version"); now != current {
		t.Errorf("version %s is in force, want %s", now, current)
	}

	// Uploaders read the form, but do not learn who works on it.
	if r := call(t, officer, "GET", "/api/v1/compliance-form", nil); r.str("saved_by.name") != officer.name {
		t.Errorf("an officer does not see who saved the form: %s", r.body)
	}
	if r := call(t, newPerson(t, "submitter"), "GET", "/api/v1/compliance-form", nil).want(t, http.StatusOK); strings.Contains(string(r.body), officer.name) || r.at("saved_by") != nil {
		t.Errorf("an uploader sees who saved the form: %s", r.body)
	}
	events := call(t, admin, "GET", "/api/v1/events?actor_id="+officer.id(t), nil).want(t, http.StatusOK).items()
	if len(events) == 0 {
		t.Fatal("a saved form leaves no event")
	}
	if details, _ := events[len(events)-1].(map[string]any)["details"].(map[string]any); details["form_version"] != current {
		t.Errorf("the event of the saved form does not name version %s: %v", current, details)
	}
}
