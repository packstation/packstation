package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/policy"
)

const (
	formPath = "/api/v1/compliance-form"
	officer  = "olga:officers"
	ticket   = `{"fields":[{"id":"ticket","label":"Ticket","type":"text","required":true}]}`
)

func newForm(t *testing.T) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	h, db := newUploads(t)
	expect(t, "officer", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"security_officer","group":"officers"}`), 201, "")
	return h, db
}

func save(t *testing.T, h http.Handler, replaces, form string) answer {
	t.Helper()
	return call(t, h, officer, "PUT", formPath+"?replaces="+replaces, form)
}

func TestComplianceForm(t *testing.T) {
	h, db := newForm(t)
	first := call(t, h, officer, "GET", formPath, "")
	expect(t, "first form", first, 200, "")
	if by, there := first.body["saved_by"]; text(first, "version") != "form-1" || len(first.body["fields"].([]any)) != 0 || !there || by != nil {
		t.Errorf("first form: %s", first.Body)
	}
	saved := save(t, h, "form-1", `{"fields":[{"id":"class","label":"Class","help":" ","type":"choice","choices":["b","a"],"required":true},{"id":"until","label":"Until","help":"The last day","type":"date","choices":null,"required":false}]}`)
	expect(t, "save", saved, 200, "")
	want := "[map[choices:[b a] help:<nil> id:class label:Class required:true type:choice] map[choices:<nil> help:The last day id:until label:Until required:false type:date]]"
	if text(saved, "version") != "form-2" || fmt.Sprint(saved.body["fields"]) != want || saved.body["saved_by"].(map[string]any)["name"] != "olga" {
		t.Errorf("saved: %s", saved.Body)
	}
	if read := call(t, h, admin, "GET", formPath, ""); fmt.Sprint(read.body) != fmt.Sprint(saved.body) {
		t.Errorf("read: %s", read.Body)
	}
	for _, who := range []string{"ada:staff", "bob:leads"} {
		a := call(t, h, who, "GET", formPath, "")
		expect(t, who, a, 200, "")
		if _, there := a.body["saved_by"]; there {
			t.Errorf("%s sees who saved the form", who)
		}
	}
	expect(t, "read without a role", call(t, h, "eve:none", "GET", formPath, ""), 403, "forbidden")
	expect(t, "save as an uploader", call(t, h, "ada:staff", "PUT", formPath+"?replaces=form-2", ticket), 403, "forbidden")
	for path, body := range map[string]string{"/api/v1/grants": `{"role":"admin","group":"officers"}`, submissions: `{"filename":"a"}`} {
		expect(t, "an officer at "+path, call(t, h, officer, "POST", path, body), 403, "forbidden")
	}

	expect(t, "outdated", save(t, h, "form-1", ticket), 409, "form_outdated")
	expect(t, "a version to come", save(t, h, "form-3", ticket), 409, "form_outdated")
	expect(t, "no version", call(t, h, officer, "PUT", formPath, ticket), 400, "bad_request")
	for _, version := range []string{"2", "form-", "form-02", "form--2", "form-99999999999999999999", "policy-2"} {
		if a := save(t, h, version, ticket); a.Code != 400 && a.Code != 409 {
			t.Errorf("replaces %s: %d", version, a.Code)
		}
	}
	for body, fields := range map[string]string{
		`{}`: "fields", `{"fields":null}`: "fields", `{"fields":[],"version":"form-2"}`: "version",
		`{"fields":[{"id":"a","label":"L","type":"text"}]}`:                                 "fields[0].required",
		`{"fields":[{"id":"a","label":"L","type":"text","required":null}]}`:                 "fields[0].required",
		`{"fields":[{"id":"A","label":"","type":"file","required":true}]}`:                  "fields[0].id fields[0].label fields[0].type",
		`{"fields":[{"id":"a","label":"L","type":"text","required":true,"x":1}]}`:           "fields[0].x",
		`{"fields":[{"id":"a","label":"L","type":"choice","choices":[1],"required":true}]}`: "fields[0].choices[0]",
	} {
		a := save(t, h, "form-2", body)
		expect(t, body, a, 422, "invalid")
		if fieldsOf(a) != fields {
			t.Errorf("%s: %s, want %s", body, a.Body, fields)
		}
	}
	if now := call(t, h, officer, "GET", formPath, ""); text(now, "version") != "form-2" {
		t.Errorf("in force: %s", now.Body)
	}
	var events string
	if err := db.QueryRow(t.Context(), "SELECT string_agg(actor_name || ' ' || result || ' ' || coalesce(details->>'form_version', ''), ', ' ORDER BY seq) FROM audit_events WHERE action = 'form.save'").Scan(&events); err != nil || events != "olga ok form-2, ada refused " {
		t.Errorf("events: %s, %v", events, err)
	}

	expect(t, "ask nothing again", save(t, h, "form-2", `{"fields":[]}`), 200, "")
}

func TestDeclare(t *testing.T) {
	h, db := newForm(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil { // the upload needs one
		t.Fatal(err)
	}
	before := create(t, h, "ada:staff", "before.txt")
	expect(t, "form", save(t, h, "form-1", `{"fields":[{"id":"class","label":"Class","type":"choice","choices":["Public","Internal"],"required":true},{"id":"ticket","label":"Ticket","type":"text","required":false}]}`), 200, "")
	declare := func(compliance string, headers ...string) answer {
		return call(t, h, "ada:staff", "POST", submissions, `{"filename":"a.txt"`+compliance+`}`, headers...)
	}
	for compliance, fields := range map[string]string{
		"": "compliance.answers.class", `,"compliance":null`: "compliance.answers.class",
		`,"compliance":{}`:                                                "compliance.answers",
		`,"compliance":{"answers":null}`:                                  "compliance.answers",
		`,"compliance":{"answers":[]}`:                                    "compliance.answers",
		`,"compliance":{"answers":{}}`:                                    "compliance.answers.class",
		`,"compliance":{"answers":{},"x":1}`:                              "compliance.x",
		`,"compliance":{"answers":{"class":"Secret","colour":"blue"}}`:    "compliance.answers.class compliance.answers.colour",
		`,"compliance":{"form_version":"4","answers":{"class":"Public"}}`: "compliance.form_version",
	} {
		a := declare(compliance)
		expect(t, compliance, a, 422, "invalid")
		if fieldsOf(a) != fields {
			t.Errorf("%s: %s, want %s", compliance, a.Body, fields)
		}
	}
	expect(t, "outdated form", declare(`,"compliance":{"form_version":"form-1","answers":{"class":"Public"}}`), 409, "form_outdated")
	expect(t, "outdated form with wrong answers", declare(`,"compliance":{"form_version":"form-1","answers":{"x":"y"}}`), 409, "form_outdated")
	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM submissions").Scan(&n); err != nil || n != 1 {
		t.Errorf("%d submissions, %v: a refused one was kept", n, err)
	}

	const body = `,"compliance":{"form_version":"form-2","answers":{"class":"Internal","ticket":" "}}`
	made := declare(body, "Idempotency-Key", "k")
	expect(t, "declare", made, 201, "")
	const want = "map[answers:[map[field_id:class label:Class type:choice value:Internal] map[field_id:ticket label:Ticket type:text value:<nil>]] form_version:form-2]"
	if got := fmt.Sprint(made.body["compliance"]); got != want {
		t.Errorf("declared %s", got)
	}

	// The form changes while the bytes are still on their way.
	expect(t, "new form", save(t, h, "form-2", `{"fields":[{"id":"class","label":"New wording","type":"text","required":true},{"id":"more","label":"More","type":"yes_no","required":true}]}`), 200, "")
	if again := declare(body, "Idempotency-Key", "k"); again.Code != 201 || again.Body.String() != made.Body.String() {
		t.Errorf("repeated: %d %s", again.Code, again.Body)
	}
	expect(t, "the form from before the change", declare(body), 409, "form_outdated")
	expect(t, "answers from before the change", declare(`,"compliance":{"answers":{"class":"Internal"}}`), 422, "invalid")
	path := submissions + "/" + text(made, "id")
	expect(t, "upload", call(t, h, "ada:staff", "PUT", path+"/content", "bytes"), 200, "")
	for _, who := range []string{"ada:staff", "bob:leads"} {
		if got := fmt.Sprint(call(t, h, who, "GET", path, "").body["compliance"]); got != want {
			t.Errorf("%s sees %s", who, got)
		}
	}
	newest := declare(`,"compliance":{"answers":{"class":"x","more":false}}`)
	expect(t, "answers to the new form", newest, 201, "")
	for id, want := range map[string]string{
		before:             "map[answers:[] form_version:form-1]",
		text(newest, "id"): "map[answers:[map[field_id:class label:New wording type:text value:x] map[field_id:more label:More type:yes_no value:false]] form_version:form-3]",
	} {
		if got := fmt.Sprint(call(t, h, "bob:leads", "GET", submissions+"/"+id, "").body["compliance"]); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	// A list can have the answers of 200 submissions, too much to have them all in memory.
	for _, who := range []string{"ada:staff", "bob:leads"} {
		list := call(t, h, who, "GET", submissions, "").items()
		if len(list) != 3 {
			t.Errorf("%s: %d in the list", who, len(list))
		}
		for _, s := range list {
			if got, there := s.(map[string]any)["compliance"]; there {
				t.Errorf("%s: the list has answers: %v", who, got)
			}
		}
	}
	expect(t, "cancel", call(t, h, "ada:staff", "POST", submissions+"/"+text(newest, "id")+"/cancel", ""), 200, "")

	events := call(t, h, admin, "GET", "/api/v1/events?submission_id="+text(made, "id"), "").items()
	for _, e := range events {
		e := e.(map[string]any)
		if got := fmt.Sprint(e["compliance"]); (e["action"] == "submission.create") != (got == want) || got != want && got != "<nil>" {
			t.Errorf("%v: %s", e["action"], got)
		}
	}
	if len(events) < 2 {
		t.Errorf("%d events", len(events))
	}
}

// Audit events outside of the database can name forms that it does not know. None of their versions is given out again.
func TestComplianceFormAfterARestore(t *testing.T) {
	h, db := newForm(t)
	expect(t, "form-2", save(t, h, "form-1", ticket), 200, "")
	restored(t, db)

	now := call(t, h, admin, "GET", formPath, "")
	if by, there := now.body["saved_by"]; now.Code != 200 || text(now, "version") != "form-1002" || !strings.Contains(fmt.Sprint(now.body["fields"]), "Ticket") || !there || by != nil {
		t.Errorf("in restore mode: %d %s", now.Code, now.Body)
	}
	expect(t, "an officer in restore mode", save(t, h, "form-1002", ticket), 503, "restore_mode")
	expect(t, "replace the form before", call(t, h, admin, "PUT", formPath+"?replaces=form-2", ticket), 409, "form_outdated")
	again := call(t, h, admin, "PUT", formPath+"?replaces=form-1002", `{"fields":[{"id":"ticket","label":"Another question","type":"text","required":true}]}`)
	if expect(t, "save in restore mode", again, 200, ""); text(again, "version") != "form-1003" {
		t.Errorf("saved: %s", again.Body)
	}
	if _, err := db.Exec(t.Context(), "UPDATE instance SET finished_at = clock_timestamp()"); err != nil {
		t.Fatal(err)
	}

	upload := func(version string) answer {
		return call(t, h, "ada:staff", "POST", submissions, `{"filename":"a","compliance":{"form_version":"`+version+`","answers":{"ticket":"1"}}}`)
	}
	for _, version := range []string{"form-2", "form-3", "form-1002"} {
		expect(t, "an upload with "+version, upload(version), 409, "form_outdated")
	}
	expect(t, "an upload with the form in force", upload("form-1003"), 201, "")
}
