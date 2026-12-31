package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	releaseIt   = "POST /api/v1/submissions/sub_1/release"
	rejectIt    = "POST /api/v1/submissions/sub_1/reject"
	notOwn      = `,"own_upload":false`
	theApproval = "GET /api/v1/approval-form"
	askedFor    = `,"requested_audience":{"uploader":true,"users":[],"groups":[{"id":"grp_1","name":"research","display_name":"Research"}]}`
)

// evaluated is what the policy said. It stays with the file in every later state.
func evaluated(id, code, policy string) string {
	return `,"evaluation":{"id":"` + id + `","reason":{"code":"` + code + `","rule":null},"policy_version":"` + policy + `","audience":{"uploader":true,"users":[],"groups":[]},"valid_until":"2026-12-31T09:06:00Z","default_expires_after":5400}`
}

var (
	nothing17     = evaluated("evl_1", "default", "policy-17")
	needsApproval = step("EVALUATING", "PENDING_RELEASE", "2026-12-28T09:06:00Z", "policy", "No rule matched. The policy requires a person to release the file.")
	isClean       = aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))
	reviewed      = step("EVALUATING", "PENDING_RELEASE", second, "policy", "The policy requires a person to release the file.")
	newScan       = aScan("clamav", second, "waiting", `"error":null,"evidence":null`)
)

// judged is a file that waits for release, with this evaluation.
func judged(id, code, policy, rest string) string {
	return "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", evaluated(id, code, policy)+askedFor+notOwn+rest)
}

func releaseAnswers() map[string]string {
	return map[string]string{
		"GET /api/v1/me": aReleaser, oneFile: judged("evl_1", "default", "policy-17", ""), itsHistory: grants(needsApproval, scanned, received, started),
		itsScans: grants(isClean), sameContent: noGrants, theApproval: `200 {"version":"approval-2","reason_required":false,"fields":[]}`,
		releaseIt: `202 {"submission_id":"sub_1","authorization_id":"aut_1","state":"RELEASING"}`, rejectIt: "200 " + sub("sub_1", "REJECTED", "a.bin", ""),
	}
}

const theUploader = `{"id":"usr_1","title":"Ada","uploader":true}`

// aRelease is the form as the browser sends it. change replaces fields; an empty value takes one away.
func aRelease(change map[string]string) url.Values {
	in := url.Values{"evaluation": {"evl_1"}, "policy": {"policy-17"}, "audience_chosen": {theUploader}, "until": {""}, "audience": {""}, "form_version": {"approval-2"}}
	for k, v := range change {
		if in.Set(k, v); v == "" {
			in.Del(k)
		}
	}
	return in
}

func pickedGroup(name string) string {
	return `{"group":true,"id":"` + name + `","title":"` + strings.ToUpper(name[:1]) + name[1:] + `"}`
}

func TestReleaseForm(t *testing.T) {
	suspicious := grants(aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", "")))
	for name, c := range map[string]struct {
		me, file, scans string
		page, form      string // what they have to say
		reason          bool
	}{
		"nothing found":             {"", "", "", "Release Reject", "Release a.bin", false},
		"suspicious":                {"", judged("evl_1", "suspicious", "policy-17", ""), suspicious, "Release Anyway Reject", "Suspicious a.bin", true},
		"not fully scanned":         {"", judged("evl_1", "unknown", "policy-17", ""), grants(aScan("clamav", first, "finished", found("UNKNOWN", "2026-12-28T09:06:00Z", ""))), "Release Anyway Reject", "Not fully scanned a.bin", true},
		"misleading name":           {"", judged("evl_1", "default", "policy-17", `,"filename":"a\u202egpj.exe"`), "", "Release File with Misleading Name Reject", "Release file with misleading name a", false},
		"refused before":            {"", judged("evl_1", "default", "policy-17", `,"refused_before":true`), "", "The same content was refused before", "The same content was refused before a.bin", false},
		"refused, misleading":       {"", judged("evl_1", "default", "policy-17", `,"refused_before":true,"filename":"a\u202egpj.exe"`), "", "Release Anyway Reject", "The same content was refused before, misleading name a", false},
		"unsupported":               {"", judged("evl_1", "unsupported", "policy-17", ""), suspicious, "Release Anyway Reject", "Unsupported format a.bin", true},
		"refused, suspicious":       {"", judged("evl_1", "suspicious", "policy-17", `,"refused_before":true`), suspicious, "Release Anyway Reject", "Suspicious, content was refused before a.bin", true},
		"suspicious and misleading": {"", judged("evl_1", "suspicious", "policy-17", `,"filename":"a\u202egpj.exe"`), suspicious, "Release Anyway Reject", "Suspicious, misleading name a", true},
		"own and suspicious":        {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "suspicious", "policy-17", `,"own_upload":true`), suspicious, "Release Your Own File Reject", "Suspicious, your own file a.bin", true},
		"own, not allowed":          {"", judged("evl_1", "default", "policy-17", `,"own_upload":true`), "", "Someone else has to release your file Reject", "", false},
		"own, allowed":              {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "default", "policy-17", `,"own_upload":true`), "", "Release Your Own File Reject", "Release your own file a.bin", true},
		"old provider, not allowed": {"", judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"source_not_in_use"`), "", "Only someone with the permission Release own uploads can release this file Reject", "", false},
		"old provider, allowed":     {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"source_not_in_use"`), "", "Release Anyway Reject", "The identity provider of the uploader was removed or changed a.bin", true},
		"not confirmed":             {"", judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"service_account_not_confirmed"`), "", "Only someone with the permission Release own uploads can release this file Reject", "", false},
		"not confirmed, allowed":    {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"service_account_not_confirmed"`), "", "Release Anyway Reject", "The service account wasn&#39;t confirmed when this file was uploaded a.bin", true},
		"address, not allowed":      {"", judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"same_address"`), "", "It belongs to an account with your email address, so someone else has to release this file Reject", "", false},
		"address, allowed":          {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"same_address"`), "", "Release Anyway Reject", "The file belongs to an account with your email address a.bin", true},
		"no address, not allowed":   {"", judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"no_address"`), "", "An email address is missing for the uploader or for you, so someone else has to release this file Reject", "", false},
		"no address, allowed":       {strings.Replace(aReleaser, `"submissions:release"`, `"submissions:release","submissions:release-own"`, 1), judged("evl_1", "default", "policy-17", `,"own_upload":true,"own_upload_reason":"no_address"`), "", "Release Anyway Reject", "An email address is missing for the uploader or for you a.bin", true},
		"cannot be released":        {"", strings.Replace(judged("evl_1", "default", "policy-17", ""), notOwn, "", 1), "", "Reject", "", false},
		"the uploader":              {aSubmitter, strings.Replace(judged("evl_1", "default", "policy-17", ""), notOwn, "", 1), "", "Requested For You", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			for k, v := range map[string]string{"GET /api/v1/me": c.me, oneFile: c.file, itsScans: c.scans} {
				if v != "" {
					answers[k] = v
				}
			}
			h, _, log := newUI(t, answers)
			page := text(ask(h, "GET", "/files/sub_1"))
			has(t, "page", page, c.page)
			if strings.Contains(c.file, "u202e") {
				has(t, "head", page, "State Waiting for release Name Misleading name Uploaded by")
			} else {
				hasNot(t, "head", page, "Misleading name")
			}
			w := ask(h, "GET", "/files/sub_1?release")
			if log.Len() > 0 {
				t.Fatal(log)
			}
			if c.form == "" {
				hasNot(t, "page", w.Body.String(), "/release", `name="evaluation"`)
				return
			}
			has(t, "form", text(w), c.form, "Research", "Last day", "90 minutes after the release, from the policy Another day: Until the end of the day, Europe/Berlin")
			has(t, "form", w.Body.String(), `name="evaluation" value="evl_1"`, `name="policy" value="policy-17"`, `name="audience_chosen"`, ` data-uploader>`, `"checkbox" name="audience_chosen"`, `max="2036-12-27"`)
			has(t, "form", w.Body.String(), `<textarea class="input" id="reason"`)
			button, risky := `<button class="btn btn-primary" type="submit">Release File</button>`, !strings.HasPrefix(c.form, "Release ")
			if risky || strings.Contains(c.form, "your own file") || strings.Contains(c.form, "misleading name") {
				button = `<button class="btn" type="submit">Release `
			}
			has(t, "button", w.Body.String(), button)
			if got := !strings.Contains(text(w), "Reason, optional"); got != c.reason {
				t.Errorf("requires a reason: %v", got)
			}
		})
	}
}

func TestPeriod(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Hour: "1 hour", 24 * time.Hour: "24 hours", 47 * time.Hour: "47 hours", 48 * time.Hour: "2 days", 49 * time.Hour: "49 hours",
		168 * time.Hour: "7 days", 87600 * time.Hour: "3650 days", 90 * time.Minute: "90 minutes", time.Hour + 900*time.Millisecond: "1 hour",
	} {
		if got := period(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

// sent returns the body of the last request to this address.
func sent(t *testing.T, f *fake, to string) map[string]any {
	t.Helper()
	for i, r := range slices.Backward(f.got) {
		if r.Method+" "+r.URL.Path == to {
			var body map[string]any
			if err := json.Unmarshal([]byte(f.bodies[i]), &body); err != nil {
				t.Fatal(err)
			}
			return body
		}
	}
	return nil
}

func TestReleaseFile(t *testing.T) {
	h, f, _ := newUI(t, releaseAnswers())
	in := aRelease(map[string]string{"until": "2026-12-31"})
	in["audience_chosen"] = []string{theUploader, pickedGroup("research"), `{"id":"usr_3","title":"Bo"}`, pickedGroup("ops")}
	w := send(h, "/files/sub_1/release", in)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/files/sub_1" {
		t.Fatalf("%d to %q: %s", w.Code, w.Header().Get("Location"), text(w))
	}
	got, err := json.Marshal(sent(t, f, releaseIt))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"audience":{"groups":["research","ops"],"uploader":true,"users":["usr_3"]},"compliance":{"answers":{},"form_version":"approval-2"},"destination":"central","evaluation_id":"evl_1","expires_at":"2027-01-01T00:00:00+01:00"}`
	if string(got) != want {
		t.Errorf("sent %s\nwant %s", got, want)
	}

	for name, c := range map[string]struct {
		file   string
		change map[string]string
		want   []string
	}{
		"for no one":     {"", map[string]string{"audience_chosen": ""}, []string{"Not released Name a person or group"}},
		"day has passed": {"", map[string]string{"until": "2026-12-20"}, []string{"Not released This day has passed", "Ada"}},
		"no day":         {"", map[string]string{"until": "soon"}, []string{"Enter a day such as 2026-12-31"}},
		"no reason":      {judged("evl_1", "suspicious", "policy-17", ""), map[string]string{"reason": " "}, []string{"Not released Enter a reason"}},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			if c.file != "" {
				answers[oneFile] = c.file
			}
			h, f, _ := newUI(t, answers)
			w := send(h, "/files/sub_1/release", aRelease(c.change))
			if w.Code != http.StatusUnprocessableEntity {
				t.Errorf("status %d", w.Code)
			}
			has(t, "page", text(w), c.want...)
			if sent(t, f, releaseIt) != nil {
				t.Error("sent to the API")
			}
		})
	}
}

// The file is clean and somebody else's, so only the form for approvers asks for the reason.
func TestReleaseNeedsAReason(t *testing.T) {
	answers := releaseAnswers()
	answers[theApproval] = `200 {"version":"approval-2","reason_required":true,"fields":[]}`
	h, f, _ := newUI(t, answers)
	has(t, "form", ask(h, "GET", "/files/sub_1?release").Body.String(), `<textarea class="input" id="reason"`, `aria-describedby="reason-help"`, `id="reason-help">Releasers and auditors can read this<`)

	w := send(h, "/files/sub_1/release", aRelease(nil))
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
		t.Errorf("without a reason: %d, sent %v", w.Code, sent(t, f, releaseIt))
	}
	has(t, "page", text(w), "Not released Enter a reason")
	has(t, "page", w.Body.String(), `aria-describedby="reason-help reason-error"`)

	send(h, "/files/sub_1/release", aRelease(map[string]string{"reason": "Checked"}))
	if got := sent(t, f, releaseIt)["reason"]; got != "Checked" {
		t.Errorf("sent the reason %v", got)
	}
}

func TestReleaseQuestions(t *testing.T) {
	form := func(version string, fields ...string) string {
		return `200 {"version":"` + version + `","reason_required":false,"fields":[` + strings.Join(fields, ",") + `]}`
	}
	answers := releaseAnswers()
	answers[theApproval] = form("approval-2", personal, ticketID)
	h, f, _ := newUI(t, answers)
	w := ask(h, "GET", "/files/sub_1?release")
	has(t, "form", text(w), "Reason, optional", "Personal data?", "Ticket, optional")
	has(t, "form", w.Body.String(), `name="answer.personal" aria-required="true"`, `name="print.ticket"`, `name="form_version" value="approval-2"`)

	w = send(h, "/files/sub_1/release", aRelease(map[string]string{"answer.ticket": "T-1"}))
	has(t, "no answer", text(w), "Not released Personal data? Choose yes or no")
	has(t, "no answer", w.Body.String(), `value="T-1"`, `href="#answer.personal"`)
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
		t.Errorf("no answer: %d, sent %v", w.Code, sent(t, f, releaseIt))
	}
	all := aRelease(map[string]string{"answer.ticket": "T-1", "answer.personal": "no"})
	if w = send(h, "/files/sub_1/release", all); w.Code != http.StatusSeeOther {
		t.Errorf("answered: %d", w.Code)
	}
	if got := fmt.Sprint(sent(t, f, releaseIt)["compliance"]); got != "map[answers:map[personal:false ticket:T-1] form_version:approval-2]" {
		t.Errorf("sent %s", got)
	}

	all.Set("answer.ticket", strings.Repeat("x", 70<<10)) // more than other forms can have
	if w = send(h, "/files/sub_1/release", all); w.Code != http.StatusSeeOther {
		t.Errorf("long answers: %d", w.Code)
	}

	answers[theApproval] = form("approval-3", ticketID, class)
	h, f, _ = newUI(t, answers)
	w = send(h, "/files/sub_1/release", all)
	has(t, "changed", text(w), "Classification: This question is new")
	if w.Code != http.StatusConflict || sent(t, f, releaseIt) != nil {
		t.Errorf("changed: %d", w.Code)
	}
	answers[theApproval] = form("approval-3")
	h, _, _ = newUI(t, answers)
	has(t, "nothing to answer any more", text(send(h, "/files/sub_1/release", all)), "Not released, the questions have changed")

	answers[theApproval], answers[releaseIt] = form("approval-2"), `409 {"code":"form_outdated","message":"x"}`
	h, _, _ = newUI(t, answers)
	w = send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2026-12-31"}))
	has(t, "in this moment", text(w), "Not released, the questions have changed")
	has(t, "in this moment", w.Body.String(), `value="2026-12-31"`)

	answers[theApproval], answers[releaseIt] = form("approval-2", ticketID), `422 {"code":"invalid","message":"x","fields":[{"field":"compliance.answers.ticket","message":"Too long."}]}`
	h, _, _ = newUI(t, answers)
	has(t, "refused", text(send(h, "/files/sub_1/release", aRelease(nil))), "Not released Ticket: Too long.")
}

// The API refuses what the page could not know.
func TestReleaseRefused(t *testing.T) {
	for name, c := range map[string]struct {
		answer    string
		status    int
		want, not []string
	}{
		"group blocked":      {`422 {"code":"policy_denied","message":"x","rule":"no-ops","fields":[{"field":"audience.groups[1]","message":"x"}]}`, 422, []string{"Not released, the policy blocks Ops Rule no-ops", "Research"}, nil},
		"uploader blocked":   {`422 {"code":"policy_denied","message":"x","rule":null,"fields":[{"field":"audience.uploader","message":"x"}]}`, 422, []string{"Not released, the policy blocks the uploader"}, []string{"Rule"}},
		"blocked":            {`422 {"code":"policy_denied","message":"x","fields":[{"field":"audience.groups[9]","message":"x"}]}`, 422, []string{"Not released, the policy does not allow it"}, nil},
		"to themselves":      {`422 {"code":"release_to_self","message":"x","fields":[{"field":"audience.users[1]","message":"x"}]}`, 422, []string{"Not released You cannot release a file to yourself", "Research", "Bo"}, []string{"counts"}},
		"to another account": {`422 {"code":"release_to_self","message":"x","fields":[{"field":"audience.users[0]","message":"x"}]}`, 422, []string{"Not released The account of Bo belongs to you, so only another releaser can release it to them", "Research"}, []string{"yourself"}},
		"to two of them":     {`422 {"code":"release_to_self","message":"x","fields":[{"field":"audience.users[0]","message":"x"},{"field":"audience.uploader","message":"x"}]}`, 422, []string{"Not released The accounts of Bo and the uploader belong to you, so only another releaser can release it to them"}, nil},
		"to the uploader":    {`422 {"code":"release_to_self","message":"x","fields":[{"field":"audience.uploader","message":"x"}]}`, 422, []string{"Not released The account of the uploader belongs to you, so only another releaser can release it to them"}, nil},
		"own upload":         {`403 {"code":"own_upload","message":"x"}`, 403, []string{"Not released, this is treated as your own upload"}, nil},
		"needs a reason":     {`422 {"code":"invalid","message":"x","fields":[{"field":"reason","message":"Enter a reason."}]}`, 422, []string{"Not released Enter a reason."}, nil},
		"unknown user":       {`422 {"code":"invalid","message":"x","fields":[{"field":"audience.users[0]","message":"does not exist"}]}`, 422, []string{"Not released Bo: does not exist"}, nil},
		"something else":     {`422 {"code":"invalid","message":"The request is wrong.","fields":[{"field":"destination","message":"x"}]}`, 422, []string{"Not released The request is wrong."}, nil},
		"no longer releaser": {`403 {"code":"forbidden","message":"x"}`, 403, nil, []string{"Last day"}},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			answers[releaseIt] = c.answer
			h, _, _ := newUI(t, answers)
			in := aRelease(nil)
			in["audience_chosen"] = []string{theUploader, pickedGroup("research"), `{"id":"usr_3","title":"Bo"}`, pickedGroup("ops"), `{"id":"usr_9","title":"Rob"}`}
			w := send(h, "/files/sub_1/release", in)
			if w.Code != c.status {
				t.Errorf("status %d", w.Code)
			}
			has(t, "page", text(w), c.want...)
			hasNot(t, "page", text(w), c.not...)
		})
	}
}

func byUser(change, id, name string) string {
	return strings.TrimSuffix(change, "}") + `,"user":{"id":"` + id + `","name":"` + name + `","source":"https://sso"}}`
}

// The file has changed between the form and the release. It does not matter whether the page or the API notices it.
func TestReleaseTooLate(t *testing.T) {
	sam := func(from, to string) string {
		return byUser(step(from, to, "2026-12-28T10:00:00Z", "person", "why"), "usr_5", "Sam")
	}
	state := func(s string) string { return "200 " + sub("sub_1", s, "a.bin", nothing17+askedFor) }
	for name, c := range map[string]struct {
		file, last string
		form       bool // is shown again
		want       string
	}{
		"scanned again":       {judged("evl_2", "suspicious", "policy-17", ""), reviewed, true, "Suspicious a.bin"},
		"policy changed":      {judged("evl_2", "default", "policy-18", ""), reviewed, true, "Not released, the policy has changed"},
		"result too old":      {state("QUARANTINED"), step("PENDING_RELEASE", "QUARANTINED", second, "system", ""), false, "Not released, a scan result was too old The file comes back to Shipments after the new scan"},
		"scan has started":    {state("INSPECTING"), scanStart, false, "Not released, a scan result was too old"},
		"checking":            {state("EVALUATING"), step("PENDING_RELEASE", "EVALUATING", second, "system", ""), false, "Not released, the policy has changed"},
		"rejected by policy":  {state("REJECTED"), step("EVALUATING", "REJECTED", second, "policy", ""), false, "Not released, the policy has changed"},
		"rejected":            {state("REJECTED"), sam("PENDING_RELEASE", "REJECTED"), false, "Not released, Sam has rejected the file"},
		"withdrawn":           {state("CANCELLED"), step("PENDING_RELEASE", "CANCELLED", second, "person", ""), false, "Not released, the uploader has withdrawn the file"},
		"waited too long":     {state("CANCELLED"), step("PENDING_RELEASE", "CANCELLED", second, "system", "Nobody decided within 30 days."), false, "Not released, the file was cancelled Nobody decided within 30 days."},
		"released by another": {state("RELEASING"), sam("PENDING_RELEASE", "RELEASING"), false, "Sam released it first Your release was not sent"},
		"released since then": {state("RELEASED"), step("RELEASING", "RELEASED", "2026-12-28T10:01:00Z", "system", "") + "," + sam("PENDING_RELEASE", "RELEASING"), false, "Sam released it first Your release was not sent"},
		"released, no name":   {state("RELEASED"), step("RELEASING", "RELEASED", second, "system", ""), false, "Somebody else released it first"},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			answers[oneFile], answers[itsHistory] = c.file, grants(c.last, needsApproval, scanned, received, started)
			if strings.Contains(c.file, "QUARANTINED") {
				answers[itsScans] = grants(newScan, isClean)
			}
			h, f, _ := newUI(t, answers)
			w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2026-12-31"}))
			if w.Code != http.StatusConflict {
				t.Errorf("status %d", w.Code)
			}
			has(t, "page", text(w), c.want)
			if strings.Contains(c.file, "QUARANTINED") {
				has(t, "steps", text(w), "Nothing found 28 Dec 2026, 10:06", "No rule matches Waiting for a new scan 28 Dec 2026, 12:00 Requested")
			}
			if got := strings.Contains(w.Body.String(), `name="evaluation" value="evl_2"`) && strings.Contains(w.Body.String(), `value="2026-12-31"`); got != c.form {
				t.Errorf("form with the new evaluation and the old entries: %v", got)
			}
			if sent(t, f, releaseIt) != nil {
				t.Error("sent to the API")
			}
		})
	}

	t.Run("a second click", func(t *testing.T) {
		answers := releaseAnswers()
		answers[oneFile], answers[itsHistory] = state("RELEASING"), grants(byUser(step("PENDING_RELEASE", "RELEASING", second, "person", ""), "usr_9", "Rob"), needsApproval, scanned, received, started)
		h, _, _ := newUI(t, answers)
		if w := send(h, "/files/sub_1/release", aRelease(nil)); w.Code != http.StatusSeeOther {
			t.Errorf("status %d", w.Code)
		}
	})

	t.Run("sent again after going back", func(t *testing.T) {
		answers := releaseAnswers()
		answers[oneFile] = state("RELEASED")
		answers[itsHistory] = grants(step("RELEASING", "RELEASED", "2026-12-28T10:01:00Z", "system", ""), byUser(step("PENDING_RELEASE", "RELEASING", second, "person", ""), "usr_9", "Rob"), needsApproval, scanned, received, started)
		h, f, _ := newUI(t, answers)
		w := send(h, "/files/sub_1/release", aRelease(nil))
		if w.Code != http.StatusConflict || sent(t, f, releaseIt) != nil {
			t.Errorf("status %d", w.Code)
		}
		has(t, "page", text(w), "You have already released this file")
		hasNot(t, "page", text(w), "Somebody else")
	})

	t.Run("noticed by the API", func(t *testing.T) {
		answers := releaseAnswers()
		h, _, _ := newUI(t, answers)
		answers[releaseIt] = `409 {"code":"evaluation_outdated","message":"x"}`
		w := send(h, "/files/sub_1/release", aRelease(nil))
		if w.Code != http.StatusConflict {
			t.Errorf("status %d", w.Code)
		}
		has(t, "page", text(w), "Not released Try again")
	})
}

func TestRejectFile(t *testing.T) {
	answers := releaseAnswers()
	h, f, _ := newUI(t, answers)
	has(t, "question", text(ask(h, "GET", "/files/sub_1?reject")), "Reject this file? a.bin This cannot be undone Reason The uploader reads this Reject Keep")

	w := send(h, "/files/sub_1/reject", url.Values{"reason": {" "}})
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, rejectIt) != nil {
		t.Errorf("without a reason: %d", w.Code)
	}
	has(t, "without a reason", text(w), "Enter a reason")

	w = send(h, "/files/sub_1/reject", url.Values{"reason": {" Wrong version "}})
	if w.Code != http.StatusSeeOther || sent(t, f, rejectIt)["reason"] != "Wrong version" {
		t.Errorf("reject: %d, sent %v", w.Code, sent(t, f, rejectIt))
	}

	answers[rejectIt], answers[oneFile] = `409 {"code":"state_conflict","message":"x"}`, "200 "+sub("sub_1", "RELEASED", "a.bin", "")
	if w = send(h, "/files/sub_1/reject", url.Values{"reason": {"x"}}); w.Code != http.StatusConflict {
		t.Errorf("too late: %d", w.Code)
	}
	has(t, "too late", text(w), "Not rejected, the file is already released")
	answers[oneFile] = "200 " + sub("sub_1", "CANCELLED", "a.bin", "")
	has(t, "cancelled", text(send(h, "/files/sub_1/reject", url.Values{"reason": {"x"}})), "Not rejected, the file is no longer waiting")
}

func TestReleasing(t *testing.T) {
	const allowed = `,"authorization":{"id":"aut_1","audience":{"uploader":false,"users":[],"groups":[{"id":"grp_2","name":"ops","display_name":"Operations"}]},"destination":"central","expires_at":"2026-12-31T23:00:00Z"}`
	answers := releaseAnswers()
	started2 := byUser(step("PENDING_RELEASE", "RELEASING", second, "person", "Checked by hand"), "usr_5", "Sam")
	answers[oneFile], answers[itsHistory] = "200 "+sub("sub_1", "RELEASING", "a.bin", nothing17+askedFor+allowed), grants(started2, needsApproval, scanned, received, started)
	h, _, _ := newUI(t, answers)
	page := text(ask(h, "GET", "/files/sub_1"))
	has(t, "page", page, "Copying and checking the copy 28 Dec 2026, 12:00", "Approved by Sam For Operations Until 31 Dec 2026", "Reject")
	hasNot(t, "page", page, "Requested", "Retry")
	has(t, "stop", text(ask(h, "GET", "/files/sub_1?reject")), "Reject this file? a.bin This stops the release and cannot be undone Reason")

	answers[oneFile] = "200 " + sub("sub_1", "RELEASE_FAILED", "a.bin", nothing17+askedFor+allowed)
	answers[itsHistory] = grants(step("RELEASING", "RELEASE_FAILED", second, "system", "The copy did not match."), started2, needsApproval, scanned, received, started)
	has(t, "failed", text(ask(h, "GET", "/files/sub_1")), "The copy did not match.", "Approved by Sam For Operations", "Retry Reject")

	// Another check of the policy is not another scan, so the scan stays where it was.
	failed := step("RELEASING", "RELEASE_FAILED", second, "system", "The copy did not match.")
	answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", nothing17)
	answers[itsHistory] = grants(step("EVALUATING", "PENDING_RELEASE", "2026-12-28T11:05:00Z", "policy", ""), step("RELEASE_FAILED", "EVALUATING", "2026-12-28T11:05:00Z", "system", ""), failed, started2, needsApproval, scanned, received, started)
	steps := regexp.MustCompile("Nothing found 28 Dec 2026, 10:06|Release failed 28 Dec 2026, 12:00|Needs approval 28 Dec 2026, 12:05").FindAllString(text(ask(h, "GET", "/files/sub_1")), -1)
	if len(steps) != 3 || steps[0] != "Nothing found 28 Dec 2026, 10:06" || steps[1] != "Release failed 28 Dec 2026, 12:00" {
		t.Errorf("checked again: %q", steps)
	}

	answers[oneFile] = "200 " + sub("sub_1", "RELEASED", "a.bin", "")
	answers[itsHistory] = grants(step("RELEASING", "RELEASED", second, "system", ""), started2, needsApproval, scanned, received, started)
	has(t, "released", text(ask(h, "GET", "/files/sub_1")), `Released by Sam 28 Dec 2026, 12:00 "Checked by hand"`)
}

// The links to earlier uploads already say it if one of them was refused. Not everybody can see all of them.
func TestContentRefusedBefore(t *testing.T) {
	const line = "The same content was refused before"
	one := func(id, state string) string {
		return sub(id, state, "old.bin", `,"created_at":"2026-12-18T09:00:00Z","state_changed_at":"2026-12-19T09:00:00Z"`)
	}
	for name, c := range map[string]struct {
		field, same string
		want        bool
	}{
		"no field":               {"", noGrants, false},
		"not refused":            {`,"refused_before":false`, noGrants, false},
		"only the API knows":     {`,"refused_before":true`, noGrants, true},
		"another one is shown":   {`,"refused_before":true`, grants(one("sub_2", "RELEASED")), true},
		"the refused one is":     {`,"refused_before":true`, grants(one("sub_2", "RELEASED"), one("sub_3", "REVOKED")), false},
		"the refused one is not": {`,"refused_before":true`, grants(one("sub_2", "RELEASED"), one("sub_3", "RELEASED"), one("sub_4", "RELEASED"), one("sub_5", "REJECTED")), true},
	} {
		answers := releaseAnswers()
		answers[oneFile], answers[sameContent] = judged("evl_1", "default", "policy-17", c.field), c.same
		h, _, _ := newUI(t, answers)
		if got := strings.Contains(ask(h, "GET", "/files/sub_1").Body.String(), `<p class="t-wait">`+line+`</p>`); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

func TestSameContent(t *testing.T) {
	same := func(id, state, created string) string {
		return sub(id, state, "old.bin", `,"created_at":"`+created+`","state_changed_at":"2026-12-19T09:00:00Z"`)
	}
	for name, c := range map[string]struct {
		same, want, class string
	}{
		"never":       {grants(same("sub_1", "PENDING_RELEASE", "2026-12-28T09:00:00Z")), "", ""},
		"later":       {grants(same("sub_3", "RELEASED", "2026-12-29T09:00:00Z")), "", ""},
		"released":    {grants(same("sub_2", "RELEASED", "2026-12-18T09:00:00Z")), "Uploaded once before: released on 19 Dec 2026", ""},
		"one was bad": {grants(same("sub_2", "RELEASED", "2026-12-18T09:00:00Z"), same("sub_3", "REJECTED", "2026-12-17T09:00:00Z")), "Uploaded 2 times before: released on 19 Dec 2026 , rejected on 19 Dec 2026", ` class="t-wait"`},
	} {
		t.Run(name, func(t *testing.T) {
			answers := releaseAnswers()
			answers[sameContent] = c.same
			h, _, _ := newUI(t, answers)
			w := ask(h, "GET", "/files/sub_1")
			if c.want == "" {
				hasNot(t, "page", text(w), "before")
				return
			}
			has(t, "page", text(w), c.want)
			has(t, "page", w.Body.String(), "<p"+c.class+">Uploaded", `href="/files/sub_2"`)
		})
	}
}
