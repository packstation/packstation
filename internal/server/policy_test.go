package server

import (
	"fmt"
	"strings"
	"testing"
)

const policyPath = "/api/v1/policy"

func TestReadPolicy(t *testing.T) {
	s := newScanning(t)
	document := byHand + "# a comment\n"
	s.exec("INSERT INTO policy_versions (version, document, created_by) SELECT max(version) + 1, $1, $2 FROM policy_versions", document, s.user(admin))
	a := call(t, s, admin, "GET", policyPath, "")
	by, _ := a.body["saved_by"].(map[string]any)
	if a.Code != 200 || a.body["version"] != "policy-"+s.value("SELECT max(version) FROM policy_versions") || a.body["document"] != document || by["name"] != "root" {
		t.Errorf("%d %s", a.Code, a.Body)
	}
	s.policy(byHand)
	if a := call(t, s, admin, "GET", policyPath, ""); a.Code != 200 || a.body["saved_by"] != nil || a.body["document"] != byHand {
		t.Errorf("saved by nobody: %d %s", a.Code, a.Body)
	}
	for _, who := range []string{"ada:staff", "bob:leads"} {
		expect(t, who+" reads", call(t, s, who, "GET", policyPath, ""), 403, "forbidden")
		expect(t, who+" previews", call(t, s, who, "POST", policyPath+"/preview", byHand), 403, "forbidden")
	}
}

func TestPreviewPolicy(t *testing.T) {
	s := newScanning(t)
	preview := func(document string) string {
		t.Helper()
		a := call(t, s, admin, "POST", policyPath+"/preview", document)
		expect(t, "preview", a, 200, "")
		of := a.body["outcomes"].(map[string]any)
		return fmt.Sprint("automatic ", of["ALLOW_AUTOMATIC"], ", approval ", of["REQUIRE_APPROVAL"], ", deny ", of["DENY"], ", indeterminate ", of["INDETERMINATE"], ", again ", a.body["scan_again"])
	}
	fast := byHand + "rules: [{name: fast, audienceGroups: [staff], users: true, uploader: true, destinations: [main], release: automatic}]\n"
	other := strings.NewReplacer("[clamav]", "[clamav, other]", "{clamav: 48h}", "{clamav: 48h, other: 48h}").Replace(byHand)
	if got := preview(fast); got != "automatic 0, approval 0, deny 0, indeterminate 0, again 0" {
		t.Errorf("without files: %s", got)
	}

	s.policy(fast)
	byRule := s.stored()
	s.scan("CLEAN")
	s.policy(byHand)
	waiting, failed := s.waiting("CLEAN"), s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", failed, `{"uploader":true}`, ""), 202, "")
	s.exec("UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	s.exec("UPDATE submissions SET state = 'RELEASE_FAILED' WHERE state = 'RELEASING'")
	restored := s.waiting("CLEAN")
	s.exec("UPDATE submissions SET before_restore = true WHERE id = $1", restored)
	s.publish("released", "data", toStaff, "") // it does not wait

	count := func() string {
		return s.value("SELECT concat_ws(' ', (SELECT count(*) FROM evaluations), (SELECT count(*) FROM jobs), (SELECT count(*) FROM policy_versions), (SELECT count(*) FROM audit_events), (SELECT string_agg(state, ' ' ORDER BY id) FROM submissions))")
	}
	before := count()
	for _, tt := range []struct{ name, document, want string }{
		{"by hand", byHand, "automatic 0, approval 4, deny 0, indeterminate 0, again 0"},
		// A person has decided about one of the others, and one is from before a restore.
		{"automatic", fast, "automatic 2, approval 2, deny 0, indeterminate 0, again 0"},
		{"deny", strings.Replace(byHand, "approval", "deny", 1), "automatic 0, approval 0, deny 4, indeterminate 0, again 0"},
		{"another scanner", other, "automatic 0, approval 0, deny 0, indeterminate 4, again 4"},
		{"new signatures", strings.Replace(byHand, "{clamav: 48h}", "{clamav: 1ns}", 1), "automatic 0, approval 0, deny 0, indeterminate 4, again 0"},
	} {
		if got := preview(tt.document); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
	if after := count(); after != before {
		t.Errorf("a preview changed something: %s, before %s", after, before)
	}

	// What the preview said is what happens to each file.
	s.policy(fast)
	expect(t, "release", s.release("bob:leads", waiting, toStaff, ""), 409, "evaluation_outdated")
	expect(t, "release", s.release("bob:leads", restored, toStaff, ""), 409, "evaluation_outdated")
	for _, id := range []string{failed, byRule} {
		expect(t, "retry", s.retry("bob:leads", id), 409, "evaluation_outdated")
	}
	if got := s.state(waiting) + " " + s.state(byRule) + " " + s.state(restored) + " " + s.state(failed); got != "RELEASING RELEASING PENDING_RELEASE PENDING_RELEASE" {
		t.Errorf("with the new policy: %s", got)
	}
	if f := s.read("bob:leads", failed); f["state_reason"] != "A person has decided about this file before, so a person decides again." {
		t.Errorf("reason: %v", f["state_reason"])
	}
	if n := s.value("SELECT count(*) FROM authorizations z JOIN evaluations v ON v.id = z.evaluation_id WHERE v.submission_id = $1 AND z.policy_rule IS NOT NULL", failed); n != "0" {
		t.Errorf("a rule released a file about which a person had decided")
	}
}

func TestPreviewOfADocumentThatIsNotAPolicy(t *testing.T) {
	s := newScanning(t)
	for name, tt := range map[string]struct{ document, field string }{
		"empty":           {"", ""},
		"json":            {`{"a":`, ""},
		"a wrong setting": {strings.Replace(byHand, "approval", "automatic", 1), "default"},
		"an unknown one":  {byHand + "more: 1\n", ""},
		"a wrong group":   {byHand + "rules: [{name: r, audienceGroups: ['local:none'], release: deny}]\n", "rules[0].audienceGroups[0]"},
		"not UTF-8":       {"\xff", ""},
		"NUL":             {byHand + "rules: [{name: \"\\0\", release: deny}]\n", ""},
	} {
		a := call(t, s, admin, "POST", policyPath+"/preview", tt.document)
		if a.Code != 422 || a.body["code"] != "invalid" || fieldsOf(a) != tt.field {
			t.Errorf("%s: %d %s", name, a.Code, a.Body)
		}
	}
	expect(t, "too large", call(t, s, admin, "POST", policyPath+"/preview", strings.Repeat("#", maxBody+1)), 413, "too_large")
}
