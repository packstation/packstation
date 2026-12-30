package acceptance

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// twoScanners is a policy with a scanner of a company next to clamav, which decides differently. A rule releases what is clean.
const twoScanners = "scanners:\n" +
	"  acme:\n    maxSignatureAge: any\n    maxResultAge: 3d\n    suspicious: deny\n    unknown: review\n    unsupported: deny\n" +
	"  clamav:\n    maxSignatureAge: 2d\n    maxResultAge: 3d\n    suspicious: review\n    unknown: deny\n    unsupported: review\n" +
	"expireAfter: 1d\n" + releaseToEveryone

const releaseToEveryone = "rules:\n  - name: all\n    to:\n      groups: [everyone]\n      destinations: [central]\n    action: release\ndefault: review\n"

// both is a file that acme and clamav report differently.
func both(acme, clamav string) []byte { return content(acme + "/" + clamav) }

func TestTheStrictestScannerDecides(t *testing.T) {
	setPolicy(t, twoScanners)
	uploader := newPerson(t, "submitter")
	for _, c := range []struct{ acme, clamav, state, code, scanner string }{
		{verdictClean, verdictClean, "RELEASED", "rule", ""}, // proves that the rule works
		{verdictClean, verdictSuspicious, "PENDING_RELEASE", "suspicious", "clamav"},
		{verdictClean, verdictUnknown, "REJECTED", "unknown", "clamav"},
		{verdictClean, verdictUnsupported, "PENDING_RELEASE", "unsupported", "clamav"},
		{verdictClean, verdictMalicious, "REJECTED", "malicious", "clamav"},

		{verdictSuspicious, verdictClean, "REJECTED", "suspicious", "acme"},
		{verdictSuspicious, verdictSuspicious, "REJECTED", "suspicious", "acme"},
		{verdictSuspicious, verdictUnknown, "REJECTED", "suspicious", "acme"},
		{verdictSuspicious, verdictUnsupported, "REJECTED", "suspicious", "acme"},
		{verdictSuspicious, verdictMalicious, "REJECTED", "malicious", "clamav"},

		{verdictUnknown, verdictClean, "PENDING_RELEASE", "unknown", "acme"},
		{verdictUnknown, verdictSuspicious, "PENDING_RELEASE", "suspicious", "clamav"},
		{verdictUnknown, verdictUnknown, "REJECTED", "unknown", "clamav"},
		{verdictUnknown, verdictUnsupported, "PENDING_RELEASE", "unknown", "acme"},
		{verdictUnknown, verdictMalicious, "REJECTED", "malicious", "clamav"},

		{verdictUnsupported, verdictClean, "REJECTED", "unsupported", "acme"},
		{verdictUnsupported, verdictSuspicious, "REJECTED", "unsupported", "acme"},
		{verdictUnsupported, verdictUnknown, "REJECTED", "unknown", "clamav"},
		{verdictUnsupported, verdictUnsupported, "REJECTED", "unsupported", "acme"},
		{verdictUnsupported, verdictMalicious, "REJECTED", "malicious", "clamav"},

		{verdictMalicious, verdictClean, "REJECTED", "malicious", "acme"},
		{verdictMalicious, verdictSuspicious, "REJECTED", "malicious", "acme"},
		{verdictMalicious, verdictUnknown, "REJECTED", "malicious", "acme"},
		{verdictMalicious, verdictUnsupported, "REJECTED", "malicious", "acme"},
		{verdictMalicious, verdictMalicious, "REJECTED", "malicious", "acme"},
	} {
		t.Run("acme "+c.acme+", clamav "+c.clamav, func(t *testing.T) {
			id := ask(t, uploader, audience("everyone"), both(c.acme, c.clamav))
			settle(t, id, c.state)
			r := call(t, admin, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK)
			if code, scanner := r.str("evaluation.reason.code"), r.str("evaluation.reason.scanner"); code != c.code || scanner != c.scanner {
				t.Errorf("the reason is %q of %q, want %q of %q", code, scanner, c.code, c.scanner)
			}
		})
	}
}

// Without the setting, such a file is what it was before: not fully scanned.
func TestAnUnsupportedFileCountsAsUnknownWithoutASetting(t *testing.T) {
	uploader := newPerson(t, "submitter")
	for unknown, state := range map[string]string{"deny": "REJECTED", "review": "PENDING_RELEASE"} {
		t.Run(unknown, func(t *testing.T) {
			setPolicy(t, strings.Replace(policyHead, "unknown: deny", "unknown: "+unknown, 1)+releaseToEveryone)
			settle(t, ask(t, uploader, audience("everyone"), content(verdictUnsupported)), state)
		})
	}
}

// Who may change the policy cannot release a file by taking out the scanner that found something.
func TestAFindingStaysWhenItsScannerLeavesThePolicy(t *testing.T) {
	setPolicy(t, strings.ReplaceAll(twoScanners, "deny", "review"))
	uploader := newPerson(t, "submitter")
	found, clean := ask(t, uploader, audience("everyone"), both(verdictSuspicious, verdictClean)), both(verdictClean, verdictClean)
	before := reach(t, admin, found, "PENDING_RELEASE").str("evaluation.id")

	setPolicy(t, policyHead+releaseToEveryone) // without acme
	settle(t, ask(t, uploader, audience("everyone"), clean), "RELEASED")
	var now reply
	eventually(t, "the file is evaluated again", func() bool {
		now = call(t, admin, "GET", "/api/v1/submissions/"+found, nil).want(t, http.StatusOK)
		return now.str("evaluation.id") != before
	})
	if now.str("state") != "PENDING_RELEASE" || now.str("evaluation.reason.code") != "suspicious" || now.str("evaluation.reason.scanner") != "acme" {
		t.Errorf("the file has to wait for a person because of acme: %s", now.body)
	}
}

// What a scanner reports reaches everyone who decides or looks it up later, and recipients see that the file was not checked.
func TestTheReportOfAScannerIsPassedOn(t *testing.T) {
	setPolicy(t, strings.ReplaceAll(twoScanners, "deny", "review"))
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	id := upload(t, uploader, both(verdictSuspicious, verdictUnsupported))
	reach(t, releaser, id, "PENDING_RELEASE")

	reports := map[string]map[string]any{}
	for _, i := range call(t, releaser, "GET", "/api/v1/submissions/"+id+"/inspections", nil).want(t, http.StatusOK).items() {
		one, _ := i.(map[string]any)
		scanner, _ := one["scanner"].(string)
		reports[scanner], _ = one["evidence"].(map[string]any)
	}
	findings, _ := reports["acme"]["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("acme has %d findings, want 1: %v", len(findings), reports["acme"])
	}
	if kind := findings[0].(map[string]any)["type"]; kind != "export-control" {
		t.Errorf("the kind of the finding is %v, want export-control", kind)
	}
	if gaps, _ := reports["clamav"]["coverage_gaps"].([]any); reports["clamav"]["verdict"] != verdictUnsupported || len(gaps) == 0 {
		t.Errorf("clamav does not say what it did not check: %v", reports["clamav"])
	}

	kinds := []any{}
	for _, e := range call(t, admin, "GET", "/api/v1/events?limit=200&action=submission.scan&submission_id="+id, nil).want(t, http.StatusOK).items() {
		details, _ := e.(map[string]any)["details"].(map[string]any)
		if types, _ := details["finding_types"].([]any); len(types) > 0 {
			kinds = append(kinds, types...)
		}
	}
	if !reflect.DeepEqual(kinds, []any{"export-control"}) {
		t.Errorf("the audit trail has the kinds %v, want export-control", kinds)
	}

	group := unique("recipients")
	rel := released(t, uploader, releaser, both(verdictClean, verdictUnsupported), audience(group))
	if r := call(t, member(group), "GET", "/api/v1/releases/"+rel, nil).want(t, http.StatusOK); r.at("scan_warning") != "unsupported" {
		t.Errorf("a recipient does not see that the file was not checked: %s", r.body)
	}
}
