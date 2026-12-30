package acceptance

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// What a rule that releases does not list needs a person.
func TestAnAutomaticRuleCoversOnlyWhatItLists(t *testing.T) {
	staff, stranger := newPerson(t, "submitter"), newPerson(t, "submitter")
	setPolicy(t, policyHead+"rules:\n  - name: staff\n    from:\n      groups: ["+staff.groups[0]+"]\n"+
		"    to:\n      groups: [everyone]\n      destinations: [central]\n    action: release\ndefault: review\n")
	for _, c := range []struct {
		what  string
		by    person
		to    map[string]any
		state string
	}{
		{"everything is listed", staff, audience("everyone"), "RELEASED"},
		{"one group more", staff, audience("everyone", "board"), "PENDING_RELEASE"},
		{"the uploader too", staff, map[string]any{"uploader": true, "groups": []string{"everyone"}}, "PENDING_RELEASE"},
		{"a named user too", staff, map[string]any{"users": []string{admin.id(t)}, "groups": []string{"everyone"}}, "PENDING_RELEASE"},
		{"another uploader", stranger, audience("everyone"), "PENDING_RELEASE"},
	} {
		t.Run(c.what, func(t *testing.T) { settle(t, ask(t, c.by, c.to, content(verdictClean)), c.state) })
	}
	t.Run("no audience", func(t *testing.T) { settle(t, upload(t, staff, content(verdictClean)), "PENDING_RELEASE") })
}

// settle waits until a file is out of inspection and checks where it went.
func settle(t *testing.T, id, want string) {
	t.Helper()
	need(t, "listInspections")
	state := ""
	eventually(t, id+" is decided", func() bool {
		state = call(t, admin, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK).str("state")
		return state == "PENDING_RELEASE" || state == "RELEASED" || state == "REJECTED"
	})
	if state != want {
		t.Errorf("the file is %s, want %s", state, want)
	}
}

func TestADenyingDefaultRejects(t *testing.T) {
	setPolicy(t, policyHead+"default: deny\n")
	settle(t, ask(t, newPerson(t, "submitter"), audience("everyone"), content(verdictClean)), "REJECTED")
}

func TestANewPolicyDoesNotBringBackARejectedFile(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	rejected := upload(t, uploader, content(verdictSuspicious))
	reach(t, releaser, rejected, "REJECTED")
	waiting := upload(t, uploader, content(verdictClean))
	before := reach(t, releaser, waiting, "PENDING_RELEASE").str("evaluation.id")
	setPolicy(t, strings.Replace(policyHead, "suspicious: deny", "suspicious: review", 1)+"default: review\n")
	eventually(t, "waiting files are evaluated again", func() bool {
		return reach(t, releaser, waiting, "PENDING_RELEASE").str("evaluation.id") != before
	})
	reach(t, releaser, rejected, "REJECTED")
	release(t, releaser, rejected, audience("everyone")).want(t, http.StatusConflict)
}

func TestAFileWaitsForEveryRequiredScanner(t *testing.T) {
	second := "  second:\n    maxSignatureAge: any\n    maxResultAge: 3d\n    suspicious: deny\n    unknown: deny\n" // no worker has it
	setPolicy(t, strings.Replace(policyHead, "expireAfter", second+"expireAfter", 1)+"default: review\n")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	time.Sleep(time.Second) // longer than the first scanner needs
	if s := call(t, admin, "GET", "/api/v1/submissions/"+id, nil).str("state"); s == "PENDING_RELEASE" || s == "RELEASED" {
		t.Errorf("the file is %s with one of two results", s)
	}
	release(t, admin, id, audience("everyone")).want(t, http.StatusConflict)
}

func TestOnlyAValidPolicyOnTopOfTheCurrentOneIsSaved(t *testing.T) {
	version := func() string {
		return call(t, admin, "GET", "/api/v1/policy", nil).want(t, http.StatusOK).str("version")
	}
	old := version()
	setPolicy(t, policyHead+"default: review\n")
	current := version()
	good := policyHead + "default: deny\n"
	preview := func(document string) reply { return call(t, admin, "POST", "/api/v1/policy/preview", document) }
	head := func(from, to string) string {
		if !strings.Contains(policyHead, from) {
			t.Fatalf("the policy has no %q", from)
		}
		return strings.Replace(policyHead, from, to, 1) + "default: review\n"
	}
	rule := func(lines string) string {
		return policyHead + "rules:\n  - name: a\n    " + lines + "\ndefault: review\n"
	}

	call(t, admin, "PUT", "/api/v1/policy?replaces="+old, good).want(t, http.StatusConflict, "policy_outdated")
	// Each of these is one change away from a mistake below, so that the change is the reason for the error.
	for _, document := range []string{
		good, rule("to: {groups: [external]}\n    action: deny"), rule("action: deny"),
		rule("from: {groups: [staff]}\n    to: {groups: [everyone], destinations: [central]}\n    action: release"),
	} {
		preview(document).want(t, http.StatusOK)
	}
	for what, document := range map[string]string{
		"nothing": "\n", "not YAML": "default: [", "a default that releases": policyHead + "default: release\n",
		"suspicious files without a person": head("suspicious: deny", "suspicious: release"),
		"unknown files without a person":    head("unknown: deny", "unknown: release"),
		"a misspelled setting":              policyHead + "default: review\nruels: []\n",
		"a misspelled setting in a scanner": head("unknown: deny", "unknown: deny\n    unknownn: deny"),
		"a misspelled setting in a rule":    rule("to: {group: [external]}\n    action: deny"),
		"no scanner":                        "scanners: {}\nexpireAfter: 1d\ndefault: review\n",
		"a scanner without settings":        "scanners:\n  clamav:\nexpireAfter: 1d\ndefault: review\n",
		"no setting for unknown files":      head("    unknown: deny\n", ""),
		"no age of signatures":              head("    maxSignatureAge: 2d\n", ""),
		"signatures of at most 0 days":      head("maxSignatureAge: 2d", "maxSignatureAge: 0d"),
		"an empty age of signatures":        head("maxSignatureAge: 2d", "maxSignatureAge:"),
		"days and hours together":           head("maxResultAge: 3d", "maxResultAge: 1d12h"),
		"more days than a time can have":    head("maxResultAge: 3d", "maxResultAge: 213505d"), // 24 hours, if it is multiplied first
		// They look like a limit, but would count for every upload or for every recipient.
		"an empty from":                    rule("from: {}\n    to: {groups: [everyone], destinations: [central]}\n    action: release"),
		"a from without groups":            rule("from: {groups: []}\n    to: {groups: [everyone], destinations: [central]}\n    action: release"),
		"an empty to":                      rule("to: {}\n    action: deny"),
		"a to that names nobody":           rule("to: {uploader: false}\n    action: deny"),
		"a release without a to":           rule("from: {groups: [staff]}\n    action: release"),
		"a release without a destination":  rule("from: {groups: [staff]}\n    to: {groups: [everyone]}\n    action: release"),
		"a release without any recipients": rule("from: {groups: [staff]}\n    to: {destinations: [central]}\n    action: release"),
	} {
		if r := call(t, admin, "PUT", "/api/v1/policy?replaces="+current, document); r.status != http.StatusUnprocessableEntity && r.status != http.StatusBadRequest {
			t.Errorf("a policy with %s: got %d, want 400 or 422", what, r.status)
		}
	}
	if now := version(); now != current {
		t.Errorf("version %s is in force, want %s", now, current)
	}
}
