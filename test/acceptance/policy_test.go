package acceptance

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// What an automatic rule does not list needs a person.
func TestAnAutomaticRuleCoversOnlyWhatItLists(t *testing.T) {
	staff, stranger := newPerson(t, "submitter"), newPerson(t, "submitter")
	setPolicy(t, policyHead+"rules:\n  - name: staff\n    uploaderGroups: ["+staff.groups[0]+"]\n    audienceGroups: [everyone]\n"+
		"    destinations: [central]\n    release: automatic\ndefault: approval\n")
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
	setPolicy(t, strings.Replace(policyHead, "suspicious: deny", "suspicious: review", 1)+"default: approval\n")
	eventually(t, "waiting files are evaluated again", func() bool {
		return reach(t, releaser, waiting, "PENDING_RELEASE").str("evaluation.id") != before
	})
	reach(t, releaser, rejected, "REJECTED")
	release(t, releaser, rejected, audience("everyone")).want(t, http.StatusConflict)
}

func TestAFileWaitsForEveryRequiredScanner(t *testing.T) {
	r := trySetPolicy(t, strings.Replace(policyHead, "[clamav]", "[clamav, second]", 1)+"default: approval\n")
	if r.status == http.StatusUnprocessableEntity {
		return // refusing a scanner that does not exist is fine too
	}
	r.want(t, http.StatusOK)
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
	setPolicy(t, policyHead+"default: approval\n")
	current := version()
	good := policyHead + "default: deny\n"

	call(t, admin, "PUT", "/api/v1/policy?replaces="+old, good).want(t, http.StatusConflict, "policy_outdated")
	call(t, admin, "POST", "/api/v1/policy/preview", good).want(t, http.StatusOK)
	for what, document := range map[string]string{
		"nothing": "\n", "not YAML": "default: [", "an automatic default": policyHead + "default: automatic\n",
		"suspicious files without a person": strings.Replace(policyHead, "suspicious: deny", "suspicious: automatic", 1) + "default: approval\n",
		"unknown files without a person":    strings.Replace(policyHead, "unknown: deny", "unknown: automatic", 1) + "default: approval\n",
		"a misspelled setting":              policyHead + "default: approval\nruels: []\n",
		"a misspelled setting in a rule":    policyHead + "rules:\n  - name: a\n    audienceGroup: [external]\n    release: deny\ndefault: approval\n",
		"no scanner":                        strings.Replace(policyHead, "[clamav]", "[]", 1) + "default: approval\n",
	} {
		if r := call(t, admin, "PUT", "/api/v1/policy?replaces="+current, document); r.status != http.StatusUnprocessableEntity && r.status != http.StatusBadRequest {
			t.Errorf("a policy with %s: got %d, want 400 or 422", what, r.status)
		}
	}
	if now := version(); now != current {
		t.Errorf("version %s is in force, want %s", now, current)
	}
}
