package acceptance

import (
	"net/http"
	"strings"
	"sync"
	"testing"
)

const policyHead = "scanners:\n  clamav:\n    maxSignatureAge: 2d\n    maxResultAge: 3d\n    suspicious: deny\n    unknown: deny\nexpireAfter: 1d\n"

// policyReview is policyHead, but a person decides on doubtful files.
var policyReview = strings.NewReplacer("suspicious: deny", "suspicious: review", "unknown: deny", "unknown: review").Replace(policyHead)

func TestAFileWithoutACleanScanIsNeverReleased(t *testing.T) {
	// Someone who may release their own uploads can still not get around the scan.
	owner := newPerson(t, "submitter", "releaser", "self_release")
	for verdict, state := range map[string]string{
		verdictMalicious: "REJECTED", verdictSuspicious: "REJECTED", verdictUnknown: "REJECTED", verdictUnsupported: "REJECTED",
		verdictNone: "INSPECTING",
	} {
		t.Run(verdict, func(t *testing.T) {
			id := upload(t, owner, content(verdict))
			reach(t, admin, id, state)
			for _, who := range []person{admin, owner, newPerson(t, "releaser", "self_release")} {
				release(t, who, id, audience("everyone"), "reason", "Urgent").want(t, http.StatusConflict)
			}
			if r := reach(t, admin, id, state); r.at("release_id") != nil {
				t.Errorf("it has a release: %s", r.body)
			}
		})
	}
}

func TestNoPolicyReleasesMalware(t *testing.T) {
	setPolicy(t, policyReview+"rules:\n  - name: all\n    to:\n      groups: [everyone]\n      uploader: true\n      users: true\n      destinations: [central]\n"+
		"    action: release\ndefault: review\n")
	uploader := newPerson(t, "submitter")
	for verdict, state := range map[string]string{
		verdictClean: "RELEASED", // proves that the rule works
		// A person has to look at these; a rule cannot release them.
		verdictSuspicious: "PENDING_RELEASE", verdictUnknown: "PENDING_RELEASE", verdictUnsupported: "PENDING_RELEASE",
		verdictMalicious: "REJECTED",
	} {
		reach(t, admin, ask(t, uploader, audience("everyone"), content(verdict)), state)
	}
}

func TestNobodyReleasesTheirOwnUpload(t *testing.T) {
	for _, role := range []string{"releaser", "admin"} {
		t.Run(role, func(t *testing.T) {
			p := newPerson(t, "submitter", role)
			id := upload(t, p, content(verdictClean))
			reach(t, p, id, "PENDING_RELEASE")
			release(t, p, id, audience("everyone"), "reason", "Urgent").want(t, http.StatusForbidden, "own_upload")

			// The same person through another client, with another name and email in the token.
			again := p
			again.name, again.email = "Someone Else", "else@example.org"
			release(t, again, id, audience("everyone"), "reason", "Urgent").want(t, http.StatusForbidden, "own_upload")
			reach(t, p, id, "PENDING_RELEASE")

			events := call(t, newPerson(t, "auditor"), "GET", "/api/v1/events?result=refused&submission_id="+id, nil).want(t, http.StatusOK)
			if n := len(events.items()); n != 2 {
				t.Errorf("the audit trail has %d refused attempts, want 2", n)
			}
			// Another account with the same email address counts as the same person, but people can have the same name.
			other := newPerson(t, "releaser")
			other.email = strings.ToUpper(p.email)
			release(t, other, id, audience("everyone"), "reason", "Urgent").want(t, http.StatusForbidden, "own_upload")
			namesake := newPerson(t, "releaser")
			namesake.name = p.name
			release(t, namesake, id, audience("everyone")).want(t, http.StatusAccepted)
		})
	}
}

func TestReleasingAnOwnUploadNeedsThePermissionAndAReason(t *testing.T) {
	group := unique("break-glass")
	grant := call(t, admin, "POST", "/api/v1/grants", map[string]any{"role": "self_release", "group": group}).want(t, http.StatusCreated).str("id")
	p := newPerson(t, "submitter", "releaser")
	p.groups = append(p.groups, group)
	first, second := upload(t, p, content(verdictClean)), upload(t, p, content(verdictClean))
	reach(t, p, first, "PENDING_RELEASE")
	reach(t, p, second, "PENDING_RELEASE")

	release(t, p, first, audience("everyone"), "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid")
	release(t, p, first, audience("everyone"), "reason", "Outage").want(t, http.StatusAccepted)
	call(t, admin, "DELETE", "/api/v1/grants/"+grant, nil).want(t, http.StatusNoContent)
	release(t, p, second, audience("everyone"), "reason", "Outage").want(t, http.StatusForbidden, "own_upload")

	alone := newPerson(t, "submitter", "self_release")
	id := upload(t, alone, content(verdictClean))
	reach(t, alone, id, "PENDING_RELEASE")
	release(t, alone, id, audience("everyone"), "reason", "Outage").want(t, http.StatusForbidden)
}

func TestAReleaserDecidesOnlyOnWhatTheySaw(t *testing.T) {
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	seen := reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id")
	setPolicy(t, strings.Replace(policyHead, "suspicious: deny", "suspicious: review", 1)+"default: review\n")
	eventually(t, "the file is evaluated again", func() bool {
		return reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id") != seen
	})
	other := upload(t, newPerson(t, "submitter"), content(verdictClean))
	for what, evaluation := range map[string]string{
		"an earlier evaluation":          seen,
		"the evaluation of another file": reach(t, releaser, other, "PENDING_RELEASE").str("evaluation.id"),
	} {
		body := map[string]any{"evaluation_id": evaluation, "audience": map[string]any{"uploader": true}, "reason": "Asked for"}
		r := call(t, releaser, "POST", "/api/v1/submissions/"+id+"/release", body)
		if r.status != http.StatusConflict || r.str("code") != "evaluation_outdated" {
			t.Errorf("%s: got %d %.200s, want 409 evaluation_outdated", what, r.status, r.body)
		}
	}
	reach(t, releaser, id, "PENDING_RELEASE")
}

func TestAskingForMoreDoesNotAvoidADenyRule(t *testing.T) {
	setPolicy(t, policyHead+"rules:\n  - name: never-external\n    to:\n      groups: [external]\n    action: deny\ndefault: review\n")
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	evaluation := reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id")
	introduce(t, audience("everyone", "external"))
	try := func(to map[string]any) reply {
		// Always the same evaluation: a refused attempt does not replace it.
		return call(t, releaser, "POST", "/api/v1/submissions/"+id+"/release", map[string]any{"evaluation_id": evaluation, "audience": to, "reason": "Asked for"})
	}
	for _, to := range []map[string]any{
		audience("external"),
		audience("everyone", "external"),
		{"uploader": true, "groups": []string{"external", "everyone"}},
	} {
		try(to).want(t, http.StatusUnprocessableEntity, "policy_denied")
		reach(t, releaser, id, "PENDING_RELEASE")
	}
	try(audience("everyone")).want(t, http.StatusAccepted)
}

func TestAReleaseNeedsAnAudience(t *testing.T) {
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	reach(t, releaser, id, "PENDING_RELEASE")
	for _, nobody := range []map[string]any{{}, {"uploader": false, "users": []string{}, "groups": []string{}}} {
		release(t, releaser, id, nobody).want(t, http.StatusUnprocessableEntity, "invalid")
	}
	reach(t, releaser, id, "PENDING_RELEASE")
}

func TestARejectionIsFinal(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	id := upload(t, uploader, content(verdictClean))
	reach(t, releaser, id, "PENDING_RELEASE")
	path := "/api/v1/submissions/" + id
	call(t, releaser, "POST", path+"/reject", map[string]any{}).want(t, http.StatusUnprocessableEntity, "invalid")
	call(t, releaser, "POST", path+"/reject", map[string]any{"reason": "No"}).want(t, http.StatusOK)
	release(t, releaser, id, audience("everyone")).want(t, http.StatusConflict)
	call(t, releaser, "POST", path+"/retry", nil).want(t, http.StatusConflict)
	call(t, uploader, "POST", path+"/cancel", nil).want(t, http.StatusConflict)
	call(t, uploader, "PUT", path+"/content", content(verdictClean)).want(t, http.StatusConflict)
	reach(t, releaser, id, "REJECTED")
}

func TestTwoReleasersCannotReleaseTwice(t *testing.T) {
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	evaluation := reach(t, admin, id, "PENDING_RELEASE").str("evaluation.id")
	group := unique("group")
	release(t, admin, id, map[string]any{}).want(t, http.StatusUnprocessableEntity) // skips the test while releasing is not built
	introduce(t, audience(group))
	releasers := make([]person, 8)
	for i := range releasers {
		releasers[i] = newPerson(t, "releaser")
	}
	answers := make([]reply, len(releasers))
	var all sync.WaitGroup
	for i, who := range releasers {
		all.Go(func() {
			answers[i] = send(t, who.token(), "POST", "/api/v1/submissions/"+id+"/release",
				map[string]any{"evaluation_id": evaluation, "audience": audience(group), "reason": "Asked for"})
		})
	}
	all.Wait()
	accepted := 0
	for _, r := range answers {
		if r.status == http.StatusAccepted {
			accepted++
		} else {
			r.want(t, http.StatusConflict)
		}
	}
	if accepted != 1 {
		t.Errorf("%d of %d releases were accepted, want 1", accepted, len(releasers))
	}
	reach(t, admin, id, "RELEASED")
	if n := len(call(t, member(group), "GET", "/api/v1/releases", nil).want(t, http.StatusOK).items()); n != 1 {
		t.Errorf("the file has %d releases, want 1", n)
	}
}

func TestACancelledFileIsNeverReleased(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	id := upload(t, uploader, content(verdictClean))
	reach(t, releaser, id, "PENDING_RELEASE")
	call(t, uploader, "POST", "/api/v1/submissions/"+id+"/cancel", nil).want(t, http.StatusOK)
	reach(t, releaser, id, "CANCELLED")
	release(t, releaser, id, audience("everyone")).want(t, http.StatusConflict)
	reach(t, releaser, id, "CANCELLED")
}

func TestAnUploaderCannotTakeBackAReleasedFile(t *testing.T) {
	uploader, releaser, group := newPerson(t, "submitter"), newPerson(t, "releaser"), unique("group")
	rel := released(t, uploader, releaser, content(verdictClean), audience(group))
	id := call(t, releaser, "GET", "/api/v1/releases/"+rel, nil).want(t, http.StatusOK).str("submission_id")
	call(t, uploader, "POST", "/api/v1/submissions/"+id+"/cancel", nil).want(t, http.StatusConflict)
	reach(t, releaser, id, "RELEASED")
	download(t, member(group), rel).want(t, http.StatusOK)
}

func TestARepeatedReleaseReturnsTheFirstAnswer(t *testing.T) {
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), content(verdictClean))
	body := map[string]any{"evaluation_id": reach(t, releaser, id, "PENDING_RELEASE").str("evaluation.id"), "audience": map[string]any{"uploader": true}, "reason": "Asked for"}
	post := func() string {
		return call(t, releaser, "POST", "/api/v1/submissions/"+id+"/release", body, "Idempotency-Key", id).want(t, http.StatusAccepted).str("authorization_id")
	}
	first := post()
	reach(t, releaser, id, "RELEASED")
	if again := post(); again != first {
		t.Errorf("the repeated request returned %s after %s", again, first)
	}
}

func TestAReleaseShowsThatTheUploaderMadeIt(t *testing.T) {
	p, q := newPerson(t, "submitter", "releaser", "self_release"), newPerson(t, "releaser")
	for _, c := range []struct {
		by   person
		want bool
	}{{p, true}, {q, false}} {
		id := released(t, p, c.by, content(verdictClean), map[string]any{"uploader": true}, "reason", "Outage")
		if got := call(t, q, "GET", "/api/v1/releases/"+id, nil).want(t, http.StatusOK).at("self_release"); got != c.want {
			t.Errorf("self_release is %v, want %v", got, c.want)
		}
	}
}

// Nobody releases a doubtful file without saying why.
func TestADoubtfulFileNeedsAReason(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	setPolicy(t, policyReview+"default: review\n")
	for _, verdict := range []string{verdictSuspicious, verdictUnknown, verdictUnsupported} {
		id := upload(t, uploader, content(verdict))
		reach(t, releaser, id, "PENDING_RELEASE")
		release(t, releaser, id, audience("everyone"), "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid")
		release(t, releaser, id, audience("everyone"), "reason", " ").want(t, http.StatusUnprocessableEntity, "invalid")
		reach(t, releaser, id, "PENDING_RELEASE")
		release(t, releaser, id, audience("everyone"), "reason", "Checked by hand").want(t, http.StatusAccepted)
	}
}
