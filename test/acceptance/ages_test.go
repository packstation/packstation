package acceptance

import (
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

// ages is a policy with two scanners whose results are good for different times. A person decides about each file.
func ages(acme, clamav string) string {
	return "scanners:\n" +
		"  acme:\n    maxSignatureAge: any\n    maxResultAge: " + acme + "\n    suspicious: review\n    unknown: review\n" +
		"  clamav:\n    maxSignatureAge: 2d\n    maxResultAge: " + clamav + "\n    suspicious: review\n    unknown: review\n" +
		"expireAfter: 1d\n"
}

const askAPerson = "default: review\n"

// scans counts the scans of a file for each scanner.
func scans(t *testing.T, id string) map[string]int {
	t.Helper()
	count := map[string]int{}
	for _, i := range call(t, admin, "GET", "/api/v1/submissions/"+id+"/inspections", nil).want(t, http.StatusOK).items() {
		scanner, _ := i.(map[string]any)["scanner"].(string)
		count[scanner]++
	}
	return count
}

func older(t *testing.T, id string, by time.Duration, scanners ...string) {
	t.Helper()
	for _, scanner := range scanners {
		if err := makeOlder(id, scanner, by); err != nil {
			t.Fatal(err)
		}
	}
}

// A slow scanner does not work again because the result of a fast one is too old.
func TestOnlyAResultThatIsTooOldIsMadeAgain(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	for _, c := range []struct {
		name, acme, clamav string
		old                []string // more than 3 days
		want               map[string]int
	}{
		{"acme is good for any time", "any", "3d", []string{"acme", "clamav"}, map[string]int{"acme": 1, "clamav": 2}},
		{"clamav is good for longer", "3d", "30d", []string{"acme", "clamav"}, map[string]int{"acme": 2, "clamav": 1}},
		{"only clamav is old", "3d", "3d", []string{"clamav"}, map[string]int{"acme": 1, "clamav": 2}},
		{"both are too old", "3d", "2d", []string{"acme", "clamav"}, map[string]int{"acme": 2, "clamav": 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setPolicy(t, ages(c.acme, c.clamav)+askAPerson)
			id := upload(t, uploader, both(verdictClean, verdictClean))
			reach(t, releaser, id, "PENDING_RELEASE")
			older(t, id, 4*day, c.old...)

			release(t, releaser, id, audience("everyone")).want(t, http.StatusConflict, "evaluation_outdated")
			reach(t, releaser, id, "PENDING_RELEASE")
			if got := scans(t, id); !maps.Equal(got, c.want) {
				t.Errorf("the scans are %v, want %v", got, c.want)
			}
			release(t, releaser, id, audience("everyone")).want(t, http.StatusAccepted)
			reach(t, releaser, id, "RELEASED")
		})
	}
}

func TestAResultThatIsGoodForAnyTime(t *testing.T) {
	uploader, releaser := newPerson(t, "submitter"), newPerson(t, "releaser")
	setPolicy(t, ages("any", "any")+askAPerson)
	id := upload(t, uploader, both(verdictClean, verdictClean))
	if r := reach(t, releaser, id, "PENDING_RELEASE"); r.at("evaluation.valid_until") != nil {
		t.Errorf("the results are good until %v, want no end", r.at("evaluation.valid_until"))
	}
	older(t, id, 3650*day, "acme", "clamav")
	release(t, releaser, id, audience("everyone")).want(t, http.StatusAccepted)
	reach(t, releaser, id, "RELEASED")
	if got := scans(t, id); got["acme"] != 1 || got["clamav"] != 1 {
		t.Errorf("the scans are %v, want one of each", got)
	}

	// Its findings are good for any time too.
	found := upload(t, uploader, both(verdictSuspicious, verdictClean))
	reach(t, releaser, found, "PENDING_RELEASE")
	older(t, found, 3650*day, "acme")
	release(t, releaser, found, audience("everyone"), "reason", nil).want(t, http.StatusUnprocessableEntity, "invalid")
}

// The end is the one of the result that gets too old first.
func TestTheFirstResultThatEndsSetsTheEnd(t *testing.T) {
	uploader := newPerson(t, "submitter")
	for _, c := range []struct{ acme, clamav string }{{"any", "2d"}, {"2d", "any"}, {"2d", "30d"}, {"30d", "2d"}} {
		t.Run("acme "+c.acme+", clamav "+c.clamav, func(t *testing.T) {
			setPolicy(t, ages(c.acme, c.clamav)+askAPerson)
			r := reach(t, admin, upload(t, uploader, both(verdictClean, verdictClean)), "PENDING_RELEASE")
			end, err := time.Parse(time.RFC3339, r.str("evaluation.valid_until"))
			if left := time.Until(end); err != nil || left > 2*day || left < 2*day-time.Hour {
				t.Errorf("the results are good until %q, want in 2 days: %v", r.str("evaluation.valid_until"), err)
			}
		})
	}
}

// Files wait while somebody changes the policy. Only what the new one needs is scanned.
func TestANewPolicyStartsOnlyTheScansThatItNeeds(t *testing.T) {
	uploader := newPerson(t, "submitter")
	for _, c := range []struct {
		name, before, after, state string
		want                       map[string]int
	}{
		{"another scanner", policyHead + askAPerson, ages("30d", "30d") + askAPerson, "PENDING_RELEASE", map[string]int{"acme": 1, "clamav": 1}},
		{"a limit for clamav", ages("any", "any") + askAPerson, ages("any", "3d") + askAPerson, "PENDING_RELEASE", map[string]int{"acme": 1, "clamav": 2}},
		{"a limit for acme", ages("any", "any") + askAPerson, ages("1h", "30d") + askAPerson, "PENDING_RELEASE", map[string]int{"acme": 2, "clamav": 1}},
		{"no limit any more", ages("30d", "30d") + askAPerson, ages("any", "any") + releaseToEveryone, "RELEASED", map[string]int{"acme": 1, "clamav": 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			setPolicy(t, c.before)
			id := ask(t, uploader, audience("everyone"), both(verdictClean, verdictClean))
			before := reach(t, admin, id, "PENDING_RELEASE").str("evaluation.id")
			for scanner := range scans(t, id) {
				older(t, id, 4*day, scanner)
			}
			setPolicy(t, c.after)
			eventually(t, "the file is decided with the new policy", func() bool {
				r := call(t, admin, "GET", "/api/v1/submissions/"+id, nil).want(t, http.StatusOK)
				return r.str("state") == c.state && r.str("evaluation.id") != before
			})
			if got := scans(t, id); !maps.Equal(got, c.want) {
				t.Errorf("the scans are %v, want %v", got, c.want)
			}
		})
	}
}

// Whoever asks for a new scan of an expired file wants one of everything, whatever is still good.
func TestAPersonScansWithEveryScanner(t *testing.T) {
	setPolicy(t, ages("any", "30d")+askAPerson)
	releaser := newPerson(t, "releaser")
	id := upload(t, newPerson(t, "submitter"), both(verdictClean, verdictClean))
	reach(t, releaser, id, "PENDING_RELEASE")
	release(t, releaser, id, audience("everyone"), "expires_at", time.Now().Add(2*time.Second).UTC().Format(time.RFC3339Nano)).want(t, http.StatusAccepted)
	reach(t, releaser, id, "RELEASED")
	eventually(t, "the release is over", func() bool { // the state is EXPIRED up to a minute later, but a new scan is possible at once
		return call(t, admin, "POST", "/api/v1/submissions/"+id+"/retry", nil).status == http.StatusOK
	})
	reach(t, releaser, id, "PENDING_RELEASE")
	if got := scans(t, id); got["acme"] != 2 || got["clamav"] != 2 {
		t.Errorf("the scans are %v, want two of each", got)
	}
}

// A time that is shorter than a scan waits would scan each file again and again.
func TestTheShortestAgeOfAResult(t *testing.T) {
	for age, status := range map[string]int{"1h": http.StatusOK, "any": http.StatusOK, "59m": http.StatusUnprocessableEntity, "0d": http.StatusUnprocessableEntity, "never": http.StatusUnprocessableEntity, "": http.StatusUnprocessableEntity} {
		for _, document := range []string{ages(age, "3d"), ages("3d", age)} {
			if r := call(t, admin, "POST", "/api/v1/policy/preview", document+askAPerson); r.status != status {
				t.Errorf("maxResultAge %q: %d, want %d: %s", age, r.status, status, strings.TrimSpace(string(r.body)))
			}
		}
	}
}
