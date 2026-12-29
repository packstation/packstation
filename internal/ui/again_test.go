package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	untilJanuary = `,"release_again_until":"2027-01-04T10:00:00Z"`
	hasEnded     = `,"downloadable":false,"expires_at":"2026-12-28T11:30:00Z","destinations":[{"name":"central","available_at":"2026-12-28T11:00:00Z","removed_at":"2026-12-28T11:30:00Z"}]`
)

var hasExpired = step("RELEASED", "EXPIRED", "2026-12-28T11:30:00Z", "system", "")

// expired is a file whose release has ended. rest wins over the fields before it.
func expired(rest string) string {
	return "200 " + sub("sub_1", "EXPIRED", "a.bin", itsRelease+askedFor+notOwn+untilJanuary+rest)
}

func expiredAnswers() map[string]string {
	answers := releaseAnswers()
	answers["GET /api/v1/me"], answers[oneFile] = aRevoker, expired("")
	answers[itsHistory] = grants(hasExpired, isReleased, hasStarted, needsApproval, scanned, received, started)
	answers[oneRelease] = "200 " + rel("expired", forOps+"1"+hasEnded)
	answers[itsReleases] = grants(rel("expired", forOps+"1"+hasEnded))
	return answers
}

func TestExpiredFile(t *testing.T) {
	const tooOld = `,"evaluation":{"id":"evl_1","reason":{"code":"default","rule":null},"policy_version":"policy-17","audience":{},"valid_until":"2026-12-28T12:00:00Z"}`
	may := func(permissions string) string {
		return strings.Replace(aRevoker, `"submissions:retry","submissions:release","releases:read","releases:revoke","submissions:reject"`, `"releases:read"`+permissions, 1)
	}
	for name, c := range map[string]struct {
		me, file  string
		want, not []string
	}{
		"can be released":    {"", "", []string{"Until 28 Dec 2026, 12:30 CET Downloads 1 Can be released again until 4 Jan 2027, 11:00 Release Again Reject"}, []string{"Scan again", "Too old", "Deleted", "Earlier"}},
		"scan too old":       {"", expired(tooOld), []string{"Scan Too old for a release Can be scanned again until 4 Jan 2027, 11:00 Scan again Reject"}, []string{"Release Again", "Can be released"}},
		"deleted":            {"", expired(`,"release_again_until":null`), []string{"File Deleted"}, []string{"Release Again", "Scan again", "Reject", "Can be"}},
		"suspicious":         {"", expired(evaluated("evl_1", "suspicious", "policy-17")), []string{"Release Anyway Reject"}, nil},
		"own":                {"", expired(`,"own_upload":true`), []string{"11:00 Only someone else can release your file again Reject"}, []string{"Release Again"}},
		"old provider":       {"", expired(`,"own_upload":true,"own_upload_reason":"source_not_in_use"`), []string{"11:00 Only someone with the role Own uploads can release this file again Reject"}, []string{"Release Again", "your file"}},
		"same address":       {"", expired(`,"own_upload":true,"own_upload_reason":"same_address"`), []string{"11:00 It belongs to an account with your email address, so someone else has to release this file again Reject"}, []string{"Release Again", "your file"}},
		"no address":         {"", expired(`,"own_upload":true,"own_upload_reason":"no_address"`), []string{"11:00 An email address is missing for the uploader or for you, so someone else has to release this file again Reject"}, []string{"Release Again", "your file"}},
		"old connection":     {"", expired(`,"own_upload":true,"own_upload_reason":"connection_not_in_use"`), []string{"11:00 An admin has to connect your new account before you can release this file again Reject"}, []string{"Release Again", "your file"}},
		"only release":       {may(`,"submissions:release"`), "", []string{"Release Again"}, []string{"Reject", "Scan again"}},
		"only reject":        {may(`,"submissions:reject"`), "", []string{"Reject"}, []string{"Release Again", "Scan again"}},
		"only scan":          {may(`,"submissions:retry"`), expired(tooOld), []string{"Scan again"}, []string{"Release Again", "Reject"}},
		"in restore mode":    {strings.Replace(aRevoker, `"permissions"`, `"restoring":true,"permissions"`, 1), "", []string{"Can be released again until 4 Jan 2027, 11:00 Reject"}, []string{"Release Again"}},
		"for its uploader":   {aSubmitter, strings.Replace(expired(""), notOwn, "", 1), []string{"Until 28 Dec 2026"}, []string{"Can be", "Release Again", "Reject", "Deleted"}},
		"of somebody else's": {aLimited, "", nil, []string{"Release Again", "Reject", "Scan again"}},
	} {
		t.Run(name, func(t *testing.T) {
			answers := expiredAnswers()
			if c.me != "" {
				answers["GET /api/v1/me"] = c.me
			}
			if c.file != "" {
				answers[oneFile] = c.file
			}
			h, _, log := newUI(t, answers)
			_, page, _ := strings.Cut(text(ask(h, "GET", "/files/sub_1")), "SHA-256")
			has(t, "page", page, c.want...)
			hasNot(t, "page", page, c.not...)
			if log.Len() > 0 {
				t.Error(log)
			}
		})
	}
}

func TestReleaseAgain(t *testing.T) {
	answers := expiredAnswers()
	h, f, _ := newUI(t, answers)
	form := ask(h, "GET", "/files/sub_1?release")
	has(t, "form", text(form), "Release again a.bin", "Release Again Back Reject")
	has(t, "form", form.Body.String(), `name="after" value="rel_1"`, `data-late="2027-01-04"`, `id="until-late" hidden`)
	// The last release went to Operations, although the uploader had asked for Research.
	has(t, "audience", form.Body.String(), `data-title="Operations"`)
	hasNot(t, "audience", form.Body.String(), `data-title="Research"`)
	has(t, "question", text(ask(h, "GET", "/files/sub_1?reject")), "Reject this file? a.bin It can never be released again Reason")

	if w := send(h, "/files/sub_1/release", aRelease(map[string]string{"after": "rel_1"})); w.Code != http.StatusSeeOther {
		t.Fatalf("%d: %s", w.Code, text(w))
	}
	if got := sent(t, f, releaseIt)["after_release_id"]; got != "rel_1" {
		t.Errorf("sent as the release before: %v", got)
	}

	// The day of the late release is chosen, and the form comes back for another reason.
	w := send(h, "/files/sub_1/release", aRelease(map[string]string{"after": "rel_1", "uploader": "", "until": "2027-01-04"}))
	if strings.Contains(w.Body.String(), `id="until-late" hidden`) {
		t.Error("does not say that the file cannot be released again")
	}
	w = send(h, "/files/sub_1/release", aRelease(map[string]string{"after": "rel_1", "uploader": "", "until": "2027-01-03"}))
	has(t, "a day before", w.Body.String(), `id="until-late" hidden`)
}

// Between the page and the click, the file has changed.
func TestReleaseAgainTooLate(t *testing.T) {
	const deleted, tooOld = `,"release_again_until":null`, `,"evaluation":{"id":"evl_1","reason":{"code":"default"},"policy_version":"policy-17","valid_until":"2026-12-28T11:59:00Z"}`
	gone := `409 {"code":"file_removed","message":"x"}`
	for name, c := range map[string]struct {
		file, after, answer string
		sent, form          bool
		want                string
	}{
		"deleted":                    {expired(deleted), "rel_1", "", false, false, "Not released, the file has been deleted"},
		"deleted, noticed by API":    {"", "rel_1", gone, true, false, "Not released, the file has been deleted"},
		"released again and expired": {"", "rel_0", "", false, true, "Not released, the file was released in the meantime"},
		"first release and expired":  {"", "", "", false, true, "Not released, the file was released in the meantime"},
		"scan too old":               {expired(tooOld), "rel_1", "", false, false, "Not released, the scan is too old"},
		"policy changed":             {expired(evaluated("evl_2", "default", "policy-18")), "rel_1", "", false, true, "Not released, the policy has changed"},
		"another reason":             {"", "rel_1", `409 {"code":"state_conflict","message":"x"}`, true, true, "Not released Try again"},
	} {
		t.Run(name, func(t *testing.T) {
			answers := expiredAnswers()
			if c.file != "" {
				answers[oneFile] = c.file
			}
			if c.answer != "" {
				answers[releaseIt] = c.answer
			}
			h, f, _ := newUI(t, answers)
			w := send(h, "/files/sub_1/release", aRelease(map[string]string{"after": c.after, "until": "2026-12-31"}))
			if w.Code != http.StatusConflict {
				t.Errorf("status %d", w.Code)
			}
			has(t, "page", text(w), c.want)
			page := w.Body.String()
			if got := strings.Contains(page, `name="after" value="rel_1"`) && strings.Contains(page, `value="2026-12-31"`); got != c.form {
				t.Errorf("form for the newest release with the old entries: %v", got)
			}
			if got := sent(t, f, releaseIt) != nil; got != c.sent {
				t.Errorf("sent to the API: %v", got)
			}
		})
	}

	answers := expiredAnswers()
	answers[rejectIt], answers[retryFile] = gone, gone
	h, _, _ := newUI(t, answers)
	for path, want := range map[string]string{"reject": "Not rejected, the file has been deleted", "retry": "Not scanned, the file has been deleted"} {
		w := send(h, "/files/sub_1/"+path, url.Values{"reason": {"x"}})
		if w.Code != http.StatusConflict {
			t.Errorf("%s: status %d", path, w.Code)
		}
		has(t, path, text(w), want)
	}
}

func TestEarlierReleases(t *testing.T) {
	const (
		sam0 = `,"id":"rel_0","released_at":"2026-12-14T12:40:00Z","expires_at":"2026-12-24T22:59:00Z","released_by":{"id":"usr_5","name":"Sam"}`
		robs = `,"released_by":{"id":"usr_9","name":"Rob"}`
		sams = "14 Dec 2026, 13:40 Ada (uploader) and Operations Released by Sam, until 24 Dec 2026, 23:59, downloaded 14 times, &#34;Checked by hand&#34;"
	)
	two := grants(rel("expired", forOps+"1"+hasEnded+robs), rel("expired", forOps+"14"+sam0))
	answers := expiredAnswers()
	answers[itsReleases] = two
	before := []string{hasExpired, isReleased, hasStarted, needsApproval, scanned, received, started}
	answers[itsHistory] = grants(append([]string{hasExpired, isReleased, byUser(step("EXPIRED", "RELEASING", second, "person", ""), "usr_9", "Rob")}, before...)...)
	h, _, log := newUI(t, answers)
	page := text(ask(h, "GET", "/files/sub_1"))
	if log.Len() > 0 {
		t.Fatal(log)
	}
	has(t, "expired", page, "Release Again Reject Earlier release "+sams)
	hasNot(t, "expired", page, "Earlier releases")
	if n := strings.Count(page, "Released by"); n != 2 { // each release once
		t.Errorf("%d releases on the page: %s", n, page)
	}
	has(t, "expired", page, "Released by you 12:00 Expired 12:30 For")

	// While the file waits for the next release, both are earlier ones.
	answers[oneFile] = "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", itsRelease+askedFor+notOwn)
	page = text(ask(h, "GET", "/files/sub_1"))
	if n := strings.Count(page, "Released by"); n != 2 {
		t.Errorf("%d releases on the page of a waiting file: %s", n, page)
	}
	has(t, "waiting", page, "Release Reject Earlier releases 28 Dec 2026, 12:00 Ada (uploader) and Operations Released by you, until 28 Dec 2026, 12:30, downloaded once, &#34;Checked by hand&#34; "+sams)

	// The policy has released it, and nobody has downloaded it.
	answers[itsReleases] = grants(rel("expired", forOps+"0"+hasEnded))
	has(t, "by policy", text(ask(h, "GET", "/files/sub_1")), "Earlier release 28 Dec 2026, 12:00 Ada (uploader) and Operations Released by policy, until 28 Dec 2026, 12:30, never downloaded")

	// The end of a revoked release never came.
	answers[itsReleases] = grants(rel("revoked", forOps+"1"+hasEnded+robs))
	has(t, "revoked", text(ask(h, "GET", "/files/sub_1")), "Released by you, downloaded once")
}

// A file that was rejected after its release can still be uploaded once more.
func TestRejectedAfterRelease(t *testing.T) {
	answers := expiredAnswers()
	answers["GET /api/v1/me"] = aSubmitter
	answers[oneFile] = "200 " + sub("sub_1", "REJECTED", "a.bin", itsRelease+askedFor)
	h, _, _ := newUI(t, answers)
	has(t, "page", text(ask(h, "GET", "/files/sub_1")), "Upload a new version")
}
