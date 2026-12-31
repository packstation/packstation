package ui

import (
	"net/http"
	"strings"
	"testing"
)

// The policy limits how long a release can last. It is 28 December, 13:00 in Berlin.
func TestReleaseLimit(t *testing.T) {
	const max, readonly = `max="`, `" readonly`
	limited := func(lasts, limit string) map[string]string {
		answers := releaseAnswers()
		answers[oneFile] = strings.Replace(answers[oneFile], `"default_expires_after":5400`, `"default_expires_after":`+lasts+`,"max_expires_after":`+limit, 1)
		return answers
	}
	for name, c := range map[string]struct {
		lasts, limit string
		last         string
		says         string
		only         bool
	}{
		"no limit":                           {"5400", "null", "2036-12-27", "", false},
		"30 days":                            {"5400", "2592000", "2027-01-26", "At most 30 days", false},    // 27 January, 13:00
		"until midnight":                     {"5400", "39600", "2026-12-28", "At most 11 hours", false},     // the whole day fits exactly
		"a second less":                      {"5400", "39599", "2026-12-28", "At most", true},               // only the default is left
		"the default is the limit":           {"86400", "86400", "2026-12-29", "At most 24 hours", false},    // today also fits
		"the default is the limit, one hour": {"3600", "3600", "2026-12-28", "At most 1 hour", true},         // no whole day fits
		"the default ends on the last day":   {"2592000", "2592000", "2027-01-27", "At most 30 days", false}, // its exact time is allowed
		"the server says nothing about it":   {`5400,"x":0`, "null", "2036-12-27", "", false},
	} {
		h, _, _ := newUI(t, limited(c.lasts, c.limit))
		w := ask(h, "GET", "/files/sub_1?release")
		has(t, name, w.Body.String(), max+c.last+`"`)
		has(t, name, text(w), c.says)
		if c.says == "" {
			hasNot(t, name, text(w), "At most")
		}
		if got := strings.Contains(w.Body.String(), c.last+readonly); got != c.only {
			t.Errorf("%s: only this day: %v", name, got)
		}
	}

	// The page was open for long, or the policy is stricter now. The day stays, so that it can be corrected.
	h, f, _ := newUI(t, limited("5400", "2592000"))
	w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2027-01-27", "filled": "2026-12-28", "audience_chosen": ""}))
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
		t.Errorf("status %d", w.Code)
	}
	has(t, "too late", w.Body.String(), `value="2027-01-27"`, `max="2027-01-26"`, `aria-invalid="true"`, `id="until-error"`)
	has(t, "too late, with another mistake", text(w), "Name a person or group", "The policy allows at most 30 days, so the latest day is 26 Jan 2027")

	// The day fits by the clock of this page: then only the API knows why not.
	answers := limited("5400", "2592000")
	answers[releaseIt] = `422 {"code":"invalid","message":"x","fields":[{"field":"expires_at","message":"The policy allows at most 30 days."}]}`
	h, _, _ = newUI(t, answers)
	w = send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2027-01-26", "filled": "2026-12-28"}))
	has(t, "in time", text(w), "Not released The policy allows at most 30 days.")
	hasNot(t, "in time", text(w), "latest day")
}
