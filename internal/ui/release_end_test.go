package ui

import (
	"net/http"
	"strings"
	"testing"
)

// The last day is filled in from the policy. It is sent only if somebody chose another one: the end of the day is later than the
// exact time of the policy.
func TestReleaseEnd(t *testing.T) {
	// It is 28 December, 13:00 in Berlin, and the policy says 90 minutes.
	const today, chosen = "2026-12-28", "2026-12-30"
	for name, c := range map[string]struct{ until, filled, want string }{
		"untouched":                         {today, today, ""},
		"emptied":                           {"", today, ""},
		"another day":                       {chosen, today, "2026-12-31T00:00:00+01:00"},
		"filled in yesterday":               {"2026-12-27", "2026-12-27", ""},
		"filled in with an older default":   {"2027-01-04", "2027-01-04", ""},
		"chosen, now the day of the policy": {today, "2026-12-27", "2026-12-29T00:00:00+01:00"},
		"without the day that was there":    {chosen, "", "2026-12-31T00:00:00+01:00"},
	} {
		h, f, _ := newUI(t, releaseAnswers())
		if w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": c.until, "filled": c.filled})); w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d: %s", name, w.Code, text(w))
			continue
		}
		if got, _ := sent(t, f, releaseIt)["expires_at"].(string); got != c.want {
			t.Errorf("%s: sent %q, want %q", name, got, c.want)
		}
	}
}

func TestReleaseEndForm(t *testing.T) {
	const field, filled = `name="until" type="date" value="`, `name="filled" value="`
	const today, late, longer = "2026-12-28", `<span class="late again">`, `<span class="late longer">`
	lasts := func(seconds string) map[string]string {
		answers := releaseAnswers()
		answers[oneFile] = strings.Replace(answers[oneFile], `"default_expires_after":5400`, `"default_expires_after":`+seconds, 1)
		return answers
	}

	h, _, _ := newUI(t, lasts("5400"))
	page := ask(h, "GET", "/files/sub_1?release").Body.String()
	has(t, "start", page, field+today+`"`, filled+today+`"`, `data-ends="filled"`)
	has(t, "start", page, `min="`+today+`"`, `data-lasts="for 90 minutes"`)
	hasNot(t, "start", page, late, longer, "Last day, optional")
	// Over midnight in this time zone, not in UTC.
	h, _, _ = newUI(t, lasts("39600"))
	has(t, "midnight", ask(h, "GET", "/files/sub_1?release").Body.String(), field+`2026-12-29"`)

	// The file stays for 7 days. The day alone does not say it: a release of 7 days less one minute ends on the same day.
	h, _, _ = newUI(t, lasts("604800"))
	has(t, "7 days", ask(h, "GET", "/files/sub_1?release").Body.String(), field+`2027-01-04"`, late, "data-filled-late")
	hasNot(t, "7 days", ask(h, "GET", "/files/sub_1?release").Body.String(), longer)
	h, _, _ = newUI(t, lasts("604740"))
	page = ask(h, "GET", "/files/sub_1?release").Body.String()
	has(t, "a minute less", page, field+`2027-01-04"`)
	hasNot(t, "a minute less", page, late, "data-filled-late")

	// The form comes back because nobody is chosen.
	for name, c := range map[string]struct {
		until, filled, value, remembers, ends string
		longer                                bool
	}{
		"untouched":           {today, today, today, today, "filled", false},
		"emptied":             {"", today, today, today, "filled", false},
		"over midnight":       {"2026-12-27", "2026-12-27", today, today, "filled", false},
		"another day":         {"2026-12-30", today, "2026-12-30", today, "day", true},
		"chosen, now default": {today, "2026-12-27", today, "2026-12-27", "day", true}, // until midnight, not for 90 minutes
		"after all years":     {"9999-12-31", today, "9999-12-31", today, "day", false},
		"not a day":           {"soon", today, "soon", today, "day", false},
		"passed":              {"2026-12-26", today, "2026-12-26", today, "day", false},
	} {
		h, f, _ := newUI(t, lasts("5400"))
		w := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience_chosen": "", "until": c.until, "filled": c.filled}))
		if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
			t.Errorf("%s: status %d", name, w.Code)
		}
		has(t, name, w.Body.String(), field+c.value+`"`, filled+c.remembers+`"`, `data-ends="`+c.ends+`"`)
		if got := strings.Contains(w.Body.String(), longer); got != c.longer {
			t.Errorf("%s: warns that it is longer: %v", name, got)
		}
	}

	// The form comes back without knowing the default any more. A day that was filled in goes, a chosen one stays.
	for until, want := range map[string]string{today: "", "2026-12-30": "2026-12-30"} {
		answers := lasts("5400")
		answers[oneFile] = strings.Replace(answers[oneFile], `,"default_expires_after":5400`, "", 1)
		h, _, _ := newUI(t, answers)
		page := send(h, "/files/sub_1/release", aRelease(map[string]string{"audience_chosen": "", "until": until, "filled": today})).Body.String()
		has(t, "default is gone", page, field+want+`"`, filled+`"`, `data-ends="day"`)
	}

	// Nobody says how long it would last: nothing is filled in.
	answers := releaseAnswers()
	answers[oneFile] = strings.Replace(answers[oneFile], `,"default_expires_after":5400`, "", 1)
	h, _, _ = newUI(t, answers)
	page = ask(h, "GET", "/files/sub_1?release").Body.String()
	has(t, "no default", page, field+`"`, filled+`"`, `data-ends="day"`)
	hasNot(t, "no default", page, "from the policy", "policy default")
}
