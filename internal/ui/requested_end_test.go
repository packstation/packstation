package ui

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The uploader has asked for a last day. It is 28 December, 13:00 in Berlin, and a release lasts 3 days by the policy.
func TestRequestedEnd(t *testing.T) {
	const field, over = `name="until" type="date" value="`, "This day is over. Choose another one"
	const byPolicy, byUploader = "3 days after the release, from the policy", "Requested by the uploader"
	const today = "This time is over. Choose a day"
	asked := func(end, limit string) map[string]string {
		if end != "null" {
			end = `"` + end + `"`
		}
		answers := releaseAnswers()
		answers[oneFile] = strings.Replace(answers[oneFile], `"default_expires_after":5400`, `"default_expires_after":259200,"max_expires_after":`+limit, 1)
		answers[oneFile] = strings.TrimSuffix(answers[oneFile], "}") + `,"requested_expires_at":` + end + `}`
		return answers
	}
	for name, c := range map[string]struct {
		asked, limit string
		day          string   // in the field
		says, not    []string // on the page
		sent         string   // if nobody changes anything, empty for the time of the policy, or "refused"
	}{
		"nothing":                 {"null", "null", "2026-12-31", []string{byPolicy}, []string{byUploader, "asked for", over}, ""},
		"earlier":                 {"2026-12-29T23:00:00Z", "null", "2026-12-29", []string{byUploader}, []string{byPolicy, byUploader + ",", over}, "2026-12-29T23:00:00Z"},
		"in ten minutes":          {"2026-12-28T12:10:00Z", "null", "2026-12-28", []string{byUploader + ", until 13:10 CET"}, []string{byPolicy, over}, "2026-12-28T12:10:00Z"},
		"half past midnight":      {"2026-12-28T23:30:00Z", "null", "2026-12-29", []string{byUploader + ", until 00:30 CET"}, []string{byPolicy, over}, "2026-12-28T23:30:00Z"}, // still the 28th in UTC
		"later":                   {"2027-01-30T23:00:00Z", "null", "2026-12-31", []string{byPolicy, "The uploader asked for 30 Jan 2027"}, []string{byUploader, over}, ""},
		"later, during a day":     {"2027-01-30T14:00:00Z", "null", "2026-12-31", []string{byPolicy, "The uploader asked for 30 Jan 2027, 15:00 CET"}, []string{byUploader, over}, ""},
		"later than the limit":    {"2027-01-30T23:00:00Z", "604800", "2026-12-31", []string{byPolicy, "The uploader asked for 30 Jan 2027", "At most 7 days"}, []string{byUploader, over}, ""},
		"the same day, earlier":   {"2026-12-31T11:59:59Z", "null", "2026-12-31", []string{byUploader + ", until 12:59 CET"}, []string{byPolicy}, "2026-12-31T11:59:59Z"},
		"the same day, later":     {"2026-12-31T23:00:00Z", "null", "2026-12-31", []string{byPolicy, "The uploader asked for 31 Dec 2026"}, []string{byUploader}, ""},
		"the same time":           {"2026-12-31T12:00:00Z", "null", "2026-12-31", []string{byPolicy}, []string{byUploader, "asked for"}, ""},
		"over":                    {"2026-12-26T23:00:00Z", "null", "2026-12-26", []string{over, "The uploader asked for 26 Dec 2026"}, []string{byPolicy, byUploader, "Not released"}, "refused"},
		"over in this second":     {"2026-12-28T12:00:00Z", "null", "", []string{today, "The uploader asked for 28 Dec 2026, 13:00 CET"}, []string{byPolicy, byUploader, over}, "refused"},
		"over, no day is allowed": {"2026-12-26T23:00:00Z", "3600", "2026-12-31", []string{byPolicy, "The uploader asked for 26 Dec 2026"}, []string{over}, ""},
	} {
		h, f, _ := newUI(t, asked(c.asked, c.limit))
		w := ask(h, "GET", "/files/sub_1?release")
		page := w.Body.String()
		has(t, name, page, field+c.day+`"`)
		has(t, name, text(w), c.says...)
		hasNot(t, name, text(w), c.not...)

		in := aRelease(map[string]string{"until": c.day, "filled": c.day})
		if strings.Contains(page, `name="filled_from" value="uploader"`) {
			in.Set("filled_from", "uploader")
		}
		for _, until := range []string{c.day, ""} { // emptied is the same as unchanged
			f.got, f.bodies = nil, nil
			in.Set("until", until)
			w = send(h, "/files/sub_1/release", in)
			if c.sent == "refused" {
				if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
					t.Errorf("%s: status %d", name, w.Code)
				}
				has(t, name, text(w), "Not released "+c.says[0])
				has(t, name, w.Body.String(), field+c.day+`"`)
				continue
			}
			if w.Code != http.StatusSeeOther {
				t.Errorf("%s: %d: %s", name, w.Code, text(w))
				continue
			}
			if got, _ := sent(t, f, releaseIt)["expires_at"].(string); got != c.sent {
				t.Errorf("%s: sent %q, want %q", name, got, c.sent)
			}
		}

		// Another day always counts, up to its end.
		f.got, f.bodies = nil, nil
		in.Set("until", "2026-12-30")
		if w := send(h, "/files/sub_1/release", in); w.Code != http.StatusSeeOther {
			t.Errorf("%s, another day: %d", name, w.Code)
		} else if got := sent(t, f, releaseIt)["expires_at"]; got != "2026-12-31T00:00:00+01:00" {
			t.Errorf("%s, another day: sent %v", name, got)
		}
	}

	h, _, _ := newUI(t, asked("2026-12-29T23:00:00Z", "null"))
	has(t, "bar", ask(h, "GET", "/files/sub_1?release").Body.String(), `data-lasts="until 29 Dec 2026"`, `<span class="by-other">The uploader asked for 29 Dec 2026<`) // once another day is chosen
	// The release would end at 13:00 on 31 December by the policy, so the whole day is longer.
	for until, hidden := range map[string]bool{"2026-12-30": true, "2026-12-31": false} {
		page := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": until, "filled": "2026-12-29", "filled_from": "uploader", "audience_chosen": ""})).Body.String()
		if got := strings.Contains(page, `class="late longer" hidden`); got != hidden {
			t.Errorf("no warning for %s: %v, want %v", until, got, hidden)
		}
	}
	h, _, _ = newUI(t, asked("2026-12-29T14:00:00Z", "null"))
	has(t, "bar, during a day", ask(h, "GET", "/files/sub_1?release").Body.String(), `data-lasts="until 29 Dec 2026, 15:00 CET"`)
	h, _, _ = newUI(t, asked("2026-12-26T23:00:00Z", "null"))
	hasNot(t, "bar, over", ask(h, "GET", "/files/sub_1?release").Body.String(), "data-lasts")

	// The day that was shown is over now, or it was never there. The time of the policy does not take its place without a word.
	for name, end := range map[string]string{"over since": "2026-12-28T11:59:00Z", "forged": "null"} {
		h, f, _ := newUI(t, asked(end, "null"))
		w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2026-12-28", "filled": "2026-12-28", "filled_from": "uploader"}))
		if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
	// The file leaves quarantine after 7 days. A release lasts 10 days by the policy, the uploader asked for 8 or for 6.
	for end, late := range map[string]bool{"2027-01-05T12:00:00Z": true, "2027-01-03T12:00:00Z": false} {
		answers := asked(end, "null")
		answers[oneFile] = strings.Replace(answers[oneFile], `"default_expires_after":259200`, `"default_expires_after":864000`, 1)
		h, _, _ := newUI(t, answers)
		page := ask(h, "GET", "/files/sub_1?release").Body.String()
		if strings.Contains(page, "data-filled-late") != late || strings.Contains(page, `class="late again" hidden`) == late {
			t.Errorf("until %s: wrong warning that it cannot be released again, want %v", end, late)
		}
	}
	// Today, up to its end, can be the only day that is left.
	h, f, _ := newUI(t, asked("2026-12-28T11:00:00Z", "86400"))
	for until, end := range map[string]any{"2026-12-28": "2026-12-29T00:00:00+01:00", "2026-12-29": nil} {
		f.got, f.bodies = nil, nil
		send(h, "/files/sub_1/release", aRelease(map[string]string{"until": until, "filled": "", "filled_from": "uploader"}))
		if got := sent(t, f, releaseIt)["expires_at"]; got != end {
			t.Errorf("only today is left, %s: sent %v", until, got)
		}
	}
	// The page said in the evening that the day is over. In the morning, no whole day fits into the limit any more, so only the
	// policy is left. That was not what the page said.
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	now := testNow.Add(9 * time.Hour)
	h = Handler(f, Options{Zone: zone, KeepFinished: 7 * 24 * time.Hour, Providers: map[string]string{"https://sso": "Example"}, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }})
	f.answers = asked("2026-12-27T23:00:00Z", "39600")
	page := ask(h, "GET", "/files/sub_1?release")
	has(t, "evening", text(page), over)
	has(t, "evening", page.Body.String(), field+`2026-12-27"`, `name="filled_from" value="uploader"`)
	now, f.got, f.bodies = now.Add(11*time.Hour), nil, nil
	w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2026-12-27", "filled": "2026-12-27", "filled_from": "uploader"}))
	if w.Code != http.StatusUnprocessableEntity || sent(t, f, releaseIt) != nil {
		t.Errorf("morning: %d, sent %v", w.Code, sent(t, f, releaseIt))
	}
	has(t, "morning", text(w), "Not released The last day has changed to the policy default", byPolicy)
	hasNot(t, "morning", w.Body.String(), `name="filled_from"`)

	// What was shown counts: the policy, also if the end that was asked for is the earlier one by now.
	h, f, _ = newUI(t, asked("2026-12-30T23:00:00Z", "null"))
	if w := send(h, "/files/sub_1/release", aRelease(map[string]string{"until": "2026-12-31", "filled": "2026-12-31"})); w.Code != http.StatusSeeOther || sent(t, f, releaseIt)["expires_at"] != nil {
		t.Errorf("shown from the policy: %d, sent %v", w.Code, sent(t, f, releaseIt))
	}
}

// The page of the file says it until the file is released, also to the uploader, and a new version asks for the same day.
func TestRequestedEndElsewhere(t *testing.T) {
	for end, says := range map[string]string{"2027-01-30T23:00:00Z": "Until 30 Jan 2027 Download from", "2027-01-30T14:00:00Z": "Until 30 Jan 2027, 15:00 CET Download from"} {
		answers := releaseAnswers()
		answers[oneFile] = judged("evl_1", "default", "policy-17", `,"requested_expires_at":"`+end+`"`)
		h, _, _ := newUI(t, answers)
		has(t, "releaser", text(ask(h, "GET", "/files/sub_1")), "Requested For", says)
		answers["GET /api/v1/me"] = aSubmitter
		has(t, "uploader", text(ask(h, "GET", "/files/sub_1")), says)
	}

	for asked, day := range map[string]string{"2027-01-30T23:00:00Z": "2027-01-30", "2026-12-27T23:00:00Z": ""} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1, oneFile: "200 " + sub("sub_1", "REJECTED", "data.zip", `,"requested_expires_at":"`+asked+`"`)})
		has(t, "new version", ask(h, "GET", "/files/new?from=sub_1").Body.String(), `name="until" type="date" value="`+day+`" min="2026-12-28"`)
	}
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, theForm: nothing1})
	page := ask(h, "GET", "/files/new").Body.String()
	has(t, "upload", page, "Last day, optional", `name="until" type="date" value="" min="2026-12-28" max="2036-12-27"`)

	for end, says := range map[string]string{"2027-01-30T23:00:00Z": "Requested until 30 Jan 2027 Event", "2027-01-30T14:00:00Z": "Requested until 30 Jan 2027, 15:00 CET Event"} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": anAdmin, events: grants(ev("e-1", "2026-12-27T10:00:00Z", "submission.create", "ok", `,"details":{"requested_expires_at":"`+end+`"}`))})
		has(t, "audit", text(ask(h, "GET", "/audit?event=e-1")), says)
	}
}
