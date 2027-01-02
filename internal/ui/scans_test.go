package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const retryFile = "POST /api/v1/submissions/sub_1/retry"

// aScan is a scan that ended. end is a result, or null with an error.
func aScan(scanner, created, status, end string) string {
	return `{"id":"job_1","scanner":"` + scanner + `","status":"` + status + `","attempts":3,"created_at":"` + created + `",` + end + `}`
}

// found is a result. rest wins over the fields before it.
func found(verdict, at, rest string) string {
	return `"error":null,"evidence":{"verdict":"` + verdict + `","findings":[],"coverage_gaps":[],"engine_version":"1.4.3","signature_version":"27861","signature_time":"2026-12-28T04:06:00Z","finished_at":"` + at + `"` + rest + `}`
}

// decided is what the policy said.
func decided(code, rule, rest string) string {
	if rule != "null" {
		rule = `"` + rule + `"`
	}
	return `,"evaluation":{"reason":{"code":"` + code + `","rule":` + rule + `},"policy_version":"policy-17","audience":{},"valid_until":"2026-12-31T09:06:00Z"` + rest + `}`
}

const (
	first  = "2026-12-28T09:04:00Z" // a round of scans
	second = "2026-12-28T11:00:00Z"
)

var (
	scanned   = step("INSPECTING", "EVALUATING", "2026-12-28T09:06:00Z", "system", "")
	waits     = step("EVALUATING", "PENDING_RELEASE", "2026-12-28T09:06:00Z", "policy", "clamav did not scan all of the file. The policy requires a person to release the file.")
	failed    = step("INSPECTING", "INSPECTION_FAILED", "2026-12-28T09:06:00Z", "system", "clamav could not scan the file.")
	again     = step("INSPECTION_FAILED", "QUARANTINED", second, "person", "")
	noAnswer  = aScan("clamav", first, "failed", `"error":"There was no answer in time.","evidence":null`)
	scanStart = step("QUARANTINED", "INSPECTING", "2026-12-28T11:01:00Z", "system", "")
)

func TestShowScans(t *testing.T) {
	suspicious := `,"findings":[{"code":"Heuristics.<b>","summary":"x"}]`
	for name, c := range map[string]struct {
		state, evaluation string
		history, scans    string
		want, not         []string
	}{
		"nothing found": {
			"PENDING_RELEASE", decided("default", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Nothing found 28 Dec 2026, 10:06 Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan Good until 31 Dec 2026, 10:06 Needs approval 28 Dec 2026, 10:06, policy-17 No rule matches"},
			[]string{"Finding", "Not scanned", "Earlier", "did not scan all", "Checking policy"},
		},
		"no audience": {
			"PENDING_RELEASE", decided("default", "null", `,"audience":null,"valid_until":null`), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"No audience requested"}, []string{"No rule matches", "Good until"},
		},
		"unknown groups": {
			"PENDING_RELEASE", decided("uploader_groups_unknown", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Nothing found 28 Dec 2026, 10:06", "Needs approval 28 Dec 2026, 10:06, policy-17 Groups of the uploader unknown Requested"}, []string{"No rule matches"},
		},
		"rule for everyone": {
			"PENDING_RELEASE", decided("rule_for_everyone", "fast", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Nothing found 28 Dec 2026, 10:06", "Needs approval 28 Dec 2026, 10:06, policy-17 Rule fast is for everyone Requested"}, []string{"No rule matches"},
		},
		"rule for everyone, without its name": {
			"PENDING_RELEASE", decided("rule_for_everyone", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"policy-17 The rule is for everyone Requested"}, nil,
		},
		"unknown group in a deny rule": {
			"PENDING_RELEASE", decided("deny_group_unknown", "no-guests", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Nothing found 28 Dec 2026, 10:06", "Needs approval 28 Dec 2026, 10:06, policy-17 Rule no-guests has an unknown group Requested"}, []string{"No rule matches"},
		},
		"unknown group in a deny rule, without its name": {
			"PENDING_RELEASE", decided("deny_group_unknown", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"policy-17 A rule has an unknown group Requested"}, nil,
		},
		"suspicious": {
			"PENDING_RELEASE", decided("suspicious", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", suspicious))),
			[]string{"Suspicious 28 Dec 2026, 10:06 Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan Good until 31 Dec 2026, 10:06 Finding Heuristics.&lt;b&gt; Needs approval", "Needs approval 28 Dec 2026, 10:06, policy-17 Requested"}, []string{"Nothing found", "did not scan all"},
		},
		"what a finding is about": {
			"PENDING_RELEASE", decided("suspicious", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("acme", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", `,"findings":[{"code":"Project list","type":"export-control"},{"code":"X","type":"malware"},{"code":"Y","type":"<i>"}]`))),
			[]string{"Finding export-control: Project list, malware: X, &lt;i&gt;: Y Needs approval"}, nil,
		},
		"unsupported": {
			"PENDING_RELEASE", decided("unsupported", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("acme", first, "finished", found("UNSUPPORTED", "2026-12-28T09:06:00Z", `,"coverage_gaps":["Windows installer"]`))),
			[]string{"Unsupported format 28 Dec 2026, 10:06 Scanner acme Version 1.4.3, signatures 27861, 5 h old at the scan Good until 31 Dec 2026, 10:06 Not scanned Windows installer Needs approval"}, []string{"Nothing found", "Not fully scanned"},
		},
		"an earlier unsupported one still counts": {
			"PENDING_RELEASE", decided("unsupported", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("acme", second, "finished", found("CLEAN", "2026-12-28T11:02:00Z", "")), aScan("acme", first, "finished", found("UNSUPPORTED", "2026-12-28T09:06:00Z", ""))),
			[]string{"Unsupported format 28 Dec 2026, 10:06 Scanner acme", "Good until 31 Dec 2026, 10:06 acme Nothing found 28 Dec 2026, 12:02 acme, earlier Unsupported format 28 Dec 2026, 10:06, still used"}, nil,
		},
		"not fully scanned is worse than unsupported": {
			"PENDING_RELEASE", decided("unknown", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("acme", second, "finished", found("UNSUPPORTED", "2026-12-28T11:02:00Z", "")), aScan("acme", first, "finished", found("UNKNOWN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Not fully scanned 28 Dec 2026, 10:06 Scanner acme", "Good until 31 Dec 2026, 10:06 acme Unsupported format 28 Dec 2026, 12:02 acme, earlier Not fully scanned"}, nil,
		},
		"many findings": {
			"PENDING_RELEASE", decided("suspicious", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", `,"coverage_gaps":["g1","g2","g3","g4"],"findings":[{"code":"f1"},{"code":"f2"},{"code":"f3"},{"code":"f4"},{"code":"<f5>"}]`))),
			[]string{"Not scanned g1, g2, g3, g4 Finding f1, f2, f3 2 more f4 &lt;f5&gt; Needs approval"}, nil,
		},
		"many findings of two scanners": {
			"PENDING_RELEASE", decided("suspicious", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", `,"coverage_gaps":["g1","g2","g3","g4","g5"],"findings":[{"code":"f1"},{"code":"f2"},{"code":"f3"},{"code":"f4"},{"code":"f5"}]`)), aScan("yara", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"clamav Suspicious g1, g2, g3, f1, f2, f3 4 more g4 g5 f4 f5 yara Nothing found"}, nil,
		},
		"two scanners": {
			"PENDING_RELEASE", decided("rule", "all <b>", ""), grants(waits, scanned, received, started),
			grants(aScan("yara", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", "")), aScan("clamav", first, "finished", found("UNKNOWN", "2026-12-28T09:06:00Z", `,"coverage_gaps":["Content above 2 GB"]`))),
			[]string{"Not fully scanned 28 Dec 2026, 10:06 Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan Scanner yara Version 1.4.3, signatures 27861, 5 h old at the scan Good until 31 Dec 2026, 10:06 clamav Not fully scanned Content above 2 GB yara Nothing found Needs approval", "Rule all &lt;b&gt;"}, nil,
		},
		"verdict of a newer version": {
			"PENDING_RELEASE", decided("other", "null", ""), grants(waits, scanned, received, started), grants(aScan("clamav", first, "finished", found("ODD", "2026-12-28T09:06:00Z", ""))),
			[]string{"Not fully scanned 28 Dec 2026, 10:06"}, []string{"Nothing found"},
		},
		"malware": {
			"REJECTED", decided("malicious", "null", ""), grants(step("EVALUATING", "REJECTED", "2026-12-28T09:06:00Z", "policy", "clamav found malware."), scanned, received, started),
			grants(aScan("clamav", first, "finished", found("MALICIOUS", "2026-12-28T09:06:00Z", `,"findings":[{"code":"Win.Sample","type":"malware"},{"code":"A","type":"credential"}]`))),
			[]string{"Malware found 28 Dec 2026, 10:06 Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan Finding Win.Sample, credential: A", "Rejected by policy 28 Dec 2026, 10:06, policy-17"}, []string{"clamav found malware", "Good until", "Scan again"},
		},
		"malware before the other scanner was done": {
			"REJECTED", decided("malicious", "null", ""), grants(step("EVALUATING", "REJECTED", "2026-12-28T09:06:00Z", "policy", "clamav found malware."), scanned, received, started),
			grants(aScan("yara", first, "cancelled", `"error":null,"evidence":null`), aScan("clamav", first, "finished", found("MALICIOUS", "2026-12-28T09:06:00Z", `,"findings":[{"code":"Win.Sample"}]`))),
			[]string{"Malware found 28 Dec 2026, 10:06 Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan clamav Malware found Win.Sample yara Interrupted", "Rejected by policy 28 Dec 2026, 10:06, policy-17"}, []string{"Failed", "incomplete", "Scan again"},
		},
		"failed": {
			"INSPECTION_FAILED", "", grants(failed, received, started), grants(noAnswer, aScan("yara", first, "finished", found("CLEAN", "2026-12-28T09:05:00Z", ""))),
			[]string{"Scan incomplete 28 Dec 2026, 10:06 Scanner yara", "at the scan clamav Failed There was no answer in time, 3 attempts yara Nothing found", "Scan again"}, []string{"could not scan the file"},
		},
		"result that cannot be used": {
			"INSPECTION_FAILED", decided("signatures_too_old", "null", ""), grants(step("EVALUATING", "INSPECTION_FAILED", "2026-12-28T09:06:00Z", "policy", "clamav scanned the file with signatures that are too old."), scanned, received, started),
			grants(aScan("clamav", first, "finished", found("CLEAN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Scan incomplete 28 Dec 2026, 10:06 clamav scanned the file with signatures that are too old. Scanner clamav Version 1.4.3, signatures 27861, 5 h old at the scan clamav Nothing found", "Scan again"}, nil,
		},
		"waiting for a new scan": {
			"QUARANTINED", "", grants(again, failed, received, started), grants(aScan("clamav", second, "waiting", `"error":null,"evidence":null`), noAnswer),
			[]string{"Scan incomplete 28 Dec 2026, 10:06 clamav Failed", "Waiting for a new scan 28 Dec 2026, 12:00 Requested"}, []string{"Scan again"},
		},
		"scanning again": {
			"INSPECTING", "", grants(scanStart, again, failed, received, started),
			grants(aScan("yara", second, "finished", found("CLEAN", "2026-12-28T11:02:00Z", "")), aScan("clamav", second, "running", `"error":"The connection was lost.","evidence":null`), noAnswer),
			[]string{"Failed There was no answer in time, 3 attempts Scanning 28 Dec 2026, 12:01 clamav Trying again The connection was lost, 3 attempts yara Nothing found Requested"}, []string{"Waiting for a new scan", "Scan again"},
		},
		"scanned again": {
			"PENDING_RELEASE", decided("default", "null", ""), grants(waits, scanned, scanStart, again, failed, received, started),
			grants(aScan("clamav", second, "finished", found("CLEAN", "2026-12-28T11:02:00Z", "")), noAnswer),
			[]string{"Nothing found 28 Dec 2026, 10:06 Scanner", "Earlier scans clamav Failed 28 Dec 2026, 10:04, There was no answer in time, 3 attempts Needs approval"}, []string{"Scan incomplete", "clamav, earlier"},
		},
		"an earlier result still counts": {
			"PENDING_RELEASE", decided("suspicious", "null", ""), grants(waits, scanned, received, started),
			grants(aScan("clamav", second, "finished", found("CLEAN", "2026-12-28T11:02:00Z", "")), aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", suspicious)), aScan("old", first, "finished", found("UNKNOWN", "2026-12-28T09:06:00Z", ""))),
			[]string{"Suspicious 28 Dec 2026, 10:06 Scanner clamav", "Scanner old Version 1.4.3, signatures 27861, 5 h old at the scan Good until 31 Dec 2026, 10:06 clamav Nothing found 28 Dec 2026, 12:02 clamav, earlier Suspicious 28 Dec 2026, 10:06, Heuristics.&lt;b&gt;, still used old Not fully scanned Needs approval"}, []string{"Earlier scans"},
		},
		"an earlier result after the decision": {
			"REJECTED", decided("suspicious", "null", ""), grants(step("PENDING_RELEASE", "REJECTED", "2026-12-28T10:00:00Z", "person", "No"), waits, scanned, received, started),
			grants(aScan("clamav", second, "finished", found("CLEAN", "2026-12-28T11:02:00Z", "")), aScan("clamav", first, "finished", found("SUSPICIOUS", "2026-12-28T09:06:00Z", suspicious))),
			[]string{"clamav, earlier Suspicious 28 Dec 2026, 10:06, Heuristics.&lt;b&gt;"}, []string{"still used"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			answers := map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", c.state, "a.bin", c.evaluation), itsHistory: c.history, itsScans: c.scans, sameContent: noGrants}
			h, _, log := newUI(t, answers)
			page := text(ask(h, "GET", "/files/sub_1"))
			has(t, "page", page, c.want...)
			hasNot(t, "page", page, c.not...)

			answers["GET /api/v1/me"] = aSubmitter
			hasNot(t, "page of the uploader", text(ask(h, "GET", "/files/sub_1")), "Version 1.4.3", "policy-17", "Good until", "Earlier scans", "Scan again")
			if log.Len() > 0 {
				t.Error(log)
			}
		})
	}
}

// The step of the scans is about the result that decided. It is not always the most serious one: each scanner has its own settings.
func TestResultThatDecided(t *testing.T) {
	const at = "2026-12-28T09:06:00Z"
	by := func(scanner, code string) string {
		return strings.Replace(decided(code, "null", ""), `"reason":{`, `"reason":{"scanner":"`+scanner+`",`, 1)
	}
	rejected := step("EVALUATING", "REJECTED", at, "policy", "")
	const rows = " 28 Dec 2026, 10:06 Scanner acme"
	for name, c := range map[string]struct{ state, evaluation, last, want, setting string }{
		"the less serious one":     {"REJECTED", by("acme", "unsupported"), rejected, "Unsupported format" + rows, "acme, unsupported format: Reject"},
		"the more serious one":     {"REJECTED", by("clamav", "suspicious"), rejected, "Suspicious" + rows, "clamav, suspicious: Reject"},
		"not fully scanned":        {"REJECTED", by("acme", "unknown"), rejected, "Not fully scanned" + rows, "acme, not fully scanned: Reject"},
		"a person decides":         {"PENDING_RELEASE", by("clamav", "suspicious"), waits, "Suspicious" + rows, ""},
		"a rule":                   {"REJECTED", decided("rule", "no-exe", ""), rejected, "Suspicious" + rows, "Rule no-exe"},
		"a result that is too old": {"REJECTED", by("acme", "evidence_too_old"), rejected, "Suspicious" + rows, ""},
		"not evaluated":            {"REJECTED", "", rejected, "Suspicious" + rows, ""},
	} {
		h, _, _ := newUI(t, map[string]string{
			"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", c.state, "a.bin", c.evaluation), itsHistory: grants(c.last, scanned, received, started), sameContent: noGrants,
			itsScans: grants(aScan("acme", first, "finished", found("UNSUPPORTED", at, "")), aScan("clamav", first, "finished", found("SUSPICIOUS", at, ""))),
		})
		page := text(ask(h, "GET", "/files/sub_1"))
		has(t, name, page, "0a08 "+c.want, "acme Unsupported format clamav Suspicious")
		if c.setting != "" {
			has(t, name, page, "Rejected by policy 28 Dec 2026, 10:06, policy-17 "+c.setting)
		} else {
			hasNot(t, name, page, ": Reject")
		}
	}
}

func TestScanAgain(t *testing.T) {
	file := func(state string) string { return "200 " + sub("sub_1", state, "a.bin", "") }
	answers := map[string]string{"GET /api/v1/me": aReleaser, oneFile: file("INSPECTION_FAILED"), itsHistory: grants(failed, received, started), itsScans: grants(noAnswer), sameContent: noGrants, retryFile: file("QUARANTINED")}
	h, f, _ := newUI(t, answers)
	for back, want := range map[string]string{"": "/files/sub_1", "/queue/retry": "/queue/retry?again=sub_1", "/queue/retry?again=sub_9&file=a": "/queue/retry?again=sub_1&file=a", "/queue/retryx": "/files/sub_1", "https://other.example/queue/retry": "/files/sub_1", "//other.example/queue/retry": "/files/sub_1"} {
		f.got = nil
		w := send(h, "/files/sub_1/retry", url.Values{"back": {back}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("back to %q: %d to %q", back, w.Code, w.Header().Get("Location"))
		}
		if r := f.got[len(f.got)-1]; r.Method+" "+r.URL.Path != retryFile {
			t.Errorf("the last request is %s %s", r.Method, r.URL.Path)
		}
	}

	answers[retryFile] = `409 {"code":"state_conflict","message":"x"}`
	for state, want := range map[string]string{"INSPECTING": "A new scan has already started", "PENDING_RELEASE": "Not started, the file waits for a decision", "CANCELLED": "Not started, the file no longer needs it"} {
		answers[oneFile] = file(state)
		w := send(h, "/files/sub_1/retry", url.Values{})
		if has(t, state, text(w), want); w.Code != http.StatusConflict {
			t.Errorf("%s: %d", state, w.Code)
		}
	}

	answers[retryFile] = `409 {"code":"evaluation_outdated","message":"x"}`
	for state, want := range map[string]string{"EVALUATING": "Not released, the file is checked again", "PENDING_RELEASE": "Not released, the file needs a new decision", "QUARANTINED": "Not released, the file is checked again", "RELEASING": "The release has already started again"} {
		answers[oneFile] = file(state)
		w := send(h, "/files/sub_1/retry", url.Values{})
		if has(t, "release again, "+state, text(w), want); w.Code != http.StatusConflict {
			t.Errorf("release again, %s: %d", state, w.Code)
		}
	}
}

func TestQueueScans(t *testing.T) {
	from := `,"uploader_groups":[{"id":"grp_9","name":"finance"}]`
	answers := map[string]string{
		"GET /api/v1/me": aReleaser, counts: someCount,
		toRelease: listOf(sub("sub_1", "PENDING_RELEASE", "a.bin", decided("suspicious", "null", "")), sub("sub_2", "PENDING_RELEASE", "b.bin", decided("unknown", "null", "")),
			sub("sub_3", "PENDING_RELEASE", "c.bin", decided("rule", "r", "")), sub("sub_4", "PENDING_RELEASE", "d.bin", decided("other", "null", "")), sub("sub_8", "PENDING_RELEASE", "h.bin", decided("uploader_groups_unknown", "null", "")), sub("sub_9", "PENDING_RELEASE", "i.bin", decided("rule_for_everyone", "r", "")), sub("sub_10", "PENDING_RELEASE", "j.bin", decided("deny_group_unknown", "r", ""))),
		retries: listOf(sub("sub_5", "INSPECTION_FAILED", "e.bin", from), sub("sub_6", "RELEASE_FAILED", "f.bin", from), sub("sub_7", "INSPECTION_FAILED", "g.bin", "")),
	}
	h, _, _ := newUI(t, answers)
	has(t, "queue", text(ask(h, "GET", "/queue")), "a.bin 48.2 MB Suspicious Ada", "b.bin 48.2 MB Not fully scanned Ada", "c.bin 48.2 MB Nothing found Ada", "d.bin 48.2 MB Ada", "h.bin 48.2 MB Nothing found Ada", "i.bin 48.2 MB Nothing found Ada", "j.bin 48.2 MB Nothing found Ada")

	w := ask(h, "GET", "/queue/retry?file=")
	has(t, "retry", text(w), "Scan again : e.bin", "Scan again : g.bin")
	has(t, "retry", w.Body.String(), `action="/files/sub_5/retry"`, `name="back" value="/queue/retry?file="`)
	has(t, "retry", text(w), "Scan again : e.bin", "Retry : f.bin")

	// After the button, the list names the file, also if the work is over before the page is drawn.
	for state, want := range map[string]string{"QUARANTINED": "Retry started: z.bin", "RELEASING": "Retry started: z.bin", "PENDING_RELEASE": "Retry started: z.bin", "RELEASED": "Retry started: z.bin", "INSPECTION_FAILED": "Failed again: z.bin", "RELEASE_FAILED": "Failed again: z.bin", "REJECTED": "Rejected: z.bin"} {
		answers["GET /api/v1/submissions/sub_26"] = "200 " + sub("sub_26", state, "z.bin", "")
		has(t, state, text(ask(h, "GET", "/queue/retry?again=sub_26")), want, "Scan again : e.bin")
	}
	answers["GET /api/v1/submissions/sub_26"] = `404 {"code":"not_found","message":"x"}`
	hasNot(t, "a file of somebody else", text(ask(h, "GET", "/queue/retry?again=sub_26")), "z.bin", "Retry started", "Failed again")

	answers["GET /api/v1/me"] = aLimited
	page := text(ask(h, "GET", "/queue/retry"))
	has(t, "limited", page, "Scan again : e.bin")
	hasNot(t, "limited", page, "Scan again : g.bin")

	answers["GET /api/v1/me"] = strings.Replace(aLimited, `"submissions:retry",`, "", 1)
	hasNot(t, "without the permission", text(ask(h, "GET", "/queue/retry")), "Scan again : e.bin")
}

// The history ends with the deletion of the file, unless others can still have a copy of it.
func TestShowDeletedFile(t *testing.T) {
	for state, want := range map[string]bool{"REJECTED": true, "CANCELLED": true, "RELEASED": false, "EXPIRED": false} {
		file := strings.Replace(sub("sub_1", state, "a.bin", decided("malicious", "null", "")), `"bytes":48210932`, `"bytes":48210932,"deleted_at":"2026-12-28T10:00:00Z"`, 1)
		answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + file, itsHistory: grants(step("EVALUATING", state, "2026-12-28T09:06:00Z", "policy", ""), scanned, received, started), itsScans: noGrants, sameContent: noGrants}
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1"))
		if got := strings.Contains(page, "File deleted 28 Dec 2026, 11:00"); got != want {
			t.Errorf("%s: %v, want %v: %s", state, got, want, page)
		}
		answers[oneFile] = strings.Replace(answers[oneFile], `"2026-12-28T10:00:00Z"}`, `null}`, 1)
		hasNot(t, state+", still there", text(ask(h, "GET", "/files/sub_1")), "File deleted")
	}
}

// The policy decides again after each change of it. What the page says about a step is about that decision, not about the newest one.
func TestNeedsApprovalAndDecidedAgain(t *testing.T) {
	const later, last = "2026-12-28T10:00:00Z", "2026-12-28T10:00:01Z"
	again := step("PENDING_RELEASE", "EVALUATING", later, "system", "")
	first := []string{step("EVALUATING", "PENDING_RELEASE", "2026-12-28T09:07:00Z", "policy", "Rule old asks for a person."), scanned, received, started}
	history := func(newest ...string) string { return grants(append(newest, first...)...) }
	byRule := strings.Replace(evaluated("evl_2", "rule", "policy-18"), `"rule":null`, `"rule":"new"`, 1)
	approved := byUser(step("PENDING_RELEASE", "RELEASING", later, "person", "Checked"), "usr_9", "Rob")
	failed := step("RELEASING", "RELEASE_FAILED", later, "system", "")
	for name, c := range map[string]struct {
		state, history string
		want           string // for the releaser
		uploader       string
	}{
		"once":             {"PENDING_RELEASE", history(), "Needs approval 28 Dec 2026, 10:07, policy-18 Rule new", "Needs approval 28 Dec 2026, 10:07"},
		"still waits":      {"PENDING_RELEASE", history(step("EVALUATING", "PENDING_RELEASE", last, "policy", "x"), again), "Needs approval 28 Dec 2026, 11:00, policy-18 Rule new", "Needs approval 28 Dec 2026, 11:00"},
		"decides now":      {"EVALUATING", history(again), "Needs approval 28 Dec 2026, 10:07 Checking policy", "Needs approval 28 Dec 2026, 10:07 Checking policy"},
		"rejects":          {"REJECTED", history(step("EVALUATING", "REJECTED", last, "policy", "x"), again), "Needs approval 28 Dec 2026, 10:07 Rejected by policy 28 Dec 2026, 11:00, policy-18 Rule new", "Needs approval 28 Dec 2026, 10:07 Rejected by policy 28 Dec 2026, 11:00"},
		"releases":         {"RELEASED", history(step("RELEASING", "RELEASED", last, "system", ""), step("EVALUATING", "RELEASING", last, "policy", "x"), again), "Needs approval 28 Dec 2026, 10:07 Released by policy 28 Dec 2026, 11:00, policy-18 Rule new", "Needs approval 28 Dec 2026, 10:07 Released by policy 28 Dec 2026, 11:00"},
		"a person did":     {"RELEASED", history(step("RELEASING", "RELEASED", last, "system", ""), approved), "Needs approval 28 Dec 2026, 10:07, policy-18 Rule new Released by you", ""},
		"copy failed":      {"RELEASE_FAILED", history(failed, approved), "Needs approval 28 Dec 2026, 10:07, policy-18 Rule new Release failed", ""},
		"failed, decide":   {"PENDING_RELEASE", history(step("EVALUATING", "PENDING_RELEASE", last, "policy", "x"), step("RELEASE_FAILED", "EVALUATING", later, "system", ""), failed, approved), "Release failed 28 Dec 2026, 11:00 Needs approval 28 Dec 2026, 11:00, policy-18 Rule new", ""},
		"failed, rejected": {"REJECTED", history(step("EVALUATING", "REJECTED", last, "policy", "x"), step("RELEASE_FAILED", "EVALUATING", later, "system", ""), failed, approved), "Needs approval 28 Dec 2026, 10:07 Release failed 28 Dec 2026, 11:00 Rejected by policy 28 Dec 2026, 11:00, policy-18 Rule new", ""},
	} {
		answers := releaseAnswers()
		answers[oneFile], answers[itsHistory] = "200 "+sub("sub_1", c.state, "a.bin", byRule), c.history
		h, _, _ := newUI(t, answers)
		page := text(ask(h, "GET", "/files/sub_1"))
		has(t, name, page, c.want)
		hasNot(t, name, page, "Rule old")
		if answers["GET /api/v1/me"] = aSubmitter; c.uploader != "" {
			page = text(ask(h, "GET", "/files/sub_1"))
			has(t, name+", uploader", page, c.uploader)
			hasNot(t, name+", uploader", page, "Rule", "policy-18")
		}
	}
}

// Those who can read the file see how long each scan took and which worker did it. The uploader does not.
func TestDurationAndWorker(t *testing.T) {
	scanBy := func(worker, scan string) string {
		return strings.Replace(scan, `"attempts"`, `"worker":`+worker+`,"attempts"`, 1)
	}
	from := func(start, end string) string { return found("CLEAN", end, `,"started_at":"`+start+`"`) }
	const here, gone = `{"name":"scan-<1>","removed":false}`, `{"name":"scan-0","removed":true}`
	answers := map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", ""), itsHistory: grants(waits, scanned, received, started), sameContent: noGrants, itsScans: grants(
		scanBy(here, aScan("clamav", second, "finished", from("2026-12-28T11:01:48Z", "2026-12-28T11:02:00Z"))), scanBy(here, noAnswer),
		scanBy(gone, aScan("clamav", first, "finished", from("2026-12-28T09:04:15Z", "2026-12-28T09:06:00Z"))), scanBy("null", aScan("yara", first, "finished", from(first, first))))}
	h, _, _ := newUI(t, answers)
	has(t, "releaser", text(ask(h, "GET", "/files/sub_1")), "at the scan, 12 s on scan-&lt;1&gt; Scanner yara Version", "at the scan, less than 1 s clamav Nothing found", "3 attempts, on scan-&lt;1&gt;", "28 Dec 2026, 10:06, 1 min 45 s on scan-0, removed")
	hasNot(t, "releaser", ask(h, "GET", "/files/sub_1").Body.String(), `href="/workers`)
	for from, to := range map[string]string{`"name":"scan-<1>"`: `"id":"cmp_1","name":"scan-<1>"`, `"name":"scan-0"`: `"id":"cmp_0","name":"scan-0"`} { // for somebody who can manage workers
		answers[itsScans] = strings.ReplaceAll(answers[itsScans], from, to)
	}
	page := ask(h, "GET", "/files/sub_1").Body.String()
	has(t, "admin", page, `12 s on <a class="above" href="/workers/cmp_1">scan-&lt;1&gt;</a></small>`, `3 attempts, on <a class="above" href="/workers/cmp_1">`)
	hasNot(t, "admin", page, "cmp_0") // a removed worker has no page
	answers["GET /api/v1/me"] = aSubmitter
	hasNot(t, "uploader", text(ask(h, "GET", "/files/sub_1")), "12 s", "1 min 45 s", "less than", "scan-")
	for d, want := range map[time.Duration]string{-time.Second: "less than 1 s", 59 * time.Second: "59 s", time.Minute: "1 min", time.Hour: "1 h", 90 * time.Minute: "1 h 30 min"} {
		if got := took(d); got != want {
			t.Errorf("%s: %q instead of %q", d, got, want)
		}
	}
}

// A scan with several attempts says why the earlier ones gave no result, and one that runs says since when.
func TestAttempts(t *testing.T) {
	history := func(scan string, attempts ...string) string {
		return strings.Replace(scan, `"attempts"`, `"history":[`+strings.Join(attempts, ",")+`],"attempts"`, 1)
	}
	try := func(number, start, end, outcome, why string) string {
		return `{"attempt":` + number + `,"worker":{"name":"scan-` + number + `","removed":false},"started_at":"` + start + `","ended_at":` + end + `,"outcome":` + outcome + `,"error":` + why + `}`
	}
	failed := try("1", "2026-12-28T11:00:00Z", `"2026-12-28T11:30:00Z"`, `"failed"`, `"clamd <i> did not answer."`)
	back := try("2", "2026-12-28T11:31:00Z", `"2026-12-28T11:31:05Z"`, `"returned"`, "null")
	now := try("3", "2026-12-28T11:40:00Z", "null", "null", "null")
	const list = "Attempts without a result clamav, attempt 2 Interrupted 28 Dec 2026, 12:31, 5 s on scan-2 clamav, attempt 1 Failed 28 Dec 2026, 12:30, clamd &lt;i&gt; did not answer, 30 min on scan-1"

	answers := map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", "INSPECTING", "a.bin", ""), itsHistory: grants(step("QUARANTINED", "INSPECTING", "2026-12-28T10:59:00Z", "system", ""), received, started), sameContent: noGrants,
		itsScans: grants(history(aScan("clamav", first, "running", `"error":null`), failed, back, now))}
	h, _, _ := newUI(t, answers)
	has(t, "running", text(ask(h, "GET", "/files/sub_1")), "clamav Scanning since 28 Dec 2026, 12:40 on scan-3 "+list)
	answers["GET /api/v1/me"] = aSubmitter
	hasNot(t, "uploader", text(ask(h, "GET", "/files/sub_1")), "since", "clamav", "Attempts")

	answers["GET /api/v1/me"] = aReleaser
	answers[itsScans] = grants(history(aScan("clamav", first, "running", `"error":null`), try("1", "2026-12-28T11:00:00Z", "null", "null", "null")))
	page := text(ask(h, "GET", "/files/sub_1"))
	has(t, "the first one", page, "since 28 Dec 2026, 12:00 on scan-1")
	hasNot(t, "the first one", page, "Attempts")

	answers[oneFile], answers[itsHistory] = "200 "+sub("sub_1", "PENDING_RELEASE", "a.bin", ""), grants(waits, scanned, received, started)
	answers[itsScans] = grants(history(aScan("clamav", first, "finished", found("CLEAN", second, "")), failed, back, try("3", first, `"`+second+`"`, `"finished"`, "null")))
	page = text(ask(h, "GET", "/files/sub_1"))
	has(t, "finished", page, list)
	hasNot(t, "finished", page, "attempt 3")
	answers[itsScans] = grants(history(aScan("clamav", first, "failed", `"error":null`), failed))
	hasNot(t, "a single one", text(ask(h, "GET", "/files/sub_1")), "Attempts")
}
