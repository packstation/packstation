package ui

import (
	"net/http"
	"strings"
	"testing"
)

const (
	// The clock of the tests says 28 December, 13:00 in Berlin.
	allScans  = "GET /api/v1/scans?limit=50&since=2026-11-28T00%3A00%3A00%2B01%3A00"
	noScans   = `200 {"since":"2026-11-27T23:00:00Z","until":null,"scanners":["clamav","yara"],"items":[],"next_cursor":null}`
	someScans = `200 {"since":"2026-11-27T23:00:00Z","until":null,"scanners":["clamav","yara"],"next_cursor":"n+1","items":[`
)

// aListedScan is a scan in the list of all files.
func aListedScan(id, filename, uploader, worker, end string) string {
	return `{"id":"` + id + `","scanner":"clamav","submission":{"id":"sub_1","filename":"` + filename + `","uploader":` + uploader + `},"worker":` + worker + `,` + end + `}`
}

func TestScanList(t *testing.T) {
	const at = "2026-12-28T09:06:00Z"
	uma := `{"id":"usr_1","name":"Uma","username":"uma.k","source":"https://sso"}`
	answers := map[string]string{"GET /api/v1/me": aReleaser, counts: someCount, allScans: someScans +
		aListedScan("job_1", `in\u202evoice<b>.exe`, uma, `{"id":"cmp_1","name":"scan-1","removed":false}`, found("MALICIOUS", at, `,"findings":[{"code":"Win.<i>","type":"malware"}]`)) + "," +
		aListedScan("job_2", "b.zip", `{"id":"usr_9","name":"Rob","source":"https://sso"}`, `{"id":"cmp_0","name":"scan-0","removed":true}`, found("UNKNOWN", at, `,"coverage_gaps":["g1","g2","g3","g4","g5"]`)) + "," +
		aListedScan("job_3", "c.csv", uma, "null", found("CLEAN", at, "")) + `],"next_cursor":"n+1"}`}
	h, _, log := newUI(t, answers)
	w := ask(h, "GET", scansPath)
	has(t, "list", text(w), "All files Scans", "Any Nothing found Suspicious Malware found Not fully scanned Unsupported format", "Scanner Any clamav yara", "Since 28 Nov 2026, times in Europe/Berlin",
		"in[U&#43;202E]voice&lt;b&gt;.exe Malware found Win.&lt;i&gt; clamav scan-1 Uma uma.k 28 Dec 2026, 10:06",
		"b.zip Not fully scanned g1, g2, g3 and 2 more clamav scan-0, removed You 28 Dec 2026, 10:06", "c.csv Nothing found clamav Uma")
	has(t, "list", w.Body.String(), `<a href="/queue/scans" aria-current="page">Scans</a>`, `href="/files/sub_1?scan=job_1#job_1"`, `value="2026-11-28"`, `<a class="above" href="/workers/cmp_1">scan-1</a>`,
		`href="/queue/scans?cursor=n%2B1&amp;since=2026-11-28">Older scans`) // with the first day, so that the period stays the same
	hasNot(t, "list", w.Body.String(), "Clear", "Newest scans", "Uploads from", "cmp_0")

	// A search, and the next page of it.
	answers["GET /api/v1/scans?cursor=n%2B1&limit=50&scanner=old&since=2026-12-01T00%3A00%3A00%2B01%3A00&until=2026-12-06T00%3A00%3A00%2B01%3A00&verdict=MALICIOUS"] = noScans
	w = ask(h, "GET", scansPath+"?cursor=n%2B1&scanner=old&since=2026-12-01&until=2026-12-05&verdict=MALICIOUS")
	has(t, "search", text(w), "No matching scans from 1 Dec 2026 to 5 Dec 2026", "Clear", "More filters (3)")
	has(t, "search", w.Body.String(), `<option value="old" selected>old</option>`, `<option value="MALICIOUS" selected>`, `href="/queue/scans?scanner=old&amp;since=2026-12-01&amp;until=2026-12-05&amp;verdict=MALICIOUS">Newest scans`)

	// Without a first day, the period is the 30 days before the last one.
	answers["GET /api/v1/scans?limit=50&since=2026-11-05T00%3A00%3A00%2B01%3A00&until=2026-12-06T00%3A00%3A00%2B01%3A00"] = noScans
	has(t, "last day", text(ask(h, "GET", scansPath+"?until=2026-12-05")), "No matching scans from 5 Nov 2026 to 5 Dec 2026")
	answers["GET /api/v1/scans?limit=50&since=2026-12-05T00%3A00%3A00%2B01%3A00&until=2026-12-06T00%3A00%3A00%2B01%3A00"] = noScans
	has(t, "one day", text(ask(h, "GET", scansPath+"?since=2026-12-05&until=2026-12-05")), "No matching scans on 5 Dec 2026")

	answers[allScans] = noScans
	w = ask(h, "GET", scansPath)
	has(t, "empty", text(w), "No scans since 28 Nov 2026")
	answers[allScans] = strings.Replace(noScans, `,"yara"`, "", 1)
	hasNot(t, "one scanner", ask(h, "GET", scansPath).Body.String(), `id="scanner"`)

	answers[allScans] = `503 {"code":"unavailable","message":"x"}`
	w = ask(h, "GET", scansPath)
	has(t, "slow", text(w), "The list takes too long Choose a shorter period", "From")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("slow: %d", w.Code)
	}
	if log.Len() > 0 {
		t.Error(log)
	}

	answers["GET /api/v1/me"] = aSubmitter
	if w := ask(h, "GET", scansPath); w.Code != http.StatusForbidden {
		t.Errorf("a submitter: %d", w.Code)
	}
}

// The limit next to the title is that of the list: it has no own uploads from outside the limit.
func TestLimitOfScanList(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aLimited, allScans: noScans}
	h, _, _ := newUI(t, answers)
	page := text(ask(h, "GET", scansPath))
	has(t, "limited", page, "Uploads from finance and Bo Waiting")
	hasNot(t, "limited", page, "and your own")
}

// A link from the list leads to one scan on the page of its file, wherever that shows it.
func TestLinkToScan(t *testing.T) {
	const at, open = "2026-12-28T09:06:00Z", `<details open><summary>Earlier scans</summary>`
	withID := func(id, scan string) string { return strings.Replace(scan, "job_1", id, 1) }
	clean := func(id, scanner, round string) string {
		return withID(id, aScan(scanner, round, "finished", found("CLEAN", at, "")))
	}
	withdrawn := step("INSPECTING", "CANCELLED", at, "person", "")
	for name, c := range map[string]struct {
		state, history, scans string
		want, not             []string
	}{
		"the only scan":     {"PENDING_RELEASE", grants(waits, scanned, received, started), grants(clean("job_7", "clamav", first)), []string{`<li id="job_7" aria-current="true">`}, []string{open}},
		"one of two":        {"PENDING_RELEASE", grants(waits, scanned, received, started), grants(clean("job_6", "yara", first), clean("job_7", "clamav", first)), []string{`<div id="job_7" aria-current="true"><dt>clamav`, `<div id="job_6"><dt>yara`}, []string{open}},
		"an earlier one":    {"PENDING_RELEASE", grants(waits, scanned, received, started), grants(clean("job_8", "clamav", second), clean("job_7", "clamav", first)), []string{open, `<li id="job_8">`, `<div id="job_7" aria-current="true">`}, nil},
		"one that is used":  {"PENDING_RELEASE", grants(waits, scanned, received, started), grants(clean("job_8", "clamav", second), withID("job_7", aScan("clamav", first, "finished", found("SUSPICIOUS", at, "")))), []string{`<div id="job_7" aria-current="true"><dt>clamav, earlier`}, []string{open}},
		"while others scan": {"INSPECTING", grants(step("QUARANTINED", "INSPECTING", at, "system", ""), received, started), grants(withID("job_8", aScan("yara", first, "running", `"error":null,"evidence":null`)), clean("job_7", "clamav", first)), []string{`<div id="job_7" aria-current="true"><dt>clamav`, `data-live="/files/sub_1?scan=job_7"`}, nil},
		"while it is scanned again": {"INSPECTING", grants(scanStart, again, failed, received, started), grants(withID("job_8", aScan("clamav", second, "running", `"error":null,"evidence":null`)), withID("job_9", noAnswer), clean("job_7", "yara", first)),
			[]string{`<div id="job_7" aria-current="true"><dt>yara`}, nil},
		"withdrawn before the other scanner was done": {"CANCELLED", grants(withdrawn, step("QUARANTINED", "INSPECTING", at, "system", ""), received, started), grants(withID("job_8", aScan("yara", first, "cancelled", `"error":null,"evidence":null`)), clean("job_7", "clamav", first)),
			[]string{`Scan interrupted</h3>`, `<div id="job_7" aria-current="true"><dt>clamav`, `<div id="job_8"><dt>yara`}, nil},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", c.state, "a.bin", ""), itsHistory: c.history, itsScans: c.scans, sameContent: noGrants})
		page := ask(h, "GET", "/files/sub_1?scan=job_7").Body.String()
		has(t, name, page, append(c.want, `<a class="back" href="/queue/scans">`)...)
		hasNot(t, name, page, c.not...)
		if n := strings.Count(page, `aria-current="true"`); n != 1 {
			t.Errorf("%s: %d scans are marked", name, n)
		}
		for _, other := range []string{"", "?scan=job_99", "?scan="} {
			page := ask(h, "GET", "/files/sub_1"+other).Body.String()
			has(t, name+other, page, `<a class="back" href="/queue">`)
			hasNot(t, name+other, page, `aria-current="true"`, open, "?scan=")
		}
	}

	answers := map[string]string{"GET /api/v1/me": aReleaser, oneFile: "200 " + sub("sub_1", "PENDING_RELEASE", "a.bin", ""), itsHistory: grants(waits, scanned, received, started), itsScans: grants(clean("job_7", "clamav", first)), sameContent: noGrants}
	h, _, _ := newUI(t, answers)
	has(t, "a received file", ask(h, "GET", "/files/sub_1?received&scan=job_7").Body.String(), `<a class="back" href="/downloads">`)
	answers["GET /api/v1/me"] = strings.Replace(aReleaser, "usr_9", "usr_1", 1)
	has(t, "an own upload", ask(h, "GET", "/files/sub_1?scan=job_7").Body.String(), `<a class="back" href="/files">`)
}
