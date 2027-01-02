package ui

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	aSubmitter  = `200 {"id":"usr_1","name":"Ada","source":"https://sso","permissions":["submissions:create","submissions:read-own","submissions:cancel-own"]}`
	myFiles     = "GET /api/v1/submissions?current=true&limit=50&uploader=me"
	oneFile     = "GET /api/v1/submissions/sub_1"
	itsHistory  = "GET /api/v1/submissions/sub_1/history"
	itsScans    = "GET /api/v1/submissions/sub_1/inspections"
	sameContent = "GET /api/v1/submissions?digest=" + aDigest + "&limit=200"
	cancelFile  = "POST /api/v1/submissions/sub_1/cancel"
	aDigest     = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

// sub is a file of Ada. More fields of the API follow in rest, and win over the ones before.
func sub(id, state, name, rest string) string {
	return `{"id":"` + id + `","state":"` + state + `","state_reason":null,"filename":"` + name + `","uploader":{"id":"usr_1","name":"Ada","source":"https://sso"},"uploader_groups":[],
		"object":{"id":"obj_1","digest":{"algorithm":"sha256","value":"` + aDigest + `"},"bytes":48210932},"requested_audience":{"uploader":true,"users":[{"id":"usr_2","name":"Bo"}],"groups":[{"id":"grp_1","name":"research","display_name":"Research"}]},
		"requested_destinations":["central"],"compliance":{"form_version":null,"answers":[]},"created_at":"2026-12-28T09:00:00Z"` + rest + `}`
}

// step is an entry of the history.
func step(from, to, at, by, reason string) string {
	quote := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	return `{"from":` + quote(from) + `,"to":"` + to + `","at":"` + at + `","by":"` + by + `","reason":` + quote(reason) + `}`
}

var (
	started  = step("", "RECEIVING", "2026-12-28T09:00:00Z", "person", "")
	received = step("RECEIVING", "QUARANTINED", "2026-12-28T09:04:00Z", "system", "")
)

func TestShowFiles(t *testing.T) {
	answers := map[string]string{
		"GET /api/v1/me": aSubmitter,
		myFiles: `200 {"items":[` + strings.Join([]string{
			sub("sub_1", "QUARANTINED", "data\u202e.zip", ""),
			sub("sub_2", "RELEASED", "<b>.csv", ""),
			sub("sub_3", "REJECTED", "c.bin", `,"state_reason":"Not for this group"`),
			sub("sub_4", "RECEIVING", "d.bin", `,"object":null`),
			sub("sub_5", "SOMETHING_NEW", "e.bin", ""),
			sub("sub_6", "RELEASED", "f.bin", `,"released_to":{"uploader":false,"groups":[{"id":"grp_2","name":"ops","display_name":"Operations"}],"other_people":1}`),
			sub("sub_7", "EXPIRED", "g.bin", `,"released_to":{"uploader":true,"groups":[`+strings.Repeat(`{"id":"g","name":"a"},`, 3)+`{"id":"e","name":"local:everyone"}],"other_people":2}`),
			sub("sub_8", "RELEASE_FAILED", "h.bin", ""),
			sub("sub_9", "REJECTED", "i.bin", `,"requested_audience":null`),
		}, ",") + `],"next_cursor":"n+1"}`,
		"GET /api/v1/submissions?current=true&cursor=n%2B1&limit=50&uploader=me": `200 {"items":[` + sub("sub_9", "EXPIRED", "old.bin", "") + `],"next_cursor":null}`,
	}
	h, _, _ := newUI(t, answers)
	w := ask(h, "GET", "/files")
	has(t, "list", text(w), "data[U&#43;202E].zip 48.2 MB Waiting for scan You, Research and Bo 28 Dec 2026, 10:00", "&lt;b&gt;.csv 48.2 MB Released", "c.bin 48.2 MB Rejected Not for this group You, Research and Bo 28", "d.bin Uploading You", "SOMETHING_NEW",
		"f.bin 48.2 MB Released Operations and 1 other person 28", "g.bin 48.2 MB Expired Everyone, You, a and 4 more 28", "h.bin 48.2 MB Release failed 28", "i.bin 48.2 MB Rejected 28")
	has(t, "list", w.Body.String(), `href="/files/sub_1"`, `<td data-label="State"><span><span class="state t-ok">`, `href="/files?cursor=n%2B1">Older files`, `<a href="/parcels" aria-current="page">My Parcels</a>`, `<a href="/files" aria-current="page">Sent</a><a href="/downloads">Received</a>`, `href="/files/new"`)
	hasNot(t, "list", w.Body.String(), "Newest files", "Administration")

	w = ask(h, "GET", "/files?cursor=n%2B1")
	has(t, "older", w.Body.String(), "old.bin", `href="/files">Newest files`)
	hasNot(t, "older", w.Body.String(), "Older files")

	if w := ask(h, "GET", "/"); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/parcels" {
		t.Errorf("home: %d to %q", w.Code, w.Header().Get("Location"))
	}

	answers[myFiles] = noGrants
	has(t, "empty", text(ask(h, "GET", "/files")), "No files yet")
}

// The uploader reads who has to do the next step.
func TestTurn(t *testing.T) {
	const release, scan, other, otherScan = "A releaser has to release your file", "A releaser can scan it again", "Someone else has to release your file", "Someone else has to scan it again"
	releaser := strings.Replace(aReleaser, `"usr_9"`, `"usr_1"`, 1)
	for name, c := range map[string]struct {
		me, state, rest string
		want            string // none of the four if it is empty
	}{
		"waiting":               {aSubmitter, "PENDING_RELEASE", "", release},
		"scan failed":           {aSubmitter, "INSPECTION_FAILED", "", scan},
		"scanning":              {aSubmitter, "INSPECTING", "", ""},
		"released":              {aSubmitter, "RELEASED", "", ""},
		"waiting, a releaser":   {releaser, "PENDING_RELEASE", `,"own_upload":true`, other},
		"failed, a releaser":    {releaser, "INSPECTION_FAILED", `,"own_upload":true`, ""}, // has the button
		"waiting, of others":    {aReleaser, "PENDING_RELEASE", `,"own_upload":false`, ""},
		"failed, with no right": {strings.Replace(releaser, `"submissions:retry",`, "", 1), "INSPECTION_FAILED", "", otherScan},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": c.me, oneFile: "200 " + sub("sub_1", c.state, "a.bin", c.rest), itsHistory: grants(received, started), itsScans: noGrants, sameContent: noGrants})
		page := text(ask(h, "GET", "/files/sub_1"))
		for _, words := range []string{release, scan, other, otherScan} {
			if got := strings.Contains(page, words); got != (words == c.want) {
				t.Errorf("%s: %q is %t in %s", name, words, got, page)
			}
		}
	}
}

// The mark turns, and the page keeps up, only while Packstation itself has something to do.
func TestBusy(t *testing.T) {
	for state, want := range map[string]bool{
		"RECEIVING": false, "QUARANTINED": true, "INSPECTING": true, "INSPECTION_FAILED": false, "EVALUATING": true, "PENDING_RELEASE": false,
		"RELEASING": true, "RELEASE_FAILED": false, "RELEASED": false, "REJECTED": false,
	} {
		h, _, _ := newUI(t, map[string]string{
			"GET /api/v1/me": aSubmitter, myFiles: grants(sub("sub_1", state, "a.bin", "")),
			oneFile: "200 " + sub("sub_1", state, "a.bin", ""), itsHistory: grants(received, started), itsScans: noGrants,
		})
		for _, path := range []string{"/files", "/files/sub_1"} {
			page := ask(h, "GET", path).Body.String()
			if got := strings.Contains(page, `class="icon busy"`); got != want {
				t.Errorf("%s in %s: busy is %t", path, state, got)
			}
			has(t, path, page, " data-live")
		}
	}
}

// The API says when a file in this state is cancelled only while no scan runs. A list shows a clock then.
func TestNoScanRuns(t *testing.T) {
	const ends = `,"cancelled_after":"2027-01-26T11:28:00Z"`
	for name, c := range map[string]struct{ state, more, want string }{
		"no scan runs":     {"INSPECTING", ends, "soon"},
		"scanning":         {"INSPECTING", `,"cancelled_after":null`, "busy"},
		"waiting for scan": {"QUARANTINED", ends, "busy"},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, myFiles: grants(sub("sub_1", c.state, "a.bin", c.more))})
		page := ask(h, "GET", "/files").Body.String()
		for _, icon := range []string{"busy", "soon"} {
			if got := strings.Contains(page, `class="icon `+icon+`"`); got != (icon == c.want) {
				t.Errorf("%s: icon %s is %t", name, icon, got)
			}
		}
	}
}

func TestShowFile(t *testing.T) {
	answered := `,"compliance":{"form_version":"form-4","answers":[{"label":"Class <b>","value":"Internal"},{"label":"Personal data?","value":false},{"label":"Ticket","value":null}]}`
	for name, c := range map[string]struct {
		file, history string
		want, not     []string
	}{
		"waiting for the scan": {
			sub("sub_1", "QUARANTINED", "data.zip", answered), grants(received, started),
			[]string{"data.zip State Waiting for scan Size 48.2 MB", "Declared 28 Dec 2026, 10:00 Class &lt;b&gt; Internal Personal data? No Ticket No answer Received 28 Dec 2026, 10:04 SHA-256 9f86 d081", "Requested For You, Research and Bo Last day Not requested Download from Central Packstation", "Withdraw file"},
			[]string{"By", "Upload started", "<dialog"},
		},
		"without answers and audience": {
			sub("sub_1", "RECEIVING", "data.zip", `,"object":null,"requested_audience":null`), grants(started),
			[]string{"Uploading", "Upload started 28 Dec 2026, 10:00", "For Not named", "Withdraw file"},
			[]string{"Declared", "SHA-256", "Size"},
		},
		"rejected by a person": {
			sub("sub_1", "REJECTED", "data.zip", ""),
			grants(step("PENDING_RELEASE", "REJECTED", "2026-12-29T09:00:00Z", "person", "Not <b> now"), step("EVALUATING", "PENDING_RELEASE", "2026-12-28T09:07:00Z", "policy", "Rule 3 asks for a person"), step("INSPECTING", "EVALUATING", "2026-12-28T09:07:00Z", "system", ""), step("QUARANTINED", "INSPECTING", "2026-12-28T09:05:00Z", "system", ""), received, started),
			[]string{"Needs approval 28 Dec 2026, 10:07 Rule 3 asks for a person", `Rejected by a person 29 Dec 2026, 10:00 "Not &lt;b&gt; now"`},
			[]string{"Checking policy", "Scanning", "Requested", "Withdraw file"},
		},
		"scanning": {
			sub("sub_1", "INSPECTING", "data.zip", ""), grants(step("QUARANTINED", "INSPECTING", "2026-12-28T09:05:00Z", "system", ""), received, started),
			[]string{"Received 28 Dec 2026, 10:04", "Scanning 28 Dec 2026, 10:05", "Withdraw file"}, nil,
		},
		"checking policy": {
			sub("sub_1", "EVALUATING", "data.zip", ""), grants(step("INSPECTING", "EVALUATING", "2026-12-28T09:05:00Z", "system", ""), received, started),
			[]string{"Checking policy 28 Dec 2026, 10:05", "Requested"}, []string{"Withdraw file"},
		},
		"upload ran out": {
			sub("sub_1", "CANCELLED", "data.zip", `,"object":null`), grants(step("RECEIVING", "CANCELLED", "2026-12-28T10:00:00Z", "system", "The upload was not complete in time."), started),
			[]string{"Cancelled 28 Dec 2026, 11:00 The upload was not complete in time."}, []string{"Withdrawn", "Requested"},
		},
		"nobody decided": {
			sub("sub_1", "CANCELLED", "data.zip", ""), grants(step("PENDING_RELEASE", "CANCELLED", "2026-12-28T10:00:00Z", "system", "Nobody decided within 30 days."), received, started),
			[]string{"Cancelled 28 Dec 2026, 11:00 Nobody decided within 30 days."}, []string{"Withdrawn", "Upload not completed", "Waits until"},
		},
		"waits for a decision": {
			sub("sub_1", "PENDING_RELEASE", "data.zip", `,"cancelled_after":"2027-01-26T11:28:00Z"`), grants(step("EVALUATING", "PENDING_RELEASE", "2026-12-27T11:28:00Z", "policy", ""), received, started),
			[]string{"Waits until 26 Jan 2027, 12:28 CET, then cancelled"}, nil,
		},
		"waits for the second scanner": {
			sub("sub_1", "INSPECTING", "data.zip", `,"cancelled_after":"2027-01-26T11:28:00Z","missing_scanners":["clamav"]`), grants(step("QUARANTINED", "INSPECTING", "2026-12-27T11:28:00Z", "worker", ""), received, started),
			[]string{"clamav is not ready. The scan continues automatically.", "Waits until 26 Jan 2027, 12:28 CET, then cancelled"}, nil,
		},
		"waits for ever": {
			sub("sub_1", "PENDING_RELEASE", "data.zip", `,"cancelled_after":null`), grants(step("EVALUATING", "PENDING_RELEASE", "2026-12-27T11:28:00Z", "policy", ""), received, started),
			[]string{"Requested For"}, []string{"Waits until"},
		},
		"withdrawn": {
			sub("sub_1", "CANCELLED", "data.zip", ""), grants(step("QUARANTINED", "CANCELLED", "2026-12-28T10:00:00Z", "person", ""), received, started),
			[]string{"Withdrawn 28 Dec 2026, 11:00"}, []string{"Withdraw file"},
		},
		"released by policy": {
			sub("sub_1", "RELEASED", "data.zip", ""), grants(step("RELEASING", "RELEASED", "2026-12-28T09:06:00Z", "system", ""), step("EVALUATING", "RELEASING", "2026-12-28T09:05:00Z", "policy", ""), received, started),
			[]string{"Released by policy 28 Dec 2026, 10:06"}, []string{"Releasing", "Requested", "Withdraw file"},
		},
		"of another user": {
			sub("sub_1", "QUARANTINED", "data.zip", `,"uploader":{"id":"usr_9","name":"Cy","source":"local"}`), grants(received, started),
			[]string{"Uploaded by Cy", "For Cy (uploader), Research and Bo"}, []string{"Withdraw file", "For You"},
		},
		"with file date": {
			sub("sub_1", "QUARANTINED", "data.zip", `,"file_modified_at":"2026-12-20T13:30:00Z"`), grants(received, started),
			[]string{"Upload started 28 Dec 2026, 10:00 File date 20 Dec 2026, 14:30 From the uploader&#39;s computer"}, nil,
		},
		"with file date of another user": {
			sub("sub_1", "QUARANTINED", "data.zip", `,"uploader":{"id":"usr_9","name":"Cy","source":"local"},"file_modified_at":"2026-12-20T13:30:00Z"`), grants(received, started),
			[]string{"Uploaded by Cy", "Upload started 28 Dec 2026, 10:00 File date 20 Dec 2026, 14:30 From the uploader&#39;s computer"}, nil,
		},
		"without file date": {
			sub("sub_1", "QUARANTINED", "data.zip", `,"file_modified_at":null`), grants(received, started),
			[]string{"Upload started 28 Dec 2026, 10:00"}, []string{"File date", "From the uploader"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, log := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + c.file, itsHistory: c.history, itsScans: noGrants})
			w := ask(h, "GET", "/files/sub_1?withdraw")
			if log.Len() > 0 {
				t.Fatal(log)
			}
			page := text(ask(h, "GET", "/files/sub_1"))
			has(t, "page", page, c.want...)
			hasNot(t, "page", page, c.not...)
			if button, question := strings.Contains(page, "Withdraw file"), strings.Contains(w.Body.String(), "<dialog"); button != question {
				t.Errorf("the button is there: %t, the question: %t", button, question)
			}
		})
	}
}

func TestWithdrawFile(t *testing.T) {
	answers := map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + sub("sub_1", "QUARANTINED", "data.zip", ""), itsHistory: grants(received, started), itsScans: noGrants, cancelFile: "200 " + sub("sub_1", "CANCELLED", "data.zip", "")}
	h, f, _ := newUI(t, answers)
	has(t, "question", text(ask(h, "GET", "/files/sub_1?withdraw")), "Withdraw this file? data.zip This cannot be undone Withdraw Keep")
	if w := send(h, "/files/sub_1/withdraw", url.Values{}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/files/sub_1" {
		t.Errorf("withdraw: %d to %q", w.Code, w.Header().Get("Location"))
	}
	if !slices.ContainsFunc(f.got, func(r *http.Request) bool { return r.Method+" "+r.URL.Path == cancelFile }) {
		t.Error("the API got no request to cancel")
	}

	answers[cancelFile], answers[oneFile] = `409 {"code":"state_conflict","message":"x"}`, "200 "+sub("sub_1", "RELEASED", "data.zip", "")
	w := send(h, "/files/sub_1/withdraw", url.Values{})
	if w.Code != http.StatusConflict {
		t.Errorf("too late: %d", w.Code)
	}
	has(t, "too late", text(w), "Not withdrawn, the file is no longer open")

	answers[oneFile] = `404 {"code":"not_found","message":"x"}`
	if w := ask(h, "GET", "/files/sub_1"); w.Code != http.StatusNotFound {
		t.Errorf("unknown file: %d", w.Code)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 bytes", 999: "999 bytes", 1000: "1 kB", 999_499: "999 kB", 999_500: "1.0 MB", 48_210_932: "48.2 MB", 999_949_999: "999.9 MB", 999_950_000: "1.00 GB", 1_420_000_000: "1.42 GB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestAt(t *testing.T) {
	u := &ui{Options: Options{Zone: time.FixedZone("", 3600)}}
	if got := u.at(time.Date(2026, 12, 28, 23, 2, 0, 0, time.UTC)); got != "29 Dec 2026, 00:02" {
		t.Error(got)
	}
}

func TestFileWaitsForScanner(t *testing.T) {
	const waits, both = `,"missing_scanners":["yara"]`, `,"missing_scanners":["clamav","yara"]`
	inspecting := step("QUARANTINED", "INSPECTING", "2026-12-28T09:05:00Z", "system", "")
	again := grants(step("INSPECTION_FAILED", "QUARANTINED", "2026-12-28T10:40:00Z", "person", "Please scan it once more"), step("INSPECTING", "INSPECTION_FAILED", "2026-12-28T09:20:00Z", "system", "x"), inspecting, received, started)
	clean, waiting := aScan("clamav", "2026-12-28T09:04:00Z", "finished", found("CLEAN", "2026-12-28T09:06:00Z", "")), aScan("yara", "2026-12-28T09:04:00Z", "waiting", `"error":null,"evidence":null`)
	paused := func(next, err string) string {
		return strings.Replace(aScan("yara", "2026-12-28T09:04:00Z", "waiting", `"error":`+err+`,"evidence":null,"next_attempt_at":"`+next+`"`), `"attempts":3`, `"attempts":0`, 1)
	}
	const starts, continues = "yara is not ready. The scan starts automatically.", "yara is not ready. The scan continues automatically."
	for name, c := range map[string]struct {
		state, rest, history, scans, want string
		busy                              bool
	}{
		"first scan":         {"QUARANTINED", waits, grants(received, started), noGrants, "0a08 Waiting for scan " + starts + " Requested", false},
		"two scanners":       {"QUARANTINED", both, grants(received, started), noGrants, "0a08 Waiting for scan clamav and yara are not ready. The scan starts automatically. Requested", false},
		"its turn comes":     {"QUARANTINED", `,"missing_scanners":[]`, grants(received, started), noGrants, "0a08 Requested", true},
		"new scan":           {"QUARANTINED", waits, again, noGrants, `Waiting for a new scan 28 Dec 2026, 11:40 "Please scan it once more" ` + starts, false},
		"one scanner":        {"INSPECTING", waits, grants(inspecting, received, started), grants(clean, waiting), "Scanning 28 Dec 2026, 10:05 " + continues + " clamav Nothing found", false},
		"the other one runs": {"INSPECTING", waits, grants(inspecting, received, started), grants(strings.Replace(waiting, `"waiting"`, `"running"`, 1), waiting), "Scanning 28 Dec 2026, 10:05 " + continues, true},
		"scanning":           {"INSPECTING", "", grants(inspecting, received, started), grants(waiting), "Scanning 28 Dec 2026, 10:05 Requested", true},
		"pause at first":     {"QUARANTINED", "", grants(received, started), grants(paused("2026-12-28T12:30:00Z", "null")), "0a08 Waiting for scan Next scan after 28 Dec 2026, 13:30 Requested", false},
		"pause":              {"QUARANTINED", "", again, grants(paused("2026-12-28T11:00:30Z", "null")), `Waiting for a new scan 28 Dec 2026, 11:40 "Please scan it once more" Next scan after 28 Dec 2026, 12:00 Requested`, false},
		"scanner stopped":    {"INSPECTING", "", grants(inspecting, received, started), grants(clean, paused("2026-12-28T23:10:00Z", `"The scanner stopped during the scan."`)), "Scanning 28 Dec 2026, 10:05 Next scan after 29 Dec 2026, 00:10 clamav Nothing found yara Trying again The scanner stopped during the scan Requested", false},
		"no scanner, pause":  {"QUARANTINED", waits, again, grants(paused("2026-12-28T11:00:30Z", "null")), `"Please scan it once more" ` + starts + " Requested", false},
		"another one runs":   {"INSPECTING", "", grants(inspecting, received, started), grants(strings.Replace(waiting, `"waiting"`, `"running"`, 1), paused("2026-12-28T11:00:30Z", "null")), "Scanning 28 Dec 2026, 10:05 Requested", true},
		"another one waits":  {"INSPECTING", "", grants(inspecting, received, started), grants(waiting, paused("2026-12-28T11:00:30Z", "null")), "Scanning 28 Dec 2026, 10:05 Requested", true},
		"in the queue":       {"INSPECTING", `,"cancelled_after":"2027-01-26T11:28:00Z"`, grants(inspecting, received, started), grants(waiting), "Scanning 28 Dec 2026, 10:05 Requested", true},
	} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aSubmitter, oneFile: "200 " + sub("sub_1", c.state, "data.zip", c.rest), itsHistory: c.history, itsScans: c.scans, sameContent: noGrants})
		w := ask(h, "GET", "/files/sub_1")
		has(t, name, text(w), c.want)
		if busy := strings.Contains(w.Body.String(), `class="icon busy"`); busy != c.busy {
			t.Errorf("%s: busy is %t", name, busy)
		}
		if soon := strings.Contains(w.Body.String(), `class="icon soon"`); soon == c.busy { // one of them, or the page does not update
			t.Errorf("%s: soon is %t", name, soon)
		}
		if !strings.Contains(c.rest, "yara") {
			hasNot(t, name, text(w), "automatically")
		}
	}
}

func TestWaitingFileLeadsToWorkers(t *testing.T) {
	for me, want := range map[string]bool{aReleaser: false, strings.Replace(aReleaser, `"submissions:read",`, `"submissions:read","components:manage",`, 1): true} {
		for _, state := range []string{"QUARANTINED", "INSPECTING"} {
			history := grants(received, started)
			if state == "INSPECTING" {
				history = grants(step("QUARANTINED", "INSPECTING", "2026-12-28T09:05:00Z", "system", ""), received, started)
			}
			h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": me, oneFile: "200 " + sub("sub_1", state, "a.bin", `,"missing_scanners":["yara"]`), itsHistory: history, itsScans: noGrants, sameContent: noGrants})
			if page := ask(h, "GET", "/files/sub_1").Body.String(); strings.Contains(page, `automatically. <a href="/workers">Workers</a>`) != want {
				t.Errorf("%s: want a link to Workers: %t", state, want)
			}
		}
	}
}

func TestFileLeadsToItsEvents(t *testing.T) {
	for me, want := range map[string]bool{aReleaser: false, strings.Replace(aReleaser, `"submissions:read",`, `"submissions:read","audit:read",`, 1): true} {
		h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": me, oneFile: "200 " + sub("sub_1", "QUARANTINED", "a.bin", `,"object":null`), itsHistory: grants(received, started), itsScans: noGrants})
		w := ask(h, "GET", "/files/sub_1")
		if got := strings.Contains(w.Body.String(), `<a href="/audit?submission=sub_1">Show in Audit</a>`); w.Code != http.StatusOK || got != want {
			t.Errorf("%d, link to Audit: %t, want %t", w.Code, got, want)
		}
	}
}
