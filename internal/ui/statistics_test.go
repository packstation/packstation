package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	aViewer      = `200 {"id":"u-1","name":"Ada Example","groups":[],"permissions":["statistics:read"]}`
	readNumbers  = "GET /api/v1/statistics?period="
	noNumbers    = `"period":{"steps":[{"start":"2026-12-27T23:00:00Z"}],"results":{}}`
	idleStores   = `"storage":{"quarantine":{"kind":"directory","bucket":null,"available":true},"release":{"kind":"directory","bucket":null,"available":true},"database":{"bytes":9000000}}`
	noCerts      = `"certificates":{"public":null,"ca":null}`
	someNumbers  = `"period":{"steps":[{"start":"2026-12-26T23:00:00Z","uploaded_bytes":0,"downloaded_bytes":999,"scans":3},{"start":"2026-12-27T23:00:00Z","uploaded_bytes":11240000000,"downloaded_bytes":1,"scans":41}],"results":{"CLEAN":40,"UNKNOWN":3,"MALICIOUS":1},"released_by_policy":30,"released_by_person":5,"rejected":2,"median_scan_seconds":8.2}`
	busyNow      = `"scans":{"running":3,"waiting":12,"waiting_since":"2026-12-28T11:59:20Z"},"decisions":{"waiting":5,"waiting_since":"2026-12-27T08:00:00Z"},"transfers":{"uploads":1,"downloads":4}`
	statisticsOf = "/statistics?period="
)

func numbers(parts ...string) string { return "200 {" + strings.Join(parts, ",") + "}" }

func TestShowStatistics(t *testing.T) {
	one := `"workers":[` + wrk("cmp_1", "scanner-1", "clamav", says("clamav ready 2026-12-28")+`,"running_scans":2,"failed_scans":8`) + `]`
	stores := `"storage":{"quarantine":{"kind":"s3","bucket":"incoming","available":true,"files":214,"bytes":212000000000,"limit_bytes":500000000000},"release":{"kind":"directory","bucket":null,"available":false,"files":9312,"bytes":1800000000000,"limit_bytes":null},"database":{"bytes":3100000000}}`
	certs := `"certificates":{"public":{"host":"files.example.org","expires_at":"2027-03-14T10:00:00Z"},"ca":{"expires_at":"2036-12-12T10:00:00Z"}}`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": strings.Replace(aViewer, `"statistics:read"`, `"statistics:read","components:manage","submissions:read"`, 1), counts: someCount, readNumbers + "7d": numbers(busyNow, one, stores, certs, someNumbers)})
	w := ask(h, "GET", "/statistics")
	page := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, page)
	}
	has(t, "page", text(w), "Scanning 3 Waiting for scan 12 Longest 40 s Waiting for release 5 Longest 1 d 4 h Transfers 5 1 upload, 4 downloads",
		"Workers Times in Europe/Berlin Workers Name State Scanning now Signatures Last contact scanner-1 Joined 8 failed scans in 24 hours 2 scans", "28 Dec 2026, 12:59", "Quarantine S3, incoming Working 214 212 GB of 500 GB", "Released files Directory Unavailable 9312 1.8 TB", "Database PostgreSQL Working 3.1 GB",
		"scanner-1 Worker Valid Renewal on 10 Jan 2027 20 Jan 2027 In 22 days files.example.org Public certificate Valid 14 Mar 2027 In 75 days Internal CA For workers Valid 12 Dec 2036 In 9 years",
		"30 days Times in Europe/Berlin Uploaded 11.2 GB", "Downloaded 1 kB", "Scans 44", "Unsupported format 0 Median scan time 8 s Files Released by policy 30 Released by a person 5 Rejected 2")
	has(t, "page", page, `<a href="/queue">`, "<title>27 Dec: 0 bytes</title>", "<title>28 Dec: 41</title>", `<a class="name" href="/workers/cmp_1">`, `<a href="/statistics?period=7d#period" aria-current="page">7 days</a>`, `<a href="/statistics" aria-current="true">Administration</a>`)
	hasNot(t, "page", page, "style=")
}

func TestStatisticsWithoutOtherRights(t *testing.T) {
	one := `"workers":[` + strings.Replace(wrk("cmp_1", "scanner-1", "clamav", ""), `"id":"cmp_1",`, "", 1) + `]`
	h, _, _ := newUI(t, map[string]string{"GET /api/v1/me": aViewer, readNumbers + "7d": numbers(busyNow, one, idleStores, noCerts, noNumbers)})
	page := ask(h, "GET", "/statistics").Body.String()
	has(t, "page", page, `<span class="name">scanner-1</span>`)
	hasNot(t, "page", page, `href="/workers`, `href="/queue`)

	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": anAuditor})
	if w := ask(h, "GET", "/"); strings.Contains(w.Body.String(), `href="/statistics"`) {
		t.Error("the menu has a link that the person cannot use")
	}
	f.answers[readNumbers+"7d"] = `403 {"code":"forbidden","message":"no"}`
	if w := ask(h, "GET", "/statistics"); w.Code != http.StatusForbidden {
		t.Error("without the permission:", w.Code)
	}
}

func TestStatisticsOfPeriods(t *testing.T) {
	var hours []string
	for i := range 24 {
		hours = append(hours, fmt.Sprintf(`{"start":%q,"scans":%d}`, testNow.Add(time.Duration(i-23)*time.Hour).Format(time.RFC3339), i))
	}
	h, f, _ := newUI(t, map[string]string{"GET /api/v1/me": aViewer,
		readNumbers + "24h": numbers(`"workers":[]`, idleStores, noCerts, `"period":{"steps":[`+strings.Join(hours, ",")+`],"results":{"CLEAN":276}}`),
		readNumbers + "30d": `503 {"code":"unavailable","message":"slow"}`,
	})
	w := ask(h, "GET", statisticsOf+"24h")
	has(t, "hours", text(w), "Waiting for scan 0 Waiting for release 0 Transfers 0", "No worker", "Times in Europe/Berlin", "14:00 13:00")
	has(t, "hours", w.Body.String(), "<title>27 Dec, 14:00: 0</title>", "<title>28 Dec, 13:00: 23</title>")
	has(t, "no alarm for 0", w.Body.String(), `<span class="state t-ok">`, `</svg>Malware found</span></dt><dd class="value">0</dd>`)
	hasNot(t, "no alarm for 0", w.Body.String(), "t-wait")
	hasNot(t, "hours", text(w), "Longest", "Certificates", "Median")

	w = ask(h, "GET", statisticsOf+"30d")
	if w.Code != http.StatusServiceUnavailable {
		t.Error("too slow:", w.Code)
	}
	has(t, "too slow", text(w), "24 hours 7 days 30 days The numbers take too long Choose a shorter period")
	hasNot(t, "too slow", text(w), "Storage", "Scan results")

	f.answers[readNumbers+"24h"] = f.answers[readNumbers+"30d"]
	has(t, "the shortest is too slow", text(ask(h, "GET", statisticsOf+"24h")), "The numbers take too long Try again later")
}

func TestCertificates(t *testing.T) {
	u := &ui{Options: Options{Now: func() time.Time { return testNow }, Zone: time.UTC}}
	in := func(d time.Duration) *time.Time { at := testNow.Add(d); return &at }
	const day = 24 * time.Hour
	for name, tt := range map[string]struct {
		kind, want string
		end        *time.Time
	}{
		"public":              {"public", "Valid||In 7 days", in(7 * day)},
		"public, soon":        {"public", "Expires soon||In 6 days", in(7*day - 1)},
		"public, last day":    {"public", "Expires soon||In less than 1 day", in(day - 1)},
		"public, over":        {"public", "Expired||", in(0)},
		"public, not read":    {"public", "Unavailable||", nil},
		"ca":                  {"ca", "Valid||In 90 days", in(90 * day)},
		"ca, soon":            {"ca", "Expires soon||In 89 days", in(90*day - 1)},
		"worker":              {"worker", "Valid|Renewal on 30 Dec 2026|In 12 days", in(12 * day)},
		"worker, due":         {"worker", "Valid|Renewal is due|In 9 days", in(9 * day)},
		"worker, not renewed": {"worker", "Not renewed||In 1 day", in(day)},
		"worker, over":        {"worker", "Expired||", in(-day)},
	} {
		var s statistics
		switch tt.kind {
		case "public":
			s.Certificates.Public = &struct {
				Host string     `json:"host"`
				End  *time.Time `json:"expires_at"`
			}{"files.example.org", tt.end}
		case "ca":
			s.Certificates.CA = &struct {
				End time.Time `json:"expires_at"`
			}{*tt.end}
		default:
			s.Workers = []worker{{Name: "scanner-1", CertificateEnd: tt.end}, {Name: "waits"}}
		}
		rows := u.certificates(s)
		if len(rows) != 1 {
			t.Fatal(name, rows)
		}
		if got := rows[0].Condition.Text + "|" + rows[0].Renewal + "|" + rows[0].Left; got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

func TestStores(t *testing.T) {
	limit := func(n int64) *int64 { return &n }
	for name, tt := range map[string]struct {
		store
		tone, state, used string
	}{
		"75 percent":  {store{Available: true, Bytes: 75, Limit: limit(100)}, "", "Working", "75 bytes of 100 bytes"},
		"76 percent":  {store{Available: true, Bytes: 76, Limit: limit(100)}, "wait", "Working", "76 bytes of 100 bytes"},
		"91 percent":  {store{Available: true, Bytes: 91, Limit: limit(100)}, "stop", "Working", "91 bytes of 100 bytes"},
		"full":        {store{Available: true, Bytes: 120, Limit: limit(100)}, "stop", "Full", "120 bytes of 100 bytes"},
		"no room":     {store{Available: true, Limit: limit(0)}, "stop", "Full", "0 bytes of 0 bytes"},
		"unavailable": {store{Bytes: 120, Limit: limit(100)}, "stop", "Unavailable", "120 bytes of 100 bytes"},
		"no limit":    {store{Available: true, Bytes: 1_800_000_000_000}, "", "Working", "1.8 TB"},
	} {
		if r := tt.row("x"); r.Tone() != tt.tone || r.Condition.Text != tt.state || r.Used != tt.used {
			t.Errorf("%s: %q %q %q", name, r.Tone(), r.Condition.Text, r.Used)
		}
	}
}

func TestScale(t *testing.T) {
	for n, want := range map[int64]int64{0: 0, 1: 1, 7: 7, 10: 10, 11: 15, 41: 45, 99: 100, 1000: 1000, 1001: 1500, 9600: 10000} {
		if got := roundUp(n); got != want {
			t.Errorf("roundUp(%d) = %d, want %d", n, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 bytes", 1: "1 byte", 999: "999 bytes", 1000: "1 kB", 999_499: "999 kB", 999_500: "1 MB", 212e9: "212 GB", 18e14: "1.8 PB"} {
		if got := amount(n); got != want {
			t.Errorf("amount(%d) = %q, want %q", n, got, want)
		}
	}
}
