package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
)

const ofWorker = components + "/cmp_1/scans?state="

// fields are the values of an entry, for those that a test compares.
func fields(item any, names ...string) string {
	var all []string
	for _, n := range names {
		all = append(all, fmt.Sprint(item.(map[string]any)[n]))
	}
	return strings.Join(all, " ")
}

func (s scanning) ofWorker(who, state string, want ...string) answer {
	s.Helper()
	a := call(s.T, s, who, "GET", ofWorker+state, "")
	expect(s.T, who+" "+state, a, 200, "")
	got := []string{}
	for _, item := range a.items() {
		got = append(got, fields(item, "attempt", "outcome", "error", "verdict"))
	}
	if !slices.Equal(got, want) {
		s.Errorf("%s %s: got %q, want %q", who, state, got, want)
	}
	return a
}

func TestScansOfAWorker(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.worker("cmp_1", "scan-1")
	s.worker("cmp_2", "scan-2")
	id := s.upload("ada:staff", "four", toStaff)
	for _, state := range []string{"running", "ended", "failed"} {
		s.ofWorker(admin, state)
	}
	s.scan("")
	h := s.take("clamav")
	running := s.ofWorker(admin, "running", "2 <nil> <nil> <nil>").items()[0].(map[string]any)
	started, err := time.Parse(time.RFC3339, fmt.Sprint(running["started_at"]))
	if err != nil {
		t.Fatal(err)
	}
	if end, err := time.Parse(time.RFC3339, fmt.Sprint(running["timeout_at"])); err != nil || end.Sub(started) != time.Hour {
		t.Errorf("timeout: %v, %v, want an hour after %v", end, err, started)
	}
	file, _ := running["submission"].(map[string]any)
	uploader, _ := file["uploader"].(map[string]any)
	if fields(running, "inspection_id", "scanner", "bytes", "ended_at") != h.Job+" clamav 4 <nil>" || file["id"] != id || file["filename"] != "a.zip" || uploader["id"] != s.user("ada:staff") {
		t.Errorf("running: %v", running)
	}
	s.ofWorker(admin, "ended", "1 failed the scan took too long <nil>")
	if err := s.submit(h, "SUSPICIOUS"); err != nil {
		t.Fatal(err)
	}
	s.ofWorker(admin, "running")
	ended := s.ofWorker(admin, "ended", "2 finished <nil> SUSPICIOUS", "1 failed the scan took too long <nil>").items()[0]
	if got := fields(ended, "timeout_at"); got != "<nil>" || fields(ended, "ended_at") == "<nil>" {
		t.Errorf("after the end: %v", ended)
	}
	s.ofWorker(admin, "failed", "1 failed the scan took too long <nil>")
	if a := call(t, s, admin, "GET", components+"/cmp_2/scans?state=ended", ""); a.Code != 200 || len(a.items()) != 0 {
		t.Errorf("another worker: %d %s", a.Code, a.Body)
	}

	expect(t, "a releaser", call(t, s, "bob:leads", "GET", ofWorker+"ended", ""), 403, "forbidden")
	expect(t, "without a state", call(t, s.plain, admin, "GET", components+"/cmp_1/scans", ""), 400, "bad_request")
	expect(t, "an unknown state", call(t, s.plain, admin, "GET", ofWorker+"lost", ""), 400, "bad_request")
	expect(t, "an unknown worker", call(t, s, admin, "GET", components+"/cmp_X/scans?state=ended", ""), 404, "not_found")
	s.exec("UPDATE components SET removed_at = now() WHERE id = 'cmp_1'")
	expect(t, "a removed worker", call(t, s, admin, "GET", ofWorker+"ended", ""), 404, "not_found")
}

// Whoever manages workers sees every attempt, but of a file that they cannot read neither the file nor the result.
func TestHiddenFilesOfAWorker(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	s.worker("cmp_1", "scan-1")
	made := call(t, s, admin, "POST", "/api/v1/roles", `{"name":"Operator","permissions":["components:manage"]}`)
	expect(t, "role", made, 201, "")
	s.grant(text(made, "id"), "operators", "")
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	s.grant("submitter", "senders", "")

	hidden := s.upload("ada:staff", "1", toStaff)
	s.scan("MALICIOUS", inspection.Finding{Code: "Eicar", Type: "malware"})
	inside := s.upload("fay:finance,staff", "2", toStaff)
	s.scan("SUSPICIOUS")
	own := s.upload("rob:operators,senders,staff", "3", toStaff)
	s.scan("UNKNOWN")
	secrets := []string{hidden, "MALICIOUS", "Eicar", s.user("ada:staff"), `"ada"`, s.value("SELECT digest FROM objects WHERE submission_id = $1", hidden)}

	const without = "1 finished <nil> <nil>"
	for _, tt := range []struct {
		who   string
		want  []string // the newest first
		files []string
	}{
		{"oli:operators", []string{without, without, without}, []string{"", "", ""}},
		{"oli:operators,finance-leads", []string{without, "1 finished <nil> SUSPICIOUS", without}, []string{"", inside, ""}},
		{"rob:operators,senders,staff", []string{"1 finished <nil> UNKNOWN", without, without}, []string{own, "", ""}},
		{admin, []string{"1 finished <nil> UNKNOWN", "1 finished <nil> SUSPICIOUS", "1 finished <nil> MALICIOUS"}, []string{own, inside, hidden}},
	} {
		a := s.ofWorker(tt.who, "ended", tt.want...)
		for i, item := range a.items() {
			file, _ := item.(map[string]any)["submission"].(map[string]any)
			if id, _ := file["id"].(string); id != tt.files[i] {
				t.Errorf("%s: file %d is %q, want %q", tt.who, i, id, tt.files[i])
			}
			if fields(item, "bytes", "scanner") != "1 clamav" {
				t.Errorf("%s: %v", tt.who, item)
			}
		}
		for _, secret := range secrets {
			if tt.who != admin && strings.Contains(a.Body.String(), secret) {
				t.Errorf("%s sees %q: %s", tt.who, secret, a.Body)
			}
		}
	}
}

// Several attempts can start at the same time, so a page can end between them.
func TestPagesOfAWorker(t *testing.T) {
	s := newScanning(t)
	s.worker("cmp_1", "scan-1")
	s.worker("cmp_2", "scan-2")
	s.stored()
	h := s.take("clamav")
	dbtest.AsOwner(t, s.db, `INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome)
		SELECT '`+h.Job+`', n, CASE n WHEN 9 THEN 'cmp_2' ELSE 'cmp_1' END, date_trunc('hour', now()) - n / 3 * interval '1 hour' - interval '1 day', now(), CASE n % 2 WHEN 0 THEN 'finished' ELSE 'lost' END FROM generate_series(2, 9) n`)
	for state, want := range map[string]string{"ended": "2 5 4 3 8 7 6", "failed": "5 3 7", "running": "1"} {
		var got []string
		for cursor := ""; ; {
			a := call(t, s, admin, "GET", ofWorker+state+"&limit=2"+cursor, "")
			expect(t, "page", a, 200, "")
			for _, item := range a.items() {
				got = append(got, fields(item, "attempt"))
			}
			next := text(a, "next_cursor")
			if next == "" {
				break
			}
			cursor = "&cursor=" + next
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", state, got, want)
		}
	}
}

func TestCountsOfAWorker(t *testing.T) {
	s := newScanning(t)
	s.worker("cmp_1", "scan-1")
	s.worker("cmp_2", "scan-2")
	s.stored()
	counts := func(want string) {
		t.Helper()
		listed := map[string]any{}
		for _, c := range call(t, s, admin, "GET", components, "").items() {
			listed[c.(map[string]any)["id"].(string)] = c
		}
		for name, c := range map[string]any{"list": listed["cmp_1"], "worker": call(t, s, admin, "GET", components+"/cmp_1", "").body} {
			if got := fields(c, "running_scans", "failed_scans"); got != want {
				t.Errorf("%s: %s, want %s", name, got, want)
			}
		}
		if got := fields(listed["cmp_2"], "running_scans", "failed_scans"); got != "0 0" {
			t.Errorf("the other worker: %s", got)
		}
	}
	counts("0 0")
	h := s.take("clamav")
	counts("1 0")
	if err := s.submit(h, "CLEAN"); err != nil {
		t.Fatal(err)
	}
	counts("0 0")
	for n, outcome := range []string{"lost", "returned", "cancelled", "finished", "failed"} {
		s.exec("INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome) VALUES ($1, $2, 'cmp_1', now() - interval '23 hours', now(), $3)", h.Job, 10+n, outcome)
	}
	s.exec("INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome) VALUES ($1, 20, 'cmp_1', now() - interval '25 hours', now(), 'failed')", h.Job)
	counts("0 2")
}
