package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/pki"
)

const statisticsPath = "/api/v1/statistics"

// counting is newScanning with everything that the statistics need.
func counting(t *testing.T) (s scanning, values *metrics.Central) {
	s = newScanning(t)
	s.policy(byHand)
	up := func(context.Context) error { return nil }
	downloads := &Downloads{}
	values = &metrics.Central{
		DB: s.db, Log: slog.New(slog.DiscardHandler), Failed: &metrics.Counter{},
		Stores:  map[string]metrics.Check{"quarantine": up, "release": func(context.Context) error { return errors.New("no answer") }},
		Buckets: map[string]string{"quarantine": "", "release": "released-files"},
		Uploads: s.files.Running, Downloads: downloads.Running,
	}
	s.Handler = checkContract(t, Handler(Options{
		DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Values: values, Zone: time.UTC, Downloads: downloads,
	}))
	return s, values
}

// at returns the value at a path such as scans.running, as JSON.
func at(t *testing.T, a answer, path string) string {
	t.Helper()
	var v any = a.body
	for _, name := range strings.Split(path, ".") {
		object, ok := v.(map[string]any)
		if _, there := object[name]; !ok || !there {
			t.Fatalf("no %s in %s", path, a.Body)
		}
		v = object[name]
	}
	text, _ := json.Marshal(v)
	return string(text)
}

func TestStatistics(t *testing.T) {
	s, values := counting(t)
	var received, sent []int64
	s.files.Received, s.releases.Downloaded = func(bytes int64) { received = append(received, bytes) }, func(bytes int64) { sent = append(sent, bytes) }
	s.worker("cmp_1", "scan-1")
	_, released := s.publish("secret-name", "12345", toStaff, "")
	release := s.value("SELECT id FROM releases WHERE submission_id = $1", released)
	expect(t, "download", call(t, s, "eve:staff", "GET", download(release), ""), 200, "")
	s.upload("ada:staff", "1", toStaff)
	s.scan("SUSPICIOUS")
	rejected := s.upload("ada:staff", "22", toStaff)
	s.scan("CLEAN")
	expect(t, "reject", call(t, s, "bob:leads", "POST", submissions+"/"+rejected+"/reject", `{"reason":"no"}`), 200, "")
	approved := s.upload("ada:staff", "55555", toStaff) // its job is no scan
	s.scan("CLEAN")
	expect(t, "approve", s.release("bob:leads", approved, toStaff, ""), 202, "")
	s.upload("ada:staff", "333", toStaff)
	s.take("clamav")
	s.upload("ada:staff", "4444", toStaff)
	s.exec(`INSERT INTO jobs (id, submission_id, uploader, kind, scanner, created_at) SELECT 'job_older', submission_id, uploader, 'scan', 'second', now() - interval '1 hour'
		FROM jobs WHERE kind = 'scan' AND status = 'waiting'`)
	s.exec(`INSERT INTO scan_attempts (job_id, attempt, worker, started_at, ended_at, outcome) SELECT id, n, 'cmp_1', now() - age, now() - age, outcome
		FROM jobs, (VALUES (7, interval '1 hour', 'failed'), (8, '1 hour', 'lost'), (9, '25 hours', 'failed'), (10, '1 hour', 'cancelled')) a (n, age, outcome) WHERE id = 'job_older'`)
	if got := fmt.Sprint(received, sent); got != "[5 1 2 5 3 4] [5]" {
		t.Errorf("bytes for the metrics: %s", got)
	}

	for period, steps := range map[string]int{"24h": 24, "7d": 7, "30d": 30} {
		a := call(t, s, admin, "GET", statisticsPath+"?period="+period, "")
		expect(t, period, a, 200, "")
		for path, want := range map[string]string{
			"scans.running": "1", "scans.waiting": "2", "decisions.waiting": "1", "transfers": `{"downloads":0,"uploads":0}`,
			"storage.quarantine": `{"available":true,"bucket":null,"bytes":20,"files":6,"kind":"directory","limit_bytes":null}`,
			"storage.release":    `{"available":false,"bucket":"released-files","bytes":5,"files":1,"kind":"s3","limit_bytes":null}`,
			"period.name":        `"` + period + `"`, "period.results": `{"CLEAN":3,"MALICIOUS":0,"SUSPICIOUS":1,"UNKNOWN":0,"UNSUPPORTED":0}`,
			"period.released_by_policy": "0", "period.released_by_person": "1", "period.rejected": "1",
		} {
			if got := at(t, a, path); got != want {
				t.Errorf("%s, %s: %s, want %s", period, path, got, want)
			}
		}
		for path, sql := range map[string]string{
			"scans.waiting_since":     "SELECT to_json(min(created_at))#>>'{}' FROM jobs WHERE kind = 'scan' AND status = 'waiting'",
			"decisions.waiting_since": "SELECT to_json(state_changed_at)#>>'{}' FROM submissions WHERE state = 'PENDING_RELEASE'",
		} {
			var got time.Time
			if err := json.Unmarshal([]byte(at(t, a, path)), &got); err != nil {
				t.Fatal(err)
			}
			if want, err := time.Parse(time.RFC3339Nano, s.value(sql)); err != nil || !got.Equal(want) {
				t.Errorf("%s, %s: %s, want %s, %v", period, path, got, want, err)
			}
		}
		if at(t, a, "period.median_scan_seconds") == "null" {
			t.Errorf("%s: no time of a scan", period)
		}
		all := a.body["period"].(map[string]any)["steps"].([]any)
		if len(all) != steps {
			t.Fatalf("%s: %d steps", period, len(all))
		}
		var up, down, scans float64
		for _, step := range all {
			up, down, scans = up+step.(map[string]any)["uploaded_bytes"].(float64), down+step.(map[string]any)["downloaded_bytes"].(float64), scans+step.(map[string]any)["scans"].(float64)
		}
		if up != 20 || down != 5 || scans != 4 {
			t.Errorf("%s: uploaded %v, downloaded %v, scans %v", period, up, down, scans)
		}
		worker := a.body["workers"].([]any)[0].(map[string]any)
		if fields(worker, "id", "name", "state", "running_scans", "failed_scans") != "cmp_1 scan-1 waiting 1 2" {
			t.Errorf("worker: %v", worker)
		}
		for _, private := range []string{"secret-name", released, release, s.user("ada:staff"), `"ada"`, "a.zip"} {
			if strings.Contains(a.Body.String(), private) {
				t.Errorf("the statistics contain %q: %s", private, a.Body)
			}
		}
	}

	// A limit, both certificates, and a store that is back.
	s.files.MaxTotalBytes, s.files.MinFreeBytes = 1000, 100
	s.files.Free = func() (int64, error) { return 300, nil }
	values.PublicHost = "files.example.org"
	end := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	known := time.Time{}
	values.Certificates = map[string]func() time.Time{"public": func() time.Time { return known }, "ca": func() time.Time { return end }}
	h := checkContract(t, Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Values: values, Zone: time.UTC, CA: &pki.CA{}}))
	for _, tt := range []struct {
		free   int64
		public time.Time
		want   string
	}{
		{300, time.Time{}, `220 {"ca":{"expires_at":"2030-01-02T03:04:05Z"},"public":{"expires_at":null,"host":"files.example.org"}}`},
		{5000, end, `1000 {"ca":{"expires_at":"2030-01-02T03:04:05Z"},"public":{"expires_at":"2030-01-02T03:04:05Z","host":"files.example.org"}}`},
		{10, end, `0 {"ca":{"expires_at":"2030-01-02T03:04:05Z"},"public":{"expires_at":"2030-01-02T03:04:05Z","host":"files.example.org"}}`},
	} {
		known, s.files.Free = tt.public, func() (int64, error) { return tt.free, nil }
		a := call(t, h, admin, "GET", statisticsPath, "")
		if got := fmt.Sprint(at(t, a, "storage.quarantine.limit_bytes"), " ", at(t, a, "certificates")); got != tt.want {
			t.Errorf("free %d: %s, want %s", tt.free, got, tt.want)
		}
	}
}

func TestStatisticsWithoutFiles(t *testing.T) {
	s, _ := counting(t)
	dbtest.AsOwner(t, s.db, "ALTER TABLE releases RENAME COLUMN removed_at TO away") // only the count of the stored files needs it
	expect(t, "not counted", call(t, s, admin, "GET", statisticsPath, ""), 500, "internal")
	dbtest.AsOwner(t, s.db, "ALTER TABLE releases RENAME COLUMN away TO removed_at")
	a := call(t, s, admin, "GET", statisticsPath, "")
	expect(t, "without files", a, 200, "")
	for path, want := range map[string]string{
		"scans": `{"running":0,"waiting":0,"waiting_since":null}`, "decisions": `{"waiting":0,"waiting_since":null}`, "workers": "[]",
		"period.median_scan_seconds": "null", "certificates": `{"ca":null,"public":null}`, "period.name": `"7d"`,
	} {
		if got := at(t, a, path); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}

func TestWhoReadsTheStatistics(t *testing.T) {
	s, _ := counting(t)
	s.worker("cmp_1", "scan-1")
	for _, role := range []string{"auditor", "releaser", "security_officer", "submitter"} {
		s.grant(role, role+"s", "")
		expect(t, role, call(t, s, "x:"+role+"s", "GET", statisticsPath, ""), 403, "forbidden")
	}
	made := call(t, s, admin, "POST", "/api/v1/roles", `{"name":"Watcher","permissions":["statistics:read"]}`)
	expect(t, "role", made, 201, "")
	s.grant(text(made, "id"), "watchers", "")
	a := call(t, s, "x:watchers", "GET", statisticsPath, "")
	expect(t, "a custom role", a, 200, "")
	if worker := a.body["workers"].([]any)[0].(map[string]any); fields(worker, "name", "id") != "scan-1 <nil>" {
		t.Errorf("without components:manage: %v", worker)
	}
	expect(t, "another period", call(t, s.Handler, "x:watchers", "GET", statisticsPath+"?period=30d", ""), 200, "")
	plain := Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Zone: time.UTC})
	for _, query := range []string{"?period=1y", "?period=24H", "?days=7"} {
		expect(t, query, call(t, plain, "x:watchers", "GET", statisticsPath+query, ""), 400, "bad_request")
	}
}

func TestRunningDownloads(t *testing.T) {
	var d Downloads
	for range 2 {
		if err := d.take("usr_1"); err != nil {
			t.Fatal(err)
		}
	}
	if d.Running() != 2 {
		t.Errorf("%d are running", d.Running())
	}
	d.free("usr_1")
	d.free("usr_1")
	if d.Running() != 0 {
		t.Errorf("%d are running after the end", d.Running())
	}
}
