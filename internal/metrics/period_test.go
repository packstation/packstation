package metrics

import (
	"fmt"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

func TestStarts(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	india, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		t.Helper()
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tt := range []struct {
		period, now       string
		zone              *time.Location
		n                 int
		first, last       string
		shortest, longest time.Duration
	}{
		{"24h", "2026-12-28T12:34:56.789Z", time.UTC, 24, "2026-12-27T13:00:00Z", "2026-12-28T12:00:00Z", time.Hour, time.Hour},
		{"24h", "2026-12-28T12:15:00Z", india, 24, "2026-12-27T12:30:00Z", "2026-12-28T11:30:00Z", time.Hour, time.Hour},
		{"24h", "2026-10-25T01:30:00Z", berlin, 24, "2026-10-24T02:00:00Z", "2026-10-25T01:00:00Z", time.Hour, time.Hour}, // 2 o'clock for the second time
		{"7d", "2026-12-28T12:00:00Z", time.UTC, 7, "2026-12-22T00:00:00Z", "2026-12-28T00:00:00Z", 24 * time.Hour, 24 * time.Hour},
		{"7d", "2026-12-27T23:30:00Z", berlin, 7, "2026-12-21T23:00:00Z", "2026-12-27T23:00:00Z", 24 * time.Hour, 24 * time.Hour},
		{"7d", "2026-10-26T12:00:00Z", berlin, 7, "2026-10-19T22:00:00Z", "2026-10-25T23:00:00Z", 24 * time.Hour, 25 * time.Hour},
		{"30d", "2027-03-30T12:00:00Z", berlin, 30, "2027-02-28T23:00:00Z", "2027-03-29T22:00:00Z", 23 * time.Hour, 24 * time.Hour},
	} {
		starts, ok := Starts(tt.period, at(tt.now), tt.zone)
		if !ok || len(starts) != tt.n || !starts[0].Equal(at(tt.first)) || !starts[len(starts)-1].Equal(at(tt.last)) {
			t.Errorf("%s at %s: %v", tt.period, tt.now, starts)
			continue
		}
		shortest, longest := time.Duration(1<<62), time.Duration(0)
		for i := range starts[1:] {
			d := starts[i+1].Sub(starts[i])
			shortest, longest = min(shortest, d), max(longest, d)
		}
		if shortest != tt.shortest || longest != tt.longest {
			t.Errorf("%s at %s: steps from %s to %s", tt.period, tt.now, shortest, longest)
		}
	}
	for _, period := range []string{"", "1d", "24H", "365d"} {
		if _, ok := Starts(period, time.Now(), time.UTC); ok {
			t.Errorf("%q is a period", period)
		}
	}
}

func TestPeriod(t *testing.T) {
	db := dbtest.New(t)
	starts := []time.Time{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
	p, err := ReadPeriod(t.Context(), db, starts)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%v %v %d %d %d %v", p.Steps, p.Results, p.ByPolicy, p.ByPerson, p.Rejected, p.ScanTimes); got !=
		"[{2026-12-01 00:00:00 +0000 UTC 0 0 0} {2026-12-02 00:00:00 +0000 UTC 0 0 0} {2026-12-03 00:00:00 +0000 UTC 0 0 0}] map[] 0 0 0 <nil>" {
		t.Errorf("nothing has happened: %s", got)
	}

	// Each row n is at a time around the edges of the steps.
	const x = `(SELECT n, t::timestamptz AS at FROM unnest('{2026-11-30T23:59:59.9Z,2026-12-01T00:00:00Z,2026-12-01T23:59:59.9Z,2026-12-02T00:00:00Z,2026-12-05T00:00:00Z}'::text[]) WITH ORDINALITY u (t, n)) x`
	for _, sql := range []string{
		`INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 's', 'Ada')`,
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT 'sub_' || n, 'usr_1', '{}', 'a', '{central}', '2026-01-01', CASE n WHEN 3 THEN 'REVOKED' ELSE 'REJECTED' END, at FROM ` + x,
		// Bytes that are deleted by now were uploaded all the same.
		`INSERT INTO objects (id, submission_id, digest, bytes, storage_key, created_at, removed_at) SELECT 'obj_' || n, 'sub_' || n, repeat('a', 64), 10 ^ n, n::text, at, now() FROM ` + x,
		`INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, created_at) SELECT 'job_' || n, 'sub_' || n, 'usr_1', 'scan', 'clamav', 'finished', '2026-01-01' FROM ` + x,
		`INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, started_at, finished_at)
			SELECT 'evd_' || n, 'job_' || n, CASE n WHEN 2 THEN 'MALICIOUS' ELSE 'CLEAN' END, '[]', '{}', repeat('a', 64), 1, '1', at - n * interval '1.5 seconds', at FROM ` + x,
		`INSERT INTO audit_events (id, time, actor_type, action, result, details, correlation_id)
			SELECT 'evt_' || n || step || result, at, 'system', 'release.download', result, jsonb_build_object('step', step, 'bytes', 10 ^ n), 'c'
			FROM ` + x + `, (VALUES ('start', 'ok'), ('end', 'ok'), ('end', 'failed')) e (step, result)`,
		`INSERT INTO policy_versions (version, document) VALUES (1, '')`,
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_' || n, 'sub_' || n, false, 1, repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400 FROM ` + x,
		`INSERT INTO authorizations (id, evaluation_id, policy_rule, releaser, expires_at) SELECT 'aut_' || n, 'evl_' || n, CASE n WHEN 3 THEN 'fast' END, CASE WHEN n <> 3 THEN 'usr_1' END, '2027-01-01' FROM ` + x,
		`INSERT INTO releases (id, submission_id, authorization_id, storage_key, released_at, expires_at, status) SELECT 'rel_' || n, 'sub_' || n, 'aut_' || n, n::text, at, '2027-01-01', 'revoked' FROM ` + x,
	} {
		exec(t, db, sql)
	}
	if p, err = ReadPeriod(t.Context(), db, starts); err != nil {
		t.Fatal(err)
	}
	want := "[{2026-12-01 00:00:00 +0000 UTC 1100 1100 2} {2026-12-02 00:00:00 +0000 UTC 10000 10000 1} {2026-12-03 00:00:00 +0000 UTC 100000 100000 1}] map[CLEAN:3 MALICIOUS:1] 1 3 3"
	if got := fmt.Sprintf("%v %v %d %d %d", p.Steps, p.Results, p.ByPolicy, p.ByPerson, p.Rejected); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if p.ScanTimes == nil || *p.ScanTimes != 5.25 { // of 3, 4.5, 6 and 7.5
		t.Errorf("median: %v", p.ScanTimes)
	}
}
