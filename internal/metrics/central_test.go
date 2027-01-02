package metrics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database/dbtest"
)

func exec(t *testing.T, db *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func fine(context.Context) error { return nil }

// lines returns the values without the comments.
func lines(t *testing.T, m *Central) string {
	t.Helper()
	var p Page
	m.Write(t.Context(), &p)
	s := regexp.MustCompile(`(?m)^#.*\n`).ReplaceAllString(p.text.String(), "")
	return regexp.MustCompile(`(?m)^(packstation_database_bytes) [\d.]+e\+0[6789]$`).ReplaceAllString(s, "$1 MILLIONS") // the size of an empty one depends on PostgreSQL
}

var inSeconds = regexp.MustCompile(`(?m)^(packstation_\w+_seconds(?:\{.*\})?) (-?\d+)$`)

// linesSince returns the same as lines. The times in want are the ones at start: if a time differs by no more than what has
// passed since then, it is the one in want. A slow computer or a clock that jumps can't fail the test, and nothing else is
// tolerated.
func linesSince(t *testing.T, m *Central, start time.Time, want string) string {
	t.Helper()
	got := lines(t, m)
	clock := math.Round(time.Now().Round(0).Sub(start.Round(0)).Seconds()) // the inner Round: with the jumps of the clock
	least, most := min(clock, 0), max(clock, math.Round(time.Since(start).Seconds()))
	atStart := map[string]float64{}
	for _, line := range inSeconds.FindAllStringSubmatch(want, -1) {
		atStart[line[1]], _ = strconv.ParseFloat(line[2], 64)
	}
	return inSeconds.ReplaceAllStringFunc(got, func(line string) string {
		found := inSeconds.FindStringSubmatch(line)
		before, ok := atStart[found[1]]
		now, _ := strconv.ParseFloat(found[2], 64)
		more := now - before
		if strings.Contains(line, "_remaining_") {
			more = -more
		}
		if !ok || more < least || more > most {
			return line
		}
		return fmt.Sprintf("%s %.0f", found[1], before)
	})
}

func TestNewInstallation(t *testing.T) {
	m := &Central{DB: dbtest.New(t), Stores: map[string]Check{"quarantine": fine, "release": fine}, Failed: &Counter{}, Log: slog.New(slog.DiscardHandler)}
	want := `packstation_dependency_up{dependency="database"} 1
packstation_dependency_up{dependency="quarantine"} 1
packstation_dependency_up{dependency="release"} 1
packstation_submissions{state="RECEIVING"} 0
packstation_submissions{state="QUARANTINED"} 0
packstation_submissions{state="INSPECTING"} 0
packstation_submissions{state="INSPECTION_FAILED"} 0
packstation_submissions{state="EVALUATING"} 0
packstation_submissions{state="PENDING_RELEASE"} 0
packstation_submissions{state="RELEASING"} 0
packstation_submissions{state="RELEASE_FAILED"} 0
packstation_workers{state="waiting"} 0
packstation_workers{state="expired"} 0
packstation_workers{state="no_contact"} 0
packstation_workers{state="not_ready"} 0
packstation_workers{state="signatures_undated"} 0
packstation_workers{state="signatures_too_old"} 0
packstation_workers{state="ready"} 0
packstation_audit_export_oldest_seconds 0
packstation_self_release_grants 0
packstation_automatic_release_grants 0
packstation_stored_files{store="quarantine"} 0
packstation_stored_files{store="release"} 0
packstation_stored_bytes{store="quarantine"} 0
packstation_stored_bytes{store="release"} 0
packstation_database_bytes MILLIONS
packstation_running_transfers{direction="download"} 0
packstation_running_transfers{direction="upload"} 0
packstation_transferred_bytes_total{direction="download"} 0
packstation_transferred_bytes_total{direction="upload"} 0
`
	if got := lines(t, m); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestValues(t *testing.T) {
	db := dbtest.New(t)
	start := time.Now()
	for _, sql := range []string{
		`INSERT INTO users (id, issuer, subject, name, email) VALUES ('usr_secret', 'https://secret', 'secret', 'Secret', 'secret@example.org')`,
		`INSERT INTO groups (name, id, seen) VALUES ('secret-group', 'grp_secret', true)`,
		// Two in force for own uploads and one for automatic releases. One has ended, the last role has neither permission, and an
		// admin is not counted.
		`INSERT INTO roles (id, name, description, permissions) VALUES ('rol_secret1', 'Secret 1', 'secret', '{submissions:read,submissions:release,submissions:release-own}'),
			('rol_secret2', 'Secret 2', 'secret', '{policy:automatic-release,policy:manage}'), ('rol_secret3', 'Secret 3', 'secret', '{policy:manage,submissions:read,submissions:release}')`,
		`INSERT INTO grants (id, role, group_name, user_id, expires_at) VALUES ('7', 'rol_secret1', 'secret-group', NULL, NULL), ('8', 'rol_secret1', NULL, 'usr_secret', now() + interval '1 day'),
			('9', 'rol_secret1', NULL, 'usr_secret', now() - interval '1 day'), ('10', 'rol_secret2', 'secret-group', NULL, NULL), ('11', 'rol_secret3', 'secret-group', NULL, NULL), ('12', 'admin', NULL, 'usr_secret', NULL)`,
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT 'sub_secret' || n, 'usr_secret', '{}', 'secret.txt', '{central}', now(), CASE WHEN n = 1 THEN 'INSPECTING' WHEN n < 4 THEN 'PENDING_RELEASE' ELSE 'REJECTED' END, now()
			FROM generate_series(1, 5) n`,
		"INSERT INTO policy_versions (version, document) VALUES (1, E'scanners: {clamav: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: deny, unknown: deny}}\\ndefault: review\\nexpireAfter: 24h')",
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			VALUES ('evl_secret', 'sub_secret2', false, 1, repeat('a', 64), '{}', '{}', '{central}', 'ALLOW_AUTOMATIC', 'rule', now(), 86400)`,
		"INSERT INTO authorizations (id, evaluation_id, policy_rule, expires_at) VALUES ('aut_secret', 'evl_secret', 'secret', now() + interval '1 day'), ('aut_secret2', 'evl_secret', 'secret', now() + interval '1 day')",
		`INSERT INTO jobs (id, submission_id, uploader, kind, scanner, authorization_id, status, created_at, holder, taken_at, held_until) VALUES
			('job_1', 'sub_secret1', 'usr_secret', 'scan', 'clamav', NULL, 'waiting', now() - interval '100 seconds', NULL, NULL, NULL),
			('job_2', 'sub_secret2', 'usr_secret', 'scan', 'clamav', NULL, 'waiting', now() - interval '50 seconds', NULL, NULL, NULL),
			('job_3', 'sub_secret3', 'usr_secret', 'scan', 'clamav', NULL, 'running', now() - interval '900 seconds', 'cmp_secret', now(), now()),
			('job_4', 'sub_secret4', 'usr_secret', 'scan', 'clamav', NULL, 'finished', now() - interval '900 seconds', NULL, NULL, NULL),
			('job_5', 'sub_secret1', 'usr_secret', 'scan', 'nobody', NULL, 'waiting', now() - interval '30 seconds', NULL, NULL, NULL),
			('job_6', 'sub_secret2', 'usr_secret', 'release', NULL, 'aut_secret', 'waiting', now() - interval '20 seconds', NULL, NULL, NULL)`,
		`INSERT INTO components (id, kind, name, scanners, created_at, removed_at, joined_at, certificate_expires_at, used_at, used_from) VALUES
			('cmp_secret1', 'worker', 'secret-new', '{clamav}', now(), NULL, NULL, NULL, NULL, NULL),
			('cmp_secret2', 'worker', 'secret-good', '{clamav,other}', now(), NULL, now() - interval '1 day', now() + interval '1 day', now() - interval '2 minutes', '10.9.8.7'),
			('cmp_secret3', 'worker', 'secret-silent', '{clamav}', now(), NULL, now() - interval '1 day', now() + interval '2 days', now() - interval '4 minutes', '10.9.8.7'),
			('cmp_secret4', 'worker', 'secret-never', '{clamav}', now(), NULL, now() - interval '4 minutes', now() + interval '2 days', NULL, NULL),
			('cmp_secret5', 'worker', 'secret-started', '{clamav}', now(), NULL, now(), now() + interval '2 days', NULL, NULL),
			('cmp_secret6', 'worker', 'secret-removed', '{gone}', now(), now(), now(), now() + interval '1 hour', now(), NULL),
			('cmp_secret7', 'worker', 'secret-old', '{clamav}', now(), NULL, now(), now() + interval '2 days', NULL, NULL),
			('cmp_secretS', 'substation', 'secret-substation', '{}', now(), NULL, now(), now() + interval '2 days', NULL, NULL),
			('cmp_secret8', 'worker', 'secret-undated', '{clamav}', now(), NULL, now(), now() + interval '2 days', NULL, NULL),
			('cmp_secret9', 'worker', 'secret-down', '{clamav,other}', now(), NULL, now(), now() + interval '2 days', NULL, NULL)`,
		// Another worker has said nothing yet. Nobody asks how old the signatures of "other" are.
		`UPDATE components SET said = jsonb_build_object('clamav', jsonb_build_object('works', true, 'signature_time', now()), 'other', jsonb_build_object('works', true)) WHERE id IN ('cmp_secret2', 'cmp_secret3')`,
		`UPDATE components SET said = jsonb_build_object('clamav', jsonb_build_object('works', true, 'signature_time', now() - interval '49 hours')) WHERE id = 'cmp_secret7'`,
		`UPDATE components SET said = '{"clamav": {"works": true}}' WHERE id = 'cmp_secret8'`,
		`UPDATE components SET said = '{"other": {"works": true}}' WHERE id = 'cmp_secret9'`,
		`INSERT INTO objects (id, submission_id, digest, bytes, storage_key, removed_at) VALUES ('obj_1', 'sub_secret1', repeat('a', 64), 5000000000, 'k1', NULL),
			('obj_2', 'sub_secret2', repeat('a', 64), 3, 'k2', NULL), ('obj_3', 'sub_secret3', repeat('a', 64), 100, 'k3', now())`,
		`INSERT INTO releases (id, submission_id, authorization_id, storage_key, expires_at) SELECT 'rel_secret', 'sub_secret2', id, 'r1', expires_at FROM authorizations WHERE id = 'aut_secret'`,
		`INSERT INTO releases (id, submission_id, authorization_id, storage_key, expires_at, status, removed_at) SELECT 'rel_secret2', 'sub_secret1', id, 'r2', expires_at, 'revoked', now() FROM authorizations WHERE id = 'aut_secret2'`, // its file is deleted
		`INSERT INTO audit_events (id, time, actor_type, action, result, correlation_id) VALUES
			('evt_1', now() - interval '1 hour', 'system', 'a', 'ok', 'c'), ('evt_2', now() - interval '40 seconds', 'system', 'a', 'ok', 'c'), ('evt_3', now(), 'system', 'a', 'ok', 'c')`,
		`INSERT INTO audit_export SELECT seq FROM audit_events WHERE id <> 'evt_1'`,
	} {
		exec(t, db, sql)
	}
	failed := &Counter{}
	failed.Add(Labels("kind", "scan", "scanner", "clamav"), 2)
	m := &Central{
		DB: db, Stores: map[string]Check{"quarantine": fine, "release": fine}, Failed: failed, Providers: map[string]bool{"default": false, "partner": true}, Log: slog.New(slog.DiscardHandler),
		Uploads: func() int { return 2 }, Downloads: func() int { return 4 },
		Certificates: map[string]func() time.Time{"public": func() time.Time { return time.Time{} }, "ca": func() time.Time { return time.Now().Add(-time.Hour) }, "tls": func() time.Time { return time.Now().Add(time.Hour) }},
	}
	m.Transferred.Add(Labels("direction", "upload"), 7)
	want := `packstation_certificate_remaining_seconds{certificate="ca"} -3600
packstation_certificate_remaining_seconds{certificate="tls"} 3600
packstation_certificate_remaining_seconds{certificate="worker"} 86400
packstation_dependency_up{dependency="database"} 1
packstation_dependency_up{dependency="quarantine"} 1
packstation_dependency_up{dependency="release"} 1
packstation_jobs{kind="release",status="waiting"} 1
packstation_jobs{kind="release",status="running"} 0
packstation_jobs{kind="scan",scanner="clamav",status="waiting"} 2
packstation_jobs{kind="scan",scanner="clamav",status="running"} 1
packstation_jobs{kind="scan",scanner="nobody",status="waiting"} 1
packstation_jobs{kind="scan",scanner="nobody",status="running"} 0
packstation_jobs{kind="scan",scanner="other",status="waiting"} 0
packstation_jobs{kind="scan",scanner="other",status="running"} 0
packstation_job_oldest_waiting_seconds{kind="release"} 20
packstation_job_oldest_waiting_seconds{kind="scan",scanner="clamav"} 100
packstation_job_oldest_waiting_seconds{kind="scan",scanner="nobody"} 30
packstation_job_oldest_waiting_seconds{kind="scan",scanner="other"} 0
packstation_submissions{state="RECEIVING"} 0
packstation_submissions{state="QUARANTINED"} 0
packstation_submissions{state="INSPECTING"} 1
packstation_submissions{state="INSPECTION_FAILED"} 0
packstation_submissions{state="EVALUATING"} 0
packstation_submissions{state="PENDING_RELEASE"} 2
packstation_submissions{state="RELEASING"} 0
packstation_submissions{state="RELEASE_FAILED"} 0
packstation_workers{state="waiting"} 1
packstation_workers{state="expired"} 0
packstation_workers{state="no_contact"} 2
packstation_workers{state="not_ready"} 2
packstation_workers{state="signatures_undated"} 1
packstation_workers{state="signatures_too_old"} 1
packstation_workers{state="ready"} 1
packstation_audit_export_oldest_seconds 40
packstation_self_release_grants 2
packstation_automatic_release_grants 1
packstation_stored_files{store="quarantine"} 2
packstation_stored_files{store="release"} 1
packstation_stored_bytes{store="quarantine"} 5.000000003e+09
packstation_stored_bytes{store="release"} 3
packstation_database_bytes MILLIONS
packstation_running_transfers{direction="download"} 4
packstation_running_transfers{direction="upload"} 2
packstation_transferred_bytes_total{direction="download"} 0
packstation_transferred_bytes_total{direction="upload"} 7
packstation_identity_provider_up{provider="default"} 0
packstation_identity_provider_up{provider="partner"} 1
packstation_job_failed_attempts_total{kind="release"} 0
packstation_job_failed_attempts_total{kind="scan",scanner="clamav"} 2
packstation_job_failed_attempts_total{kind="scan",scanner="nobody"} 0
packstation_job_failed_attempts_total{kind="scan",scanner="other"} 0
`
	got := linesSince(t, m, start, want)
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	for _, private := range []string{"secret", "Secret", "10.9.8.7", "job_1", "evt_"} {
		if strings.Contains(got, private) {
			t.Errorf("the metrics contain %q", private)
		}
	}

	start = time.Now()
	exec(t, db, "UPDATE components SET certificate_expires_at = now() - interval '5 seconds' WHERE id = 'cmp_secret3'")
	for _, want := range []string{`packstation_workers{state="expired"} 1`, `packstation_workers{state="no_contact"} 1`, `packstation_certificate_remaining_seconds{certificate="worker"} -5`} {
		if got := linesSince(t, m, start, want); !strings.Contains(got, want+"\n") {
			t.Errorf("no %s after a certificate has expired:\n%s", want, got)
		}
	}
}

func TestCleanupAge(t *testing.T) {
	m := &Central{DB: dbtest.New(t), Failed: &Counter{}, Log: slog.New(slog.DiscardHandler)}
	start := time.Now()
	cleaned := m.Cleaned("quarantine")
	m.Cleaned("release")
	expect := func(when, want string) {
		t.Helper()
		if got := linesSince(t, m, start, want); !strings.Contains(got, want) {
			t.Errorf("%s: no %s in\n%s", when, want, got)
		}
	}
	expect("after the start", "packstation_cleanup_age_seconds{store=\"quarantine\"} 0\npackstation_cleanup_age_seconds{store=\"release\"} 0\n")
	for _, last := range m.cleaned {
		last.Store(new(time.Now().Add(-2 * time.Hour)))
	}
	cleaned()
	expect("after a cleanup", "packstation_cleanup_age_seconds{store=\"quarantine\"} 0\npackstation_cleanup_age_seconds{store=\"release\"} 7200\n")
}

// Whatever is down, the rest is still there.
func TestDown(t *testing.T) {
	db := dbtest.New(t)
	var log bytes.Buffer
	failed := &Counter{}
	failed.Add("", 1)
	m := &Central{
		DB: db, Failed: failed, Log: slog.New(slog.NewTextHandler(&log, nil)),
		Stores:       map[string]Check{"quarantine": func(context.Context) error { return errors.New("no disk") }, "release": fine},
		Certificates: map[string]func() time.Time{"tls": func() time.Time { return time.Now().Add(time.Hour) }},
	}
	db.Close()
	want := `packstation_certificate_remaining_seconds{certificate="tls"} 3600
packstation_dependency_up{dependency="database"} 0
packstation_dependency_up{dependency="quarantine"} 0
packstation_dependency_up{dependency="release"} 1
packstation_running_transfers{direction="download"} 0
packstation_running_transfers{direction="upload"} 0
packstation_transferred_bytes_total{direction="download"} 0
packstation_transferred_bytes_total{direction="upload"} 0
packstation_job_failed_attempts_total 1
`
	if got := lines(t, m); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if s := log.String(); strings.Count(s, "level=WARN") != 2 || !strings.Contains(s, "no disk") || !strings.Contains(s, "dependency=database") {
		t.Errorf("the log is\n%s", s)
	}
}

// Counting the stored files can take long. The other values don't need it, and the result is kept for a minute.
func TestStoredFiles(t *testing.T) {
	db := dbtest.New(t)
	var log bytes.Buffer
	m := &Central{DB: db, Stores: map[string]Check{"quarantine": fine, "release": fine}, Failed: &Counter{}, Log: slog.New(slog.NewTextHandler(&log, nil))}
	without := func(page string) string {
		return regexp.MustCompile("(?m)^packstation_(stored|database_bytes).*\n").ReplaceAllString(page, "")
	}
	all := lines(t, m)
	dbtest.AsOwner(t, db, "ALTER TABLE objects RENAME TO away") // only this question reads it
	if got := lines(t, m); without(got) != without(all) || !strings.Contains(got, "packstation_stored_files") || log.Len() > 0 {
		t.Errorf("within the minute:\n%s\n%s", got, &log)
	}
	m.countedAt = m.countedAt.Add(-countAgain)
	got := lines(t, m)
	if without(got) != without(all) || strings.Contains(got, "packstation_stored") || !strings.Contains(got, "packstation_database_bytes") {
		t.Errorf("not counted:\n%s\nwant the others as in\n%s", got, all)
	}
	if c, err := m.Current(t.Context()); err != nil || c.NotCounted == nil || !c.Stores["release"].Available || !strings.Contains(log.String(), "cannot count the stored files") {
		t.Errorf("%v, %v, %v, log: %s", err, c.NotCounted, c.Stores, &log)
	}
	dbtest.AsOwner(t, db, "ALTER TABLE away RENAME TO objects")
	if got := lines(t, m); !strings.Contains(got, "packstation_stored_files") {
		t.Errorf("counted again:\n%s", got)
	}
}
