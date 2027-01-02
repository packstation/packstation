package inspection_test

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/workflow"
)

// document is a policy that requires these scanners.
func document(scanners string) string {
	document := "scanners:\n"
	for name := range strings.SplitSeq(scanners, ", ") {
		document += "  " + name + ": {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: deny}\n"
	}
	return document + "default: review\nexpireAfter: 24h\n"
}

var (
	digest = strings.Repeat("a", 64)
	system = audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}
	worker = audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_1", Name: "worker-1"}, CorrelationID: "scan"}
)

type env struct {
	*testing.T
	*inspection.Inspections
}

func setup(t *testing.T, scanners, rules string) env {
	t.Helper()
	db := dbtest.New(t)
	e := env{t, &inspection.Inspections{DB: db, Queue: queue.New(db, queue.Config{Hold: 5 * time.Minute, MaxScanTime: 30 * time.Minute, Attempts: 3, Pause: 0})}}
	e.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('i', '', '')")
	e.exec("INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 's', 'Ada')")
	e.exec("INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'worker-1', '{clamav}', now())")
	e.policy(document(scanners) + rules)
	return e
}

func (e env) exec(sql string, args ...any) {
	e.Helper()
	if _, err := e.DB.Exec(e.Context(), sql, args...); err != nil {
		e.Fatalf("%s: %v", sql, err)
	}
}

func (e env) policy(document string) {
	e.Helper()
	e.exec("INSERT INTO policy_versions (version, document) SELECT coalesce(max(version), 0) + 1, $1 FROM policy_versions", document)
}

func text(t *testing.T, db *pgxpool.Pool, sql string, args ...any) string {
	t.Helper()
	var v string
	if err := db.QueryRow(t.Context(), "SELECT coalesce(("+sql+")::text, '')", args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}

func (e env) in(f func(tx pgx.Tx) error) {
	e.Helper()
	if err := pgx.BeginFunc(e.Context(), e.DB, f); err != nil {
		e.Fatal(err)
	}
}

// file adds a submission that waits for its scans.
func (e env) file(audience *workflow.Audience, scanners ...string) string {
	e.Helper()
	return e.fileOf(false, audience, scanners...)
}

func (e env) fileOf(groupsUnknown bool, audience *workflow.Audience, scanners ...string) (submission string) {
	e.Helper()
	e.in(func(tx pgx.Tx) (err error) {
		submission, err = workflow.Create(e.Context(), tx, workflow.Submission{
			Source:         audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Ada", Source: "i"}, CorrelationID: "c"},
			UploaderGroups: []string{"staff"}, GroupsUnknown: groupsUnknown, Filename: "a.zip", Audience: audience, Destinations: []string{"central"},
		})
		if err != nil {
			return err
		}
		if _, err = tx.Exec(e.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1, $1, $2, 5, $1)", submission, digest); err != nil {
			return err
		}
		if err = queue.AddScans(e.Context(), tx, submission, scanners); err != nil {
			return err
		}
		return workflow.Move(e.Context(), tx, workflow.Step{Source: system, Submission: submission, To: workflow.Quarantined})
	})
	return submission
}

func (e env) take(scanner string) queue.Hold {
	e.Helper()
	j, err := e.Queue.TakeScan(e.Context(), []string{scanner}, worker)
	if err != nil {
		e.Fatalf("take %s: %v", scanner, err)
	}
	return j.Hold
}

func result(verdict string, findings ...string) inspection.Report {
	now := time.Now()
	r := inspection.Report{Verdict: verdict, Digest: digest, Bytes: 5, AdapterVersion: "1", EngineVersion: "2", SignatureVersion: "3", SignatureTime: &now}
	for _, f := range findings {
		r.Findings = append(r.Findings, inspection.Finding{Code: f})
	}
	return r
}

func (e env) scan(scanner, verdict string) {
	e.Helper()
	if err := e.Submit(e.Context(), e.take(scanner), result(verdict), worker); err != nil {
		e.Fatalf("%s: %v", scanner, err)
	}
}

func (e env) state(submission, want string) {
	e.Helper()
	if got := text(e.T, e.DB, "SELECT state FROM submissions WHERE id = $1", submission); got != want {
		e.Errorf("the state is %s, not %s: %s", got, want, text(e.T, e.DB, "SELECT state_reason FROM submissions WHERE id = $1", submission))
	}
}

const automatic = "rules: [{name: fast, to: {groups: [research], destinations: [central]}, action: release}]\n"

// Without a person, the time in the policy says when the release ends, counted from the decision.
func TestAutomaticReleasesEnd(t *testing.T) {
	e := setup(t, "clamav", "")
	e.policy(strings.Replace(document("clamav"), "24h", "2h", 1) + automatic)
	sub := e.file(&workflow.Audience{Groups: []string{"research"}}, "clamav")
	e.scan("clamav", "CLEAN")
	e.state(sub, "RELEASING")
	if got := text(t, e.DB, "SELECT expires_at - created_at FROM authorizations"); got != "02:00:00" {
		t.Errorf("it ends after %s", got)
	}
	if got := text(t, e.DB, "SELECT (details->>'expires_at')::timestamptz = (SELECT expires_at FROM authorizations) FROM audit_events WHERE new_state = 'RELEASING'"); got != "true" {
		t.Errorf("the event has the same end: %s", got)
	}
	if got := text(t, e.DB, "SELECT expire_after FROM evaluations"); got != "7200" {
		t.Errorf("the evaluation has %s", got)
	}
}

func TestOutcomes(t *testing.T) {
	e := setup(t, "clamav", automatic)
	research := &workflow.Audience{Groups: []string{"research"}}
	old := time.Now().Add(-72 * time.Hour)
	for name, tt := range map[string]struct {
		audience *workflow.Audience
		report   inspection.Report
		state    string
		code     string
	}{
		"automatic":   {research, result("CLEAN"), "RELEASING", "ALLOW_AUTOMATIC rule"},
		"by a person": {nil, result("CLEAN"), "PENDING_RELEASE", "REQUIRE_APPROVAL default"},
		"malware":     {research, result("MALICIOUS", "Eicar"), "REJECTED", "DENY malicious"},
		"suspicious":  {research, result("SUSPICIOUS", "Heur"), "PENDING_RELEASE", "REQUIRE_APPROVAL suspicious"},
		"suspicious with a gap": {research, func() inspection.Report {
			r := result("SUSPICIOUS", "Heur")
			r.CoverageGaps = []string{"macros"}
			return r
		}(), "REJECTED", "DENY unknown"},
		"not scanned in full":  {research, result("UNKNOWN", "Limit"), "REJECTED", "DENY unknown"},
		"old signatures":       {research, func() inspection.Report { r := result("CLEAN"); r.SignatureTime = &old; return r }(), "QUARANTINED", "INDETERMINATE signatures_too_old"},
		"no age of signatures": {research, func() inspection.Report { r := result("CLEAN"); r.SignatureTime = nil; return r }(), "QUARANTINED", "INDETERMINATE signatures_too_old"},
	} {
		t.Run(name, func(t *testing.T) {
			e := env{t, e.Inspections}
			dbtest.AsOwner(t, e.DB, "DELETE FROM refused_contents") // all cases have the same content, and some refuse it
			sub := e.file(tt.audience, "clamav")
			if err := e.Submit(t.Context(), e.take("clamav"), tt.report, worker); err != nil {
				t.Fatal(err)
			}
			e.state(sub, tt.state)
			if got := text(t, e.DB, "SELECT outcome || ' ' || reason_code FROM evaluations WHERE submission_id = $1", sub); got != tt.code {
				t.Errorf("the evaluation is %q, not %q", got, tt.code)
			}
			released := "0 0"
			if tt.state == "RELEASING" {
				released = "1 1"
			}
			if got := text(t, e.DB, `SELECT (SELECT count(*) FROM jobs WHERE submission_id = $1 AND kind = 'release') || ' ' ||
				(SELECT count(*) FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = $1 AND policy_rule = 'fast')`, sub); got != released {
				t.Errorf("release jobs and authorizations: %s, not %s", got, released)
			}
			// It waits for another scan, which must not go to the next case.
			again := map[bool]int64{true: 1}[tt.state == "QUARANTINED"]
			if tag, err := e.DB.Exec(t.Context(), "UPDATE jobs SET status = 'cancelled' WHERE submission_id = $1 AND kind = 'scan' AND status = 'waiting'", sub); err != nil || tag.RowsAffected() != again {
				t.Errorf("%d scans wait, not %d, %v", tag.RowsAffected(), again, err)
			}
		})
	}
}

// A file from before a restore can have been released and revoked since the backup, so no rule releases it.
func TestNoRuleReleasesAFileFromBeforeARestore(t *testing.T) {
	e := setup(t, "clamav", automatic)
	research := &workflow.Audience{Groups: []string{"research"}}
	before := e.file(research, "clamav")
	e.exec("UPDATE submissions SET before_restore = true")
	after := e.file(research, "clamav")
	e.scan("clamav", "CLEAN")
	e.scan("clamav", "CLEAN")
	e.state(before, "PENDING_RELEASE")
	e.state(after, "RELEASING")
	if got := text(t, e.DB, "SELECT state_reason FROM submissions WHERE id = $1", before); got != "The file is older than the last restore, so a person has to release it." {
		t.Errorf("reason: %s", got)
	}
	if got := text(t, e.DB, "SELECT string_agg(v.submission_id, ' ') FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id"); got != after {
		t.Errorf("released by a rule: %s, want %s", got, after)
	}
}

// The mark of the submission reaches the policy and is stored with the evaluation. The members of a group of
// Packstation count as they are at that moment.
func TestUnknownGroupsOfTheUploader(t *testing.T) {
	e := setup(t, "clamav", "rules: [{name: no, from: {groups: ['local:guests']}, action: deny}, {name: fast, to: {groups: [research], destinations: [central]}, action: release}]\n")
	e.exec("INSERT INTO groups (id, name, seen) VALUES ('grp_1', 'local:guests', false), ('grp_2', 'partners', false)")
	upload := func(unknown bool, state, want string) {
		t.Helper()
		sub := e.fileOf(unknown, &workflow.Audience{Groups: []string{"research"}}, "clamav")
		e.scan("clamav", "CLEAN")
		e.state(sub, state)
		if got := text(t, e.DB, "SELECT concat_ws(' ', outcome, reason_code, uploader_groups_unknown) FROM evaluations WHERE submission_id = $1", sub); got != want {
			t.Errorf("the evaluation is %q, not %q", got, want)
		}
	}
	upload(true, "RELEASING", "ALLOW_AUTOMATIC rule t")
	e.exec("INSERT INTO group_members (id, group_name, member_group) VALUES ('mbr_1', 'local:guests', 'partners')")
	upload(true, "PENDING_RELEASE", "REQUIRE_APPROVAL uploader_groups_unknown t")
	upload(false, "RELEASING", "ALLOW_AUTOMATIC rule f")

	// The token of one provider cannot name the groups of another one.
	e.exec("INSERT INTO sources (issuer, prefix) VALUES ('https://first', 'first:')")
	upload(true, "PENDING_RELEASE", "REQUIRE_APPROVAL uploader_groups_unknown t")
	e.exec("INSERT INTO groups (id, name, seen) VALUES ('grp_3', 'first:partners', false)")
	e.exec("DELETE FROM group_members")
	e.exec("INSERT INTO group_members (id, group_name, member_group) VALUES ('mbr_2', 'local:guests', 'first:partners')")
	upload(true, "RELEASING", "ALLOW_AUTOMATIC rule t")
}

// A deny rule stops all automatic releases until its group is known.
func TestUnknownGroupInADenyRule(t *testing.T) {
	const group = "ldap:0f8fad5b-d9cb-469f-a165-70867728950e"
	e := setup(t, "clamav", "rules: [{name: no, from: {groups: ['"+group+"']}, action: deny}, {name: fast, to: {groups: [research], destinations: [central]}, action: release}]\n")
	upload := func(state, want string) {
		t.Helper()
		sub := e.file(&workflow.Audience{Groups: []string{"research"}}, "clamav")
		e.scan("clamav", "CLEAN")
		e.state(sub, state)
		if got := text(t, e.DB, "SELECT concat_ws(' ', outcome, reason_code, reason_rule) FROM evaluations WHERE submission_id = $1", sub); got != want {
			t.Errorf("the evaluation is %q, not %q", got, want)
		}
	}
	upload("PENDING_RELEASE", "REQUIRE_APPROVAL deny_group_unknown no")
	e.exec("INSERT INTO sources (issuer, prefix, directory) VALUES ('d', 'ldap:', true)")
	e.exec("INSERT INTO groups (id, name, seen, directory) VALUES ('grp_1', $1, true, 'd')", group)
	upload("RELEASING", "ALLOW_AUTOMATIC rule fast")
	e.exec("UPDATE sources SET prefix = NULL, former_prefix = 'ldap:' WHERE issuer = 'd'") // another directory has replaced it
	upload("PENDING_RELEASE", "REQUIRE_APPROVAL deny_group_unknown no")
}

func TestWhatIsStored(t *testing.T) {
	e := setup(t, "clamav", "rules: [{name: no, to: {groups: ['local:guests']}, action: deny}]\n")
	e.exec("INSERT INTO groups (id, name, seen) VALUES ('grp_1', 'local:team', false), ('grp_2', 'local:guests', false)")
	e.exec("INSERT INTO group_members (id, group_name, user_id) VALUES ('mbr_1', 'local:team', 'usr_1')")
	sub := e.file(&workflow.Audience{Groups: []string{"local:team"}}, "clamav")
	h := e.take("clamav")
	r := result("SUSPICIOUS", "Heuristics.X")
	r.CoverageGaps = []string{"macros"}
	if err := e.Submit(t.Context(), h, r, worker); err != nil {
		t.Fatal(err)
	}
	if got := text(t, e.DB, `
		SELECT concat_ws('|', v.verdict, v.findings, v.coverage_gaps, v.bytes, v.adapter_version, v.engine_version, v.signature_version,
			v.started_at = j.taken_at, v.finished_at BETWEEN v.started_at AND clock_timestamp())
		FROM evidence v JOIN jobs j ON j.id = v.job_id WHERE j.id = $1`, h.Job); got != `SUSPICIOUS|[{"code": "Heuristics.X", "type": "", "summary": ""}]|{macros}|5|1|2|3|t|t` {
		t.Errorf("evidence: %s", got)
	}
	if got := text(t, e.DB, `
		SELECT concat_ws('|', for_release, policy_version, uploader_groups, group_members, audience->'groups', destinations, reason_scanner, valid_until > now() + interval '71 hours',
			(SELECT count(*) FROM evaluation_evidence WHERE evaluation_id = e.id)) FROM evaluations e WHERE submission_id = $1`, sub); got !=
		`f|1|{staff}|{"local:team": {"users": ["usr_1"], "groups": []}, "local:guests": {"users": [], "groups": []}}|["local:team"]|{central}|clamav|t|1` {
		t.Errorf("evaluation: %s", got)
	}
	if got := text(t, e.DB, `
		SELECT string_agg(concat_ws(' ', actor_type, action, new_state, details->>'scanner', details->>'verdict', details->>'findings', correlation_id, digest IS NOT NULL, evaluation_id IS NOT NULL), ', ' ORDER BY seq)
		FROM audit_events WHERE submission_id = $1 AND correlation_id = 'scan'`, sub); got !=
		`worker submission.inspect INSPECTING scan t f, system submission.evaluate EVALUATING scan t f, worker submission.scan clamav SUSPICIOUS ["Heuristics.X"] scan t f, system submission.reject REJECTED scan t t` {
		t.Errorf("events: %s", got)
	}
}

func TestAResultAboutAnotherFile(t *testing.T) {
	e := setup(t, "clamav", "")
	sub := e.file(nil, "clamav")
	for i, change := range []func(*inspection.Report){
		func(r *inspection.Report) { r.Digest = strings.Repeat("b", 64) },
		func(r *inspection.Report) { r.Bytes = 4 },
	} {
		h := e.take("clamav")
		r := result("CLEAN")
		change(&r)
		if err := e.Submit(t.Context(), h, r, worker); !errors.Is(err, inspection.ErrOtherFile) {
			t.Fatal(err)
		}
		e.state(sub, "INSPECTING")
		if got := text(t, e.DB, "SELECT attempts || status || error || (SELECT count(*) FROM evidence) FROM jobs WHERE id = $1", h.Job); got != fmt.Sprintf("%dwaitingThe result was about another file.0", i+1) {
			t.Errorf("the job: %s", got)
		}
		// The attempt is over, so the right result comes too late.
		if err := e.Submit(t.Context(), h, result("CLEAN"), worker); !errors.Is(err, queue.ErrNotHeld) {
			t.Errorf("a second result: %v", err)
		}
	}
}

func TestEveryRequiredScannerHasToAnswer(t *testing.T) {
	e := setup(t, "clamav, second", "")
	sub := e.file(nil, "clamav", "second")
	e.scan("second", "CLEAN")
	e.state(sub, "INSPECTING")
	if n := text(t, e.DB, "SELECT count(*) FROM evaluations"); n != "0" {
		t.Errorf("%s evaluations before the last result", n)
	}
	e.scan("clamav", "CLEAN")
	e.state(sub, "PENDING_RELEASE")
}

// Between the upload and the scan, the policy can ask for another scanner. The file never had a job for it, so it goes to
// this one too.
func TestAScannerThatWasAddedLater(t *testing.T) {
	e := setup(t, "clamav", "")
	sub := e.file(nil, "clamav")
	e.policy(document("clamav, second"))
	e.scan("clamav", "CLEAN")
	e.waits("without the other result", "QUARANTINED second")
	e.scan("second", "CLEAN")
	e.state(sub, "PENDING_RELEASE")
}

// hourly is a policy in which the results of clamav and second are good for one hour, and those of third for any time.
func hourly(more string) string {
	d := strings.Replace(document("clamav, second, third"), "72h", "1h", 2)
	return strings.Replace(d, "72h", "any", 1) + more
}

// old moves the results of a scanner into the past, by the time that they are good for in hourly.
func (e env) old(scanner string) {
	e.Helper()
	dbtest.AsOwner(e.T, e.DB, "UPDATE evidence SET finished_at = finished_at - interval '1 hour' WHERE job_id IN (SELECT id FROM jobs WHERE scanner = $1)", scanner)
}

// waits checks the state of the only file, and which scanners still have to scan it.
func (e env) waits(when, want string) {
	e.Helper()
	if got := text(e.T, e.DB, "SELECT concat_ws(' ', state, (SELECT string_agg(scanner, ' ' ORDER BY scanner) FROM jobs WHERE status = 'waiting')) FROM submissions"); got != want {
		e.Errorf("%s: %s, want %s", when, got, want)
	}
}

// The first new scan is only one of the scanner whose result is too old. If another result ends meanwhile, all scanners with
// a limit scan once more, together. After that, it ends.
func TestTwoRoundsOfNewScans(t *testing.T) {
	first := func(t *testing.T) env {
		e := setup(t, "clamav", "")
		e.policy(hourly(""))
		e.file(nil, "clamav", "second", "third")
		e.scan("clamav", "CLEAN")
		e.old("clamav")
		e.scan("second", "CLEAN")
		e.scan("third", "CLEAN")
		e.waits("the first one is too old", "QUARANTINED clamav")
		return e
	}
	t.Run("one is enough", func(t *testing.T) {
		e := first(t)
		e.old("third")
		e.scan("clamav", "CLEAN")
		e.waits("after the new scan", "PENDING_RELEASE")
	})
	second := func(t *testing.T) env {
		e := first(t)
		e.old("second")
		e.scan("clamav", "CLEAN")
		e.waits("the other one ended meanwhile", "QUARANTINED clamav second")
		return e
	}
	t.Run("two are enough", func(t *testing.T) {
		e := second(t)
		e.scan("second", "CLEAN")
		e.scan("clamav", "CLEAN")
		e.waits("after the second round", "PENDING_RELEASE")
	})
	t.Run("no third one", func(t *testing.T) {
		e := second(t)
		e.scan("second", "CLEAN")
		e.old("second")
		e.scan("clamav", "CLEAN")
		e.waits("after the second round", "INSPECTION_FAILED")

		// A person can ask for a new scan, of all scanners. The count goes on.
		person := func() {
			e.in(func(tx pgx.Tx) error {
				var sub string
				if err := tx.QueryRow(t.Context(), "SELECT id FROM submissions").Scan(&sub); err != nil {
					return err
				}
				if err := queue.AddScans(t.Context(), tx, sub, []string{"clamav", "second", "third"}); err != nil {
					return err
				}
				return workflow.Move(t.Context(), tx, workflow.Step{Source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Source: "i"}, CorrelationID: "c"}, Submission: sub, To: workflow.Quarantined})
			})
		}
		person()
		e.scan("clamav", "CLEAN")
		e.waits("the other results still count, but their new scans have not ended", "INSPECTING second third")
		e.old("clamav")
		e.scan("second", "CLEAN")
		e.scan("third", "CLEAN")
		e.waits("too old again after a person has asked", "INSPECTION_FAILED")
		person()
		for _, scanner := range []string{"clamav", "second", "third"} {
			e.scan(scanner, "CLEAN")
		}
		e.waits("in time", "PENDING_RELEASE")
	})
	t.Run("one without a limit is missing", func(t *testing.T) {
		e := first(t)
		e.old("second")
		dbtest.AsOwner(t, e.DB, "UPDATE evidence SET signature_time = finished_at - interval '3 days' WHERE job_id IN (SELECT id FROM jobs WHERE scanner = 'third')")
		e.scan("clamav", "CLEAN")
		e.waits("its result cannot be used", "QUARANTINED clamav second third")
	})
	t.Run("the policy changes", func(t *testing.T) {
		e := first(t)
		for _, name := range []string{"r1", "r2", "r3"} { // each time, it is the first round of this policy
			e.policy(hourly("rules: [{name: " + name + ", to: {groups: [x], destinations: [central]}, action: review}]\n"))
			e.old("second")
			e.scan("clamav", "CLEAN")
			e.waits(name, "QUARANTINED second")
			e.policy(hourly("rules: [{name: " + name + "b, to: {groups: [x], destinations: [central]}, action: review}]\n"))
			e.old("clamav")
			e.scan("second", "CLEAN")
			e.waits(name+"b", "QUARANTINED clamav")
		}
		e.old("second") // with the policy from before
		e.scan("clamav", "CLEAN")
		e.waits("no change", "QUARANTINED clamav second")
	})
	t.Run("the policy is only saved again", func(t *testing.T) {
		e := first(t)
		e.exec("INSERT INTO policy_versions (version, document, same_as) SELECT version + 1, document || '# a comment', version FROM policy_versions ORDER BY version DESC LIMIT 1")
		e.old("second")
		e.scan("clamav", "CLEAN")
		e.waits("the settings are the same", "QUARANTINED clamav second")
	})
	t.Run("a finding in the old result", func(t *testing.T) {
		e := setup(t, "clamav", "")
		e.policy(hourly(""))
		e.file(nil, "clamav", "second", "third")
		e.scan("clamav", "UNKNOWN")
		e.old("clamav")
		e.scan("second", "CLEAN")
		e.scan("third", "CLEAN")
		e.waits("too old", "QUARANTINED clamav")
		e.scan("clamav", "CLEAN")
		e.waits("the finding still counts", "REJECTED")
	})
}

// ending takes the scan of a scanner and returns what ends it: with a verdict, with a clean result whose signatures are "old",
// or as its last attempt, which has "failed".
func (e env) ending(scanner, how string) func() error {
	e.Helper()
	r := result(how)
	switch how {
	case "old":
		r = result("CLEAN")
		*r.SignatureTime = r.SignatureTime.Add(-72 * time.Hour)
	case "failed":
		for range 2 {
			if _, err := e.Queue.Fail(e.Context(), e.take(scanner), "x", worker); err != nil {
				e.Fatal(err)
			}
		}
		h := e.take(scanner)
		return func() error { _, err := e.Queue.Fail(e.Context(), h, "x", worker); return err }
	}
	h := e.take(scanner)
	return func() error { return e.Submit(e.Context(), h, r, worker) }
}

// Two scans of a file end at the same moment. No result is lost, no scan is added twice, and the file never waits for a scan
// that does not exist. If the first one decides, the second one comes too late.
func TestTwoScannersEndTogether(t *testing.T) {
	type round struct{ clamav, second, want string } // want: the state, the open scans, the number of results
	first := round{"old", "old", "QUARANTINED clamav second 2"}
	second := round{"old", "old", "QUARANTINED clamav second 4"}
	for name, rounds := range map[string][]round{
		"in time":                   {{"CLEAN", "CLEAN", "PENDING_RELEASE 2"}},
		"in time in the last round": {first, second, {"CLEAN", "CLEAN", "PENDING_RELEASE 6"}},
		"no third round":            {first, second, {"old", "old", "INSPECTION_FAILED 6"}},
		"the first is too old":      {{"old", "CLEAN", "QUARANTINED clamav 2"}},
		"the second is too old":     {{"CLEAN", "old", "QUARANTINED second 2"}},
		"the first fails":           {first, {"failed", "CLEAN", "INSPECTION_FAILED 2, too late"}},
		"the second fails":          {first, {"CLEAN", "failed", "INSPECTION_FAILED 3"}},
		"malware in the first":      {first, {"MALICIOUS", "CLEAN", "REJECTED 3, too late"}},
		"malware in the second":     {first, {"old", "MALICIOUS", "REJECTED 4"}},
		"malware, then a failure":   {{"MALICIOUS", "failed", "REJECTED 1, too late"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, "clamav, second", "")
			sub := e.file(nil, "clamav", "second")
			for i, r := range rounds {
				ends := []func() error{e.ending("clamav", r.clamav), e.ending("second", r.second)}
				errs := make([]error, 2)
				var both sync.WaitGroup
				// Both have to wait for the file here, so neither has ended before the other one begins. They go on in this order.
				e.in(func(tx pgx.Tx) error {
					if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", sub); err != nil {
						return err
					}
					for n, end := range ends {
						both.Go(func() { errs[n] = end() })
						for limit := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
							waiting := text(t, e.DB, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")
							if time.Now().After(limit) {
								return fmt.Errorf("%s of %d wait for the file", waiting, n+1)
							}
							if waiting == strconv.Itoa(n+1) {
								break
							}
						}
					}
					return nil
				})
				both.Wait()
				got := text(t, e.DB, `SELECT concat_ws(' ', state, (SELECT string_agg(scanner, ' ' ORDER BY scanner) FROM jobs WHERE status IN ('waiting', 'running')),
					(SELECT count(*) FROM evidence)) FROM submissions`)
				if errors.Is(errs[1], queue.ErrNotHeld) {
					got, errs[1] = got+", too late", nil
				}
				if got != r.want || errs[0] != nil || errs[1] != nil {
					t.Fatalf("round %d: %s, want %s; %v, %v", i+1, got, r.want, errs[0], errs[1])
				}
			}
		})
	}
}

// With malware, there is no new scan: the file is rejected.
func TestANewScanDoesNotHideAFinding(t *testing.T) {
	e := setup(t, "clamav, second", "")
	e.policy(strings.Replace(document("clamav, second"), "suspicious: review", "suspicious: deny", 2))
	sub := e.file(nil, "clamav", "second")
	e.scan("second", "SUSPICIOUS")
	for range 3 { // the attempts of the other one
		if _, err := e.Queue.Fail(t.Context(), e.take("clamav"), "x", worker); err != nil {
			t.Fatal(err)
		}
	}
	e.state(sub, "INSPECTION_FAILED")
	e.in(func(tx pgx.Tx) error {
		if err := queue.AddScans(t.Context(), tx, sub, []string{"clamav", "second"}); err != nil {
			return err
		}
		return workflow.Move(t.Context(), tx, workflow.Step{Source: audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Source: "i"}, CorrelationID: "c"}, Submission: sub, To: workflow.Quarantined})
	})
	e.scan("second", "CLEAN")
	e.scan("clamav", "CLEAN")
	e.state(sub, "REJECTED")
}

// With a damaged policy nothing can be decided. The result is then not stored either, so the scan is tried again.
func TestAllOrNothing(t *testing.T) {
	e := setup(t, "clamav", "")
	sub := e.file(nil, "clamav")
	h := e.take("clamav")
	e.policy("damaged")
	if err := e.Submit(t.Context(), h, result("CLEAN"), worker); err == nil {
		t.Fatal("no error with a damaged policy")
	}
	e.state(sub, "INSPECTING")
	if got := text(t, e.DB, "SELECT status || (SELECT count(*) FROM evidence) FROM jobs"); got != "running0" {
		t.Errorf("the job and its results: %s", got)
	}
}

// A file can have many findings. The audit trail names a few, and the evidence has all of them.
func TestManyFindings(t *testing.T) {
	e := setup(t, "clamav", "")
	e.file(nil, "clamav")
	if err := e.Submit(t.Context(), e.take("clamav"), result("MALICIOUS", "a", "b", "c", "d", "e", "f"), worker); err != nil {
		t.Fatal(err)
	}
	if got := text(t, e.DB, "SELECT details->>'findings' FROM audit_events WHERE action = 'submission.scan'"); got != `["a", "b", "c", "d", "e"]` {
		t.Errorf("audit trail: %s", got)
	}
	if got := text(t, e.DB, "SELECT jsonb_array_length(findings) FROM evidence"); got != "6" {
		t.Errorf("evidence: %s", got)
	}
}

// The audit trail says what the findings are about, each type once, also if only a later finding has it.
func TestTypesOfFindings(t *testing.T) {
	e := setup(t, "clamav", "")
	e.file(nil, "clamav")
	r := result("SUSPICIOUS", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j")
	for i, kind := range []string{"export-control", "malware", "malware", "export-control", "malware", "internal", "p", "q", "one too many", "malware"} {
		r.Findings[i].Type = kind
	}
	if err := e.Submit(t.Context(), e.take("clamav"), r, worker); err != nil {
		t.Fatal(err)
	}
	if got := text(t, e.DB, "SELECT details->>'finding_types' FROM audit_events WHERE action = 'submission.scan'"); got != `["export-control", "malware", "internal", "p", "q"]` {
		t.Errorf("audit trail: %s", got)
	}
	if got := text(t, e.DB, "SELECT findings->0->>'type' || (findings->8->>'type') FROM evidence"); got != "export-controlone too many" {
		t.Errorf("evidence: %s", got)
	}
}
