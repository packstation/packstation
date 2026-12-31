package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
)

var operator = audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"}

func save(t *testing.T, db *pgxpool.Pool, document string, replaces int, by audit.Source) (v Version, err error) {
	t.Helper()
	err = pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		v, err = Save(t.Context(), tx, document, replaces, by)
		return err
	})
	return v, err
}

func TestSave(t *testing.T) {
	db := dbtest.New(t)
	if _, err := Current(t.Context(), db); err == nil {
		t.Error("a policy in an empty database")
	}
	for range 2 { // the second time, there is one
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Init(t.Context(), tx, operator) }); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := Current(t.Context(), db); err != nil || v.Name() != "policy-1" || v.SavedBy != nil || v.Document != First {
		t.Fatalf("first policy: %+v, %v", v, err)
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')"); err != nil {
		t.Fatal(err)
	}
	ada := audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Ada", Source: "https://login.example.com"}, CorrelationID: "c"}
	document := head + "# why: see the ticket\n"
	if v, err := save(t, db, document, 1, ada); err != nil || v.Number != 2 || v.Document != document || v.SavedBy == nil || v.SavedBy.Name != "Ada" || v.SavedBy.Source == "" || v.SavedBy.Source == "Ada" {
		t.Fatalf("second policy: %+v, %v", v, err)
	}
	for replaces, want := range map[int]error{0: ErrOutdated, 1: ErrOutdated, 3: ErrOutdated, -1: ErrOutdated} {
		if _, err := save(t, db, head, replaces, ada); !errors.Is(err, want) {
			t.Errorf("replacing %d: %v", replaces, err)
		}
	}
	var invalid *InvalidError
	if _, err := save(t, db, "default: allow\n", 2, ada); !errors.As(err, &invalid) {
		t.Errorf("an invalid document: %v", err)
	}

	for number := 2; number < 12; number++ { // of two saves at once, one is refused
		errs := make(chan error, 2)
		for i := range 2 {
			go func() { _, err := save(t, db, fmt.Sprintf("%s# %d %d\n", head, number, i), number, ada); errs <- err }()
		}
		if a, b := <-errs, <-errs; (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), ErrOutdated) {
			t.Fatalf("two at once: %v and %v", a, b)
		}
	}
	v, err := Current(t.Context(), db)
	if err != nil || v.Number != 12 {
		t.Errorf("in force: %+v, %v", v, err)
	}
	events, err := audit.List(t.Context(), db, audit.Filter{Action: "policy.save"}, nil, 100)
	if err != nil || len(events) != 12 || events[0].Details["policy_version"] != "policy-12" {
		t.Errorf("%d events, %v", len(events), err)
	}
	if _, err := db.Exec(t.Context(), "UPDATE policy_versions SET document = ''"); err == nil {
		t.Error("the server can change a saved version")
	}
}

func TestPreview(t *testing.T) {
	db := dbtest.New(t)
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now()
	run("INSERT INTO sources (issuer, prefix, claim) VALUES ('i', '', '')")
	run("INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')")
	run("INSERT INTO policy_versions (version, document) VALUES (1, $1)", First)
	evaluate := func(id, sub string, forRelease bool, when time.Time, evidence ...string) {
		t.Helper()
		run(`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			VALUES ($1, $2, $3, 1, $4, '{}', '{}', '{central}', 'REQUIRE_APPROVAL', 'default', $5, 86400)`, id, sub, forRelease, strings.Repeat("a", 64), when)
		for _, e := range evidence {
			run("INSERT INTO evaluation_evidence (evaluation_id, evidence_id) VALUES ($1, $2)", id, e)
		}
	}
	// add makes a file with one result per verdict. The scanners are clamav, then second. "+gap" is a scan that was not complete.
	add := func(id, state, audience string, age time.Duration, verdicts ...string) {
		t.Helper()
		run(`INSERT INTO submissions (id, uploader, uploader_groups, uploader_groups_unknown, filename, requested_audience, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, 'usr_1', '{staff}', $1 = 'failed', 'f', nullif($2, '')::jsonb, '{central}', now(), $3, now())`, id, audience, state)
		var evidence []string
		for i, v := range verdicts {
			scanner := []string{"clamav", "second"}[i]
			e := fmt.Sprintf("evd_%s_%d", id, i)
			gaps := []string{}
			v, gap := strings.CutSuffix(v, "+gap")
			if gap {
				gaps = append(gaps, "macros")
			}
			run("INSERT INTO jobs (id, submission_id, uploader, kind, scanner) SELECT $1, id, uploader, 'scan', $3 FROM submissions WHERE id = $2", "job_"+e, id, scanner)
			run(`INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, signature_time, started_at, finished_at)
				VALUES ($1, $2, $3, '[]', $6, $4, 1, '1', $5, $5, $5)`, e, "job_"+e, v, strings.Repeat("a", 64), at.Add(-age), gaps)
			evidence = append(evidence, e)
		}
		evaluate("evl_before_"+id, id, false, at.Add(time.Hour)) // by a clock that was ahead
		evaluate("evl_"+id, id, false, at.Add(-age), evidence...)
	}
	research := `{"uploader": false, "users": [], "groups": ["research"]}`
	add("automatic", "PENDING_RELEASE", research, time.Hour, "CLEAN", "CLEAN")
	add("failed", "RELEASE_FAILED", research, time.Hour, "CLEAN")
	add("nobody", "PENDING_RELEASE", "", time.Hour, "CLEAN")
	add("external", "PENDING_RELEASE", `{"uploader": true, "users": [], "groups": ["external"]}`, time.Hour, "CLEAN")
	add("second", "PENDING_RELEASE", research, time.Hour, "CLEAN", "SUSPICIOUS")
	add("gap", "PENDING_RELEASE", research, time.Hour, "SUSPICIOUS+gap")
	add("old", "PENDING_RELEASE", research, 100*time.Hour, "CLEAN")
	add("released", "RELEASED", research, time.Hour, "CLEAN")
	add("rejected", "REJECTED", research, time.Hour, "CLEAN")
	add("inspecting", "INSPECTING", research, time.Hour)
	// The one of a release attempt does not count.
	evaluate("evl_attempt", "automatic", true, at)

	p := parse(t, head+`rules:
  - {name: a, from: {groups: [staff]}, to: {groups: [research], destinations: [central]}, action: release}
  - {name: b, to: {groups: [external]}, action: deny}
`)
	got, err := p.Preview(t.Context(), db, at)
	want := map[Outcome]int{AllowAutomatic: 2, RequireApproval: 2, Deny: 2, Indeterminate: 1}
	if err != nil || !maps.Equal(got.Outcomes, want) || got.ScanAgain != 1 {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
	// A rule does not release content that was refused before.
	run("INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_1', 'automatic', repeat('b', 64), 1, 'k1'), ('obj_2', 'failed', repeat('c', 64), 1, 'k2')")
	run("INSERT INTO refused_contents (digest) VALUES (repeat('b', 64)), (repeat('d', 64))")
	got, err = p.Preview(t.Context(), db, at)
	if want := (map[Outcome]int{AllowAutomatic: 1, RequireApproval: 3, Deny: 2, Indeterminate: 1}); err != nil || !maps.Equal(got.Outcomes, want) {
		t.Errorf("refused content: got %v, %v, want %v", got, err, want)
	}
	dbtest.AsOwner(t, db, "DELETE FROM refused_contents")
	guests := parse(t, head+`rules:
  - {name: a, to: {groups: [research], destinations: [central]}, action: release}
  - {name: b, from: {groups: [guests]}, action: deny}
`)
	got, err = guests.Preview(t.Context(), db, at)
	if want := (map[Outcome]int{AllowAutomatic: 1, RequireApproval: 4, Deny: 1, Indeterminate: 1}); err != nil || !maps.Equal(got.Outcomes, want) || got.ScanAgain != 1 {
		t.Errorf("unknown groups: got %v, %v, want %v", got, err, want)
	}
	got, err = parse(t, strings.Replace(head, "suspicious: deny", "suspicious: review", 1)).Preview(t.Context(), db, at)
	if want := (map[Outcome]int{AllowAutomatic: 0, RequireApproval: 5, Deny: 1, Indeterminate: 1}); err != nil || !maps.Equal(got.Outcomes, want) || got.ScanAgain != 1 {
		t.Errorf("only the gap is denied: got %v, %v, want %v", got, err, want)
	}
	got, err = parse(t, strings.Replace(head, "default: review", "default: deny", 1)).Preview(t.Context(), db, at)
	if want := (map[Outcome]int{AllowAutomatic: 0, RequireApproval: 0, Deny: 6, Indeterminate: 1}); err != nil || !maps.Equal(got.Outcomes, want) || got.ScanAgain != 1 {
		t.Errorf("deny everything: got %v, %v, want %v", got, err, want)
	}
	// With a second provider in use, a rule for all does not release a file, and one for a group does.
	forAll := parse(t, head+"rules: [{name: a, to: {groups: [research], destinations: [central]}, action: release}]\n")
	for other, want := range map[string]map[Outcome]int{
		"NULL": {AllowAutomatic: 2, RequireApproval: 3, Deny: 1, Indeterminate: 1},
		"''":   {AllowAutomatic: 0, RequireApproval: 5, Deny: 1, Indeterminate: 1},
	} {
		run("INSERT INTO sources (issuer, prefix, claim) VALUES ('j', 'j:', " + other + ") ON CONFLICT (issuer) DO UPDATE SET claim = excluded.claim")
		if got, err := forAll.Preview(t.Context(), db, at); err != nil || !maps.Equal(got.Outcomes, want) {
			t.Errorf("a rule for all, claim of the second provider %s: got %v, %v, want %v", other, got, err, want)
		}
		if got, err := p.Preview(t.Context(), db, at); err != nil || got.Outcomes[AllowAutomatic] != 2 {
			t.Errorf("a rule for a group, claim of the second provider %s: got %v, %v", other, got, err)
		}
	}
	// Nothing is automatic for files of a provider that is not in use.
	run("UPDATE sources SET claim = NULL")
	got, err = p.Preview(t.Context(), db, at)
	if want := (map[Outcome]int{AllowAutomatic: 0, RequireApproval: 4, Deny: 2, Indeterminate: 1}); err != nil || !maps.Equal(got.Outcomes, want) || got.ScanAgain != 1 {
		t.Errorf("not in use: got %v, %v, want %v", got, err, want)
	}
	if v, err := Current(t.Context(), db); err != nil || v.Number != 1 {
		t.Errorf("a preview saved something: %+v, %v", v, err)
	}
}

// A deny rule for one group also counts files for a group with a member in common, and no others.
func TestPreviewKnowsTheMembers(t *testing.T) {
	db := dbtest.New(t)
	for _, sql := range []string{
		"INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')",
		"INSERT INTO groups (id, name, seen) VALUES ('grp_1', 'local:a', true), ('grp_2', 'local:b', true), ('grp_3', 'local:c', true)",
		"INSERT INTO group_members (id, group_name, user_id) VALUES ('mbr_1', 'local:a', 'usr_1'), ('mbr_2', 'local:b', 'usr_1')",
		`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_changed_at)
			SELECT 'sub_' || g, 'usr_1', '{}', 'f', jsonb_build_object('uploader', false, 'users', '[]'::jsonb, 'groups', jsonb_build_array(g)), '{central}', now(), 'PENDING_RELEASE', now()
			FROM unnest(ARRAY['local:b', 'local:c', 'research']) g`,
		"INSERT INTO policy_versions (version, document) VALUES (1, '')",
		"INSERT INTO jobs (id, submission_id, uploader, kind, scanner) SELECT 'job_' || id, id, uploader, 'scan', 'clamav' FROM submissions",
		`INSERT INTO evidence (id, job_id, verdict, findings, coverage_gaps, digest, bytes, adapter_version, signature_time, started_at, finished_at)
			SELECT 'evd_' || id, 'job_' || id, 'CLEAN', '[]', '{}', repeat('a', 64), 1, '1', now(), now(), now() FROM submissions`,
		`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_' || id, id, false, 1, repeat('a', 64), '{}', '{}', '{central}', 'REQUIRE_APPROVAL', 'default', now(), 86400 FROM submissions`,
		"INSERT INTO evaluation_evidence (evaluation_id, evidence_id) SELECT 'evl_' || id, 'evd_' || id FROM submissions",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	p := parse(t, head+"rules: [{name: r, to: {groups: [local:a, local:unknown]}, action: deny}]\n")
	if got, err := p.Preview(t.Context(), db, time.Now()); err != nil || got.Outcomes[Deny] != 1 || got.Outcomes[RequireApproval] != 2 {
		t.Errorf("got %v, %v, want one of three files denied", got, err)
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO sources (issuer, prefix, claim) VALUES ('i', '', '')"); err != nil { // otherwise no rule releases a file
		t.Fatal(err)
	}
	const fast = "rules: [{name: fast, to: {groups: [research], destinations: [central]}, action: release}"
	for rules, want := range map[string]int{
		fast + "]\n": 1,
		fast + ", {name: no, from: {groups: ['ldap:0f8fad5b-d9cb-469f-a165-70867728950e']}, action: deny}]\n": 0,
	} {
		if got, err := parse(t, head+rules).Preview(t.Context(), db, time.Now()); err != nil || got.Outcomes[AllowAutomatic] != want || got.Outcomes[RequireApproval] != 3-want {
			t.Errorf("%s: got %v, %v, want %d released", rules, got, err, want)
		}
	}
}

// A new installation can save its policy before the groups of the directory are known, but only with IDs that a group can have.
func TestDirectoryGroupsInThePolicy(t *testing.T) {
	db := dbtest.New(t)
	const uuid = "ldap:0f8fad5b-d9cb-469f-a165-70867728950e"
	for name, ok := range map[string]bool{
		"ldap:S-1-5-21-1004336348-1177238915-682003330-1104": true, uuid: true, "ldap:S-1-5-21-0-0-0-513": true,
		"ldap:S-1-5-32-544": false, "ldap:S-1-5-21-1-2-3": false, "ldap:S-1-5-21-1-2-3-4-5": false, "ldap:S-1-5-21-1-2-03-4": false, "ldap:S-1-1-0": false,
		"ldap:s-1-5-21-1-2-3-1104": false, strings.ToUpper(uuid): false, "ldap:0F8FAD5B-D9CB-469F-A165-70867728950E": false, "ldap:0f8fad5bd9cb469fa16570867728950e": false,
		"ldap:Guests": false, "ldap:": false, "ldap: " + uuid[5:]: false, uuid + " ": false, "ldap:cn=guests,dc=example,dc=org": false, "Ldap:" + uuid[5:]: false,
	} {
		_, err := Check(t.Context(), db, head+fmt.Sprintf("rules: [{name: no, from: {groups: [%q]}, action: deny}]\n", name))
		if e := new(InvalidError); ok && err != nil || !ok && (!errors.As(err, &e) || len(e.Problems) != 1 || e.Problems[0].Field != "rules[0].from.groups[0]") {
			t.Errorf("%q: %v", name, err)
		}
	}

	const other, replaced = "ldap:0f8fad5b-d9cb-469f-a165-70867728950f", "ldap:0f8fad5b-d9cb-469f-a165-70867728950d"
	for _, sql := range []string{
		"INSERT INTO sources (issuer, prefix, former_prefix, directory) VALUES ('d', 'ldap:', NULL, true), ('old', NULL, 'ldap:', true)",
		"INSERT INTO groups (id, name, seen, directory) VALUES ('grp_1', '" + other + "', true, 'd'), ('grp_4', '" + replaced + "', true, 'old')",
		"INSERT INTO groups (id, name, seen) VALUES ('grp_2', 'local:a', true), ('grp_3', 'local:b', true)",
		"INSERT INTO group_members (id, group_name, member_group) VALUES ('mbr_1', 'local:a', '" + replaced + "'), ('mbr_2', 'local:b', '" + other + "')",
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	p := parse(t, head+fmt.Sprintf(`rules: [
		{name: one, from: {groups: [%q, %q]}, to: {groups: [staff, %q]}, action: deny},
		{name: two, to: {groups: ["local:a", "local:b"]}, action: deny},
		{name: three, from: {groups: [%q]}, to: {groups: [staff], destinations: [central]}, action: release}]`, uuid, other, uuid, uuid))
	got, err := p.Preview(t.Context(), db, now)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := json.Marshal(got.UnknownGroups)
	if alone, err := p.UnknownGroups(t.Context(), db); err != nil || !reflect.DeepEqual(alone, got.UnknownGroups) {
		t.Errorf("without a preview: %+v, %v", alone, err)
	}
	if want := `[{"rule":"one","group":"` + uuid + `","member":null,"reason":"unknown"},{"rule":"two","group":"local:a","member":"` + replaced + `","reason":"previous_directory"}]`; string(list) != want {
		t.Errorf("got %+v, %v, want %v", got, err, want)
	}
}

func TestPreviewOfNothing(t *testing.T) {
	db := dbtest.New(t)
	if got, err := parse(t, First).Preview(t.Context(), db, now); err != nil || len(got.Outcomes) != 4 || got.Outcomes[Deny] != 0 || got.ScanAgain != 0 || got.UnknownGroups == nil {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestSaveOfTheSame(t *testing.T) {
	db := dbtest.New(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	events := func() (n int) {
		if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'policy.save'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	strict := strings.Replace(head, "default: review", "default: deny", 1)
	steps := []struct {
		name, document             string
		replaces, number, settings int
	}{
		{"other settings", strict, 1, 2, 2},
		{"the same document", strict, 2, 2, 2},
		{"again, the answer was lost", strict, 1, 2, 2},
		{"a comment", strict + "# why\n", 2, 3, 2},
		{"another comment", "# why\n" + strict, 3, 4, 2},
		{"the settings of the first one", First, 4, 5, 5},
		{"releases to oneself", First + "releaseToSelf: true\n", 5, 6, 6},
		{"downloads in a group too", First + "releaseToSelf: true\nreleaserInGroupCanDownload: true\n", 6, 7, 7},
	}
	before := events()
	for _, s := range steps {
		if v, err := save(t, db, s.document, s.replaces, operator); err != nil || v.Number != s.number || v.Settings != s.settings || v.Document != s.document {
			t.Errorf("%s: %+v, %v", s.name, v, err)
		}
	}
	if n := events() - before; n != 6 {
		t.Errorf("%d events for 6 new versions", n)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, _, err := Skip(t.Context(), tx, 100); return err }); err != nil {
		t.Fatal(err)
	}
	if v, err := Current(t.Context(), db); err != nil || v.Number != 107 || v.Settings != 107 {
		t.Errorf("after a restore: %+v, %v", v, err)
	}
}

// A save waits for the decisions that are being made with the policy in force, but not for ever.
func TestSaveWaitsForDecisions(t *testing.T) {
	defer func(d string) { saveWait = d }(saveWait)
	saveWait = "300ms"
	db := dbtest.New(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	decision, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := InForce(t.Context(), decision); err != nil || v.Number != 1 {
		t.Fatalf("%+v, %v", v, err)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { _, err := InForce(t.Context(), tx); return err }); err != nil {
		t.Errorf("another decision at the same time: %v", err)
	}
	start := time.Now()
	if _, err := save(t, db, head, 1, operator); !errors.Is(err, ErrBusy) || time.Since(start) > 20*time.Second {
		t.Errorf("during a decision: %v after %v", err, time.Since(start))
	}
	saveWait = "10s"
	saved := make(chan error)
	go func() { _, err := save(t, db, head, 1, operator); saved <- err }()
	select {
	case err := <-saved:
		t.Errorf("the save did not wait: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := decision.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Errorf("after the decision: %v", err)
	}
	if v, err := Current(t.Context(), db); err != nil || v.Number != 2 {
		t.Errorf("in force: %+v, %v", v, err)
	}
}
