package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
)

const policyPath = "/api/v1/policy"

func TestReadPolicy(t *testing.T) {
	s := newScanning(t)
	document := byHand + "# a comment\n"
	s.exec("INSERT INTO policy_versions (version, document, created_by) SELECT max(version) + 1, $1, $2 FROM policy_versions", document, s.user(admin))
	a := call(t, s, admin, "GET", policyPath, "")
	by, _ := a.body["saved_by"].(map[string]any)
	if a.Code != 200 || a.body["version"] != "policy-"+s.value("SELECT max(version) FROM policy_versions") || a.body["document"] != document || by["name"] != "root" {
		t.Errorf("%d %s", a.Code, a.Body)
	}
	s.policy(byHand)
	if a := call(t, s, admin, "GET", policyPath, ""); a.Code != 200 || a.body["saved_by"] != nil || a.body["document"] != byHand {
		t.Errorf("saved by nobody: %d %s", a.Code, a.Body)
	}
	for _, who := range []string{"ada:staff", "bob:leads"} {
		expect(t, who+" reads", call(t, s, who, "GET", policyPath, ""), 403, "forbidden")
		expect(t, who+" previews", call(t, s, who, "POST", policyPath+"/preview", byHand), 403, "forbidden")
	}
}

func TestPreviewPolicy(t *testing.T) {
	s := newScanning(t)
	preview := func(document string) string {
		t.Helper()
		a := call(t, s, admin, "POST", policyPath+"/preview", document)
		expect(t, "preview", a, 200, "")
		of := a.body["outcomes"].(map[string]any)
		return fmt.Sprint("automatic ", of["ALLOW_AUTOMATIC"], ", approval ", of["REQUIRE_APPROVAL"], ", deny ", of["DENY"], ", indeterminate ", of["INDETERMINATE"], ", again ", a.body["scan_again"])
	}
	fast := byHand + "rules: [{name: fast, to: {groups: [staff], users: true, uploader: true, destinations: [central]}, action: release}]\n"
	other := strings.Replace(byHand, "}}", "}, other: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}}", 1)
	if got := preview(fast); got != "automatic 0, approval 0, deny 0, indeterminate 0, again 0" {
		t.Errorf("without files: %s", got)
	}

	s.policy(fast)
	byRule := s.stored()
	s.scan("CLEAN")
	s.policy(byHand)
	waiting, failed := s.waiting("CLEAN"), s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", failed, `{"uploader":true}`, ""), 202, "")
	s.exec("UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	s.exec("UPDATE submissions SET state = 'RELEASE_FAILED' WHERE state = 'RELEASING'")
	restored := s.waiting("CLEAN")
	s.exec("UPDATE submissions SET before_restore = true WHERE id = $1", restored)
	s.publish("released", "data", toStaff, "") // it does not wait

	count := func() string {
		return s.value("SELECT concat_ws(' ', (SELECT count(*) FROM evaluations), (SELECT count(*) FROM jobs), (SELECT count(*) FROM policy_versions), (SELECT count(*) FROM audit_events), (SELECT string_agg(state, ' ' ORDER BY id) FROM submissions))")
	}
	before := count()
	for _, tt := range []struct{ name, document, want string }{
		{"by hand", byHand, "automatic 0, approval 4, deny 0, indeterminate 0, again 0"},
		// A person has decided about one of the others, and one is from before a restore.
		{"automatic", fast, "automatic 2, approval 2, deny 0, indeterminate 0, again 0"},
		{"deny", strings.Replace(byHand, "default: review", "default: deny", 1), "automatic 0, approval 0, deny 4, indeterminate 0, again 0"},
		{"another scanner", other, "automatic 0, approval 0, deny 0, indeterminate 4, again 4"},
		{"new signatures", strings.Replace(byHand, "48h", "1ns", 1), "automatic 0, approval 0, deny 0, indeterminate 4, again 4"},
	} {
		if got := preview(tt.document); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
	if after := count(); after != before {
		t.Errorf("a preview changed something: %s, before %s", after, before)
	}

	// What the preview said is what happens to each file.
	s.policy(fast)
	expect(t, "release", s.release("bob:leads", waiting, toStaff, ""), 409, "evaluation_outdated")
	expect(t, "release", s.release("bob:leads", restored, toStaff, ""), 409, "evaluation_outdated")
	for _, id := range []string{failed, byRule} {
		expect(t, "retry", s.retry("bob:leads", id), 409, "evaluation_outdated")
	}
	if got := s.state(waiting) + " " + s.state(byRule) + " " + s.state(restored) + " " + s.state(failed); got != "RELEASING RELEASING PENDING_RELEASE PENDING_RELEASE" {
		t.Errorf("with the new policy: %s", got)
	}
	if f := s.read("bob:leads", failed); f["state_reason"] != "A person has decided about this file before, so a person decides again." {
		t.Errorf("reason: %v", f["state_reason"])
	}
	if n := s.value("SELECT count(*) FROM authorizations z JOIN evaluations v ON v.id = z.evaluation_id WHERE v.submission_id = $1 AND z.policy_rule IS NOT NULL", failed); n != "0" {
		t.Errorf("a rule released a file about which a person had decided")
	}
}

// The preview names the files that a policy affects, to those who find them in the list of files too.
func TestPreviewNamesTheFiles(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	const odd = `"><b>50% \\ ünï 文件 'a'.zip`
	hers := s.waiting("CLEAN")
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET filename = $2 WHERE id = $1", hers, odd)
	s.grant("submitter", "finance", "")
	foreign := s.upload("carl:finance", "other", toStaff)
	s.scan("CLEAN")
	s.grant("submitter", "limited", "")
	own := s.upload("lea:policy,limited", "her own", toStaff)
	s.scan("CLEAN")
	refused := s.waiting("CLEAN") // it waits with every policy that rejects nothing
	s.exec("UPDATE submissions SET before_restore = true WHERE id = $1", refused)
	s.publish("released", "data", toStaff, "") // it does not wait

	for i, id := range []string{own, foreign, hers, refused} { // the order of the uploads, not the one of the IDs
		dbtest.AsOwner(t, s.db, "UPDATE submissions SET created_at = now() - make_interval(hours => $2) WHERE id = $1", id, 10-i)
	}
	names := map[string]string{hers: "hers", foreign: "foreign", own: "own", refused: "restored"}

	s.grant(customRole(t, s, access.PolicyManage), "policy", "")
	s.grant("releaser", "limited", `,"uploads_from":{"groups":["staff"]}`)
	account := func(name string, roles ...string) (token string) {
		t.Helper()
		id := newAccount(t, s, name)
		for _, role := range roles {
			expect(t, "grant", call(t, s, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"user_id":%q,%s}`, id, role)), 201, "")
		}
		_, token = newToken(t, s, id, "")
		return token
	}
	manage := `"role":"` + customRole(t, s, access.PolicyManage) + `"`
	robot, blind := account("robot", manage, `"role":"releaser","uploads_from":{"groups":["staff"]}`), account("blind", manage)
	list := func(who, document string) string {
		t.Helper()
		a := call(t, s, who, "POST", policyPath+"/preview", document)
		expect(t, who, a, 200, "")
		of := a.body["outcomes"].(map[string]any)
		got := fmt.Sprint(of["DENY"], " ", of["ALLOW_AUTOMATIC"], " ", a.body["scan_again"])
		files, there := a.body["files"].(map[string]any)
		if !there {
			return got + ", no files"
		}
		for _, kind := range []string{"rejected", "released", "scan_again"} {
			got += ", " + kind
			for _, f := range files[kind].([]any) {
				f := f.(map[string]any)
				id := f["id"].(string)
				got += " " + names[id]
				if id == hers && f["filename"] != odd {
					t.Errorf("%s: filename %q", who, f["filename"])
				}
				if at := s.read("bob:leads", id)["created_at"]; f["created_at"] != at {
					t.Errorf("%s, %s: time %v, want %v", who, names[id], f["created_at"], at)
				}
			}
		}
		return got
	}
	var (
		rejects  = strings.Replace(byHand, "default: review", "default: deny", 1)
		releases = byHand + "rules: [{name: fast, to: {groups: [staff], users: true, uploader: true, destinations: [central]}, action: release}]\n"
		again    = strings.Replace(byHand, "48h", "1ns", 1)
	)
	for _, tt := range []struct{ name, who, document, want string }{
		{"rejects", "bob:policy,leads", rejects, "4 0 0, rejected own foreign hers restored, released, scan_again"},
		{"releases", "bob:policy,leads", releases, "0 3 0, rejected, released own foreign hers, scan_again"},
		{"scans again", "bob:policy,leads", again, "0 0 4, rejected, released, scan_again own foreign hers restored"},
		{"changes nothing", "bob:policy,leads", byHand, "0 0 0, rejected, released, scan_again"},
		{"admin", admin, releases, "0 3 0, rejected, released own foreign hers, scan_again"},
		// The numbers are always complete.
		{"limit", "bob:policy,limited", rejects, "4 0 0, rejected hers restored, released, scan_again"},
		{"limit and own", "lea:policy,limited", releases, "0 3 0, rejected, released own hers, scan_again"},
		{"no right to see files", "bob:policy", rejects, "4 0 0, no files"},
		{"only own files", "carl:policy,finance", rejects, "4 0 0, no files"},
		{"service account", robot, rejects, "4 0 0, rejected hers restored, released, scan_again"},
		{"service account without the right to see files", blind, rejects, "4 0 0, no files"},
	} {
		if got := list(tt.who, tt.document); got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
}

// The evaluation of many files takes a while. The names need the rights that the user has afterwards.
func TestRightsEndDuringThePreview(t *testing.T) {
	const revoke = "DELETE FROM grants WHERE group_name = "
	for name, tt := range map[string]struct {
		change string
		status int
		code   string
		files  any
	}{
		"nothing happens":          {"SELECT", 200, "", "1"},
		"no right to see files":    {revoke + "'some'", 200, "", nil},
		"the limit has other ones": {"WITH old AS (" + revoke + "'some') INSERT INTO grants (id, role, group_name, from_groups, from_users) VALUES ('grt_new', 'releaser', 'some', '{finance}', '{}')", 200, "", "0"},
		"no right to the policy":   {revoke + "'policy'", 403, "forbidden", nil},
		"blocked":                  {"UPDATE users SET blocked_at = now() WHERE name = 'kim'", 401, "unauthenticated", nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.policy(byHand)
			s.waiting("CLEAN")
			s.grant(customRole(t, s, access.PolicyManage), "policy", "")
			s.grant("releaser", "some", `,"uploads_from":{"groups":["staff"]}`)
			call(t, s, "kim:policy,some", "GET", "/api/v1/me", "")
			cfg := s.db.Config().ConnConfig
			cfg.User += "_owner"
			owner, err := pgx.ConnectConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
			if _, err := owner.Exec(t.Context(), "BEGIN; LOCK TABLE jobs"); err != nil { // the evaluation has to wait
				t.Fatal(err)
			}
			var a answer
			var request sync.WaitGroup
			request.Go(func() {
				a = call(t, s, "kim:policy,some", "POST", policyPath+"/preview", strings.Replace(byHand, "default: review", "default: deny", 1))
			})
			for s.value("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") == "0" {
				time.Sleep(5 * time.Millisecond)
			}
			s.exec(tt.change)
			if _, err := owner.Exec(t.Context(), "COMMIT"); err != nil {
				t.Fatal(err)
			}
			request.Wait()
			expect(t, "preview", a, tt.status, tt.code)
			files, there := a.body["files"].(map[string]any)
			if there != (tt.files != nil) {
				t.Fatalf("files: %v", a.body["files"])
			}
			if there && fmt.Sprint(len(files["rejected"].([]any))) != tt.files {
				t.Errorf("rejected: %v, want %v", files["rejected"], tt.files)
			}
		})
	}
}

// A file can be released or withdrawn after the evaluation. Then the policy does not affect it any more.
func TestPreviewOfAFileThatIsGone(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	waits, gone := s.waiting("CLEAN"), s.waiting("CLEAN")
	token, err := tokens{}.Verify(t.Context(), "bob:leads")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := access.Identify(t.Context(), s.db, token, false)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "cancel", call(t, s, "ada:staff", "POST", submissions+"/"+gone+"/cancel", ""), 200, "")
	files, err := (&api{Options{Submissions: s.files}}).affected(t.Context(), bob, &policy.Preview{Affected: map[policy.Next][]string{policy.Reject: {waits, gone, "sub_removed"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(files.Rejected) != 1 || files.Rejected[0].ID != waits {
		t.Errorf("rejected: %v, want only %s", files.Rejected, waits)
	}
}

// Each list has the oldest hundred that somebody can see, also if there are many older ones that they cannot.
func TestPreviewOfManyFiles(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	id := s.waiting("CLEAN")
	copies := func(prefix, group string, n, days int) { // the last one is the oldest
		t.Helper()
		s.exec(`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_audience, requested_destinations, created_at, state, state_changed_at)
			SELECT $2 || to_char(n, 'FM000'), uploader, ARRAY[$3], 'file ' || n, requested_audience, requested_destinations, created_at - make_interval(days => $5, mins => n), state, state_changed_at
			FROM submissions, generate_series(1, $4) n WHERE id = $1`, id, prefix, group, n, days)
		s.exec(`INSERT INTO evaluations (id, submission_id, for_release, policy_version, digest, uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after)
			SELECT 'evl_' || s.id, s.id, false, policy_version, digest, s.uploader_groups, group_members, destinations, outcome, reason_code, evaluated_at, expire_after
			FROM submissions s, evaluations v WHERE v.submission_id = $1 AND starts_with(s.id, $2)`, id, prefix)
		s.exec(`INSERT INTO evaluation_evidence SELECT n.id, e.evidence_id FROM evaluations n, evaluation_evidence e JOIN evaluations v ON v.id = e.evaluation_id
			WHERE v.submission_id = $1 AND starts_with(n.id, 'evl_' || $2)`, id, prefix)
	}
	copies("sub_a", "finance", 101, 1)
	copies("sub_b", "legal", 120, 2)
	s.grant(customRole(t, s, access.PolicyManage), "policy", "")
	s.grant("releaser", "limited", `,"uploads_from":{"groups":["finance"]}`)
	for _, tt := range []struct{ who, first, last string }{
		{"bob:policy,leads", "sub_b120", "sub_b021"},
		{"bob:policy,limited", "sub_a101", "sub_a002"},
	} {
		a := call(t, s, tt.who, "POST", policyPath+"/preview", strings.Replace(byHand, "default: review", "default: deny", 1))
		expect(t, tt.who, a, 200, "")
		files := a.body["files"].(map[string]any)["rejected"].([]any)
		if n := a.body["outcomes"].(map[string]any)["DENY"]; n != 222.0 || len(files) != 100 {
			t.Fatalf("%s: %v files, %d in the list", tt.who, n, len(files))
		}
		if first, last := files[0].(map[string]any)["id"], files[99].(map[string]any)["id"]; first != tt.first || last != tt.last {
			t.Errorf("%s: from %v to %v", tt.who, first, last)
		}
	}
}

func TestPreviewOfADocumentThatIsNotAPolicy(t *testing.T) {
	s := newScanning(t)
	for name, tt := range map[string]struct{ document, field string }{
		"empty":               {"", ""},
		"json":                {`{"a":`, ""},
		"a wrong setting":     {strings.Replace(byHand, "default: review", "default: release", 1), "default"},
		"an unknown one":      {byHand + "more: 1\n", ""},
		"a wrong group":       {byHand + "rules: [{name: r, to: {groups: ['local:none']}, action: deny}]\n", "rules[0].to.groups[0]"},
		"a wrong destination": {byHand + "rules: [{name: r, to: {destinations: [lab]}, action: deny}]\n", "rules[0].to.destinations[0]"},
		"not UTF-8":           {"\xff", ""},
		"NUL":                 {byHand + "rules: [{name: \"\\0\", action: deny}]\n", ""},
	} {
		a := call(t, s, admin, "POST", policyPath+"/preview", tt.document)
		if a.Code != 422 || a.body["code"] != "invalid" || fieldsOf(a) != tt.field {
			t.Errorf("%s: %d %s", name, a.Code, a.Body)
		}
	}
	expect(t, "too large", call(t, s, admin, "POST", policyPath+"/preview", strings.Repeat("#", maxBody+1)), 413, "too_large")
}

// save saves a policy in place of the one in force.
func (s scanning) save(document string) answer {
	s.Helper()
	now := text(call(s.T, s, admin, "GET", policyPath, ""), "version")
	return call(s.T, s, admin, "PUT", policyPath+"?replaces="+now, document)
}

func (s scanning) apply(want int) {
	s.Helper()
	if n, err := s.releases.ApplyPolicy(s.Context()); err != nil || n != want {
		s.Errorf("%d files evaluated, %v, want %d", n, err, want)
	}
}

func progress(a answer) string {
	return fmt.Sprint(a.Code, " ", a.body["version"], " ", a.body["files_to_evaluate"], " ", a.body["files_to_scan"])
}

const (
	fastPolicy = byHand + "rules: [{name: fast, to: {groups: [staff], users: true, uploader: true, destinations: [central]}, action: release}]\n"
	toOne      = `{"uploader":true}`
)

func TestSavePolicy(t *testing.T) {
	s := newScanning(t)
	expect(t, "first", s.save(byHand), 200, "")
	first, commented, ada := s.waiting("CLEAN"), s.waiting("CLEAN"), "ada:staff"
	failed := s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", failed, toOne, ""), 202, "")
	s.exec("UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	s.exec("UPDATE submissions SET state = 'RELEASE_FAILED' WHERE id = $1", failed)
	published, _ := s.publish("released", "data", toStaff, "")
	s.exec("UPDATE submissions SET state_changed_at = '2026-01-01T00:00:00Z' WHERE id IN ($1, $2)", first, failed)
	version := s.value("SELECT max(version) FROM policy_versions")

	for _, tt := range []struct {
		what, who, query, document string
		status                     int
		code                       string
	}{
		{"no version", admin, "", byHand, 400, "bad_request"},
		{"a wrong version", admin, "?replaces=4", byHand, 400, "bad_request"},
		{"a huge version", admin, "?replaces=policy-99999999999999999999", byHand, 400, "bad_request"},
		{"an old version", admin, "?replaces=" + "policy-1", fastPolicy, 409, "policy_outdated"},
		{"a later version", admin, "?replaces=policy-99", fastPolicy, 409, "policy_outdated"},
		{"not a policy", admin, "?replaces=policy-" + version, "default: release\n", 422, "invalid"},
		{"a wrong group", admin, "?replaces=policy-" + version, byHand + "rules: [{name: r, to: {groups: ['local:none']}, action: deny}]\n", 422, "invalid"},
		{"a wrong destination", admin, "?replaces=policy-" + version, byHand + "rules: [{name: r, to: {destinations: [lab]}, action: deny}]\n", 422, "invalid"},
		{"a releaser", "bob:leads", "?replaces=policy-" + version, fastPolicy, 403, "forbidden"},
	} {
		expect(t, tt.what, call(t, s, tt.who, "PUT", policyPath+tt.query, tt.document), tt.status, tt.code)
	}
	for _, kind := range []string{"application/x-www-form-urlencoded", "Multipart/Form-Data; boundary=x"} {
		expect(t, kind, call(t, s, admin, "PUT", policyPath+"?replaces=policy-"+version, fastPolicy, "Content-Type", kind), 400, "bad_request")
	}
	if now := s.value("SELECT max(version) FROM policy_versions"); now != version {
		t.Fatalf("version %s after the refusals, want %s", now, version)
	}

	if a := s.save(byHand + "# why\n"); progress(a) != "200 policy-3 0 0" {
		t.Errorf("only a comment: %s", a.Body)
	}
	s.apply(0)
	expect(t, "release after the comment", s.release("bob:leads", commented, toStaff, ""), 202, "")

	a := s.save(byHand + "rules: [{name: ask, to: {groups: [staff], users: true, destinations: [central]}, action: review}]\n")
	if by := a.body["saved_by"].(map[string]any); progress(a) != "200 policy-4 2 0" || by["name"] != "root" {
		t.Errorf("other settings: %s", a.Body)
	}
	expect(t, "before the evaluation", s.release("bob:leads", first, toStaff, ""), 409, "evaluation_outdated")
	if a := call(t, s, admin, "GET", policyPath, ""); progress(a) != "200 policy-4 1 0" {
		t.Errorf("one is left: %s", a.Body)
	}
	s.apply(1)
	s.apply(0)
	if got := s.state(first) + " " + s.state(failed) + " " + s.status(published); got != "PENDING_RELEASE PENDING_RELEASE active RELEASED" {
		t.Errorf("after the evaluation: %s", got)
	}
	// It waits as before, so its time goes on. The other one has a new state.
	if f := s.read(ada, first); f["state_changed_at"] != "2026-01-01T00:00:00Z" {
		t.Errorf("state_changed_at: %v", f["state_changed_at"])
	}
	if f := s.read(ada, failed); f["state_changed_at"] == "2026-01-01T00:00:00Z" {
		t.Error("the time of a new state is an old one")
	}
	if n := s.value("SELECT count(*) FROM audit_events WHERE submission_id = $1 AND action = 'submission.hold' AND time > now() - interval '1 hour'", first); n != "2" {
		t.Errorf("%s events, want one for each evaluation", n)
	}

	if a := s.save(strings.Replace(byHand, "default: review", "default: deny", 1)); progress(a) != "200 policy-5 2 0" {
		t.Errorf("deny: %s", a.Body)
	}
	s.apply(2)
	if got := s.state(first) + " " + s.state(failed) + " " + s.status(published); got != "REJECTED REJECTED active RELEASED" {
		t.Errorf("after a policy that denies: %s", got)
	}
}

func TestAutomaticReleasesNeedTheRight(t *testing.T) {
	const deny = "{name: no, to: {destinations: [central]}, action: deny}"
	const auto = "{name: yes, from: {groups: [staff]}, to: {groups: [staff], destinations: [central]}, action: release}"
	const who = "olga:officers"
	s := newScanning(t)
	s.grant("security_officer", "officers", "")
	save := func(who, document string) answer {
		t.Helper()
		return call(t, s, who, "PUT", policyPath+"?replaces="+text(call(t, s, admin, "GET", policyPath, ""), "version"), document)
	}
	saved := func() string { return s.value("SELECT max(version) FROM policy_versions") }

	expect(t, "without automatic releases", save(who, byHand+"rules: ["+deny+"]\n"), 200, "")
	before := saved()
	expect(t, "a new automatic rule", save(who, byHand+"rules: ["+deny+", "+auto+"]\n"), 403, "automatic_release")
	expect(t, "an admin", save(admin, byHand+"rules: ["+deny+", "+auto+"]\n"), 200, "")
	expect(t, "only without the deny rule", save(who, byHand+"rules: ["+auto+"]\n"), 403, "automatic_release")
	expect(t, "only a comment", save(who, byHand+"rules: ["+deny+", "+auto+"]\n# why\n"), 403, "automatic_release")
	expect(t, "not valid", save(who, "default: release\n"), 422, "invalid")
	if now := saved(); before != "2" || now != "3" {
		t.Errorf("version %s, then %s after the refusals", before, now)
	}
	refused := s.value("SELECT string_agg(action || ' ' || result || ' ' || details::text, ', ') FROM audit_events WHERE action = 'policy.save' AND result = 'refused'")
	if want := `policy.save refused {"automatic_release": true}`; refused != want+", "+want+", "+want {
		t.Errorf("events: %s", refused)
	}

	automatic := customRole(t, s, access.PolicyManage, access.PolicyAutomaticRelease)
	s.grant(automatic, "officers", "")
	expect(t, "with the right", save(who, byHand+"rules: ["+auto+"]\n"), 200, "")
	expect(t, "take the rule out", save(who, byHand), 200, "")
	s.exec("DELETE FROM grants WHERE role = $1", automatic)
	expect(t, "without the right again", save(who, byHand+"rules: ["+auto+"]\n"), 403, "automatic_release")
}

// The user can take as long as they like to send the document.
func TestTheRightEndsBeforeTheSave(t *testing.T) {
	const who = "olga:officers"
	s := newScanning(t)
	s.grant("security_officer", "officers", "")
	automatic := customRole(t, s, access.PolicyManage, access.PolicyAutomaticRelease)
	s.grant(automatic, "officers", "")
	version := text(call(t, s, admin, "GET", policyPath, ""), "version")
	document := byHand + "rules: [{name: yes, from: {groups: [staff]}, to: {groups: [staff], destinations: [central]}, action: release}]\n"
	r := httptest.NewRequestWithContext(t.Context(), "PUT", policyPath+"?replaces="+version, &late{strings.NewReader(document), func() { s.exec("DELETE FROM grants WHERE role = $1", automatic) }})
	r.Header.Set("Authorization", "Bearer "+who)
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(a.ResponseRecorder, r)
	_ = json.Unmarshal(a.Body.Bytes(), &a.body)
	expect(t, "the right has ended", a, 403, "automatic_release")
}

// Two required results: the new scans come after those of new uploads, unless somebody waits for one.
func TestNewScansAfterASave(t *testing.T) {
	s := newScanning(t)
	expect(t, "first", s.save(byHand), 200, "")
	one, two, three := s.waiting("CLEAN"), s.waiting("CLEAN"), s.waiting("CLEAN")
	seen := s.evaluation(three)
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET signature_time = finished_at - interval '10 hours'")
	if a := s.save(strings.Replace(byHand, "48h", "1h", 1)); progress(a) != "200 policy-3 3 0" {
		t.Errorf("save: %s", a.Body)
	}
	s.apply(3)
	if a := call(t, s, admin, "GET", policyPath, ""); progress(a) != "200 policy-3 0 3" {
		t.Errorf("after the evaluation: %s", a.Body)
	}
	fresh := s.stored()
	expect(t, "retry", s.retry("bob:leads", two), 200, "")
	if got := s.value("SELECT concat_ws(' ', action, result, actor_name, old_state) FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", two); got != "submission.retry ok bob" {
		t.Errorf("event: %s", got)
	}
	expect(t, "retry twice", s.retry("bob:leads", two), 409, "state_conflict")
	expect(t, "retry a new upload", s.retry("bob:leads", fresh), 409, "state_conflict")
	a := call(t, s, "bob:leads", "POST", submissions+"/"+three+"/release", fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Now"}`, seen, toStaff))
	expect(t, "release", a, 409, "evaluation_outdated")
	if got := s.value("SELECT string_agg(submission_id, ' ') FROM jobs WHERE later AND status = 'waiting'"); got != one {
		t.Errorf("still postponed: %s, want %s", got, one)
	}
	for range 3 {
		s.scan("CLEAN")
	}
	if got := s.state(one) + " " + s.state(two) + " " + s.state(three) + " " + s.state(fresh); got != "QUARANTINED PENDING_RELEASE PENDING_RELEASE PENDING_RELEASE" {
		t.Errorf("after three scans: %s", got)
	}
	s.scan("CLEAN")
	if a := call(t, s, admin, "GET", policyPath, ""); progress(a) != "200 policy-3 0 0" || s.state(one) != "PENDING_RELEASE" {
		t.Errorf("at the end: %s, %s", a.Body, s.state(one))
	}
}

// Files are evaluated while a save takes the automatic release away. After its answer, the old policy releases nothing.
func TestNoReleaseByTheOldPolicyAfterASave(t *testing.T) {
	s := newScanning(t)
	for round := range 4 {
		expect(t, "automatic", s.save(fmt.Sprintf("%s# %d\n", fastPolicy, round)), 200, "")
		s.apply(s.outdated())
		for range 6 {
			s.stored()
		}
		var all sync.WaitGroup
		for range 6 {
			all.Go(func() { s.scan("CLEAN") })
		}
		expect(t, "by hand", s.save(fmt.Sprintf("%s# %d\n", byHand, round)), 200, "")
		byRule := func() string { return s.value("SELECT count(*) FROM authorizations WHERE policy_rule IS NOT NULL") }
		after := byRule()
		all.Wait()
		if n, err := s.releases.ApplyPolicy(t.Context()); err != nil {
			t.Errorf("%d, %v", n, err)
		}
		if got := byRule(); got != after {
			t.Errorf("%s releases by a rule, and %s when the save had answered", got, after)
		}
		s.exec("UPDATE submissions SET state = 'CANCELLED' WHERE state IN ('PENDING_RELEASE', 'RELEASING')")
		s.exec("UPDATE jobs SET status = 'cancelled' WHERE status IN ('waiting', 'running')")
	}
}

func (s scanning) outdated() (n int) {
	s.Helper()
	p, err := policy.ReadProgress(s.Context(), s.db)
	if err != nil {
		s.Fatal(err)
	}
	return p.Evaluate
}

// A policy never names a group that is deleted at the same moment.
func TestSaveWhileAGroupIsDeleted(t *testing.T) {
	s := newScanning(t)
	for i := range 8 {
		g := call(t, s, admin, "POST", "/api/v1/groups", fmt.Sprintf(`{"name":"local:g%d"}`, i))
		expect(t, "group", g, 201, "")
		now := text(call(t, s, admin, "GET", policyPath, ""), "version")
		var saved, deleted answer
		var both sync.WaitGroup
		both.Go(func() {
			saved = call(t, s.plain, admin, "PUT", policyPath+"?replaces="+now, fmt.Sprintf("%srules: [{name: r, to: {groups: ['local:g%d']}, action: deny}]\n", byHand, i))
		})
		both.Go(func() { deleted = call(t, s.plain, admin, "DELETE", "/api/v1/groups/"+text(g, "id"), "") })
		both.Wait()
		if (saved.Code == 200) == (deleted.Code == 204) || saved.Code != 200 && saved.Code != 422 || deleted.Code != 204 && deleted.Code != 409 {
			t.Errorf("save %d %s, delete %d %s", saved.Code, saved.Body, deleted.Code, deleted.Body)
		}
	}
}

func TestSaveWhileThePolicyIsInUse(t *testing.T) {
	s := newScanning(t)
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := policy.InForce(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	expect(t, "save", s.save(fastPolicy), 503, "unavailable")
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	expect(t, "afterwards", s.save(fastPolicy), 200, "")
}

// Another scan can only help if the scanner has newer signatures by now. If not, the file does not go round in circles.
func TestSignaturesStayTooOld(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	expect(t, "save", s.save(strings.Replace(byHand, "48h", "1ns", 1)), 200, "")
	s.apply(1)
	for range 2 {
		if got := s.state(id); got != "QUARANTINED" {
			t.Errorf("before the new scan: %s", got)
		}
		s.scan("CLEAN")
	}
	if got := s.state(id); got != "INSPECTION_FAILED" {
		t.Errorf("after two new scans: %s", got)
	}
}

// The server evaluates the files on its own, also one whose copy fails only after the save.
func TestPolicyIsApplied(t *testing.T) {
	s := newScanning(t)
	waits, copying := s.waiting("CLEAN"), s.waiting("CLEAN")
	expect(t, "release", s.release("bob:leads", copying, toStaff, ""), 202, "")
	s.exec("UPDATE jobs SET run_after = now() + interval '1 hour' WHERE kind = 'release'")

	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { s.releases.Run(ctx) })
	defer running.Wait()
	defer stop()
	expect(t, "save", s.save(strings.Replace(byHand, "default: review", "default: deny", 1)), 200, "")
	for end := time.Now().Add(20 * time.Second); s.state(waits) == "PENDING_RELEASE" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	stop()
	running.Wait()
	if got := s.state(waits) + " " + s.state(copying); got != "REJECTED RELEASING" {
		t.Errorf("after the save: %s", got)
	}
	s.exec("UPDATE jobs SET status = 'failed' WHERE kind = 'release'")
	s.exec("UPDATE submissions SET state = 'RELEASE_FAILED' WHERE id = $1", copying)
	s.apply(1)
	if got := s.state(copying); got != "REJECTED" {
		t.Errorf("after the copy has failed: %s", got)
	}
}

// A file was rejected after the backup, and the restore has lost that. A script that still has the evaluation from before
// must not release the file. Whoever reads the file after the restore can.
func TestOldEvaluationAfterARestore(t *testing.T) {
	s := newScanning(t)
	expect(t, "save", s.save(fastPolicy), 200, "")
	first, second, stale, failed := s.stored(), s.stored(), s.stored(), s.stored()
	expect(t, "save", s.save(byHand), 200, "")
	for range 4 {
		s.scan("CLEAN")
	}
	expect(t, "release", s.release("bob:leads", failed, toStaff, ""), 202, "")
	expect(t, "save", s.save(fastPolicy+"# the policy at the backup\n"), 200, "")
	dbtest.AsOwner(t, s.db, "UPDATE evaluations SET policy_version = (SELECT max(version) FROM policy_versions)") // as if it was applied
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = finished_at - interval '100 hours', started_at = started_at - interval '100 hours' WHERE job_id IN (SELECT id FROM jobs WHERE submission_id = $1)", stale)
	seen := map[string]string{first: s.evaluation(first), second: s.evaluation(second)}
	s.finish(s.restore())

	with := func(id string) answer {
		return call(t, s, "bob:leads", "POST", submissions+"/"+id+"/release", fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Now"}`, seen[id], toStaff))
	}
	expect(t, "before the background task", with(first), 409, "evaluation_outdated")
	s.apply(3)
	s.apply(0)
	expect(t, "again", with(first), 409, "evaluation_outdated")
	expect(t, "after the background task", with(second), 409, "evaluation_outdated")
	if got := s.states(first, second, stale, failed); got != "PENDING_RELEASE PENDING_RELEASE QUARANTINED PENDING_RELEASE" {
		t.Errorf("after the restore: %s", got)
	}
	expect(t, "retry", s.retry("bob:leads", failed), 409, "state_conflict")
	s.scan("CLEAN")
	if got := s.state(stale); got != "PENDING_RELEASE" {
		t.Errorf("an old result, after the new scan: %s", got)
	}
	for _, id := range []string{first, second, stale, failed} {
		expect(t, "release after another look", s.release("bob:leads", id, toStaff, ""), 202, "")
	}
}

// Signatures that are too old for a policy fail the inspection. The next policy does not bring such a file back.
func TestInspectionFailedStays(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	expect(t, "too short", s.save(strings.Replace(byHand, "48h", "1ns", 1)), 200, "")
	s.apply(1)
	s.scan("CLEAN")
	s.scan("CLEAN")
	expect(t, "corrected", s.save(byHand), 200, "")
	s.apply(0)
	if got := s.state(id); got != "INSPECTION_FAILED" {
		t.Errorf("after the correction: %s", got)
	}
	expect(t, "retry", s.retry("bob:leads", id), 200, "")
	s.scan("CLEAN")
	if got := s.state(id); got != "PENDING_RELEASE" {
		t.Errorf("after the retry: %s", got)
	}
}

// A rule releases what was uploaded after a restore, but not what the restore brought back.
func TestSaveAfterARestore(t *testing.T) {
	s := newScanning(t)
	old := s.waiting("CLEAN")
	s.finish(s.restore())
	fresh := s.waiting("CLEAN")
	expect(t, "save", s.save(fastPolicy), 200, "")
	s.apply(2)
	if got := s.state(old) + " " + s.state(fresh); got != "PENDING_RELEASE RELEASING" {
		t.Errorf("after the save: %s", got)
	}
}

// both requires the scanner of the tests and one that no worker has.
var both = strings.Replace(byHand, "}}", "}, clamv: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}}", 1)

func (s scanning) states(ids ...string) string {
	s.Helper()
	var all []string
	for _, id := range ids {
		all = append(all, s.state(id))
	}
	return strings.Join(all, " ")
}

// The name of a scanner is wrong in a policy. Once it is corrected, no file waits for it any more.
func TestMistypedScanner(t *testing.T) {
	s := newScanning(t)
	expect(t, "first", s.save(byHand), 200, "")
	old := s.waiting("CLEAN")
	back := s.waiting("CLEAN")
	expect(t, "mistake", s.save(both), 200, "")
	s.apply(2)
	fresh, last := s.stored(), s.stored()
	expect(t, "sooner", s.retry("bob:leads", back), 200, "")
	s.scan("CLEAN") // one of the new files. The others only wait for the wrong name, their results still count.
	if got := s.states(old, back, fresh, last); strings.Count(got, "INSPECTING") != 1 || strings.Count(got, "QUARANTINED") != 3 {
		t.Fatalf("with the mistake: %s", got)
	}
	s.apply(0)
	expect(t, "correction", s.save(byHand), 200, "")
	s.apply(3)
	s.apply(0)
	if n := s.value("SELECT count(*) FROM jobs WHERE scanner = 'clamv' AND status <> 'cancelled'"); n != "0" {
		t.Errorf("%s scans still wait for the wrong name", n)
	}
	if got := s.states(old, back, fresh, last); strings.Count(got, "PENDING_RELEASE") != 3 || strings.Count(got, "QUARANTINED") != 1 {
		t.Errorf("after the correction: %s", got)
	}
	s.scan("CLEAN")
	if got := s.states(old, back, fresh, last); strings.Count(got, "PENDING_RELEASE") != 4 {
		t.Errorf("after the other scan: %s", got)
	}
}

// Only the wrong name was required, so there is nothing else to wait for: the results from before still count, with all
// other rules.
func TestOnlyAMistypedScanner(t *testing.T) {
	s := newScanning(t)
	only := strings.ReplaceAll(byHand, "clamav", "clamv")
	expect(t, "first", s.save(byHand), 200, "")
	restored := s.waiting("CLEAN")
	s.finish(s.restore())
	good, stale := s.waiting("CLEAN"), s.waiting("CLEAN")
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = finished_at - interval '100 hours', started_at = started_at - interval '100 hours' WHERE job_id IN (SELECT id FROM jobs WHERE submission_id = $1)", stale)
	expect(t, "mistake", s.save(only), 200, "")
	s.apply(3)
	fresh := s.stored()
	if got := s.states(restored, good, stale, fresh); got != "QUARANTINED QUARANTINED QUARANTINED QUARANTINED" {
		t.Fatalf("with the mistake: %s", got)
	}
	expect(t, "correction", s.save(fastPolicy), 200, "")
	s.apply(4)
	if got := s.states(restored, good, stale, fresh); got != "PENDING_RELEASE RELEASING QUARANTINED QUARANTINED" {
		t.Errorf("after the correction: %s", got)
	}
	if got := s.value("SELECT string_agg(submission_id || ' ' || scanner, ', ') FROM jobs WHERE later AND status = 'waiting'"); got != stale+" clamav" {
		t.Errorf("postponed: %s, want only the scan of %s", got, stale)
	}
	for range 2 {
		s.scan("CLEAN")
	}
	if got := s.states(stale, fresh); got != "RELEASING RELEASING" {
		t.Errorf("after the scans: %s", got)
	}
}

// Workers take and finish scans for a scanner while a policy drops it. No file is lost, and none has a scan left.
func TestDropAScannerDuringScans(t *testing.T) {
	s := newScanning(t)
	expect(t, "two scanners", s.save(both), 200, "")
	var ids []string
	for range 12 {
		ids = append(ids, s.stored())
		s.scan("CLEAN")
	}
	expect(t, "one scanner", s.save(byHand), 200, "")
	by := audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_2", Name: "scan-2"}, CorrelationID: "scan"}
	var all sync.WaitGroup
	for range 3 {
		all.Go(func() {
			for {
				j, err := s.inspections.Queue.TakeScan(t.Context(), []string{"clamv"}, by)
				if errors.Is(err, queue.ErrEmpty) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				o, err := s.inspections.Queue.Object(t.Context(), j.Hold)
				now := time.Now()
				if err == nil {
					err = s.inspections.Submit(t.Context(), j.Hold, inspection.Report{Verdict: "CLEAN", Digest: o.Digest, Bytes: o.Bytes, AdapterVersion: "1", SignatureTime: &now}, by)
				}
				if err != nil {
					t.Errorf("a scan that has begun must be able to end: %v", err)
				}
			}
		})
	}
	all.Go(func() {
		if _, err := s.releases.ApplyPolicy(t.Context()); err != nil {
			t.Error(err)
		}
	})
	all.Wait()
	s.apply(0)
	if got := s.states(ids...); strings.Count(got, "PENDING_RELEASE") != 12 {
		t.Errorf("states: %s", got)
	}
	t.Log(s.value("SELECT string_agg(status || ' ' || n, ', ') FROM (SELECT status, count(*) n FROM jobs WHERE scanner = 'clamv' GROUP BY status) x"))
}

// A scan that has begun when its scanner is dropped is not cancelled. A result counts, and an attempt that fails is not
// repeated, unless it was the last one: then the inspection has failed.
func TestDropAScannerWhileItScans(t *testing.T) {
	for name, tt := range map[string]struct {
		failures      int // before the policy drops the scanner
		verdict, want string
	}{
		"clean":                {0, "CLEAN", "PENDING_RELEASE"},
		"malware":              {0, "MALICIOUS", "REJECTED"},
		"failed":               {0, "", "PENDING_RELEASE"},
		"failed the last time": {1, "", "INSPECTION_FAILED"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			by := audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_2", Name: "scan-2"}, CorrelationID: "scan"}
			take := func() queue.Job {
				t.Helper()
				s.exec("UPDATE jobs SET run_after = now()")
				j, err := s.inspections.Queue.TakeScan(t.Context(), []string{"clamv"}, by)
				if err != nil {
					t.Fatal(err)
				}
				return j
			}
			fail := func(j queue.Job) {
				t.Helper()
				if _, err := s.inspections.Queue.Fail(t.Context(), j.Hold, "the scan took too long", by); err != nil {
					t.Fatal(err)
				}
			}
			expect(t, "two scanners", s.save(both), 200, "")
			id := s.stored()
			s.scan("CLEAN")
			for range tt.failures {
				fail(take())
			}
			j := take()
			expect(t, "one scanner", s.save(byHand), 200, "")
			s.apply(0)
			if got := s.value("SELECT status FROM jobs WHERE id = $1", j.Job); got != "running" || s.state(id) != "INSPECTING" {
				t.Fatalf("the scan is %s, the file %s", got, s.state(id))
			}
			if tt.verdict == "" {
				fail(j)
				if _, err := s.releases.ApplyPolicy(t.Context()); err != nil {
					t.Fatal(err)
				}
			} else {
				o, err := s.inspections.Queue.Object(t.Context(), j.Hold)
				if err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				if err := s.inspections.Submit(t.Context(), j.Hold, inspection.Report{Verdict: tt.verdict, Digest: o.Digest, Bytes: o.Bytes, AdapterVersion: "1", SignatureTime: &now}, by); err != nil {
					t.Fatalf("result: %v", err)
				}
			}
			if got := s.state(id); got != tt.want {
				t.Errorf("at the end: %s, want %s", got, tt.want)
			}
		})
	}
}

func TestScannersWithoutWorker(t *testing.T) {
	s := newScanning(t)
	missing := func(a answer) string {
		s.Helper()
		expect(t, "answer", a, 200, "")
		return fmt.Sprint(a.body["scanners_without_worker"])
	}
	read := func() string { return missing(call(t, s, admin, "GET", policyPath, "")) }
	if got := read(); got != "[clamav]" {
		t.Errorf("without a worker: %s", got)
	}
	dbtest.AsOwner(t, s.db, "INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'clamv', '{clamav,other}', now())")
	if got := read(); got != "[]" {
		t.Errorf("with a worker: %s", got)
	}
	if got := missing(call(t, s, admin, "POST", policyPath+"/preview", both)); got != "[clamv]" {
		t.Errorf("preview: %s", got)
	}
	if got := missing(s.save(both)); got != "[clamv]" {
		t.Errorf("save: %s", got)
	}
	dbtest.AsOwner(t, s.db, "UPDATE components SET removed_at = now()")
	if got := read(); got != "[clamav clamv]" {
		t.Errorf("after the worker was removed: %s", got)
	}
}
