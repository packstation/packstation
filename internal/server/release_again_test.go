package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/submission"
)

// over ends the time of the active release. Nothing has recorded that yet.
func (s scanning) over(submission string) {
	s.Helper()
	dbtest.AsOwner(s.T, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id = (SELECT authorization_id FROM releases WHERE submission_id = $1 AND status = 'active')", submission)
}

// expired returns a file whose release for staff has expired.
func (s scanning) expired() (release, submission string) {
	s.Helper()
	release, submission = s.publish("a", "data", toStaff, "")
	s.over(submission)
	if n, err := s.releases.Expire(s.Context()); n != 1 || err != nil {
		s.Fatalf("%d expired, %v", n, err)
	}
	return release, submission
}

// kept counts the files that still are in quarantine by their records.
func (s scanning) kept() string {
	s.Helper()
	return s.value("SELECT count(*) FROM objects WHERE removed_at IS NULL")
}

func (s scanning) newest(id string) string {
	s.Helper()
	return s.value("SELECT id FROM releases WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", id)
}

// again releases a file after its newest release.
func (s scanning) again(who, id, audience, more string) answer {
	s.Helper()
	return s.release(who, id, audience, fmt.Sprintf(`,"after_release_id":%q%s`, s.newest(id), more))
}

func (s scanning) reject(who, id string) answer {
	s.Helper()
	return call(s.T, s, who, "POST", submissions+"/"+id+"/reject", `{"reason":"Wrong version"}`)
}

func (s scanning) retry(who, id string) answer {
	s.Helper()
	return call(s.T, s, who, "POST", submissions+"/"+id+"/retry", "")
}

// last is the newest event about a file.
func (s scanning) last(id string) string {
	s.Helper()
	return s.value("SELECT concat_ws(' ', action, result, release_id) FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1", id)
}

func TestReleaseAgain(t *testing.T) {
	s := newScanning(t)
	first, id := s.publish("a", "data", toStaff, "")
	expect(t, "while it is active", s.release("bob:leads", id, toStaff, ""), 409, "state_conflict")
	s.over(id) // the request records the end itself
	expect(t, "release", s.again("bob:leads", id, `{"groups":["leads"]}`, ""), 202, "")
	if got := s.value("SELECT string_agg(concat_ws(' ', actor_type, action, release_id = $2), ', ' ORDER BY seq) FROM (SELECT * FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 2) e", id, first); got != "system release.expire t, user submission.release_again t" {
		t.Errorf("events: %s", got)
	}
	if f := s.read("bob:leads", id); f["state"] != "RELEASING" || f["release_id"] != first || f["release_again_until"] != nil {
		t.Errorf("during the copy: %v", f)
	}
	s.copied(id, "RELEASED")
	second := fmt.Sprint(s.read("bob:leads", id)["release_id"])
	if second == first || s.last(id) != "release.create ok "+second {
		t.Errorf("after %s: %s, event %s", first, second, s.last(id))
	}

	// Each release has its own audience.
	of := releases + "?submission_id=" + id
	if a := call(t, s, "bob:leads", "GET", of, ""); names(a, "id") != second+" "+first {
		t.Errorf("list: %s", a.Body)
	}
	if a := call(t, s, "eve:staff", "GET", of, ""); len(a.items()) != 0 {
		t.Errorf("list for the first audience: %s", a.Body)
	}
	expect(t, "the first one", call(t, s, "eve:staff", "GET", download(first), ""), 410, "release_inactive")
	expect(t, "the second one", call(t, s, "eve:staff", "GET", download(second), ""), 404, "not_found")
	expect(t, "details of the second one", call(t, s, "eve:staff", "GET", releases+"/"+second, ""), 404, "not_found")
	if a := call(t, s, "kim:leads", "GET", download(second), ""); a.Code != 200 || a.Body.String() != "data" {
		t.Errorf("download: %d %s", a.Code, a.Body)
	}
	other, _ := s.publish("b", "other", toStaff, "")
	if a := call(t, s, "bob:leads", "GET", of, ""); strings.Contains(a.Body.String(), other) {
		t.Errorf("another file in the list: %s", a.Body)
	}

	// A revoke is about one release.
	revoke := func(id string) answer {
		return call(t, s, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`)
	}
	expect(t, "revoke the first one", revoke(first), 409, "state_conflict")
	if got := s.value("SELECT string_agg(status, ' ' ORDER BY seq) FROM releases WHERE submission_id = $1", id); got != "expired active" || s.state(id) != "RELEASED" {
		t.Errorf("after that: %s, %s", got, s.state(id))
	}
	expect(t, "revoke the second one", revoke(second), 200, "")
	if got := s.value("SELECT string_agg(status, ' ' ORDER BY seq) FROM releases WHERE submission_id = $1", id); got != "expired revoked" || s.last(id) != "release.revoke ok "+second {
		t.Errorf("after the revoke: %s, %s", got, s.last(id))
	}
	expect(t, "release a revoked file", s.again("bob:leads", id, toStaff, ""), 409, "state_conflict")
	expect(t, "scan a revoked file", s.retry("bob:leads", id), 409, "state_conflict")
}

// After a new scan, a person decides, also if the policy would release the file.
func TestScanAnExpiredFile(t *testing.T) {
	fast := strings.Replace(byHand, "default:", "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\ndefault:", 1)
	s := newScanning(t)
	s.policy(fast)
	id := s.stored()
	s.scan("CLEAN")
	s.copied(id, "RELEASED")
	s.over(id)
	if n, err := s.releases.Expire(t.Context()); n != 1 || err != nil {
		t.Fatalf("%d expired, %v", n, err)
	}
	first := fmt.Sprint(s.read("bob:leads", id)["release_id"])
	expect(t, "the uploader", s.retry("ada:staff", id), 403, "forbidden")
	expect(t, "the audience", s.retry("eve:staff", id), 404, "not_found")
	expect(t, "retry", s.retry("bob:leads", id), 200, "")
	s.scan("CLEAN")
	if f := s.read("bob:leads", id); f["state"] != "PENDING_RELEASE" || f["state_reason"] != "The file was released before, so a person decides." {
		t.Errorf("after the scan: %v, %v", f["state"], f["state_reason"])
	}
	expect(t, "release", s.again("bob:leads", id, toStaff, ""), 202, "")
	if got := s.last(id); got != "submission.release_again ok "+first {
		t.Errorf("event: %s", got)
	}
	s.copied(id, "RELEASED")

	s.over(id) // the retry records the end itself
	s.policy(strings.Replace(byHand, "default: review", "default: deny", 1))
	expect(t, "retry", s.retry("bob:leads", id), 200, "")
	s.scan("CLEAN")
	if got := s.state(id); got != "REJECTED" {
		t.Errorf("denied by the policy: %s", got)
	}
}

func TestReleaseAgainOutdated(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	_, id := s.expired()
	s.policy(byHand + "# new\n")
	expect(t, "new policy", s.again("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	if got := s.state(id); got != "PENDING_RELEASE" {
		t.Errorf("after a new policy: %s", got)
	}
	expect(t, "another look", s.again("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASED")

	_, id = s.expired()
	dbtest.AsOwner(t, s.db, "UPDATE evidence SET finished_at = finished_at - interval '73 hours'")
	expect(t, "old evidence", s.again("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	if got := s.state(id); got != "QUARANTINED" {
		t.Errorf("after old evidence: %s", got)
	}
	s.scan("CLEAN")
	if got := s.state(id); got != "PENDING_RELEASE" {
		t.Errorf("after the new scan: %s", got)
	}
	if n := s.value("SELECT count(*) FROM releases WHERE submission_id = $1", id); n != "1" {
		t.Errorf("%s releases", n)
	}
}

// The same people as for a first release are refused, and the event says that it was not the first one.
func TestReleaseAgainRefused(t *testing.T) {
	s := newScanning(t)
	s.grant("releaser", "some", `,"uploads_from":{"groups":["finance"]}`)
	call(t, s, "x:external", "GET", "/api/v1/me", "")
	first, id := s.expired()
	refused := func(what string, a answer, status int, code string) {
		t.Helper()
		expect(t, what, a, status, code)
		if got := s.last(id); got != "submission.release_again refused "+first {
			t.Errorf("%s: event %s", what, got)
		}
	}
	refused("own upload", s.again("ada:leads", id, toStaff, `,"reason":"Urgent"`), 403, "own_upload")
	refused("the uploader", s.again("ada:staff", id, toStaff, ""), 403, "forbidden")
	refused("a releaser of others", s.again("kim:some", id, toStaff, ""), 404, "not_found")
	refused("the audience", s.again("eve:staff", id, toStaff, ""), 404, "not_found")
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: never, to: {groups: [external]}, action: deny}]\ndefault:", 1))
	expect(t, "new policy", s.again("bob:leads", id, toStaff, ""), 409, "evaluation_outdated")
	refused("policy", s.again("bob:leads", id, `{"groups":["external"]}`, ""), 422, "policy_denied")
	if n := s.value("SELECT count(*) FROM releases"); n != "1" {
		t.Errorf("%s releases", n)
	}
}

// The time decides, and not the cleanup.
func TestReleaseAgainUntil(t *testing.T) {
	s := newScanning(t) // keeps files for an hour
	removed := func(what, id string) {
		t.Helper()
		if f := s.read("bob:leads", id); f["state"] != "EXPIRED" || f["release_again_until"] != nil {
			t.Errorf("%s: %v until %v", what, f["state"], f["release_again_until"])
		}
		expect(t, what+", release", s.again("bob:leads", id, toStaff, ""), 409, "file_removed")
		expect(t, what+", retry", s.retry("bob:leads", id), 409, "file_removed")
		expect(t, what+", reject", s.reject("bob:leads", id), 409, "file_removed")
	}
	key := func(id string) string {
		return s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
	}
	stored := func(id string) bool { return strings.Contains(strings.Join(s.store.keys(), " "), key(id)) }
	clean := func() {
		t.Helper()
		if err := s.files.Clean(t.Context()); err != nil {
			t.Fatal(err)
		}
	}

	_, id := s.expired()
	f := s.read("bob:leads", id)
	from, err1 := time.Parse(time.RFC3339Nano, fmt.Sprint(f["state_changed_at"]))
	until, err2 := time.Parse(time.RFC3339Nano, fmt.Sprint(f["release_again_until"]))
	if err1 != nil || err2 != nil || until.Sub(from) != time.Hour {
		t.Errorf("from %v until %v", f["state_changed_at"], f["release_again_until"])
	}
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '59 minutes' WHERE id = $1", id)
	clean()
	if !stored(id) || s.read("bob:leads", id)["release_again_until"] == nil {
		t.Error("removed too early")
	}
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '61 minutes' WHERE id = $1", id)
	removed("before the cleanup", id)
	if !stored(id) {
		t.Error("the file is gone before the cleanup")
	}
	clean()
	removed("after the cleanup", id)
	if stored(id) {
		t.Error("the file is still there")
	}

	// The release has lasted longer than a file stays in quarantine. The cleanup did not run, but it could have.
	_, id = s.publish("b", "data", toStaff, "")
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '61 minutes' WHERE id = $1", id)
	s.over(id)
	expect(t, "a long release", s.again("bob:leads", id, toStaff, ""), 409, "file_removed")
	if n, err := s.releases.Expire(t.Context()); n > 1 || err != nil {
		t.Errorf("%d expired, %v", n, err)
	}
	removed("a long release, later", id)

	// It was shorter, and only its end was recorded late, for example after a pause.
	_, id = s.publish("c", "data", toStaff, "")
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '3 hours' WHERE id = $1", id)
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() - interval '150 minutes' WHERE id = (SELECT authorization_id FROM releases WHERE submission_id = $1)", id)
	clean()
	if !stored(id) {
		t.Error("removed before the end of the release was recorded")
	}
	expect(t, "recorded late", s.again("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASED")
}

// A request from before a release never releases the file again: its evaluation is still the current one.
func TestOldRequestAfterARelease(t *testing.T) {
	s := newScanning(t)
	other, _ := s.publish("b", "data", toStaff, "")
	id := s.waiting("CLEAN")
	path := submissions + "/" + id + "/release"
	body := fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Checked"}`, s.evaluation(id), toStaff)
	send := func(who, body string) answer {
		t.Helper()
		return call(t, s, who, "POST", path, body, "Idempotency-Key", "k")
	}
	after := func(release string) string {
		return strings.TrimSuffix(body, "}") + fmt.Sprintf(`,"after_release_id":%q}`, release)
	}
	refused := func(what string, a answer) {
		t.Helper()
		expect(t, what, a, 409, "state_conflict")
		if n := s.value("SELECT count(*) FROM jobs WHERE submission_id = $1 AND kind = 'release' AND status <> 'finished'", id); n != "0" {
			t.Errorf("%s: a release has begun", what)
		}
	}
	s.user("kim:leads")
	refused("before any release, after another one", send("bob:leads", after(other)))
	refused("before any release, after nothing", send("bob:leads", after("")))
	expect(t, "release", send("bob:leads", body), 202, "")
	s.copied(id, "RELEASED")
	first := s.newest(id)
	s.over(id)
	if _, err := s.releases.Expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	dbtest.AsOwner(t, s.db, "UPDATE idempotency_keys SET created_at = now() - interval '25 hours'")
	refused("the same request after a day", send("bob:leads", body))
	if a := send("kim:leads", body); !strings.Contains(fmt.Sprint(a.body["message"]), "after_release_id") {
		t.Errorf("a page from before the release: %s", a.Body)
	}
	refused("the ID of another file", send("kim:leads", after(other)))
	refused("an ID that does not exist", send("kim:leads", after("rel_K5XJDQ7RZT2WNVH3MBYCPLF6GA")))
	if got := s.last(id); got != "release.expire ok "+first {
		t.Errorf("event: %s", got)
	}

	// A new scan does not release it. What the releaser names after it still has to be right.
	expect(t, "retry", s.retry("bob:leads", id), 200, "")
	s.scan("CLEAN")
	body = fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Checked"}`, s.evaluation(id), toStaff)
	refused("after the scan, another release", send("kim:leads", after(other)))
	expect(t, "after the scan, without a release", send("kim:leads", body), 202, "")
	s.copied(id, "RELEASED")
	s.over(id)
	refused("after the first of two", s.release("bob:leads", id, toStaff, fmt.Sprintf(`,"after_release_id":%q`, first)))
	expect(t, "after the second", s.again("bob:leads", id, toStaff, ""), 202, "")
}

// Rejecting an expired file keeps everybody from releasing it again.
func TestRejectAnExpiredFile(t *testing.T) {
	s := newScanning(t)
	first, id := s.publish("a", "data", toStaff, "")
	expect(t, "while it is active", s.reject("bob:leads", id), 409, "state_conflict")
	s.over(id) // the request records the end itself
	expect(t, "the uploader", s.reject("ada:staff", id), 403, "forbidden")
	expect(t, "the audience", s.reject("eve:staff", id), 404, "not_found")
	a := s.reject("bob:leads", id)
	expect(t, "reject", a, 200, "")
	if a.body["state"] != "REJECTED" || a.body["state_reason"] != "Wrong version" || a.body["release_id"] != first || a.body["release_again_until"] != nil {
		t.Errorf("rejected: %s", a.Body)
	}
	if got := s.value("SELECT string_agg(concat_ws(' ', actor_type, action, new_state), ', ' ORDER BY seq) FROM (SELECT * FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 2) e", id); got != "system release.expire EXPIRED, user submission.reject REJECTED" {
		t.Errorf("events: %s", got)
	}
	if r := call(t, s, "bob:leads", "GET", releases+"/"+first, ""); r.body["status"] != "expired" {
		t.Errorf("the release: %s", r.Body)
	}
	expect(t, "release", s.again("bob:leads", id, toStaff, ""), 409, "state_conflict")
	expect(t, "retry", s.retry("bob:leads", id), 409, "state_conflict")
	expect(t, "twice", s.reject("bob:leads", id), 409, "state_conflict")
}

// An expired file that is scanned again waits like any other file. If nobody decides, it is cancelled for good.
func TestExpiredFileWaitsForTooLong(t *testing.T) {
	s := newScanning(t)
	for _, state := range []string{"QUARANTINED", "PENDING_RELEASE"} {
		first, id := s.expired()
		if f := s.read("bob:leads", id); f["release_again_until"] == nil || f["cancelled_after"] != nil {
			t.Errorf("%s, expired: until %v, cancelled after %v", state, f["release_again_until"], f["cancelled_after"])
		}
		expect(t, state+", retry", s.retry("bob:leads", id), 200, "")
		if state == "PENDING_RELEASE" {
			s.scan("CLEAN")
		}
		if f := s.read("bob:leads", id); f["state"] != state || f["release_again_until"] != nil || f["cancelled_after"] == nil {
			t.Errorf("%v, want %s: until %v, cancelled after %v", f["state"], state, f["release_again_until"], f["cancelled_after"])
		}
		s.waited(id, "31 days")
		s.cancelWaiting(1)
		if f := s.read("bob:leads", id); f["state"] != "CANCELLED" || f["release_again_until"] != nil || f["cancelled_after"] != nil || f["release_id"] != first {
			t.Errorf("%s, after it: %v", state, f)
		}
		expect(t, state+", release", s.again("bob:leads", id, toStaff, ""), 409, "state_conflict")
		expect(t, state+", retry after it", s.retry("bob:leads", id), 409, "state_conflict")
		if got := s.value("SELECT string_agg(status, ' ') FROM releases WHERE submission_id = $1", id); got != "expired" {
			t.Errorf("%s, releases: %s", state, got)
		}
	}
}

// Two releasers at the same moment: one of them wins, and there is one active release.
func TestReleaseAgainAtTheSameMoment(t *testing.T) {
	s := newScanning(t)
	s.user("kim:leads")
	for round := range 6 {
		_, id := s.publish("a", "data", toStaff, "")
		s.over(id)
		if round%2 == 0 {
			if _, err := s.releases.Expire(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		body := fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Checked","after_release_id":%q}`, s.evaluation(id), toStaff, s.newest(id))
		start := make(chan struct{})
		codes := make([]int, 4)
		var all sync.WaitGroup
		for i := range codes {
			all.Go(func() {
				<-start
				codes[i] = call(t, s, []string{"bob:leads", "kim:leads"}[i%2], "POST", submissions+"/"+id+"/release", body).Code
			})
		}
		close(start)
		all.Wait()
		if got := fmt.Sprint(codes); strings.Count(got, "202") != 1 || strings.Count(got, "409") != 3 {
			t.Errorf("answers: %s", got)
		}
		s.copied(id, "RELEASED")
		if got := s.value("SELECT string_agg(status, ' ' ORDER BY seq) FROM releases WHERE submission_id = $1", id); got != "expired active" {
			t.Errorf("releases: %s", got)
		}
		if n := s.value("SELECT count(*) FROM audit_events WHERE submission_id = $1 AND action = 'release.expire'", id); n != "1" {
			t.Errorf("%s ends", n)
		}
	}

	// Whatever the code does, the database allows only one that has not ended.
	_, err := s.db.Exec(t.Context(), "UPDATE releases SET status = 'active'")
	if pg := (*pgconn.PgError)(nil); !errors.As(err, &pg) || pg.Code != "23505" {
		t.Errorf("two active releases: %v", err)
	}
}

// The cleanup has selected the file, and then a new release begins. The file stays.
func TestCleanupDuringANewRelease(t *testing.T) {
	s := newScanning(t)
	_, id := s.expired()
	body := fmt.Sprintf(`{"evaluation_id":%q,"audience":%s,"reason":"Checked","after_release_id":%q}`, s.evaluation(id), toStaff, s.newest(id))
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // only if the test has failed
	if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	released, cleaned := make(chan *httptest.ResponseRecorder, 1), make(chan error, 1)
	go func() {
		a := call(t, s.plain, "bob:leads", "POST", submissions+"/"+id+"/release", body)
		released <- a.ResponseRecorder
	}()
	s.waits("transactionid", 1)
	at := &submission.Submissions{DB: s.db, Store: s.store, Log: s.files.Log} // keeps nothing, so the time is over
	go func() { cleaned <- at.Clean(t.Context()) }()
	s.waits("tuple", 1) // behind the release
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-released; a.Code != 202 {
		t.Fatalf("release: %d %s", a.Code, a.Body)
	}
	if err := <-cleaned; err != nil {
		t.Fatal(err)
	}
	s.copied(id, "RELEASED")
}

// The file counts as removed before its bytes are gone, so an error of the store never leaves a release without a file.
func TestCleanupFails(t *testing.T) {
	s := newScanning(t)
	_, id := s.expired()
	key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
	s.store.put(key, []byte("data"), time.Now().Add(-48*time.Hour))
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '61 minutes'")

	s.exec("UPDATE instance SET restored_at = now()")
	if err := s.files.Clean(t.Context()); !errors.Is(err, database.ErrRestoring) || len(s.store.keys()) != 1 || s.kept() != "1" {
		t.Errorf("in restore mode: %v, %d files, %s records", err, len(s.store.keys()), s.kept())
	}
	s.exec("UPDATE instance SET restored_at = NULL")

	s.store.noDelete = true
	if err := s.files.Clean(t.Context()); err == nil || len(s.store.keys()) != 1 || s.kept() != "0" {
		t.Errorf("without the store: %v, %d files, %s records", err, len(s.store.keys()), s.kept())
	}
	expect(t, "release", s.again("bob:leads", id, toStaff, ""), 409, "file_removed")
	s.store.noDelete = false
	if err := s.files.Clean(t.Context()); err != nil || len(s.store.keys()) != 0 {
		t.Errorf("the next cleanup: %v, %d files", err, len(s.store.keys()))
	}
}
