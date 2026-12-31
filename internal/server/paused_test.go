package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/storage"
)

// brokenList is a store that fails after the first file, or whose files cannot be opened.
type brokenList struct{ storage.Store }

func (b brokenList) List(ctx context.Context) iter.Seq2[storage.Object, error] {
	return func(yield func(storage.Object, error) bool) {
		for o, err := range b.Store.List(ctx) {
			if yield(o, err) {
				yield(storage.Object{}, errors.New("the connection broke"))
			}
			return
		}
	}
}

func (brokenList) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("the connection broke")
}

// restore turns restore mode on. The server says that it is ready, so the mode can end.
func (s scanning) restore() (at string) {
	s.Helper()
	s.plain = Handler(Options{DB: s.db, Submissions: s.files, Releases: s.releases, Tokens: tokens{}, Log: slog.New(slog.NewTextHandler(s.log, nil)), Ready: func(context.Context) error { return nil }})
	s.Handler = checkContract(s.T, s.plain)
	return restored(s.T, s.db)
}

// finish ends restore mode and returns the details of its event.
func (s scanning) finish(at string) string {
	s.Helper()
	expect(s.T, "the end of restore mode", call(s.T, s, admin, "POST", "/api/v1/restore/finish", `{"restored_at":"`+at+`"}`), 200, "")
	return s.value("SELECT concat_ws(' ', details->>'paused_releases', details->'missing_files') FROM audit_events WHERE action = 'instance.finish_restore' ORDER BY seq DESC LIMIT 1")
}

// events of the releases with this action, the oldest first.
func (s scanning) events(action string) string {
	s.Helper()
	return s.value("SELECT string_agg(concat_ws(' ', r.id, actor_name, result, e.reason, e.submission_id = o.submission_id AND e.digest = o.digest), ', ' ORDER BY r.released_at) FROM audit_events e JOIN releases r ON r.id = e.release_id JOIN objects o ON o.submission_id = r.submission_id WHERE action = $1", action)
}

func (s scanning) status(id string) string {
	s.Helper()
	return s.value("SELECT r.status || ' ' || s.state FROM releases r JOIN submissions s ON s.id = r.submission_id WHERE r.id = $1", id)
}

func confirm(id string) string { return releases + "/" + id + "/confirm" }

func TestPausedReleases(t *testing.T) {
	s := newScanning(t)
	s.grant("releaser", "finance-leads", `,"uploads_from":{"groups":["finance"]}`)
	s.grant("releaser", "staff-leads", `,"uploads_from":{"groups":["staff"]}`)
	good, submission := s.publish("good", "1", toStaff, "")
	missing, _ := s.publish("missing", "2", toStaff, "")
	wrong, _ := s.publish("wrong", "3", toStaff, "")
	over, _ := s.publish("over", "4", toStaff, "")
	ended := func(id string) {
		t.Helper()
		dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id = (SELECT authorization_id FROM releases WHERE id = '"+id+"')")
	}
	ended(over)
	expect(t, "nothing to confirm", call(t, s, "bob:leads", "POST", confirm(good), `{}`), 409, "state_conflict")

	at := s.restore()
	for id, want := range map[string]string{good: "paused RELEASED", missing: "paused RELEASED", wrong: "paused RELEASED", over: "paused RELEASED"} {
		if got := s.status(id); got != want {
			t.Errorf("after the restore: %s, want %s", got, want)
		}
	}
	const why = " ok The database was restored. t"
	if got := s.events("release.pause"); got != good+why+", "+missing+why+", "+wrong+why+", "+over+why {
		t.Errorf("events: %s", got)
	}
	if got := s.value("SELECT concat_ws(' ', details->>'paused_releases', details->>'paused_releases_expired') FROM audit_events WHERE action = 'instance.restore'"); got != "4 1" {
		t.Errorf("%s in the event of the restore, want 4 1", got)
	}
	expect(t, "confirm in restore mode", call(t, s, admin+",leads", "POST", confirm(good), `{}`), 503, "restore_mode")
	expect(t, "revoke in restore mode", call(t, s, admin+",leads", "POST", releases+"/"+wrong+"/revoke", `{"reason":"Revoked before"}`), 200, "")

	if err := s.releases.Store.Delete(t.Context(), s.value("SELECT storage_key FROM releases WHERE id = $1", missing)); err != nil {
		t.Fatal(err)
	}
	if got := s.finish(at); got != "2 1" {
		t.Errorf("paused and missing: %s, want 2 1", got)
	}
	if got := s.events("release.file_missing"); got != missing+" root failed t" {
		t.Errorf("missing files: %s", got)
	}

	// Nobody can download a paused release, and only its audience learns why.
	expect(t, "the audience", call(t, s, "eve:staff", "GET", download(good), ""), 409, "release_paused")
	if a := call(t, s, "eve:staff", "HEAD", download(good), ""); a.Code != 409 {
		t.Errorf("HEAD: %d", a.Code)
	}
	expect(t, "the releaser", call(t, s, "bob:leads", "GET", download(good), ""), 403, "forbidden")
	expect(t, "somebody else", call(t, s, "kim:other", "GET", download(good), ""), 404, "not_found")
	expect(t, "a revoked one", call(t, s, "eve:staff", "GET", download(wrong), ""), 410, "release_inactive")
	expect(t, "an expired one", call(t, s, "eve:staff", "GET", download(over), ""), 410, "release_inactive")
	if got := s.downloads(good); strings.Contains(got, "start") {
		t.Errorf("downloads: %s", got)
	}
	for _, tt := range []struct{ who, query, want string }{
		{"eve:staff", "", ""},
		{"eve:staff", "?status=paused", ""},
		{"bob:leads", "?status=paused", missing + " " + good},
		{"bob:leads,staff", "?downloadable=true", ""},
		{"kim:staff-leads", "?status=paused", missing + " " + good},
		{"kim:finance-leads", "?status=paused", ""},
		{"bob:leads", "?status=expired", over}, // nothing has recorded that yet
		{"bob:leads", "?submission_id=" + submission + "&status=paused&releasable=true", good},
		{"bob:leads", "?submission_id=" + submission + "&status=active&releasable=true", ""},
		{"ada:leads", "?submission_id=" + submission + "&status=paused", good},
		{"ada:leads", "?submission_id=" + submission + "&status=paused&releasable=true", ""}, // their own
	} {
		if got := names(call(t, s, tt.who, "GET", releases+tt.query, ""), "id"); got != tt.want {
			t.Errorf("%s %s: %s, want %s", tt.who, tt.query, got, tt.want)
		}
	}
	// The number is the length of the list. With releasable, own uploads and files outside the limit do not count.
	s.grant("submitter", "other", "")
	for _, tt := range []struct {
		who             string
		all, releasable int
	}{{admin, 2, 2}, {"kim:staff-leads", 2, 2}, {"kim:finance-leads", 0, 0}, {"ada:leads", 2, 0}, {"ada:staff", 0, 0}, {"kim:other", 0, 0}} {
		for query, want := range map[string]int{"": tt.all, "?releasable=true&state=PENDING_RELEASE": tt.releasable} {
			a := call(t, s, tt.who, "GET", submissions+"/counts"+query, "")
			if a.Code != 200 || a.body["paused_releases"] != float64(want) {
				t.Errorf("%s %s: %d %s, want %d", tt.who, query, a.Code, a.Body, want)
			}
			if n := len(call(t, s, tt.who, "GET", releases+"?status=paused"+map[bool]string{true: "&releasable=true"}[query != ""], "").items()); n != want {
				t.Errorf("%s %s lists %d, want %d", tt.who, query, n, want)
			}
		}
	}
	s.grant(s.ownRole(), "self", "")
	for who, want := range map[string]bool{"bob:leads": true, "kim:staff-leads": true, "ada:leads": false, "ada:leads,self": true, admin: true, "eve:staff": false} {
		if a := call(t, s, who, "GET", releases+"/"+good, ""); a.Code != 200 || a.body["status"] != "paused" || a.body["confirmable"] != want || a.body["downloadable"] != false {
			t.Errorf("%s: %d %s, want confirmable %t", who, a.Code, a.Body, want)
		}
	}

	// The rights are those for a release.
	for _, who := range []string{"kim:other", "kim:finance-leads"} {
		expect(t, who, call(t, s, who, "POST", confirm(good), `{}`), 404, "not_found")
	}
	for _, who := range []string{"eve:staff", "eve:staff,finance-leads"} {
		expect(t, who, call(t, s, who, "POST", confirm(good), `{}`), 403, "forbidden")
	}
	expect(t, "own upload", call(t, s, "ada:leads", "POST", confirm(good), `{"reason":"Mine"}`), 403, "own_upload")
	if got := s.value("SELECT concat_ws(' ', action, release_id = $1, submission_id = $2, details->>'own_upload') FROM audit_events WHERE result = 'refused' ORDER BY seq DESC LIMIT 1", good, submission); got != "release.confirm t t true" {
		t.Errorf("refused own upload: %s", got)
	}
	for _, body := range []string{`{}`, `{"reason":" "}`} {
		if a := call(t, s, "ada:leads,self", "POST", confirm(good), body); a.Code != 422 || fieldsOf(a) != "reason" {
			t.Errorf("own upload, %s: %d %s", body, a.Code, a.Body)
		}
	}
	expect(t, "ID of the submission", call(t, s, "bob:leads", "POST", confirm(submission), `{}`), 404, "not_found")

	whole := s.releases.Store
	s.releases.Store = brokenList{whole}
	expect(t, "the store does not answer", call(t, s, "bob:leads", "POST", confirm(good), `{}`), 503, "unavailable")
	s.releases.Store = whole
	expect(t, "the file is gone", call(t, s, "bob:leads", "POST", confirm(missing), `{}`), 409, "file_missing")
	for _, id := range []string{good, missing} {
		if got := s.status(id); got != "paused RELEASED" {
			t.Errorf("nobody has confirmed it: %s", got)
		}
	}

	a := call(t, s, "bob:leads", "POST", confirm(good), `{}`, "Idempotency-Key", "k")
	if expect(t, "confirm", a, 200, ""); a.body["status"] != "active" || a.body["confirmable"] != false {
		t.Errorf("confirmed: %s", a.Body)
	}
	if again := call(t, s, "bob:leads", "POST", confirm(good), `{}`, "Idempotency-Key", "k"); again.Code != 200 || again.Body.String() != a.Body.String() {
		t.Errorf("repeated: %d %s", again.Code, again.Body)
	}
	expect(t, "twice", call(t, s, "bob:leads", "POST", confirm(good), `{}`), 409, "state_conflict")
	expect(t, "download", call(t, s, "eve:staff", "GET", download(good), ""), 200, "")
	if got := s.value("SELECT string_agg(concat_ws(' ', actor_name, release_id = $1, details->>'own_upload'), ', ') FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'", good); got != "bob t false" {
		t.Errorf("events: %s", got)
	}

	expect(t, "revoke the missing one", call(t, s, "bob:leads", "POST", releases+"/"+missing+"/revoke", `{"reason":"Lost"}`), 200, "")
	expect(t, "confirm a revoked one", call(t, s, "bob:leads", "POST", confirm(missing), `{}`), 409, "state_conflict")
}

// asked is a store that calls back before it opens a file.
type asked struct {
	storage.Store
	open func(context.Context)
}

func (a asked) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	a.open(ctx)
	return a.Store.Open(ctx, key)
}

// The store can take long. Nobody else waits for it: neither for a connection, nor for the lock of the submission. What
// happens in the meantime counts.
func TestConfirmWaitsForTheStore(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "data", toStaff, "")
	s.finish(s.restore())
	opened := 0
	s.releases.Store = asked{s.releases.Store, func(ctx context.Context) {
		opened++
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > 10*time.Second {
			t.Errorf("the store has time until %v, %t", end, ok)
		}
		if n := s.db.Stat().AcquiredConns(); n != 0 {
			t.Errorf("%d connections are in use", n)
		}
		s.exec("SELECT FROM submissions WHERE id = $1 FOR UPDATE NOWAIT", submission)
		expect(t, "revoke in the meantime", call(t, s.plain, "bob:leads", "POST", releases+"/"+id+"/revoke", `{"reason":"No"}`), 200, "")
	}}
	expect(t, "own upload", call(t, s, "ada:leads", "POST", confirm(id), `{}`), 403, "own_upload")
	expect(t, "the audience", call(t, s, "eve:staff", "POST", confirm(id), `{}`), 403, "forbidden")
	if opened != 0 {
		t.Error("the store was asked for somebody who may not confirm the release")
	}
	expect(t, "confirm", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 409, "state_conflict")
	if got := s.status(id); got != "revoked REVOKED" || opened != 1 {
		t.Errorf("after it: %s, the store was asked %d times", got, opened)
	}
}

// The clock was wrong before or during the restore. What is from before it still waits for a person.
func TestRestoreWithAWrongClock(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\ndefault:", 1))
	file := s.stored()
	dbtest.AsOwner(t, s.db, "UPDATE submissions SET created_at = created_at + interval '10 minutes' WHERE id = $1", file)
	at := s.restore()
	if got := s.value("SELECT before_restore FROM submissions WHERE id = $1", file); got != "true" {
		t.Errorf("the mark of the file: %s", got)
	}
	s.finish(at)
	s.scan("CLEAN")
	if got := s.state(file); got != "PENDING_RELEASE" {
		t.Errorf("a file that seems to be newer than the restore: %s", got)
	}
	after := s.stored()
	s.scan("CLEAN")
	s.copied(after, "RELEASED")

	id := s.newest(after)
	ends := func(in string) {
		t.Helper()
		dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() + $2::interval WHERE id = (SELECT authorization_id FROM releases WHERE id = $1)", id, in)
	}
	ends("-30 minutes") // as a clock sees it that is an hour ahead
	at = s.restore()
	ends("30 minutes")
	if got := s.finish(at); got != "1 0" {
		t.Errorf("paused and missing: %s, want 1 0", got)
	}
	expect(t, "download", call(t, s, "eve:staff", "GET", download(id), ""), 409, "release_paused")
	expect(t, "confirm", call(t, s, "kim:leads", "POST", confirm(id), `{}`), 200, "") // the file is for bob
}

// The permission for own uploads ends while the request arrives.
func TestRightsEndDuringAConfirmation(t *testing.T) {
	for name, tt := range map[string]struct{ who, group, problem string }{
		"for own uploads":    {"ada:leads,self", "self", "own_upload"},
		"the role":           {"kim:temps", "temps", "forbidden"},
		"only for this file": {"kim:temps,few", "temps", "forbidden"}, // the releaser of another group still has the permission
	} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.grant(s.ownRole(), "self", "")
			s.grant("releaser", "temps", "")
			s.grant("releaser", "few", `,"uploads_from":{"groups":["other"]}`)
			id, _ := s.publish("a", "1", toStaff, "")
			s.finish(s.restore())
			r := httptest.NewRequestWithContext(t.Context(), "POST", confirm(id), &late{strings.NewReader(`{"reason":"Checked"}`), func() { s.exec("DELETE FROM grants WHERE group_name = $1", tt.group) }})
			r.Header.Set("Authorization", "Bearer "+tt.who)
			a := answer{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(a.ResponseRecorder, r)
			_ = json.Unmarshal(a.Body.Bytes(), &a.body)
			expect(t, "confirm", a, 403, tt.problem)
			if got := s.status(id) + s.value("SELECT count(*) FROM audit_events WHERE action = 'release.confirm' AND result = 'refused'"); got != "paused RELEASED1" {
				t.Errorf("after it: %s", got)
			}
		})
	}
}

// Both have seen a paused release before one of them gets the lock.
func TestConfirmAtTheSameMoment(t *testing.T) {
	s := newScanning(t)
	id, _ := s.publish("a", "1", toStaff, "")
	s.finish(s.restore())
	var both sync.WaitGroup
	both.Add(2)
	s.releases.Store = asked{s.releases.Store, func(context.Context) { both.Done(); both.Wait() }}
	answers := make(chan answer, 2)
	for range 2 {
		go func() { answers <- call(t, s.plain, "bob:leads", "POST", confirm(id), `{}`) }()
	}
	first, second := <-answers, <-answers
	if first.Code != 200 {
		first, second = second, first
	}
	expect(t, "one", first, 200, "")
	expect(t, "the other", second, 409, "state_conflict")
	if got := s.status(id) + s.value("SELECT count(*) FROM audit_events WHERE action = 'release.confirm'"); got != "active RELEASED1" {
		t.Errorf("after it: %s", got)
	}
}

// The group could be deleted, and its name used again, if a paused release did not count.
func TestGroupOfAPausedRelease(t *testing.T) {
	s := newScanning(t)
	group := text(call(t, s, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`), "id")
	s.publish("a", "1", `{"groups":["local:team"]}`, "")
	s.finish(s.restore())
	expect(t, "delete the group", call(t, s, admin, "DELETE", "/api/v1/groups/"+group, ""), 409, "in_use")
}

// An own upload that is confirmed with a reason, and a release that ends while it is paused.
func TestConfirmOwnUploadAndExpired(t *testing.T) {
	s := newScanning(t)
	s.grant(s.ownRole(), "self", "")
	own, _ := s.publish("own", "1", toStaff, "")
	over, _ := s.publish("over", "2", toStaff, "")
	if got := s.finish(s.restore()); got != "2 0" {
		t.Errorf("paused and missing: %s, want 2 0", got)
	}
	expect(t, "own upload", call(t, s, "ada:leads,self", "POST", confirm(own), `{"reason":"Checked"}`), 200, "")
	if got := s.value("SELECT concat_ws(' ', actor_name, reason, details->>'own_upload') FROM audit_events WHERE action = 'release.confirm' AND result = 'ok'"); got != "ada Checked true" {
		t.Errorf("event: %s", got)
	}
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() WHERE id = (SELECT authorization_id FROM releases WHERE id = '"+over+"')")
	expect(t, "expired", call(t, s, "bob:leads", "POST", confirm(over), `{}`), 409, "state_conflict")
	if a := call(t, s, "bob:leads", "GET", releases+"/"+over, ""); a.body["status"] != "expired" || a.body["confirmable"] != false {
		t.Errorf("expired: %s", a.Body)
	}
	expect(t, "download", call(t, s, "eve:staff", "GET", download(over), ""), 410, "release_inactive")

	// The time for another release begins when the end is recorded.
	submission := s.value("SELECT submission_id FROM releases WHERE id = $1", over)
	if f := s.read("bob:leads", submission); f["state"] != "RELEASED" || f["release_again_until"] != nil {
		t.Errorf("before the end is recorded: %v, again until %v", f["state"], f["release_again_until"])
	}
	if n, err := s.releases.Expire(t.Context()); n != 1 || err != nil {
		t.Errorf("%d expired, %v", n, err)
	}
	f := s.read("bob:leads", submission)
	changed, _ := time.Parse(time.RFC3339, fmt.Sprint(f["state_changed_at"]))
	if want := changed.Add(s.files.KeepFinished).Format(time.RFC3339Nano); f["state"] != "EXPIRED" || f["release_again_until"] != want {
		t.Errorf("after it: %v, again until %v, want %s", f["state"], f["release_again_until"], want)
	}
}

// Somebody has decided on the file of a paused release, so it does not wait like a file without a decision.
func TestCancelWaitingLeavesPausedReleases(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "data", toStaff, "")
	s.finish(s.restore())
	s.waited(submission, "60 days")
	s.exec("UPDATE instance SET finished_at = clock_timestamp() - interval '31 days'")
	if f := s.read("bob:leads", submission); f["cancelled_after"] != nil {
		t.Errorf("it is cancelled after %v", f["cancelled_after"])
	}
	s.cancelWaiting(0)
	if got := s.status(id); got != "paused RELEASED" {
		t.Errorf("after it: %s", got)
	}
	expect(t, "confirm", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 200, "")
}

// The policy would release this file, but it is older than the restore, so it waits for a person. The time begins at the
// end of restore mode, or at the last change of state if that was later.
func TestCancelWaitingForAFileThatNoRuleReleases(t *testing.T) {
	s := newScanning(t)
	s.policy(strings.Replace(byHand, "default:", "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\ndefault:", 1))
	id := s.stored()
	s.finish(s.restore())
	s.scan("CLEAN")
	if f := s.read("bob:leads", id); f["state"] != "PENDING_RELEASE" || f["state_reason"] != "The file is older than the last restore, so a person has to release it." {
		t.Fatalf("after the scan: %v, %v", f["state"], f["state_reason"])
	}
	ended := func(age string) {
		t.Helper()
		s.exec("UPDATE instance SET finished_at = clock_timestamp() - $1::interval", age)
	}
	ended("31 days")
	s.cancelWaiting(0) // the scan was just now
	s.waited(id, "60 days")
	ended("29 days")
	s.cancelWaiting(0)
	ended("31 days")
	s.cancelWaiting(1)
	if got := s.state(id); got != "CANCELLED" {
		t.Errorf("after it: %s", got)
	}
}

// A paused release has expired, and nothing has recorded that yet. The cleanup keeps the file in quarantine, and the file can
// be released again.
func TestReleaseAgainAfterAPause(t *testing.T) {
	s := newScanning(t)
	id, submission := s.publish("a", "data", toStaff, "")
	s.finish(s.restore())
	expect(t, "while it is paused", s.release("bob:leads", submission, toStaff, ""), 409, "state_conflict")
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - interval '90 minutes' WHERE id = $1", submission) // it is kept for one hour
	dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp() - interval '45 minutes'")
	if err := s.files.Clean(t.Context()); err != nil || s.kept() != "1" {
		t.Errorf("cleanup: %v, %s files are left", err, s.kept())
	}
	again := fmt.Sprintf(`,"after_release_id":%q`, id)
	expect(t, "the evaluation is from before the restore", s.release("bob:leads", submission, toStaff, again), 409, "evaluation_outdated")
	expect(t, "release", s.release("bob:leads", submission, toStaff, again), 202, "")
	s.copied(submission, "RELEASED")
	if got := s.value("SELECT string_agg(status, ' ' ORDER BY seq) FROM releases WHERE submission_id = $1", submission); got != "expired active" {
		t.Errorf("releases: %s", got)
	}
	expect(t, "confirm the first one", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 409, "state_conflict")
}

// Restore mode ends also if nobody knows which files are missing, or if all are.
func TestFinishRestoreWithoutTheStore(t *testing.T) {
	s := newScanning(t)
	first, _ := s.publish("a", "1", toStaff, "")
	second, _ := s.publish("b", "2", toStaff, "")
	at := s.restore()
	s.releases.Store = brokenList{s.releases.Store}
	s.log.Reset()
	if got := s.finish(at); got != "2 null" {
		t.Errorf("the store breaks off: %s, want 2 null", got)
	}
	if got := s.events("release.file_missing"); got != "" || !strings.Contains(s.log.String(), "the connection broke") {
		t.Errorf("missing files: %s, log: %s", got, s.log)
	}

	s.releases.Store = &memory{}
	at = restored(t, s.db) // the releases are paused already
	answers := make(chan answer, 2)
	for range 2 {
		go func() {
			answers <- call(t, s.plain, admin, "POST", "/api/v1/restore/finish", fmt.Sprintf(`{"restored_at":%q}`, at))
		}()
	}
	one, other := <-answers, <-answers
	if one.Code != 200 {
		one, other = other, one
	}
	expect(t, "one admin", one, 200, "")
	expect(t, "another one at the same time", other, 409, "state_conflict")
	if got := s.value("SELECT string_agg(concat_ws(' ', action, details->>'paused_releases', details->'missing_files'), ', ' ORDER BY seq) FROM audit_events WHERE action IN ('instance.restore', 'instance.finish_restore')"); got != "instance.restore 2, instance.finish_restore 2 null, instance.restore 0, instance.finish_restore 2 2" {
		t.Errorf("events: %s", got)
	}
	if got := s.events("release.file_missing"); got != first+" root failed t, "+second+" root failed t" {
		t.Errorf("missing files: %s", got)
	}
}
