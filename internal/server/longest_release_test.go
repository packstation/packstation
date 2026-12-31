package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const twoDays = byHand + "maxExpireAfter: 2d\n"

// lasts is the part of a request for a release that ends after d.
func lasts(d time.Duration) string {
	return fmt.Sprintf(`,"expires_at":%q`, time.Now().Add(d).UTC().Format(time.RFC3339))
}

// tooLong sends a release with an end that is refused, and checks that nothing has changed.
func (s scanning) tooLong(what, id, end string) {
	s.Helper()
	count := func() string {
		return s.value("SELECT concat_ws(' ', s.state, (SELECT count(*) FROM evaluations WHERE submission_id = s.id), (SELECT count(*) FROM audit_events WHERE submission_id = s.id), (SELECT count(*) FROM jobs WHERE submission_id = s.id)) FROM submissions s WHERE id = $1", id)
	}
	before := count()
	a := s.release("bob:leads", id, toStaff, end)
	expect(s.T, what, a, 422, "invalid")
	if fieldsOf(a) != "expires_at" || !strings.Contains(a.Body.String(), "The policy allows at most 2 days.") {
		s.Errorf("%s: %s", what, a.Body)
	}
	if after := count(); after != before {
		s.Errorf("%s: state, evaluations, events and jobs are %s, before %s", what, after, before)
	}
}

func TestLongestRelease(t *testing.T) {
	s := newScanning(t)
	limit := func(who, id string) string {
		t.Helper()
		v, there := s.read(who, id)["evaluation"].(map[string]any)["max_expires_after"]
		return fmt.Sprint(v, " ", there)
	}
	s.policy(byHand)
	free, open := s.waiting("CLEAN"), s.waiting("CLEAN")
	if got := limit("bob:leads", free) + ", " + limit("ada:staff", free); got != "<nil> true, <nil> false" {
		t.Errorf("without a limit, releaser and uploader: %s", got)
	}
	years := lasts(9 * 365 * 24 * time.Hour)
	expect(t, "without a limit", s.release("bob:leads", free, toStaff, years), 202, "")
	s.copied(free, "RELEASED")
	end := s.value("SELECT expires_at FROM releases WHERE id = $1", s.newest(free))

	// The form was open while the policy changed. The releaser gets the new limit with the new evaluation.
	expect(t, "save", s.save(twoDays), 200, "")
	expect(t, "with the evaluation of before", s.release("bob:leads", open, toStaff, years), 409, "evaluation_outdated")
	if got := limit("bob:leads", open) + ", " + limit("ada:staff", open); got != "172800 true, <nil> false" {
		t.Errorf("with a limit, releaser and uploader: %s", got)
	}
	if got := s.value("SELECT expires_at FROM releases WHERE id = $1", s.newest(free)); got != end || s.status(s.newest(free)) != "active RELEASED" {
		t.Errorf("the active release: %s, want %s", got, end)
	}
	s.tooLong("a minute more", open, lasts(48*time.Hour+time.Minute))
	s.tooLong("years", open, years)
	expect(t, "a minute less", s.release("bob:leads", open, toStaff, lasts(48*time.Hour-time.Minute)), 202, "")
	s.copied(open, "RELEASED")

	// The same for a new release of an expired file.
	s.over(open)
	if n, err := s.releases.Expire(t.Context()); n != 1 || err != nil {
		t.Fatalf("%d expired, %v", n, err)
	}
	a := s.again("bob:leads", open, toStaff, years)
	if expect(t, "again", a, 422, "invalid"); fieldsOf(a) != "expires_at" || s.state(open) != "EXPIRED" {
		t.Errorf("again: %s, %s", a.Body, s.state(open))
	}
	expect(t, "again, shorter", s.again("bob:leads", open, toStaff, lasts(47*time.Hour)), 202, "")

	// Both mistakes are named at once.
	odd := s.waiting("SUSPICIOUS")
	a = s.release("bob:leads", odd, toStaff, years+noReason)
	if fieldsOf(a) != "reason" { // the form for approvers asks first
		t.Errorf("without a reason: %s", a.Body)
	}
	s.reasonOptional()
	a = s.release("bob:leads", odd, toStaff, years+noReason)
	if expect(t, "both", a, 422, "invalid"); fieldsOf(a) != "reason expires_at" {
		t.Errorf("both: %s", a.Body)
	}
}

// The copy of a release has failed, and then the policy gets a limit. A person decides again, and the old end is not used.
func TestLongestReleaseAfterAFailedCopy(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	id := s.waiting("CLEAN")
	key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
	s.store.put(key, []byte("evil"), time.Now())
	expect(t, "release", s.release("bob:leads", id, toStaff, lasts(240*time.Hour)), 202, "")
	s.copied(id, "RELEASE_FAILED")
	s.store.put(key, []byte("data"), time.Now())
	expect(t, "save", s.save(twoDays), 200, "")
	expect(t, "retry", s.retry("bob:leads", id), 409, "evaluation_outdated")
	if got := s.state(id); got != "PENDING_RELEASE" || s.read("bob:leads", id)["authorization"] != nil {
		t.Errorf("after the retry: %s", got)
	}
	s.tooLong("release", id, lasts(240*time.Hour))
}

// A release that is paused after a restore keeps its end, also if the policy allows less by now.
func TestLongestReleaseAfterAPause(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	id, _ := s.publish("a", "data", toStaff, lasts(240*time.Hour))
	end := s.value("SELECT expires_at FROM releases WHERE id = $1", id)
	s.finish(s.restore())
	expect(t, "save", s.save(twoDays), 200, "")
	expect(t, "confirm", call(t, s, "bob:leads", "POST", confirm(id), `{}`), 200, "")
	if got := s.value("SELECT expires_at FROM releases WHERE id = $1", id); got != end || s.status(id) != "active RELEASED" {
		t.Errorf("confirmed: %s until %s, want %s", s.status(id), got, end)
	}
}

// A rule releases with the default, which the limit covers. It can be as long as the limit.
func TestLongestAutomaticRelease(t *testing.T) {
	s := newScanning(t)
	rule := "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\n"
	expect(t, "a default that is too long", s.save(byHand+rule+"maxExpireAfter: 23h\n"), 422, "invalid")
	s.policy(byHand + rule + "maxExpireAfter: 24h\n")
	id := s.stored()
	s.scan("CLEAN")
	s.copied(id, "RELEASED")
	if got := s.value("SELECT date_trunc('second', a.expires_at - a.created_at) FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = $1 AND a.policy_rule = 'fast'", id); got != "1 day" {
		t.Errorf("it lasts %s", got)
	}
}
