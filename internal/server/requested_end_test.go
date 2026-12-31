package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database/dbtest"
)

const (
	fast        = "rules: [{name: fast, to: {groups: [staff], users: true, destinations: [central]}, action: release}]\n"
	noLongerFor = "The last day that the uploader asked for is over, so a person decides."
)

func in(d time.Duration) time.Time { return time.Now().Add(d).UTC().Truncate(time.Second) }

// wishing registers a file of ada for staff that is needed until this time.
func (s scanning) wishing(end any) answer {
	s.Helper()
	call(s.T, s, "ada:staff", "GET", "/api/v1/me", "")
	if t, ok := end.(time.Time); ok {
		end = fmt.Sprintf("%q", t.Format(time.RFC3339))
	}
	return call(s.T, s, "ada:staff", "POST", submissions, fmt.Sprintf(`{"filename":"a.zip","requested_audience":%s,"requested_expires_at":%v}`, toStaff, end))
}

// wished uploads such a file.
func (s scanning) wished(end any) (id string) {
	s.Helper()
	a := s.wishing(end)
	expect(s.T, "create", a, 201, "")
	id = text(a, "id")
	expect(s.T, "upload", call(s.T, s, "ada:staff", "PUT", contentOf(id), "data"), 200, "")
	return id
}

// endOf returns the end of the newest authorization for a file.
func (s scanning) endOf(id string) time.Time {
	s.Helper()
	var end time.Time
	if err := s.db.QueryRow(s.Context(), "SELECT a.expires_at FROM authorizations a JOIN evaluations v ON v.id = a.evaluation_id WHERE v.submission_id = $1 ORDER BY a.created_at DESC LIMIT 1", id).Scan(&end); err != nil {
		s.Fatal(err)
	}
	return end
}

func about(got, want time.Time) bool { return got.Sub(want).Abs() < time.Minute }

func TestRequestedEnd(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	for name, end := range map[string]any{
		"in the past": in(-time.Minute), "more than 10 years": in(0).AddDate(10, 0, 1), "a year with five digits": `"9999-12-31T23:59:59-10:00"`,
	} {
		a := s.wishing(end)
		if expect(t, name, a, 422, "invalid"); fieldsOf(a) != "requested_expires_at" {
			t.Errorf("%s: %s", name, a.Body)
		}
	}
	expect(t, "no time", s.wishing(`"soon"`), 422, "invalid")
	if n := s.value("SELECT count(*) FROM submissions"); n != "0" {
		t.Fatalf("%s files were registered", n)
	}

	// Everybody who can see the file can see it, also in the list, and always in UTC.
	want := in(240 * time.Hour)
	id := s.wished(fmt.Sprintf("%q", want.In(time.FixedZone("", 5*3600)).Format(time.RFC3339)))
	without := s.wished("null")
	s.scan("CLEAN")
	s.scan("CLEAN")
	for _, who := range []string{"ada:staff", "bob:leads"} {
		for file, want := range map[string]any{id: want.Format(time.RFC3339), without: nil} {
			if got, there := s.read(who, file)["requested_expires_at"]; got != want || !there {
				t.Errorf("%s: %v %t, want %v", who, got, there, want)
			}
			for _, one := range call(t, s, who, "GET", submissions, "").items() {
				if one := one.(map[string]any); one["id"] == file && one["requested_expires_at"] != want {
					t.Errorf("%s, list: %v, want %v", who, one["requested_expires_at"], want)
				}
			}
		}
	}
	event := func(id string) string {
		return s.value("SELECT concat_ws(' ', details->>'requested_expires_at', details) FROM audit_events WHERE submission_id = $1 AND action = 'submission.create'", id)
	}
	if got := event(id); got != fmt.Sprintf(`%s {"requested_expires_at": %[1]q}`, want.Format(time.RFC3339)) {
		t.Errorf("event: %s", got)
	}
	if got := event(without); got != "" {
		t.Errorf("event without it: %s", got)
	}

	// The server does not fill it in for a person: a release without an end has the default.
	expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
	s.copied(id, "RELEASED")
	if end := s.endOf(id); !about(end, in(24*time.Hour)) {
		t.Errorf("released until %s", end)
	}
	soon := s.wished(in(2 * time.Hour))
	s.scan("CLEAN")
	expect(t, "release", s.release("bob:leads", soon, toStaff, ""), 202, "")
	if end := s.endOf(soon); !about(end, in(24*time.Hour)) {
		t.Errorf("an earlier wish, released until %s", end)
	}
	if a := call(t, s, "eve:staff", "GET", releases+"/"+s.newest(id), ""); a.Code != 200 || strings.Contains(a.Body.String(), "requested_expires_at") {
		t.Errorf("a recipient sees %s", a.Body)
	}
}

// The limit of the policy counts at the registration. A policy that gets stricter afterwards refuses nothing.
func TestRequestedEndWithALimit(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	before := s.wished(in(240 * time.Hour))
	s.policy(twoDays)
	a := s.wishing(in(48*time.Hour + time.Minute))
	if expect(t, "a minute more", a, 422, "invalid"); fieldsOf(a) != "requested_expires_at" || !strings.Contains(a.Body.String(), "The policy allows at most 2 days.") {
		t.Errorf("a minute more: %s", a.Body)
	}
	expect(t, "a minute less", s.wishing(in(48*time.Hour-time.Minute)), 201, "")
	expect(t, "none", s.wishing("null"), 201, "")
	s.scan("CLEAN")
	if got := s.state(before); got != "PENDING_RELEASE" {
		t.Errorf("the file from before: %s", got)
	}
	expect(t, "release", s.release("bob:leads", before, toStaff, ""), 202, "")

	// The same request again gets the first answer, also after the policy has changed. With another day, it is another request.
	send := func(end time.Time) answer {
		return call(t, s, "ada:staff", "POST", submissions, fmt.Sprintf(`{"filename":"b","requested_expires_at":%q}`, end.Format(time.RFC3339)), "Idempotency-Key", "one")
	}
	end := in(40 * time.Hour)
	first := send(end)
	expect(t, "first", first, 201, "")
	s.policy(byHand + "maxExpireAfter: 24h\n")
	if again := send(end); again.Code != 201 || text(again, "id") != text(first, "id") {
		t.Errorf("again: %d %s", again.Code, again.Body)
	}
	expect(t, "another day", send(in(20*time.Hour)), 409, "idempotency_key_reused")

	s.policy("damaged")
	expect(t, "with a damaged policy", s.wishing(in(240*time.Hour)), 201, "")
}

// Nobody has agreed to a longer release than the default, and the uploader does not need a longer one than they asked for.
func TestRequestedEndOfAReleaseByARule(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand + fast)
	for name, tt := range map[string]struct{ asked, want time.Duration }{
		"earlier": {5 * time.Hour, 5 * time.Hour}, "in ten minutes": {10 * time.Minute, 10 * time.Minute}, "later": {240 * time.Hour, 24 * time.Hour},
	} {
		asked := in(tt.asked)
		id := s.wished(asked)
		s.scan("CLEAN")
		s.copied(id, "RELEASED")
		end := s.endOf(id)
		if tt.asked == tt.want && !end.Equal(asked) || !about(end, in(tt.want)) {
			t.Errorf("%s: until %s, asked for %s", name, end, asked)
		}
		if got := s.value("SELECT details->>'expires_at' FROM audit_events WHERE submission_id = $1 AND new_state = 'RELEASING'", id); !strings.HasPrefix(got, end.UTC().Format("2006-01-02T15:04:05")) {
			t.Errorf("%s: event %s, want %s", name, got, end)
		}
	}

	without := s.wished("null")
	s.scan("CLEAN")
	s.copied(without, "RELEASED")
	if end := s.endOf(without); !about(end, in(24*time.Hour)) {
		t.Errorf("nothing asked for: until %s", end)
	}

	over := s.wished(in(time.Hour))
	s.late(over)
	s.scan("CLEAN")
	if got := s.value("SELECT concat_ws(' ', state, state_reason) FROM submissions WHERE id = $1", over); got != "PENDING_RELEASE "+noLongerFor {
		t.Errorf("a wish that is over: %s", got)
	}
	expect(t, "a person", s.release("bob:leads", over, toStaff, ""), 202, "")
}

// late lets the time pass that the uploader has asked for.
func (s scanning) late(id string) {
	s.Helper()
	dbtest.AsOwner(s.T, s.db, "UPDATE submissions SET requested_expires_at = clock_timestamp() WHERE id = $1", id)
}

// The copy of a release by a rule has failed. A retry decides again if the end has passed, or if the policy has changed.
func TestRequestedEndAfterAFailedCopy(t *testing.T) {
	for name, tt := range map[string]struct {
		over bool
		want string
	}{"still ahead": {false, "RELEASING"}, "over": {true, "PENDING_RELEASE"}} {
		t.Run(name, func(t *testing.T) {
			s := newScanning(t)
			s.policy(byHand + fast)
			asked := in(5 * time.Hour)
			id := s.wished(asked)
			key := s.value("SELECT storage_key FROM objects WHERE submission_id = $1", id)
			s.store.put(key, []byte("evil"), time.Now())
			s.scan("CLEAN")
			s.copied(id, "RELEASE_FAILED")
			s.store.put(key, []byte("data"), time.Now())
			dbtest.AsOwner(t, s.db, "UPDATE authorizations SET expires_at = clock_timestamp()")
			if tt.over {
				s.late(id)
			}
			expect(t, "retry", s.retry("bob:leads", id), 409, "evaluation_outdated")
			if got := s.state(id); got != tt.want {
				t.Fatalf("after the retry: %s, want %s", got, tt.want)
			}
			if tt.over {
				if got := s.value("SELECT state_reason FROM submissions WHERE id = $1", id); got != noLongerFor {
					t.Errorf("reason: %s", got)
				}
				return
			}
			if end := s.endOf(id); !end.Equal(asked) {
				t.Errorf("until %s, asked for %s", end, asked)
			}
		})
	}
}

// A policy with a rule releases only the file that is still needed, and the preview says so.
func TestPreviewWithRequestedEnds(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	ahead, over := s.wished(in(5*time.Hour)), s.wished(in(5*time.Hour))
	s.scan("CLEAN")
	s.scan("CLEAN")
	s.late(over)
	a := call(t, s, admin, "POST", policyPath+"/preview", byHand+fast)
	expect(t, "preview", a, 200, "")
	released := a.body["files"].(map[string]any)["released"].([]any)
	if got := fmt.Sprint(a.body["outcomes"]); got != "map[ALLOW_AUTOMATIC:1 DENY:0 INDETERMINATE:0 REQUIRE_APPROVAL:1]" || len(released) != 1 || released[0].(map[string]any)["id"] != ahead {
		t.Errorf("preview: %s", a.Body)
	}
	expect(t, "save", s.save(byHand+fast), 200, "")
	s.apply(2)
	if got := s.state(ahead) + " " + s.state(over); got != "RELEASING PENDING_RELEASE" {
		t.Errorf("saved: %s", got)
	}
}
