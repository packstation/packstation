package server

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/workflow"
)

// waited makes a submission look as if nothing has happened to it for this long.
func (s scanning) waited(id, age string) {
	s.Helper()
	s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() - $2::interval WHERE id = $1", id, age)
}

func (s scanning) cancelWaiting(want int) {
	s.Helper()
	if n, err := s.files.CancelWaiting(s.Context()); n != want || err != nil {
		s.Errorf("%d cancelled, %v, want %d", n, err, want)
	}
}

func TestCancelWaiting(t *testing.T) {
	s := newScanning(t) // for 30 days
	ada := s.user("ada:staff")
	waits := map[workflow.State]string{
		workflow.Quarantined: "The file was not scanned within 30 days.", workflow.InspectionFailed: "Nobody decided within 30 days.",
		workflow.PendingRelease: "Nobody decided within 30 days.", workflow.ReleaseFailed: "Nobody decided within 30 days.",
	}
	id := func(state workflow.State, age string) string {
		return "sub_" + strings.NewReplacer("_", "", " ", "").Replace(string(state)+age)
	}
	const before, after = "43199 minutes", "43201 minutes"
	for _, state := range workflow.States {
		for _, age := range []string{before, after} {
			insertOld(t, s.db, id(state, age), ada, age, string(state))
		}
	}
	for _, state := range workflow.States {
		f := s.read("ada:staff", id(state, before))
		changed, _ := time.Parse(time.RFC3339, fmt.Sprint(f["state_changed_at"]))
		want := any(nil)
		if waits[state] != "" {
			want = changed.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
		}
		if f["cancelled_after"] != want {
			t.Errorf("%s is cancelled after %v, want %v", state, f["cancelled_after"], want)
		}
	}

	s.files.KeepWaiting = 0
	s.cancelWaiting(0)
	if f := s.read("ada:staff", id(workflow.PendingRelease, before)); f["cancelled_after"] != nil {
		t.Errorf("without a limit: %v", f["cancelled_after"])
	}

	s.files.KeepWaiting = 30 * 24 * time.Hour
	s.cancelWaiting(len(waits))
	s.cancelWaiting(0)
	for _, state := range workflow.States {
		if got := s.state(id(state, before)); got != string(state) {
			t.Errorf("%s one minute before: %s", state, got)
		}
		f := s.read("ada:staff", id(state, after))
		if waits[state] == "" {
			if f["state"] != string(state) {
				t.Errorf("%s does not wait, but is %v", state, f["state"])
			}
			continue
		}
		if f["state"] != "CANCELLED" || f["state_reason"] != waits[state] || f["cancelled_after"] != nil {
			t.Errorf("%s one minute after: %v, %v, %v", state, f["state"], f["state_reason"], f["cancelled_after"])
		}
		if got := s.value("SELECT string_agg(concat_ws(' ', actor_type, action, old_state, reason), ', ') FROM audit_events WHERE submission_id = $1", id(state, after)); got != "system submission.cancel "+string(state)+" "+waits[state] {
			t.Errorf("events of %s: %s", state, got)
		}
	}
}

// Its scan must not begin any more.
func TestCancelWaitingForAScan(t *testing.T) {
	s := newScanning(t)
	id := s.stored()
	s.waited(id, "31 days")
	s.cancelWaiting(1)
	if got := s.value("SELECT string_agg(status, ' ') FROM jobs WHERE submission_id = $1", id); got != "cancelled" {
		t.Errorf("jobs: %s", got)
	}
}

func TestCancelWaitingAtTheSameMoment(t *testing.T) {
	s := newScanning(t)
	s.policy(byHand)
	outcomes := map[string]int{}
	for i := range 16 {
		id, want := "", "RELEASING"
		request := func() answer { return s.release("bob:leads", id, toStaff, "") }
		if i%2 == 0 {
			id = s.waiting("CLEAN")
		} else {
			id, want = s.stored(), "QUARANTINED"
			s.scan("")
			s.scan("")
			request = func() answer { return call(t, s.plain, "bob:leads", "POST", submissions+"/"+id+"/retry", "") }
		}
		s.waited(id, "31 days")
		done := make(chan answer, 1)
		go func() { done <- request() }()
		time.Sleep(time.Duration(i/2) * 2 * time.Millisecond)
		n, err := s.files.CancelWaiting(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		a := <-done
		switch state := s.state(id); {
		case a.Code < 300 && n == 0 && state == want:
			outcomes["request"]++
		case a.Code == 409 && n == 1 && state == "CANCELLED":
			outcomes["cancelled"]++
		default:
			t.Errorf("the request gets %d %s, %d cancelled, the state is %s", a.Code, a.Body, n, state)
		}
		if got := s.value("SELECT count(*) FROM audit_events WHERE submission_id = $1 AND action IN ('submission.cancel', 'submission.release', 'submission.retry') AND result = 'ok'", id); got != "1" {
			t.Errorf("%s of both are recorded", got)
		}
		s.exec("UPDATE jobs SET status = 'cancelled' WHERE status IN ('waiting', 'running')") // the next file is scanned alone
	}
	t.Log(outcomes)
	if len(outcomes) != 2 {
		t.Skipf("only one of them was ever first: %v", outcomes)
	}
}

// Somebody has decided, and their transaction is about to end.
func TestCancelWaitingLeavesLocked(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	s.waited(id, "31 days")
	tx, err := s.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	s.cancelWaiting(0)
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.cancelWaiting(1)
}

// The times in a database from a backup are old, so all files would be cancelled at once.
func TestCancelWaitingAfterARestore(t *testing.T) {
	s := newScanning(t)
	id := s.waiting("CLEAN")
	s.waited(id, "60 days")
	restored(t, s.db)
	if n, err := s.files.CancelWaiting(t.Context()); n != 0 || !errors.Is(err, database.ErrRestoring) {
		t.Errorf("in restore mode: %d, %v", n, err)
	}
	after := func() string {
		t.Helper()
		all := call(t, s, admin, "GET", submissions, "").items()
		i := slices.IndexFunc(all, func(f any) bool { return f.(map[string]any)["id"] == id })
		return fmt.Sprint(all[i].(map[string]any)["cancelled_after"])
	}
	if got := after(); got != "<nil>" {
		t.Errorf("in restore mode, it is cancelled after %s", got)
	}
	s.exec("UPDATE instance SET finished_at = clock_timestamp() - interval '29 days'")
	s.cancelWaiting(0)
	at, err := time.Parse(time.RFC3339, after())
	if left := time.Until(at); err != nil || left < 23*time.Hour || left > 25*time.Hour {
		t.Errorf("after it: %v left, %v, want one day", left, err)
	}
	s.exec("UPDATE instance SET finished_at = clock_timestamp() - interval '31 days'")
	s.cancelWaiting(1)
}
