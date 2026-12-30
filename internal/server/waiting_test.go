package server

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/queue"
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
		workflow.Quarantined: "The file was not scanned within 30 days.", workflow.Inspecting: "The file was not scanned completely within 30 days.", workflow.InspectionFailed: "Nobody decided within 30 days.",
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

// began makes the last scan look as if it began this long ago.
func (s scanning) began(id, age string) {
	s.Helper()
	s.exec("UPDATE jobs SET taken_at = clock_timestamp() - $2::interval WHERE submission_id = $1 AND taken_at IS NOT NULL", id, age)
}

// until is when a file is cancelled, in days from now.
func (s scanning) until(id string) string {
	s.Helper()
	at, there := s.read("ada:staff", id)["cancelled_after"].(string)
	if !there {
		return "never"
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		s.Fatal(err)
	}
	return fmt.Sprintf("%.0f days", time.Until(t).Hours()/24)
}

func (s scanning) hasUntil(what, id, want string) {
	s.Helper()
	if got := s.until(id); got != want {
		s.Errorf("%s: cancelled in %s, want %s", what, got, want)
	}
}

// The first scanner has a result, and the second one is never there.
func TestCancelWaitingForASecondScanner(t *testing.T) {
	s := newScanning(t)
	s.policy(twoScanners)
	id := s.stored()
	h := s.take("clamav")
	s.hasUntil("during the first scan", id, "never")
	if err := s.submit(h, "CLEAN"); err != nil {
		t.Fatal(err)
	}
	s.waited(id, "29 days")
	s.began(id, "29 days")
	s.hasUntil("after the first result", id, "1 days")
	s.cancelWaiting(0)
	s.waited(id, "31 days")
	s.began(id, "31 days")
	s.cancelWaiting(1)
	const reason = "The file was not scanned completely within 30 days: there was no result from second."
	if f := s.read("ada:staff", id); f["state"] != "CANCELLED" || f["state_reason"] != reason || f["cancelled_after"] != nil {
		t.Errorf("%v, %v, %v", f["state"], f["state_reason"], f["cancelled_after"])
	}
	if got := s.value("SELECT string_agg(scanner || ' ' || status, ', ' ORDER BY scanner) FROM jobs WHERE submission_id = $1", id); got != "clamav finished, second cancelled" {
		t.Errorf("jobs: %s", got)
	}
	if got := s.value("SELECT string_agg(concat_ws(' ', actor_type, old_state, reason), ', ') FROM audit_events WHERE submission_id = $1 AND action = 'submission.cancel'", id); got != "system INSPECTING "+reason {
		t.Errorf("events: %s", got)
	}
}

// Its worker gave the file back and did not return.
func TestCancelWaitingForTheOnlyScanner(t *testing.T) {
	s := newScanning(t)
	id := s.stored()
	if err := s.inspections.Queue.Return(t.Context(), s.take("clamav"), scanBy); err != nil {
		t.Fatal(err)
	}
	s.waited(id, "31 days")
	s.began(id, "31 days")
	s.cancelWaiting(1)
	if got := s.state(id); got != "CANCELLED" {
		t.Error(got)
	}
}

func TestCancelWaitingWhenTheSecondScannerComesBack(t *testing.T) {
	s := newScanning(t)
	s.policy(twoScanners)
	id := s.stored()
	if err := s.submit(s.take("clamav"), "CLEAN"); err != nil {
		t.Fatal(err)
	}
	s.waited(id, "31 days")
	s.began(id, "31 days")
	h := s.take("second")
	s.hasUntil("during the second scan", id, "never")
	s.began(id, "31 days") // it runs since then
	s.cancelWaiting(0)

	s.exec("UPDATE jobs SET taken_at = clock_timestamp() - interval '1 day' WHERE submission_id = $1 AND scanner = 'second'", id)
	if final, err := s.inspections.Queue.Fail(t.Context(), h, "it was busy", scanBy); final || err != nil {
		t.Fatal(final, err)
	}
	s.hasUntil("after a failed attempt", id, "29 days")
	s.cancelWaiting(0)

	s.exec("UPDATE jobs SET run_after = clock_timestamp() WHERE status = 'waiting'")
	if err := s.submit(s.take("second"), "CLEAN"); err != nil {
		t.Fatal(err)
	}
	s.cancelWaiting(0)
	if got := s.state(id); got == "CANCELLED" || got == "INSPECTING" {
		t.Error(got)
	}
}

// A scan that begins changes no row of the submission, so CancelWaiting has to look for it under the lock. Many files that are
// old but do not wait make its search take longer, so that the scan often begins in the middle. Another file that waits for too
// long is cancelled in every case.
func TestCancelWaitingWhileAScanBegins(t *testing.T) {
	s := newScanning(t)
	s.policy(twoScanners)
	first := s.stored()
	if err := s.submit(s.take("clamav"), "CLEAN"); err != nil {
		t.Fatal(err)
	}
	s.exec(`WITH more AS (
			INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT 'sub_more' || n, $2, uploader_groups, filename, requested_destinations, created_at, state, clock_timestamp() - interval '31 days'
			FROM submissions, generate_series(1, 5000) n WHERE id = $1 RETURNING id, uploader)
		INSERT INTO jobs (id, submission_id, uploader, kind, scanner, status, attempts, holder, taken_at)
		SELECT 'job_' || id, id, uploader, 'scan', 'clamav', 'finished', 1, 'cmp_1', clock_timestamp() FROM more`, first, s.user("eve:staff"))
	s.exec("UPDATE jobs SET status = 'cancelled' WHERE status = 'waiting'")
	outcomes := map[string]int{}
	for i := range 60 {
		id := s.stored()
		if err := s.submit(s.take("clamav"), "CLEAN"); err != nil {
			t.Fatal(err)
		}
		s.waited(id, "31 days")
		s.began(id, "31 days")
		other := fmt.Sprint("sub_other", i)
		s.exec(`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			SELECT $2, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at FROM submissions WHERE id = $1`, id, other)
		taken, wait := make(chan error, 1), time.Duration(i/2)*500*time.Microsecond
		go func() {
			if i%2 == 0 {
				time.Sleep(4 * wait)
			}
			_, err := s.inspections.Queue.TakeScan(t.Context(), []string{"second"}, scanBy)
			taken <- err
		}()
		if i%2 == 1 {
			time.Sleep(wait)
		}
		n, err := s.files.CancelWaiting(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		err = <-taken
		if got := s.state(other); got != "CANCELLED" {
			t.Errorf("the state of the other file is %s", got)
		}
		switch state := s.state(id); {
		case err == nil && n == 1 && state == "INSPECTING":
			outcomes["scan"]++
		case errors.Is(err, queue.ErrEmpty) && n == 2 && state == "CANCELLED":
			outcomes["cancelled"]++
		default:
			t.Errorf("the scan: %v, %d cancelled, the state is %s", err, n, state)
		}
		s.exec("UPDATE jobs SET status = 'cancelled' WHERE status IN ('waiting', 'running')")
		s.exec("UPDATE submissions SET state_changed_at = clock_timestamp() WHERE id = $1", id)
	}
	t.Log(outcomes)
	if len(outcomes) != 2 {
		t.Skipf("only one of them was ever first: %v", outcomes)
	}
}

// The search runs every minute, and once more for each file that it cancels. So it must not read all files that wait.
func TestCancelWaitingUsesTheIndex(t *testing.T) {
	s := newScanning(t)
	s.waited(s.waiting("CLEAN"), "31 days")
	s.cancelWaiting(1)
	found := false
	for _, c := range s.db.AcquireAllIdle(t.Context()) {
		defer c.Release()
		var name string
		err := c.QueryRow(t.Context(), "SELECT name FROM pg_prepared_statements WHERE statement LIKE 'SELECT s.id, s.state FROM submissions s %SKIP LOCKED'").Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		found = true
		if _, err := c.Exec(t.Context(), "SET enable_seqscan = off"); err != nil { // the table is almost empty
			t.Fatal(err)
		}
		rows, _ := c.Query(t.Context(), "EXPLAIN EXECUTE "+pgx.Identifier{name}.Sanitize()+"(2592000)", pgx.QueryExecModeSimpleProtocol)
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		plan := strings.Join(lines, "\n")
		if !regexp.MustCompile(`Index Cond: .*state_changed_at <=`).MatchString(plan) {
			t.Error(plan)
		}
	}
	if !found {
		t.Error("the search is not there")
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
