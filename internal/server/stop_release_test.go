package server

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stopped checks that nothing of a rejected release is left.
func (s scanning) stopped(id string, before int) {
	s.Helper()
	if got := s.value("SELECT concat_ws(' ', state, state_reason, (SELECT count(*) FROM jobs WHERE submission_id = $1 AND status IN ('waiting', 'running'))) FROM submissions WHERE id = $1", id); got != "REJECTED Wrong version 0" {
		s.Errorf("after the reject: %s", got)
	}
	if n := s.value("SELECT count(*) FROM releases WHERE submission_id = $1", id); n != fmt.Sprint(before) {
		s.Errorf("%s releases, want %d", n, before)
	}
	if keys := s.released.keys(); len(keys) != before {
		s.Errorf("%d files in the release store, want %d", len(keys), before)
	}
}

// copies runs one copy to its end, also if the file is rejected before that. It calls meanwhile when the file is in the
// release store but not released yet.
func (s scanning) copies(id string, meanwhile func()) {
	s.Helper()
	var stored atomic.Bool
	s.released.complete = func() { meanwhile(); stored.Store(true) }
	before := len(s.released.keys())
	ctx, stop := context.WithCancel(s.Context())
	var running sync.WaitGroup
	running.Go(func() { s.releases.CopyAll(ctx) })
	ended := func() bool { // recorded, or deleted again
		return stored.Load() && (s.state(id) == "RELEASED" || len(s.released.keys()) == before)
	}
	for end := time.Now().Add(20 * time.Second); !ended(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			s.Errorf("the copy did not end, %s", s.state(id))
			break
		}
	}
	stop()
	running.Wait()
	s.released.complete = nil
}

func TestRejectDuringARelease(t *testing.T) {
	t.Run("before the copy", func(t *testing.T) {
		s := newScanning(t)
		id := s.waiting("CLEAN")
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
		expect(t, "the uploader", s.reject("ada:staff", id), 403, "forbidden")
		expect(t, "the audience", s.reject("eve:staff", id), 404, "not_found")
		expect(t, "withdraw", call(t, s, "ada:staff", "POST", submissions+"/"+id+"/cancel", ""), 409, "state_conflict")
		expect(t, "reject", s.reject("bob:leads", id), 200, "")
		ctx, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		s.releases.CopyAll(ctx) // there is nothing to copy
		stop()
		s.stopped(id, 0)
		expect(t, "twice", s.reject("bob:leads", id), 409, "state_conflict")
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 409, "state_conflict")
		expect(t, "retry", s.retry("bob:leads", id), 409, "state_conflict")
		if got := s.last(id); got != "submission.reject ok" {
			t.Errorf("event: %s", got)
		}
	})
	t.Run("during the copy", func(t *testing.T) {
		s := newScanning(t)
		id := s.waiting("CLEAN")
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
		s.copies(id, func() { expect(t, "reject", s.reject("bob:leads", id), 200, "") })
		s.stopped(id, 0)
	})
	t.Run("of a second release", func(t *testing.T) {
		s := newScanning(t)
		first, id := s.expired()
		expect(t, "release", s.again("bob:leads", id, toStaff, ""), 202, "")
		s.copies(id, func() { expect(t, "reject", s.reject("bob:leads", id), 200, "") })
		s.stopped(id, 1)
		if f := s.read("bob:leads", id); f["release_id"] != first || f["release_again_until"] != nil {
			t.Errorf("the first release: %v", f)
		}
		expect(t, "release", s.again("bob:leads", id, toStaff, ""), 409, "state_conflict")
	})
	t.Run("too late", func(t *testing.T) {
		s := newScanning(t)
		_, id := s.publish("a", "data", toStaff, "")
		expect(t, "reject", s.reject("bob:leads", id), 409, "state_conflict")
	})
}

// A reject at the moment when the copy is recorded: the file is either rejected without a release, or released.
func TestRejectWhileTheCopyEnds(t *testing.T) {
	s := newScanning(t)
	ends := map[string]int{}
	files := 0
	for round := range 20 {
		id := s.waiting("CLEAN")
		expect(t, "release", s.release("bob:leads", id, toStaff, ""), 202, "")
		var reject sync.WaitGroup
		var a answer
		s.copies(id, func() {
			reject.Go(func() { a = s.reject("bob:leads", id) })
			time.Sleep(time.Duration(round) * 2 * time.Millisecond) // at first the copy is faster, later the reject
		})
		reject.Wait()
		state := s.state(id)
		ends[state]++
		if state == "RELEASED" {
			files++
		}
		n := s.value("SELECT count(*) FROM releases WHERE submission_id = $1", id)
		if got := fmt.Sprint(a.Code, " ", state, " ", n); got != "200 REJECTED 0" && got != "409 RELEASED 1" || len(s.released.keys()) != files {
			t.Errorf("%s, %d files, want %d", got, len(s.released.keys()), files)
		}
	}
	t.Log(ends)
}
