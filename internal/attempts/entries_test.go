package attempts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database/dbtest"
)

type entries struct {
	*testing.T
	db *pgxpool.Pool
	Entries
}

func newEntries(t *testing.T) entries {
	db := dbtest.New(t)
	return entries{t, db, Entries{db}}
}

func (e entries) begin(what string, known bool, want error) *Attempt {
	e.Helper()
	a, err := e.Begin(e.Context(), "dir", "jane", known, usual)
	if !errors.Is(err, want) || (err == nil) != (want == nil) {
		e.Fatalf("%s: %v, want %v", what, err, want)
	}
	return a
}

func (e entries) end(f func(context.Context) error) {
	e.Helper()
	if err := f(e.Context()); err != nil {
		e.Fatal(err)
	}
}

func (e entries) later(by string) {
	e.Helper()
	if _, err := e.db.Exec(e.Context(), "UPDATE directory_attempts SET until = until - $1::interval", by); err != nil {
		e.Fatal(err)
	}
}

func (e entries) stored() (s string) {
	e.Helper()
	if err := e.db.QueryRow(e.Context(), "SELECT concat_ws(' ', used, strangers, until > clock_timestamp()) FROM directory_attempts WHERE directory = 'dir' AND entry = 'jane'").Scan(&s); err != nil {
		e.Fatal(err)
	}
	return s
}

func TestEntries(t *testing.T) {
	e := newEntries(t)
	for range 2 {
		e.end(e.begin("a stranger", false, nil).Wrong)
	}
	e.begin("the third one of strangers", false, ErrNoneLeft)
	e.end(e.begin("a known browser", true, nil).Wrong)
	e.begin("none left", true, ErrNoneLeft)
	if got := e.stored(); got != "3 2 f" {
		t.Error(got)
	}
	if a, err := e.Begin(t.Context(), "other", "jane", false, usual); err != nil {
		t.Errorf("another directory: %v", err)
	} else {
		e.end(a.Wrong)
	}
	e.later("59 minutes")
	e.begin("before the end of the quiet time", true, ErrNoneLeft)
	e.later("1 minute") // the attempts in between have not made it longer
	e.end(e.begin("after it", false, nil).Wrong)
	if got := e.stored(); got != "1 1 f" {
		t.Errorf("after the quiet time: %s", got)
	}

	// A correct password, or one that was not sent, takes back only its own attempt, and does not start the quiet time again.
	e.later("59 minutes")
	for range 5 {
		e.end(e.begin("correct", false, nil).TakeBack)
	}
	if got := e.stored(); got != "1 1 f" {
		t.Errorf("after a correct password: %s", got)
	}
	e.later("1 minute")
	e.end(e.begin("after the quiet time", false, nil).TakeBack)
	e.end(e.begin("wrong", false, nil).Wrong)
	if got := e.stored(); got != "1 1 f" {
		t.Errorf("a correct password has made the quiet time longer: %s", got)
	}

	// One wrong attempt every 50 minutes never gets a new one, also with correct ones in between.
	e.later("50 minutes")
	e.end(e.begin("slowly", false, nil).Wrong)
	e.later("50 minutes")
	e.end(e.begin("correct", true, nil).TakeBack)
	e.begin("slowly, for the third time", false, ErrNoneLeft)
	e.end(e.begin("the last one", true, nil).Wrong)
	e.begin("correct, but none is left", true, ErrNoneLeft)
}

// The clock of the database was ahead, and was corrected. A time far in the future must not keep somebody out.
func TestEntriesAfterTheClockWasCorrected(t *testing.T) {
	e := newEntries(t)
	e.begin("before", false, nil)
	e.later("-25 seconds") // a small correction can happen while an attempt is running
	e.begin("it can still be running", false, ErrAnother)
	e.later("-2 days")
	e.end(e.begin("it cannot be running", false, nil).Wrong)
	e.begin("both count", false, ErrNoneLeft)
	e.later("59 minutes")
	e.begin("before the end of the quiet time", false, ErrNoneLeft)
	e.later("1 minute")
	e.begin("the quiet time has begun at the correction", false, nil)

	// One that takes its attempt back leaves the quiet time as it is now.
	e.later("-2 days")
	e.end(e.begin("correct", false, nil).TakeBack)
	if got := e.stored(); got != "1 1 f" {
		t.Errorf("after a correct password: %s", got)
	}
}

// The directory can still count an attempt without an answer, also one of a server that has stopped.
func TestAnAttemptWithoutAnAnswer(t *testing.T) {
	e := newEntries(t)
	a := e.begin("first", false, nil)
	ctx, cancel := a.Context(t.Context())
	defer cancel()
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > sendWithin || time.Until(end) < sendWithin-5*time.Second || sendWithin >= reserved {
		t.Errorf("it can be sent until %v", end)
	}
	began := time.Now()
	e.begin("while it can still arrive", false, ErrAnother)
	if took := time.Since(began); took < waitFor || took > waitFor+3*time.Second {
		t.Errorf("answered after %v", took)
	}
	e.later("31 seconds")
	b := e.begin("after it", false, nil)
	for _, late := range []func(context.Context) error{a.TakeBack, a.Wrong} {
		e.end(late)
	}
	if got := e.stored(); got != "2 2 t" {
		t.Errorf("the first one has changed the second one: %s", got)
	}
	e.end(b.Wrong)
	e.begin("both count", false, ErrNoneLeft)

	// The browser hangs up while the directory answers.
	c := e.begin("known", true, nil)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.TakeBack(gone); err != nil || e.stored() != "2 2 f" {
		t.Errorf("%v, %s", err, e.stored())
	}
}

// Somebody presses the button twice.
func TestTwoAttemptsAtTheSameTime(t *testing.T) {
	for name, tt := range map[string]struct {
		end    func(*Attempt) func(context.Context) error
		want   error
		stored string
	}{
		"correct": {func(a *Attempt) func(context.Context) error { return a.TakeBack }, nil, "2 2 t"},
		"wrong":   {func(a *Attempt) func(context.Context) error { return a.Wrong }, ErrAnother, "2 2 f"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEntries(t)
			e.end(e.begin("before", false, nil).Wrong)
			first := e.begin("first", false, nil)
			second := make(chan error)
			go func() {
				_, err := e.Begin(t.Context(), "dir", "jane", false, usual)
				second <- err
			}()
			select {
			case err := <-second:
				t.Fatalf("the second one has not waited: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			e.end(tt.end(first))
			if err := <-second; !errors.Is(err, tt.want) || (err == nil) != (tt.want == nil) {
				t.Errorf("the second one: %v, want %v", err, tt.want)
			}
			if got := e.stored(); got != tt.stored {
				t.Errorf("stored: %s, want %s", got, tt.stored)
			}
		})
	}
	e := newEntries(t)
	e.begin("first", false, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := e.Begin(ctx, "dir", "jane", false, usual); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hung up while waiting: %v", err)
	}
}

// Many people try at once. Never more than one password is on its way, and never more than the rules allow.
func TestManyAttemptsAtTheSameTime(t *testing.T) {
	e := newEntries(t)
	var running, sent, strangers atomic.Int32
	var all sync.WaitGroup
	for i := range 40 {
		all.Go(func() {
			known := i%2 == 0
			a, err := e.Begin(t.Context(), "dir", "jane", known, usual)
			if errors.Is(err, ErrNoneLeft) || errors.Is(err, ErrAnother) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			if running.Add(1) > 1 {
				t.Error("two at the same time")
			}
			sent.Add(1)
			if !known {
				strangers.Add(1)
			}
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
			if err := a.Wrong(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if sent.Load() < 1 || sent.Load() > 3 || strangers.Load() > 2 {
		t.Errorf("%d were sent, %d of them by strangers", sent.Load(), strangers.Load())
	}
	if got := e.stored(); !strings.HasSuffix(got, " f") {
		t.Errorf("one is still running: %s", got)
	}
}

func TestTheKeyForBrowsers(t *testing.T) {
	var keys [2][]byte
	for i := range keys {
		if err := dbtest.New(t).QueryRow(t.Context(), "SELECT known_key FROM instance").Scan(&keys[i]); err != nil || len(keys[i]) != 32 {
			t.Fatalf("%d bytes, %v", len(keys[i]), err)
		}
	}
	if string(keys[0]) == string(keys[1]) {
		t.Error("two databases have the same key")
	}
}
