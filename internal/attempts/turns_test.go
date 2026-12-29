package attempts

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var turns Turns
		refused := errors.New("wrong")
		jane := Strangers("jane", "10.0.0.1")
		enter := func(what string, all []Limit, wait time.Duration, want error) func(error) {
			t.Helper()
			began := time.Now()
			end, err := turns.Enter(t.Context(), all)
			if took := time.Since(began); took != wait || !errors.Is(err, want) || (err == nil) != (want == nil) {
				t.Errorf("%s: %v after %v, want %v after %v", what, err, took, want, wait)
			}
			if err != nil {
				return func(error) {}
			}
			return end
		}
		inASecond := func(end func(error), refused error) {
			go func() { time.Sleep(time.Second); end(refused) }()
		}
		end := enter("first", jane, 0, nil)
		for name, all := range map[string][]Limit{
			"another network": Strangers("jane", "10.0.0.2"), "another name": Strangers("eve", "10.0.0.1"), "a known browser": Known("a"), "another known browser": Known("b"),
		} {
			enter(name, all, 0, nil)(nil)
		}
		inASecond(end, refused)
		enter("twice, and the first one was wrong", jane, time.Second, refused)
		inASecond(enter("later", jane, 0, nil), nil)
		end = enter("twice, and the first one was correct", jane, time.Second, nil)
		enter("the other one takes too long", jane, waitFor, ErrAnother)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := turns.Enter(ctx, jane); !errors.Is(err, context.Canceled) {
			t.Errorf("hung up: %v", err)
		}
		end(nil)

		// Many at once: one after the other, and nobody is forgotten.
		var running, entered atomic.Int32
		for range 10 {
			go func() {
				end, err := turns.Enter(t.Context(), jane)
				if err != nil {
					t.Error(err)
					return
				}
				if running.Add(1) > 1 {
					t.Error("two at the same time")
				}
				entered.Add(1)
				time.Sleep(100 * time.Millisecond)
				running.Add(-1)
				end(nil)
			}()
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if entered.Load() != 10 || len(turns.running) != 0 {
			t.Errorf("%d of 10 had their turn, %d are left", entered.Load(), len(turns.running))
		}
	})
}
