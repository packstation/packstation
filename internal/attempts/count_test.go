package attempts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/directory"
)

var usual = Rules{Attempts: 3, Quiet: time.Hour}

func TestRulesOfTheDirectory(t *testing.T) {
	for _, tt := range []struct {
		configured Rules
		threshold  int
		window     time.Duration
		want       Rules
		strangers  int
	}{
		{usual, 0, 30 * time.Minute, usual, 2}, // accounts are never locked
		{usual, 0, 5 * time.Hour, usual, 2},
		{usual, 10, 30 * time.Minute, usual, 2},
		{usual, 5, 30 * time.Minute, usual, 2},
		{usual, 4, 30 * time.Minute, Rules{2, time.Hour}, 1},
		{usual, 3, 30 * time.Minute, Rules{1, time.Hour}, 1},
		{usual, 2, 30 * time.Minute, Rules{1, time.Hour}, 1},
		{usual, 1, 30 * time.Minute, Rules{1, time.Hour}, 1},
		{usual, 5, time.Hour, Rules{3, time.Hour + time.Minute}, 2},
		{usual, 5, 2 * time.Hour, Rules{3, 2*time.Hour + time.Minute}, 2},
		{usual, 5, math.MaxInt64, Rules{3, longestQuiet}, 2},
		{Rules{10, time.Hour}, 50, time.Minute, Rules{10, time.Hour}, 2},
		{Rules{2, time.Hour}, 50, time.Minute, Rules{2, time.Hour}, 1},
	} {
		got := tt.configured.within(directory.Lockout{Threshold: tt.threshold, Window: tt.window})
		if got != tt.want || got.strangers() != tt.strangers {
			t.Errorf("%v with a threshold of %d and a window of %v: %v, %d for strangers, want %v and %d", tt.configured, tt.threshold, tt.window, got, got.strangers(), tt.want, tt.strangers)
		}
	}
}

// The directory counts like Active Directory: each controller for itself, and the first one also gets the wrong passwords of
// all others. Each wrong password starts the window again, and a correct one ends it only at the controller that checks it.
// Whoever tries at any time, at any controller, never locks the account.
func TestAnAccountIsNeverLocked(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same in each run
	reached := map[int]bool{}             // rules whose last attempt was used
	for range 3000 {
		l := directory.Lockout{Threshold: 3 + random.IntN(8), Window: time.Duration(1+random.IntN(180)) * time.Minute}
		r := Rules{Attempts: 1 + random.IntN(8), Quiet: time.Duration(1+random.IntN(120)) * time.Minute}.within(l)
		controllers := make([]struct {
			wrong int
			last  time.Time
		}, 1+random.IntN(3))
		wrong := func(i int, now time.Time) int {
			c := &controllers[i]
			if now.Sub(c.last) >= l.Window {
				c.wrong = 0
			}
			c.wrong, c.last = c.wrong+1, now
			return c.wrong
		}
		now := time.Unix(1e9, 0)
		var c count
		for range 200 {
			switch random.IntN(3) {
			case 0:
				now = now.Add(l.Window - time.Duration(random.IntN(3))*time.Second)
			case 1:
				now = now.Add(time.Duration(random.Int64N(int64(r.Quiet) / 8)))
			default:
				now = now.Add(time.Duration(random.Int64N(int64(r.Quiet) * 5 / 4)))
			}
			at, correct := random.IntN(len(controllers)), random.IntN(4) == 0
			next, ok := c.add(now, r, correct || random.IntN(4) == 0)
			if !ok {
				continue
			}
			if correct { // see TakeBack
				controllers[at].wrong = 0
				continue
			}
			c = next
			c.until = now
			most := wrong(at, now)
			if at != 0 {
				most = max(most, wrong(0, now))
			}
			if most > l.Threshold-spare && most > 1 {
				t.Fatalf("%v, %v, %d controllers: %d wrong passwords", l, r, len(controllers), most)
			}
			reached[r.Attempts] = reached[r.Attempts] || most == r.Attempts
		}
	}
	for n := 1; n <= 5; n++ {
		if !reached[n] {
			t.Errorf("the test has never used all of %d attempts", n)
		}
	}
}

func TestDomain(t *testing.T) {
	now := time.Unix(1e9, 0)
	var answer directory.Lockout
	var err error
	var asked int
	var log strings.Builder
	d := &Domain{Configured: usual, Log: slog.New(slog.NewTextHandler(&log, nil)), Now: func() time.Time { return now }, Lockout: func(context.Context) (directory.Lockout, error) {
		asked++
		return answer, err
	}}
	check := func(what string, want Rules, failed bool, times int) {
		t.Helper()
		got, err := d.Rules(t.Context())
		if got != want || err != nil != failed || asked != times {
			t.Errorf("%s: %v, %v after %d questions, want %v after %d", what, got, err, asked, want, times)
		}
	}
	err = directory.ErrNoAnswer
	check("no answer yet", Rules{}, true, 1)
	now = now.Add(retryUnknown - time.Second)
	check("not asked again at once", Rules{}, true, 1)
	now = now.Add(time.Second)
	answer, err = directory.Lockout{Threshold: 4, Window: 2 * time.Hour}, nil
	strict := Rules{2, 2*time.Hour + time.Minute}
	check("an answer", strict, false, 2)
	now = now.Add(readAgain - time.Second)
	check("the same day", strict, false, 2)
	now = now.Add(time.Second)
	err = directory.ErrNoAnswer
	check("away the next day", strict, false, 3)
	check("not asked again at once", strict, false, 3)
	now = now.Add(retryKnown)
	err = directory.ErrLockoutUnknown
	check("a right was taken away", strict, false, 4)
	now = now.Add(readAgain)
	answer, err = directory.Lockout{Threshold: 1, Window: time.Minute}, nil
	check("one attempt", Rules{1, time.Hour}, false, 5)
	if s := log.String(); !strings.Contains(s, "cannot prevent it") || !strings.Contains(s, "does not provide its lockout policy") {
		t.Error(s)
	}

	unknown := &Domain{Configured: usual, Log: slog.New(slog.DiscardHandler), Lockout: func(context.Context) (directory.Lockout, error) {
		return directory.Lockout{}, directory.ErrLockoutUnknown
	}}
	if got, err := unknown.Rules(t.Context()); err != nil || got != usual {
		t.Errorf("a directory that never says it: %v, %v", got, err)
	}

	// The quiet time is stored each time the rules are read, without the configured one. An error is no reason to stop.
	var kept []time.Duration
	broken := errors.New("no database")
	keep := &Domain{Configured: usual, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }, Lockout: func(context.Context) (directory.Lockout, error) {
		return directory.Lockout{Threshold: 10, Window: 24 * time.Hour}, nil
	}, KeepQuiet: func(_ context.Context, quiet time.Duration) error {
		kept = append(kept, quiet)
		return broken
	}}
	for _, step := range []time.Duration{0, retryKnown - time.Second, time.Second, readAgain} {
		now = now.Add(step)
		if step == time.Second {
			broken = nil
		}
		if got, err := keep.Rules(t.Context()); err != nil || got.Quiet != 24*time.Hour+time.Minute {
			t.Errorf("%v, %v", got, err)
		}
	}
	if want := slices.Repeat([]time.Duration{24*time.Hour + time.Minute}, 3); !slices.Equal(kept, want) {
		t.Errorf("stored %v, want %v", kept, want)
	}

	// Somebody who hangs up says nothing about the directory.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	left := &Domain{Configured: usual, Log: slog.New(slog.DiscardHandler), Lockout: func(ctx context.Context) (directory.Lockout, error) { return directory.Lockout{}, ctx.Err() }}
	if _, err := left.Rules(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if got, err := left.Rules(t.Context()); err != nil || got != usual.within(directory.Lockout{}) {
		t.Errorf("the next one: %v, %v", got, err)
	}
}

func TestNames(t *testing.T) {
	now := time.Unix(1e9, 0)
	n := &Names{Now: func() time.Time { return now }}
	check := func(what, name string, known bool, want time.Duration) {
		t.Helper()
		if got := n.Failed(name, known, usual); got != want {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
		if got := n.Wait(name, known, usual); got != want {
			t.Errorf("%s, asked again: %v, want %v", what, got, want)
		}
	}
	check("first", "jane", false, 0)
	now = now.Add(10 * time.Minute)
	check("another spelling, the last one of a stranger", "JANE", false, time.Hour)
	now = now.Add(20 * time.Minute)
	check("too many, so nothing was sent and the time goes on", "jane", false, 40*time.Minute)
	check("the last one is for a known browser", "jane", true, time.Hour)
	check("another name", "eve", false, 0)
	for i := range usual.Attempts {
		check("mistakes in a known browser", "ann", true, []time.Duration{0, time.Hour}[i/(usual.Attempts-1)])
	}
	check("a stranger does not see them", "ann", false, 0)
	check("only those of strangers", "ann", false, time.Hour)
	now = now.Add(time.Hour)
	check("after the quiet time", "jane", false, 0)
	if got := n.Wait("somebody", false, usual); got != 0 {
		t.Errorf("a new name: %v", got)
	}
	if len(n.all) != 1 {
		t.Errorf("%d names were kept", len(n.all))
	}
	check("a known browser", "ann", true, 0)
	for i := range maxTypedNames {
		n.Failed(fmt.Sprint(i), false, usual)
	}
	for range 3 {
		check("no room for another name", "new", false, 0)
		check("a stranger does not see that it is counted for a known browser", "ann", false, 0)
	}
	check("one that is counted already", "jane", false, time.Hour)
	if len(n.all) != maxTypedNames {
		t.Errorf("%d names are counted", len(n.all))
	}
}

func TestBrowsers(t *testing.T) {
	b := Browsers{Key: []byte("key")}
	value := b.New("dir", "jane")
	jane, ok := b.Read(value)
	if !ok || !jane.Belongs("dir", "jane") || jane.Belongs("dir", "eve") || jane.Belongs("other", "jane") || jane.Belongs("di", "rjane") {
		t.Errorf("%v, %+v", ok, jane)
	}
	again, _ := b.Read(value)
	other, _ := b.Read(b.New("dir", "jane"))
	if len(jane.Limits()) != 1 || jane.Limits()[0] != again.Limits()[0] || jane.Limits()[0] == other.Limits()[0] {
		t.Error("each browser has limits of its own")
	}
	for i := range len(value) {
		changed := []byte(value)
		changed[i] = map[bool]byte{true: 'B', false: 'A'}[changed[i] == 'A']
		if got, ok := b.Read(string(changed)); ok && got != jane { // the last character has bits that nobody reads
			t.Errorf("changed at %d", i)
		}
	}
	for name, value := range map[string]string{"empty": "", "text": "%", "short": value[:40], "long": value + "AAAA", "of another key": Browsers{Key: []byte("other")}.New("dir", "jane")} {
		if _, ok := b.Read(value); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
