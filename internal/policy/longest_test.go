package policy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMaxExpireAfter(t *testing.T) {
	const wrong = "maxExpireAfter: Use a time from 1h to 3650d"
	for setting, want := range map[string]struct {
		limit   time.Duration
		mistake string
	}{
		"":                         {0, ""},
		"maxExpireAfter: 30d":      {720 * time.Hour, ""},
		"maxExpireAfter: 24h":      {24 * time.Hour, ""}, // the default
		"maxExpireAfter: 3650d":    {maxSpan, ""},
		"maxExpireAfter: 23h59m":   {0, "expireAfter: Use at most 1439 minutes, the value of maxExpireAfter."},
		"maxExpireAfter: 1h":       {0, "expireAfter: Use at most 1 hour, the value of maxExpireAfter."},
		"maxExpireAfter: 59m":      {0, wrong},
		"maxExpireAfter: 0":        {0, wrong},
		"maxExpireAfter: -1d":      {0, wrong},
		"maxExpireAfter: 3651d":    {0, wrong},
		"maxExpireAfter: any":      {0, wrong},
		"maxExpireAfter: ''":       {0, wrong},
		"maxExpireAfter: {}":       {0, wrong},
		"maxExpireAfter: [30d]":    {0, wrong},
		"maxExpireAfter:":          {0, "line 4: a value is missing"},
		"maxExpireAfter: null":     {0, "line 4: a value is missing"},
		"maxExpireAfter: &a any\n": {0, wrong},
	} {
		p, err := Parse(head + setting + "\n")
		if want.mistake == "" {
			if err != nil || p.MaxExpireAfter != want.limit || p.ExpireAfter != 24*time.Hour {
				t.Errorf("%q: %+v, %v", setting, p, err)
			}
			continue
		}
		invalid := (*InvalidError)(nil)
		if !errors.As(err, &invalid) || len(invalid.Problems) != 1 || !strings.HasPrefix(strings.TrimPrefix(invalid.Problems[0].Field+": "+invalid.Problems[0].Message, ": "), want.mistake) {
			t.Errorf("%q: %v, want %q", setting, err, want.mistake)
		}
	}
	// A default that is no time is not compared with the limit.
	_, err := Parse(strings.Replace(head, "24h", "any", 1) + "maxExpireAfter: 2h\n")
	if invalid := (*InvalidError)(nil); !errors.As(err, &invalid) || len(invalid.Problems) != 1 || !strings.Contains(err.Error(), "expireAfter: Use a time from") {
		t.Errorf("both: %v", err)
	}
}

func TestPermits(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)
	limited := &Policy{MaxExpireAfter: 48 * time.Hour}
	for end, want := range map[time.Time]bool{
		now.Add(time.Second): true, now.Add(48 * time.Hour): true, now.Add(48*time.Hour + time.Nanosecond): false,
		now.Add(48 * time.Hour).In(time.FixedZone("", 5*3600)): true, now.AddDate(10, 0, 0): false,
	} {
		if got := limited.Permits(now, end); got != want {
			t.Errorf("until %s: %t", end, got)
		}
		if !new(Policy).Permits(now, end) {
			t.Errorf("until %s: refused without a limit", end)
		}
	}
}
