package submission

import (
	"testing"
	"time"
)

func TestPeriod(t *testing.T) {
	for d, want := range map[time.Duration]string{
		720 * time.Hour: "30 days", 24 * time.Hour: "1 day", 36 * time.Hour: "36 hours", time.Hour: "1 hour", 90 * time.Minute: "90 minutes", 90 * time.Second: "1m30s",
	} {
		if got := period(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
