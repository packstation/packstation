package directory

import (
	"testing"
	"time"
)

// SetAnswerTimeout changes the time limit for an answer until the end of a test.
func SetAnswerTimeout(t *testing.T, d time.Duration) { set(t, &answerTimeout, d) }

// SetConnectTimeout changes the time limit for a connection until the end of a test.
func SetConnectTimeout(t *testing.T, d time.Duration) { set(t, &connectTimeout, d) }

func set(t *testing.T, limit *time.Duration, d time.Duration) {
	t.Helper()
	before := *limit
	*limit = d
	t.Cleanup(func() { *limit = before })
}
