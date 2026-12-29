package directory

import (
	"testing"
	"time"
)

// SetAnswerTimeout changes the time limit for an answer until the end of a test.
func SetAnswerTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	before := answerTimeout
	answerTimeout = d
	t.Cleanup(func() { answerTimeout = before })
}
