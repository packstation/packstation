package submission

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/workflow"
)

// waitsUntil is the time at which a submission s is cancelled because nothing happens. It is null if it does not wait, if
// @keep_waiting is 0, and in restore mode. A database from a backup has old times, so they begin again after the mode.
const waitsUntil = `CASE WHEN @keep_waiting::float8 > 0 AND s.state IN ('QUARANTINED', 'INSPECTION_FAILED', 'PENDING_RELEASE', 'RELEASE_FAILED')
	THEN (SELECT CASE WHEN NOT restoring THEN greatest(s.state_changed_at, finished_at) END FROM instance) + make_interval(secs => @keep_waiting) END`

// CancelWaiting cancels submissions that have waited for too long, and returns how many there were.
func (m *Submissions) CancelWaiting(ctx context.Context) (n int, err error) {
	errNone := errors.New("none left")
	for {
		err := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
			if err := database.Available(ctx, tx); err != nil {
				return err
			}
			var id string
			var state workflow.State
			// One that is locked is just being worked on, or it is there next time. After the lock, PostgreSQL checks again.
			err := tx.QueryRow(ctx, `
				SELECT s.id, s.state FROM submissions s
				WHERE s.state IN ('QUARANTINED', 'INSPECTION_FAILED', 'PENDING_RELEASE', 'RELEASE_FAILED') AND `+waitsUntil+` <= clock_timestamp()
				LIMIT 1 FOR UPDATE SKIP LOCKED`, pgx.NamedArgs{"keep_waiting": m.KeepWaiting.Seconds()}).Scan(&id, &state)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNone
			}
			if err != nil {
				return err
			}
			reason := "Nobody decided within " + period(m.KeepWaiting) + "."
			if state == workflow.Quarantined {
				reason = "The file was not scanned within " + period(m.KeepWaiting) + "."
			}
			by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
			return workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: id, To: workflow.Cancelled, Reason: reason})
		})
		if errors.Is(err, errNone) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("cancel waiting submissions: %w", err)
		}
		n++
	}
}

// period says how long d is, for people.
func period(d time.Duration) string {
	for _, unit := range []struct {
		time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if n := d / unit.Duration; n > 0 && d%unit.Duration == 0 {
			if n == 1 {
				return "1 " + unit.name
			}
			return fmt.Sprintf("%d %ss", n, unit.name)
		}
	}
	return d.String()
}
