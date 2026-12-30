package submission

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/workflow"
)

const waitingStates = "s.state IN ('QUARANTINED', 'INSPECTING', 'INSPECTION_FAILED', 'PENDING_RELEASE', 'RELEASE_FAILED')"

// waitsUntil is the time at which a submission s is cancelled because nothing happens. It is null if it does not wait, if
// @keep_waiting is 0, and in restore mode. A database from a backup has old times, so they begin again after the mode.
//
// During an inspection, it waits if no scan runs: the scanner that is missing may never be ready. The start of a scan does
// not always change the state, so it counts too.
const waitsUntil = `CASE WHEN @keep_waiting::float8 > 0 AND ` + waitingStates + `
		AND (s.state <> 'INSPECTING' OR NOT EXISTS (SELECT FROM jobs WHERE submission_id = s.id AND status = 'running'))
	THEN (SELECT CASE WHEN NOT restoring THEN greatest(s.state_changed_at, finished_at,
		CASE WHEN s.state = 'INSPECTING' THEN (SELECT max(taken_at) FROM jobs WHERE submission_id = s.id) END) END FROM instance) + make_interval(secs => @keep_waiting) END`

// waitedTooLong is the condition for a submission s to cancel. The part with state_changed_at follows from waitsUntil. With it,
// an index finds the few old ones among all that wait. That needs now(), because clock_timestamp() can change during the search.
const waitedTooLong = waitingStates + ` AND s.state_changed_at <= now() - make_interval(secs => @keep_waiting) AND ` + waitsUntil + ` <= clock_timestamp()`

// CancelWaiting cancels submissions that have waited for too long, and returns how many there were.
func (m *Submissions) CancelWaiting(ctx context.Context) (n int, err error) {
	errNone := errors.New("none left")
	for {
		over := false
		err := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
			if err := database.Available(ctx, tx); err != nil {
				return err
			}
			var id string
			var state workflow.State
			args := pgx.NamedArgs{"keep_waiting": m.KeepWaiting.Seconds()}
			// One that is locked is just being worked on, or it is there next time.
			err := tx.QueryRow(ctx, "SELECT s.id, s.state FROM submissions s WHERE "+waitedTooLong+" LIMIT 1 FOR UPDATE SKIP LOCKED", args).Scan(&id, &state)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNone
			}
			if err != nil {
				return err
			}
			// After the lock, PostgreSQL checks only this row again. A scan that has just begun is in another one, so ask again. If it
			// has, the next search does not find this submission any more.
			args["id"] = id
			var missing []string
			err = tx.QueryRow(ctx, `
				SELECT coalesce(`+waitedTooLong+`, false),
					ARRAY(SELECT scanner FROM jobs WHERE submission_id = s.id AND kind = 'scan' AND status = 'waiting' ORDER BY scanner)
				FROM submissions s WHERE s.id = @id`, args).Scan(&over, &missing)
			if err != nil || !over {
				return err
			}
			reason := "Nobody decided within " + period(m.KeepWaiting) + "."
			switch state {
			case workflow.Quarantined:
				reason = "The file was not scanned within " + period(m.KeepWaiting) + "."
			case workflow.Inspecting:
				reason = "The file was not scanned completely within " + period(m.KeepWaiting) + "."
				if len(missing) > 0 {
					reason = strings.TrimSuffix(reason, ".") + ": there was no result from " + strings.Join(missing, ", ") + "."
				}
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
		if over {
			n++
		}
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
