package release

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/workflow"
)

// Find returns the release and the submission that belong to an ID of either: for a submission, its newest release.
func Find(ctx context.Context, db querier, id string) (release, submission string, err error) {
	err = db.QueryRow(ctx, "SELECT id, submission_id FROM releases WHERE id = $1 OR submission_id = $1 ORDER BY seq DESC LIMIT 1", id).Scan(&release, &submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("find release: %w", err)
	}
	return release, submission, nil
}

// Revoke ends a release for good. Downloads that run are cut at their next check. The error is ErrInactive if the release has
// already ended. Whether the user may do this is checked by the caller.
func Revoke(ctx context.Context, tx pgx.Tx, id, reason string, by audit.Source) error {
	return end(ctx, tx, id, workflow.Step{Source: by, To: workflow.Revoked, Reason: reason})
}

// end needs the ID of the release, and not of the submission: that could have another release by now.
func end(ctx context.Context, tx pgx.Tx, id string, s workflow.Step) error {
	err := tx.QueryRow(ctx, "SELECT s.id FROM submissions s JOIN releases r ON r.submission_id = s.id WHERE r.id = $1 AND r.status IN ('active', 'paused') FOR UPDATE OF s", id).Scan(&s.Submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInactive
	}
	if err != nil {
		return fmt.Errorf("lock submission: %w", err)
	}
	// Before the event is written, so that it comes after the start of every download that was still allowed.
	if err := lock(ctx, tx, id, false); err != nil {
		return err
	}
	err = workflow.Move(ctx, tx, s)
	if errors.Is(err, workflow.ErrNotAllowed) {
		return ErrInactive
	}
	if err != nil {
		return err
	}
	status := Expired
	if s.To == workflow.Revoked {
		status = Revoked
	}
	// Nothing revokes what has expired, also if that is not recorded yet.
	done, err := tx.Exec(ctx, `
		UPDATE releases r SET status = $2, status_changed_at = clock_timestamp() FROM authorizations z
		WHERE r.id = $1 AND z.id = r.authorization_id AND r.status IN ('active', 'paused') AND ($2 = 'expired') = coalesce(z.expires_at <= clock_timestamp(), false)`, id, status)
	if err != nil {
		return fmt.Errorf("end release: %w", err)
	}
	if done.RowsAffected() != 1 {
		return ErrInactive
	}
	return nil
}

// expire needs the lock of the submission. The time in quarantine begins again with the end of the release. If the release
// has lasted longer than that, the cleanup could already have removed the file, so it counts as removed in any case.
func (m *Releases) expire(ctx context.Context, tx pgx.Tx, id, correlationID string) error {
	_, err := tx.Exec(ctx, `
		UPDATE objects o SET removed_at = clock_timestamp()
		FROM releases r JOIN submissions s ON s.id = r.submission_id JOIN authorizations z ON z.id = r.authorization_id
		WHERE r.id = $1 AND o.submission_id = s.id AND o.removed_at IS NULL AND z.expires_at >= s.state_changed_at + make_interval(secs => $2)`, id, m.KeepEnded.Seconds())
	if err != nil {
		return fmt.Errorf("end release: %w", err)
	}
	return end(ctx, tx, id, workflow.Step{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: correlationID}, To: workflow.Expired})
}

// Expire records the end of the releases whose time is over. Nobody could download them since then.
func (m *Releases) Expire(ctx context.Context) (n int, err error) {
	errNone := errors.New("none left")
	for {
		err := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
			var id string // one that is locked is just being revoked, or it is there next time
			err := tx.QueryRow(ctx, `
				SELECT r.id FROM submissions s JOIN releases r ON r.submission_id = s.id JOIN authorizations z ON z.id = r.authorization_id
				WHERE s.state = 'RELEASED' AND r.status IN ('active', 'paused') AND z.expires_at <= clock_timestamp() LIMIT 1 FOR UPDATE OF s SKIP LOCKED`).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNone
			}
			if err != nil {
				return err
			}
			return m.expire(ctx, tx, id, rand.Text())
		})
		if errors.Is(err, errNone) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("expire releases: %w", err)
		}
		n++
	}
}
