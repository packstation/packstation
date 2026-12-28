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

// Find returns the release and the submission that belong to an ID of either.
func Find(ctx context.Context, db querier, id string) (release, submission string, err error) {
	err = db.QueryRow(ctx, "SELECT id, submission_id FROM releases WHERE id = $1 OR submission_id = $1", id).Scan(&release, &submission)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("find release: %w", err)
	}
	return release, submission, nil
}

// Revoke ends the release of a submission for good. Downloads that run are cut at their next check. The error is ErrInactive if the release has
// already ended. Whether the user may do this is checked by the caller.
func Revoke(ctx context.Context, tx pgx.Tx, submission, reason string, by audit.Source) error {
	return end(ctx, tx, submission, workflow.Step{Source: by, Submission: submission, To: workflow.Revoked, Reason: reason})
}

func end(ctx context.Context, tx pgx.Tx, submission string, s workflow.Step) error {
	var id string
	err := tx.QueryRow(ctx, "SELECT r.id FROM submissions s JOIN releases r ON r.submission_id = s.id WHERE s.id = $1 AND r.status = 'active' FOR UPDATE OF s", submission).Scan(&id)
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
		WHERE r.id = $1 AND z.id = r.authorization_id AND r.status = 'active' AND ($2 = 'expired') = coalesce(z.expires_at <= clock_timestamp(), false)`, id, status)
	if err != nil {
		return fmt.Errorf("end release: %w", err)
	}
	if done.RowsAffected() != 1 {
		return ErrInactive
	}
	return nil
}

// Expire records the end of the releases whose time is over. Nobody could download them since then.
func (m *Releases) Expire(ctx context.Context) (n int, err error) {
	errNone := errors.New("none left")
	for {
		err := pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
			var submission string // one that is locked is just being revoked, or it is there next time
			err := tx.QueryRow(ctx, `
				SELECT s.id FROM submissions s JOIN releases r ON r.submission_id = s.id JOIN authorizations z ON z.id = r.authorization_id
				WHERE s.state = 'RELEASED' AND r.status = 'active' AND z.expires_at <= clock_timestamp() LIMIT 1 FOR UPDATE OF s SKIP LOCKED`).Scan(&submission)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNone
			}
			if err != nil {
				return err
			}
			by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
			return end(ctx, tx, submission, workflow.Step{Source: by, Submission: submission, To: workflow.Expired})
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
