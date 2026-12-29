// Package restore puts Packstation into restore mode after its database came from a backup. Such a database is out of
// date: whoever lost a right since then has it again, and newer files look as if they did not belong to anything. Only
// admins can work until one of them has repeated what was lost.
package restore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/workflow"
)

// skipped is how many version numbers are left out. The audit events outside of the database can name versions that it
// does not know, and none of them may be given out again.
const skipped = 1000

const checkInterval = 5 * time.Second

var (
	// ErrNotMoved means that the database is still where it was.
	ErrNotMoved = errors.New("this database was not moved")
	// ErrNotRestoring means that restore mode is off, or that it is about another restore.
	ErrNotRestoring = errors.New("restore mode is off, or the database was restored again")
)

// Mode is what is known about the last restore.
type Mode struct {
	On         bool       `json:"restoring"`
	RestoredAt *time.Time `json:"restored_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

// Read returns the mode.
func Read(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (m Mode, err error) {
	if err := db.QueryRow(ctx, "SELECT restoring, restored_at, finished_at FROM instance").Scan(&m.On, &m.RestoredAt, &m.FinishedAt); err != nil {
		return Mode{}, fmt.Errorf("read restore mode: %w", err)
	}
	return m, nil
}

// Files says how many releases wait for a confirmation, and how many of them have lost their file. Missing is nil if the
// store did not answer.
type Files struct {
	Paused  int
	Missing *int
}

// Report says what Begin did, and what the operator has to look at.
type Report struct {
	NewestEvent                      *time.Time // before the restore. Everything after it is lost. Nil: there is none.
	Sessions, JoinTokens, SetupCodes int64      // that were ended
	Releases                         int        // that were stopped, because their files were not copied yet
	Paused, PausedExpired            int        // releases that somebody has to confirm, and how many of them have expired already
	Admins                           []string   // users and groups with the role in this database
	PolicyBefore, PolicyAfter        string     // versions, empty if there is no policy
	FormBefore, FormAfter            string     // versions of the compliance form
	ApprovalBefore, ApprovalAfter    string     // versions of the form for approvers
}

// Begin turns restore mode on. It ends what costs no more than a new sign-in or a new code, because each of them could
// have been used or replaced since the backup. It also stops releases that were not complete: the file could have been
// revoked since then, or the releaser blocked, so somebody has to decide again. For the same reason it pauses all others.
func Begin(ctx context.Context, tx pgx.Tx, by audit.Source) (r Report, err error) {
	// There can be very many releases, and it has to finish.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
		return r, fmt.Errorf("restore: %w", err)
	}
	if err := tx.QueryRow(ctx, "SELECT max(time) FROM audit_events").Scan(&r.NewestEvent); err != nil {
		return r, fmt.Errorf("restore: %w", err)
	}
	for _, end := range []struct {
		n   *int64
		sql string
	}{
		{&r.Sessions, "DELETE FROM sessions"},
		{&r.JoinTokens, "UPDATE join_tokens SET replaced_at = clock_timestamp() WHERE used_at IS NULL AND replaced_at IS NULL"},
		// No SHA-256 has 33 bytes, so no code fits any more.
		{&r.SetupCodes, `UPDATE local_users SET setup_hash = setup_hash || '\x00', setup_expires_at = least(setup_expires_at, clock_timestamp()), setup_secret = NULL WHERE octet_length(setup_hash) = 32`},
	} {
		done, err := tx.Exec(ctx, end.sql)
		if err != nil {
			return r, fmt.Errorf("restore: %w", err)
		}
		*end.n = done.RowsAffected()
	}
	if r.Releases, err = queue.StopReleases(ctx, tx, "The database was restored.", by.CorrelationID); err != nil {
		return r, err
	}
	if r.Paused, r.PausedExpired, err = pause(ctx, tx, by); err != nil {
		return r, err
	}
	// A mark, because a time does not show for sure what is older: the clock can have been wrong.
	if _, err := tx.Exec(ctx, "UPDATE submissions SET before_restore = true WHERE NOT before_restore AND "+workflow.WhereOpen); err != nil {
		return r, fmt.Errorf("restore: %w", err)
	}
	if r.PolicyBefore, r.PolicyAfter, err = policy.Skip(ctx, tx, skipped); err != nil {
		return r, err
	}
	if r.FormBefore, r.FormAfter, err = compliance.Skip(ctx, tx, compliance.Upload, skipped); err != nil {
		return r, err
	}
	if r.ApprovalBefore, r.ApprovalAfter, err = compliance.Skip(ctx, tx, compliance.Approval, skipped); err != nil {
		return r, err
	}
	if r.Admins, err = access.Admins(ctx, tx); err != nil {
		return r, err
	}
	var at time.Time
	err = tx.QueryRow(ctx, `
		UPDATE instance SET (cluster_id, database_id, table_id) = (SELECT `+database.Identity+`), restored_at = clock_timestamp(), finished_at = NULL
		RETURNING restored_at`).Scan(&at)
	if err != nil {
		return r, fmt.Errorf("restore: %w", err)
	}
	details := map[string]any{
		"newest_event_at": r.NewestEvent, "sessions": r.Sessions, "join_tokens": r.JoinTokens, "setup_codes": r.SetupCodes,
		"unfinished_releases": r.Releases, "paused_releases": r.Paused, "paused_releases_expired": r.PausedExpired, "previous_form_version": r.FormBefore, "form_version": r.FormAfter,
		"previous_approval_form_version": r.ApprovalBefore, "approval_form_version": r.ApprovalAfter,
	}
	if r.PolicyAfter != "" {
		details["previous_policy_version"], details["policy_version"] = r.PolicyBefore, r.PolicyAfter
	}
	return r, audit.Record(ctx, tx, audit.Event{Source: by, Time: at, Action: "instance.restore", Result: audit.OK, Details: details})
}

// pause stops the downloads of all active releases until somebody confirms them. It also pauses those that have expired
// without a record of it, because the clock can be wrong, and then they could be downloaded again later.
func pause(ctx context.Context, tx pgx.Tx, by audit.Source) (n, expired int, err error) {
	rows, err := tx.Query(ctx, `
		UPDATE releases r SET status = 'paused', status_changed_at = clock_timestamp() FROM authorizations z, objects o
		WHERE r.status = 'active' AND z.id = r.authorization_id AND o.submission_id = r.submission_id
		RETURNING r.id, r.submission_id, o.digest, z.expires_at <= clock_timestamp()`)
	if err != nil {
		return 0, 0, fmt.Errorf("pause releases: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		ID, Submission, Digest string
		Expired                bool
	}])
	if err != nil {
		return 0, 0, fmt.Errorf("pause releases: %w", err)
	}
	for _, p := range all {
		if p.Expired {
			expired++
		}
		if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "release.pause", Result: audit.OK, SubmissionID: p.Submission, ReleaseID: p.ID, Digest: p.Digest, Reason: "The database was restored."}); err != nil {
			return 0, 0, err
		}
	}
	return len(all), expired, nil
}

// Moved accepts a database that came from a dump although nothing is lost, because Packstation was stopped before it. A
// restore mode that is on stays on.
func Moved(ctx context.Context, tx pgx.Tx, by audit.Source) error {
	if err := database.Available(ctx, tx); !errors.Is(err, database.ErrRestored) {
		if err == nil || errors.Is(err, database.ErrRestoring) {
			return ErrNotMoved
		}
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE instance SET (cluster_id, database_id, table_id) = (SELECT "+database.Identity+")"); err != nil {
		return fmt.Errorf("move: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "instance.move", Result: audit.OK})
}

// Finish turns restore mode off. restoredAt names the restore that the admin has worked on, and files is what is known
// about the released files, for the audit trail. Whether they may do this is checked by the caller.
func Finish(ctx context.Context, tx pgx.Tx, restoredAt time.Time, files Files, by audit.Source) (m Mode, err error) {
	err = tx.QueryRow(ctx, `
		UPDATE instance SET finished_at = clock_timestamp() WHERE restoring AND restored_at = $1
		RETURNING restored_at, finished_at`, restoredAt).Scan(&m.RestoredAt, &m.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Mode{}, ErrNotRestoring
	}
	if err != nil {
		return Mode{}, fmt.Errorf("finish restore: %w", err)
	}
	return m, audit.Record(ctx, tx, audit.Event{
		Source: by, Time: *m.FinishedAt, Action: "instance.finish_restore", Result: audit.OK, Details: map[string]any{"restored_at": m.RestoredAt, "paused_releases": files.Paused, "missing_files": files.Missing},
	})
}

// Outside runs work whenever restore mode is off, until ctx ends. When the mode goes on, or the database is replaced,
// it ends the context of work and waits for it. If the database does not answer, work goes on but does not start.
func Outside(ctx context.Context, db *pgxpool.Pool, log *slog.Logger, work func(context.Context)) {
	outside(ctx, db, log, checkInterval, work)
}

func outside(ctx context.Context, db *pgxpool.Pool, log *slog.Logger, interval time.Duration, work func(context.Context)) {
	var running sync.WaitGroup
	stop := func() {}
	defer func() { stop(); running.Wait() }()
	works, said := false, ""
	for tick := time.NewTicker(interval); ; {
		err := database.Available(ctx, db)
		switch {
		case err == nil:
			if !works {
				if said != "" {
					log.Info("restore mode is over")
				}
				working, end := context.WithCancel(ctx)
				stop = end
				running.Go(func() { work(working) })
				works, said = true, ""
			}
		case errors.Is(err, database.ErrRestoring) || errors.Is(err, database.ErrRestored):
			if errors.Is(err, database.ErrRestored) {
				db.Reset() // the database was replaced under an open connection, and new ones are refused
			}
			if err.Error() != said {
				log.Error("uploads, scans, releases and the cleanup are paused", "reason", err)
				said = err.Error()
			}
			stop()
			running.Wait()
			works = false
		}
		select {
		case <-ctx.Done():
			tick.Stop()
			return
		case <-tick.C:
		}
	}
}
