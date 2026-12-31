package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

// lookTimeout is for looking whether one released file is there.
const lookTimeout = 10 * time.Second

// ErrNotPaused means that a release does not wait for a confirmation. ErrFileMissing means that its file is gone.
// ErrOtherRestore means that somebody has looked at the releases after another restore than the last one.
var (
	ErrNotPaused    = errors.New("the release does not wait for a confirmation")
	ErrFileMissing  = errors.New("the file is missing in the release store")
	ErrOtherRestore = errors.New("this is not the time of the last restore")
)

// StoreError means that the release store did not answer.
type StoreError struct{ Err error }

func (e *StoreError) Error() string { return "the release store: " + e.Err.Error() }
func (e *StoreError) Unwrap() error { return e.Err }

// Look returns nil if a release is paused and its file is there, and otherwise ErrNotPaused, ErrFileMissing or a StoreError.
// The store can take long, so no transaction may wait for it. Only somebody who may confirm the release may learn the
// answer. The bytes are not read: every download checks them.
func (m *Releases) Look(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()
	var key string
	err := m.DB.QueryRow(ctx, "SELECT storage_key FROM releases WHERE id = $1 AND status = 'paused'", id).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotPaused
	}
	if err != nil {
		return fmt.Errorf("look for a released file: %w", err)
	}
	f, err := m.Store.Open(ctx, key)
	if errors.Is(err, storage.ErrNotFound) {
		return ErrFileMissing
	}
	if err != nil {
		return &StoreError{err}
	}
	_ = f.Close() // nothing was read
	return nil
}

// PausedRelease is a release that waits for a confirmation.
type PausedRelease struct{ ID, Submission string }

// lastRestore returns ErrOtherRestore if the last restore was not at this time. A release that was paused already in the
// backup keeps its time, so the times of the releases do not show another restore.
func lastRestore(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, at time.Time,
) error {
	var last bool
	if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT FROM instance WHERE restored_at = $1)", at).Scan(&last); err != nil {
		return fmt.Errorf("read the last restore: %w", err)
	}
	if !last {
		return ErrOtherRestore
	}
	return nil
}

// Paused returns the paused releases that user can confirm all at once, own uploads included. err can be ErrOtherRestore.
func (m *Releases) Paused(ctx context.Context, user access.User, restoredAt time.Time) ([]PausedRelease, error) {
	if err := lastRestore(ctx, m.DB, restoredAt); err != nil {
		return nil, err
	}
	args := pgx.NamedArgs{}
	rows, err := m.DB.Query(ctx, "SELECT r.id, s.id FROM "+tables+`
		WHERE r.status = 'paused' AND `+status+" = 'paused' AND "+user.Where(args, access.SubmissionsRelease)+" AND "+user.Where(args, access.ReleasesConfirmAll)+" ORDER BY r.id", args)
	if err != nil {
		return nil, fmt.Errorf("find paused releases: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PausedRelease])
	if err != nil {
		return nil, fmt.Errorf("find paused releases: %w", err)
	}
	return all, nil
}

// Confirmation is about one release.
type Confirmation struct {
	Submission, Release string
	Reason              string
	RestoredAt          *time.Time // of the restore that the user has looked at, or nil for the last one
	Looked              error      // the result of Look
}

// Confirm makes a release active again that a restore has paused. It needs the same rights as a release, and the caller
// has checked access.SubmissionsRelease. err can also be the result of Look, access.ErrNotPermitted, ErrOwnUpload, a *SelfError,
// ErrOwnReason, ErrOtherRestore or database.ErrRestoring.
func (m *Releases) Confirm(ctx context.Context, tx pgx.Tx, user access.User, c Confirmation, by audit.Source) error {
	user, file, err := access.LockFile(ctx, tx, user, c.Submission)
	why := user.WhyOwn(file)
	switch {
	case err != nil:
		return err
	case user.Restoring: // since the request has begun
		return database.ErrRestoring
	case !user.CanOn(file, access.SubmissionsRelease):
		return access.ErrNotPermitted
	case !user.CanRelease(file):
		return ErrOwnUpload
	}
	if c.RestoredAt != nil {
		if err := lastRestore(ctx, tx, *c.RestoredAt); err != nil {
			return err
		}
	}
	var digest string
	var audience workflow.Audience
	err = tx.QueryRow(ctx, "SELECT o.digest, v.audience FROM "+tables+" WHERE r.id = $1 AND "+status+" = 'paused'", c.Release).Scan(&digest, &audience)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotPaused
	}
	if err != nil {
		return fmt.Errorf("confirm release: %w", err)
	}
	p, err := policy.Readable(ctx, tx)
	if err != nil {
		return err
	}
	if err := toSelf(ctx, tx, p, user, file, audience); err != nil {
		return err
	}
	if why != "" && c.Reason == "" {
		return ErrOwnReason
	}
	if c.Looked != nil {
		return c.Looked
	}
	if _, err := tx.Exec(ctx, "UPDATE releases SET status = 'active', status_changed_at = clock_timestamp() WHERE id = $1", c.Release); err != nil {
		return fmt.Errorf("confirm release: %w", err)
	}
	details := map[string]any{"own_upload": why != ""}
	if why != "" {
		details["own_upload_reason"] = why
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "release.confirm", Result: audit.OK, SubmissionID: c.Submission, ReleaseID: c.Release, Digest: digest, Reason: c.Reason, Details: details})
}

// Stored returns the keys of all files in the release store. With an error, nobody knows which are missing.
func (m *Releases) Stored(ctx context.Context) (map[string]bool, error) {
	stored := map[string]bool{}
	for o, err := range m.Store.List(ctx) {
		if err != nil {
			return nil, fmt.Errorf("list the release store: %w", err)
		}
		stored[o.Key] = true
	}
	return stored, nil
}

// RecordMissing records each paused release whose file is not among those that Stored has found. It returns how many
// releases are paused, and how many of them have no file. Without stored, that is nil.
func RecordMissing(ctx context.Context, tx pgx.Tx, stored map[string]bool, by audit.Source) (paused int, missing *int, err error) {
	rows, err := tx.Query(ctx, "SELECT r.id, s.id, r.storage_key, o.digest FROM "+tables+" WHERE r.status = 'paused' AND "+status+" = 'paused' ORDER BY r.id")
	if err != nil {
		return 0, nil, fmt.Errorf("find paused releases: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ ID, Submission, Key, Digest string }])
	if err != nil {
		return 0, nil, fmt.Errorf("find paused releases: %w", err)
	}
	if stored == nil {
		return len(all), nil, nil
	}
	missing = new(int)
	for _, r := range all {
		if stored[r.Key] {
			continue
		}
		*missing++
		if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "release.file_missing", Result: audit.Failed, SubmissionID: r.Submission, ReleaseID: r.ID, Digest: r.Digest}); err != nil {
			return 0, nil, err
		}
	}
	return len(all), missing, nil
}
