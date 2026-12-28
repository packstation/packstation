package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/storage"
)

// lookTimeout is for looking whether one released file is there.
const lookTimeout = 10 * time.Second

// ErrNotPaused means that a release does not wait for a confirmation. ErrFileMissing means that its file is gone.
var (
	ErrNotPaused   = errors.New("the release does not wait for a confirmation")
	ErrFileMissing = errors.New("the file is missing in the release store")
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

// Confirm makes a release active again that a restore has paused. It needs the same rights as a release, and the caller
// has checked access.SubmissionsRelease. looked is the result of Look. err can also be access.ErrNotPermitted, ErrOwnUpload
// or ErrOwnReason.
func (m *Releases) Confirm(ctx context.Context, tx pgx.Tx, user access.User, submission, id, reason string, looked error, by audit.Source) error {
	user, file, err := access.LockFile(ctx, tx, user, submission)
	own := user.OwnUpload(file)
	switch {
	case err != nil:
		return err
	case !user.CanOn(file, access.SubmissionsRelease):
		return access.ErrNotPermitted
	case !user.CanRelease(file):
		return ErrOwnUpload
	}
	var digest string
	err = tx.QueryRow(ctx, "SELECT o.digest FROM "+tables+" WHERE r.id = $1 AND "+status+" = 'paused'", id).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotPaused
	}
	if err != nil {
		return fmt.Errorf("confirm release: %w", err)
	}
	if own && reason == "" {
		return ErrOwnReason
	}
	if looked != nil {
		return looked
	}
	if _, err := tx.Exec(ctx, "UPDATE releases SET status = 'active', status_changed_at = clock_timestamp() WHERE id = $1", id); err != nil {
		return fmt.Errorf("confirm release: %w", err)
	}
	return audit.Record(ctx, tx, audit.Event{Source: by, Action: "release.confirm", Result: audit.OK, SubmissionID: submission, ReleaseID: id, Digest: digest, Reason: reason, Details: map[string]any{"own_upload": own}})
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
