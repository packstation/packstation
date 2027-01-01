package release

import (
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
)

const download = "release.download"

// checking has the keys of the files that CheckAgain reads.
var checking sync.Map

// lock waits until no download of this release is just starting, and lets none start until tx ends. It is shared for the
// downloads. A shared lock on the row would not do: each new one is given at once, so many downloads could keep the end of
// a release waiting.
func lock(ctx context.Context, tx pgx.Tx, release string, shared bool) error {
	how := "pg_advisory_xact_lock"
	if shared {
		how += "_shared"
	}
	if _, err := tx.Exec(ctx, "SELECT "+how+"(hashtextextended($1, 0))", "release "+release); err != nil {
		return fmt.Errorf("lock release: %w", err)
	}
	return nil
}

// StartDownload checks that user can download a release, and records the download before the first byte is sent. For the
// errors see Content.
func (m *Releases) StartDownload(ctx context.Context, tx pgx.Tx, user access.User, id string, by audit.Source) (Content, error) {
	// First the lock, and then everything that the download depends on: it can change while this waits.
	if err := lock(ctx, tx, id, true); err != nil {
		return Content{}, err
	}
	c, err := m.now(ctx, tx, user, id)
	if err != nil {
		return c, err
	}
	return c, audit.Record(ctx, tx, audit.Event{Source: by, Action: download, Result: audit.OK, SubmissionID: c.Submission, ReleaseID: id, Digest: c.Digest, Details: map[string]any{"step": "start"}})
}

// StillAllowed checks a running download by the same rules as at its start, but as the user would sign in
// now: a token of a service account can have expired, and the identity provider can have changed the groups. The error is also access.ErrBlocked,
// database.ErrRestoring or database.ErrRestored if the download must end. With any other error, that is not known.
func (m *Releases) StillAllowed(ctx context.Context, user access.User, id string) error {
	return pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
		if err := access.Recheck(ctx, tx, user); err != nil {
			return err
		}
		user, err := user.Later(ctx, tx)
		if err == nil {
			_, err = m.now(ctx, tx, user, id)
		}
		return err
	})
}

// now is Content with the groups and the restore mode of this moment, and not of the time when the user signed in.
func (m *Releases) now(ctx context.Context, tx pgx.Tx, user access.User, id string) (Content, error) {
	user, err := user.Refresh(ctx, tx)
	if err != nil {
		return Content{}, err
	}
	if user.Restoring {
		return Content{}, database.ErrRestoring
	}
	return m.Content(ctx, tx, user, id)
}

// EndDownload records how many bytes were sent, and what went wrong. Without a problem, the download is complete and
// counts.
func (m *Releases) EndDownload(ctx context.Context, id string, c Content, sent int64, problem string, by audit.Source) error {
	e := audit.Event{Source: by, Action: download, Result: audit.OK, SubmissionID: c.Submission, ReleaseID: id, Digest: c.Digest, Reason: problem, Details: map[string]any{"step": "end", "bytes": sent}}
	if problem != "" {
		e.Result = audit.Failed
		return audit.Record(ctx, m.DB, e)
	}
	if m.Downloaded != nil {
		m.Downloaded(sent)
	}
	return pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE releases SET downloads = downloads + 1 WHERE id = $1", id); err != nil {
			return fmt.Errorf("count download: %w", err)
		}
		return audit.Record(ctx, tx, e)
	})
}

// CheckAgain reads a file whose bytes were wrong during a download once more, and logs an error if they still are. The
// release stays: the storage can also be wrong for a while.
func (m *Releases) CheckAgain(ctx context.Context, id string, c Content) {
	if _, running := checking.LoadOrStore(c.Key, nil); running {
		return
	}
	defer checking.Delete(c.Key)
	log := m.Log.With("release_id", id, "submission_id", c.Submission, "storage_key", c.Key)
	f, err := m.Store.Open(ctx, c.Key)
	if err == nil {
		defer f.Close() //nolint:errcheck // it was only read
		_, err = io.Copy(io.Discard, check(storage.Input(ctx, f), queue.Object{Key: c.Key, Digest: c.Digest, Bytes: c.Bytes}))
	}
	if err != nil {
		log.Error("a released file is damaged: check the storage, and revoke the release if it stays like this", "error", err)
		return
	}
	log.Warn("a released file was wrong during a download, and right when it was read again: check the storage")
}
