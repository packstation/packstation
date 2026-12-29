package release

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

const (
	parallel       = 4                // copies at the same time
	copyTime       = time.Hour        // for one attempt
	afterwork      = 10 * time.Second // to end an attempt that has failed, also when the server stops
	pollRelease    = time.Second
	pollPolicy     = time.Second // to notice a new version
	applyInterval  = time.Minute
	expireInterval = time.Minute // a release that has expired counts as such at once, this is for the records
)

// errChanged means that a store does not return the bytes that were uploaded and scanned.
var errChanged = errors.New("these are not the bytes that were uploaded")

// errExpired means that the time of the release was over before its file was copied.
var errExpired = errors.New("the release has expired")

// Run copies files, records the end of releases, evaluates waiting files with a new policy and cleans the release store
// until ctx ends.
func (m *Releases) Run(ctx context.Context) {
	var all sync.WaitGroup
	all.Go(func() { m.CopyAll(ctx) })
	all.Go(func() { m.followPolicy(ctx) })
	all.Go(func() {
		submission.Every(ctx, expireInterval, m.Log, "cannot record the end of releases", func(ctx context.Context) error {
			n, err := m.Expire(ctx)
			if n > 0 {
				m.Log.Info("releases have expired", "releases", n)
			}
			return err
		})
	})
	all.Go(func() {
		submission.Every(ctx, submission.CleanInterval, m.Log, "cannot clean the release store", m.Clean)
	})
	all.Wait()
}

// CopyAll is the part of Run that copies files.
func (m *Releases) CopyAll(ctx context.Context) {
	holder := "central-" + rand.Text()
	slots := make(chan struct{}, parallel)
	var running sync.WaitGroup
	defer running.Wait()
	var trouble atomic.Bool // the last copy has failed
	for ctx.Err() == nil {
		slots <- struct{}{}
		// An outage of a store costs each file that is being copied one attempt, and those that wait nothing.
		if trouble.Load() && errors.Join(m.Quarantine.Check(ctx), m.Store.Check(ctx)) == nil {
			trouble.Store(false)
		}
		err := queue.ErrEmpty
		var j queue.Job
		asked := time.Now()
		if !trouble.Load() {
			j, err = m.Queue.TakeRelease(ctx, holder)
		}
		if err == nil {
			running.Go(func() {
				defer func() { <-slots }()
				if !m.copy(ctx, j, asked) {
					trouble.Store(true)
				}
			})
			continue
		}
		<-slots
		if !errors.Is(err, queue.ErrEmpty) && ctx.Err() == nil {
			m.Log.Error("cannot look for files to release", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(pollRelease):
		}
	}
}

// copy makes one attempt at a release. Each has a key of its own, so a file that an earlier one has left behind is never
// taken for the result of this one. asked is when the job was asked for. The result is false if the next copy could fail
// for the same reason.
func (m *Releases) copy(ctx context.Context, j queue.Job, asked time.Time) (ok bool) {
	by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
	key := storage.NewKey()
	log := m.Log.With("submission_id", j.Submission, "job_id", j.Job, "attempt", j.Attempt, "correlation_id", by.CorrelationID)

	limited, cancelLimit := context.WithTimeout(ctx, copyTime)
	defer cancelLimit()
	working, stop := context.WithCancelCause(limited)
	defer stop(nil)
	go m.keep(working, j.Hold, asked, stop)
	err := m.copyFile(working, j.Hold, key)
	if err == nil {
		err = m.record(working, j, key, by)
	}
	if err == nil {
		log.Info("file released")
		return true
	}
	if lost := context.Cause(working); errors.Is(lost, queue.ErrNotHeld) {
		err = lost // and not the "context canceled" of the storage
	}

	ending, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterwork)
	defer cancel()
	recorded, unclear := m.recorded(ending, j.Submission, key)
	switch {
	case unclear != nil: // the cleanup decides about the copy later, and the job goes back to the queue on its own
		log.Error("it is not clear whether a file was released", "error", errors.Join(err, unclear))
		return false
	case recorded: // the database made the change, and only its answer was lost
		log.Info("file released")
		return true
	}
	if lost := m.Store.Delete(ending, key); lost != nil {
		log.Warn("the copy of a failed release stays in the release store until the next cleanup", "error", lost)
	}
	if errors.Is(err, queue.ErrNotHeld) {
		log.Warn("the copy of a file was given up: the file was rejected, or the copy took too long")
		return true
	}
	if errors.Is(err, errExpired) { // so another attempt would be too late as well
		log.Warn("a release has expired before its file was copied")
		if err := m.Queue.GiveUp(ending, j.Hold, "The release expired before the file was copied.", by); err != nil && !errors.Is(err, queue.ErrNotHeld) {
			log.Error("cannot end an expired copy", "error", err)
		}
		return true
	}
	if ctx.Err() != nil || errors.Is(err, database.ErrRestoring) || errors.Is(err, database.ErrRestored) {
		// The server stops or restore mode is on, which is not the fault of this file.
		if err := m.Queue.Return(ending, j.Hold, by); err != nil && !errors.Is(err, queue.ErrNotHeld) {
			log.Error("cannot give back an interrupted copy", "error", err)
		}
		return true
	}
	log.Error("cannot copy a file to the release store", "error", err)
	if _, err := m.Queue.Fail(ending, j.Hold, message(err), by); err != nil && !errors.Is(err, queue.ErrNotHeld) {
		log.Error("cannot end a failed copy", "error", err)
	}
	return false
}

// message is what the job says about a failed attempt.
func message(err error) string {
	switch {
	case errors.Is(err, errChanged):
		return "The stored file is not the one that was uploaded."
	case errors.Is(err, storage.ErrNotFound):
		return "The file is missing."
	}
	return "The storage has failed."
}

// keep extends the job while the copy runs, and stops the copy if the job is lost. asked is when the job was asked for.
//
// It never compares the time of the database with that of this server, because one of them can be wrong. It counts from
// before each request, so a slow answer can only end the copy too early.
func (m *Releases) keep(ctx context.Context, h queue.Hold, asked time.Time, stop context.CancelCauseFunc) {
	hold := m.Queue.HoldTime()
	for {
		end := asked.Add(hold)
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(hold/3, time.Minute, time.Until(end))):
		}
		now := time.Now()
		answer, cancel := context.WithDeadline(ctx, end)
		_, err := m.Queue.Extend(answer, h)
		cancel()
		switch {
		case err == nil:
			asked = now
		case errors.Is(err, queue.ErrNotHeld) || !time.Now().Before(end):
			stop(err)
			return
		}
	}
}

// copyFile checks the digest twice: of what it reads from quarantine, and of what the release store returns.
func (m *Releases) copyFile(ctx context.Context, h queue.Hold, key string) error {
	o, err := m.Queue.Object(ctx, h)
	if err != nil {
		return err
	}
	from, err := m.Quarantine.Open(ctx, o.Key)
	if err != nil {
		return fmt.Errorf("open the file in quarantine: %w", err)
	}
	defer from.Close() //nolint:errcheck // it was only read
	if err := m.Store.Create(ctx, key, check(from, o)); err != nil {
		return fmt.Errorf("copy the file from quarantine: %w", err)
	}
	copied, err := m.Store.Open(ctx, key)
	if err != nil {
		return fmt.Errorf("open the released copy: %w", err)
	}
	defer copied.Close() //nolint:errcheck // it was only read
	if _, err := io.Copy(io.Discard, check(storage.Input(ctx, copied), o)); err != nil {
		return fmt.Errorf("check the released copy: %w", err)
	}
	return nil
}

// checked is a reader that ends with an error instead of io.EOF unless its bytes are those of the object.
type checked struct {
	r    io.Reader
	want queue.Object
	sum  hash.Hash
	n    int64
}

func check(r io.Reader, want queue.Object) io.Reader {
	return &checked{r: r, want: want, sum: sha256.New()}
}

// Size is for storage.Sized.
func (c *checked) Size() int64 { return c.want.Bytes }

func (c *checked) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	_, _ = c.sum.Write(p[:n])                                                                                                // it never fails
	if c.n > c.want.Bytes || err == io.EOF && (c.n != c.want.Bytes || hex.EncodeToString(c.sum.Sum(nil)) != c.want.Digest) { //nolint:errorlint // a wrapped io.EOF is not the end of the data
		return n, errChanged
	}
	return n, err
}

// record ends the job and creates the release. Before this, nobody can download the copy. In restore mode, that
// has to wait: a release can have been requested at the moment when the mode began.
func (m *Releases) record(ctx context.Context, j queue.Job, key string, by audit.Source) error {
	return pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
		if err := database.Available(ctx, tx); err != nil {
			return err
		}
		if _, err := queue.Finish(ctx, tx, j.Hold, by); err != nil {
			return err
		}
		done, err := tx.Exec(ctx, `
			INSERT INTO releases (id, submission_id, authorization_id, storage_key, released_at, status_changed_at, expires_at)
			SELECT $2, j.submission_id, a.id, $3, t, t, a.expires_at FROM clock_timestamp() t, jobs j JOIN authorizations a ON a.id = j.authorization_id
			WHERE j.id = $1 AND a.expires_at > t`, j.Job, id.New("rel"), key)
		if err != nil {
			return fmt.Errorf("record release: %w", err)
		}
		if done.RowsAffected() == 0 {
			return errExpired
		}
		return workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: j.Submission, To: workflow.Released})
	})
}

// recorded reports whether there is a release with this copy. With an error, that is not known.
func (m *Releases) recorded(ctx context.Context, sub, key string) (found bool, err error) {
	err = pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
		// The lock waits for the transaction that failed, if it is still there.
		if _, err := tx.Exec(ctx, "SELECT FROM submissions WHERE id = $1 FOR UPDATE", sub); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM releases WHERE storage_key = $1)", key).Scan(&found)
	})
	return found && err == nil, err
}
