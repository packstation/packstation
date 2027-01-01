package submission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/id"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/workflow"
)

var (
	silence       = time.Minute      // of the client
	storeTimeout  = 10 * time.Minute // of the store, between two reads or after the last byte: S3 can take minutes to put a large file together
	afterwork     = 30 * time.Second // for the store after the time for the upload is over
	cancelTime    = 10 * time.Second // for the store after a cancel, to finish what it has begun
	checkTimeout  = 10 * time.Second // to ask whether a file was recorded
	deleteTimeout = 10 * time.Second // to delete the bytes of a failed upload; the cleanup can do it later
)

// Why an upload was not stored. The submission stays as it was, so the uploader can send the file again.
var (
	ErrRunning  = errors.New("another upload of this submission is running")
	ErrBusy     = errors.New("no upload can begin now")
	ErrTooLarge = errors.New("the file is too large")
	ErrDigest   = errors.New("the bytes do not have the expected digest")
	ErrFull     = errors.New("no space for new uploads")
	ErrLate     = errors.New("the time for the upload is over")
	ErrSilent   = errors.New("the client stopped sending")
	ErrBroken   = errors.New("the upload broke off")
	ErrStore    = errors.New("the file cannot be stored")
)

// Content is a file that a client sends.
type Content struct {
	Body   io.Reader
	Length int64  // -1 if the client did not say
	Digest string // the SHA-256 that the client expects, or empty
	// Deadline ends a Read of Body that has not returned by then. The zero time removes it.
	Deadline func(time.Time)
}

// Receive stores the bytes of a submission. change runs its argument in a transaction, after it has checked again what
// user may do: an upload can take hours. The error is one of those above, a *LimitError, workflow.ErrNotAllowed if
// the submission has gone on, or what change returns.
func (m *Submissions) Receive(ctx context.Context, user access.User, id string, c Content, by audit.Source, change func(func(tx pgx.Tx) error) error) (s Submission, err error) {
	var state workflow.State
	var created time.Time
	if err := m.DB.QueryRow(ctx, "SELECT state, created_at FROM submissions WHERE id = $1", id).Scan(&state, &created); err != nil {
		return Submission{}, fmt.Errorf("receive file: %w", err)
	}
	ends := created.Add(m.Timeout)
	switch {
	case state != workflow.Receiving:
		return Submission{}, workflow.ErrNotAllowed
	case !time.Now().Before(ends):
		return Submission{}, ErrLate
	case c.Length > m.MaxBytes:
		return Submission{}, ErrTooLarge
	}
	// A client that hangs up ends the reading. After the last byte, it does not matter any more.
	ctx = context.WithoutCancel(ctx)
	storing, stop := context.WithDeadline(ctx, ends.Add(afterwork)) // a cancel ends it, but not what follows
	defer stop()
	in := &incoming{m: m, c: c, ends: ends, sum: sha256.New(), stop: stop}
	defer in.close()
	in.deadline(ends)
	in.run, err = m.begin(storing, user.ID, id, c.Length, in.cancel)
	if err != nil {
		if in.isCancelled() {
			err = workflow.ErrNotAllowed
		}
		return Submission{}, err
	}
	stored := false
	defer func() { m.end(in.run, stored) }()
	if !in.startStoring() {
		return Submission{}, workflow.ErrNotAllowed
	}

	key := storage.NewKey()
	in.stall = time.AfterFunc(storeTimeout, stop)
	err = m.Store.Create(storing, key, in)
	in.stall.Stop()
	if in.err != nil { // what it was, and not how the store reports it
		err = in.err
	} else if err != nil && in.isCancelled() {
		err = workflow.ErrNotAllowed
	} else if errors.Is(err, syscall.ENOSPC) {
		err = fmt.Errorf("%w: %w", ErrFull, err)
	} else if err != nil {
		err = fmt.Errorf("%w: %w", ErrStore, err)
	}
	if err == nil {
		err = change(func(tx pgx.Tx) (err error) {
			s, err = m.stored(ctx, tx, user, id, key, in, by)
			return err
		})
		if err != nil {
			found, unclear := m.wasStored(ctx, id, key)
			stored = found || unclear != nil
			switch {
			case found: // the database made the change, and only its answer was lost
				return m.Read(ctx, m.DB, user, id)
			case unclear != nil: // the client can try again, and the cleanup decides about the bytes
				m.Log.Warn("the bytes of an upload stay in quarantine: it is not clear whether they were recorded", "submission_id", id, "error", unclear)
				return Submission{}, fmt.Errorf("%w: it is not clear whether it was recorded: %w", ErrStore, err)
			case errors.Is(err, context.DeadlineExceeded):
				err = fmt.Errorf("%w: %w", ErrStore, err)
			}
		}
	}
	if err != nil {
		deleting, cancel := context.WithTimeout(ctx, deleteTimeout)
		defer cancel()
		if lost := m.Store.Delete(deleting, key); lost != nil {
			m.Log.Warn("the bytes of a failed upload stay in quarantine until the next cleanup", "submission_id", id, "error", lost)
		}
		return Submission{}, err
	}
	stored = true
	if m.Received != nil {
		m.Received(in.run.arrived)
	}
	return s, nil
}

// stored records the object and lets the scans begin.
func (m *Submissions) stored(ctx context.Context, tx pgx.Tx, user access.User, submission, key string, in *incoming, by audit.Source) (Submission, error) {
	// First the lock, so that everybody takes the locks in the same order.
	if _, err := tx.Exec(ctx, "SELECT FROM submissions WHERE id = $1 FOR UPDATE", submission); err != nil {
		return Submission{}, fmt.Errorf("store file: %w", err)
	}
	_, err := tx.Exec(ctx, "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1, $2, $3, $4, $5)",
		id.New("obj"), submission, hex.EncodeToString(in.sum.Sum(nil)), in.n, key)
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.Code == "23505" { // unique_violation: it has one
		return Submission{}, workflow.ErrNotAllowed
	}
	if err != nil {
		return Submission{}, fmt.Errorf("store file: %w", err)
	}
	if err := addScans(ctx, tx, submission); err != nil {
		return Submission{}, err
	}
	by.Actor = audit.Actor{Type: audit.System}
	if err := workflow.Move(ctx, tx, workflow.Step{Source: by, Submission: submission, To: workflow.Quarantined}); err != nil {
		return Submission{}, err
	}
	return m.Read(ctx, tx, user, submission)
}

// addScans adds a job for each scanner that the policy in force requires.
func addScans(ctx context.Context, tx pgx.Tx, submission string) error {
	inForce, err := policy.Current(ctx, tx)
	if err != nil {
		return err
	}
	p, err := policy.Parse(inForce.Document)
	if err != nil {
		return err
	}
	return queue.AddScans(ctx, tx, submission, p.Scanners())
}

// wasStored reports whether the database has the object. With an error, that is not known: a file without a record is
// removed later, but a record without its file cannot be repaired.
func (m *Submissions) wasStored(ctx context.Context, submission, key string) (found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	err = pgx.BeginFunc(ctx, m.DB, func(tx pgx.Tx) error {
		// The lock waits for the transaction that failed, if it is still there.
		if _, err := tx.Exec(ctx, "SELECT FROM submissions WHERE id = $1 FOR UPDATE", submission); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM objects WHERE storage_key = $1)", key).Scan(&found)
	})
	return found && err == nil, err
}

// incoming is the file on its way into the store. It ends with an error unless everything is right, so that the store
// never shows a file that is not complete.
type incoming struct {
	m    *Submissions
	run  *run
	c    Content
	ends time.Time
	stop func() // ends the store
	// stall ends the store if it asks for nothing more.
	stall *time.Timer

	sum hash.Hash
	n   int64
	err error

	mu        sync.Mutex // for what a timer or another request can do
	cancelled bool
	storing   bool
	closed    bool // the request can be over, so its connection must not be touched any more
}

// Size is for storage.Sized.
func (in *incoming) Size() int64 { return in.c.Length }

func (in *incoming) deadline(t time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.cancelled && !in.closed {
		in.c.Deadline(t)
	}
}

// cancel ends the upload, also while it waits for the client or to begin. The store gets cancelTime: if a request to it
// broke off, the server could still finish it, after the file was deleted.
func (in *incoming) cancel() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.closed {
		in.c.Deadline(time.Now())
	}
	if in.cancelled {
		return
	}
	in.cancelled = true
	if in.storing {
		time.AfterFunc(cancelTime, in.stop)
	} else {
		in.stop()
	}
}

// startStoring returns false if the upload was cancelled before the store got it.
func (in *incoming) startStoring() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.storing = !in.cancelled
	return in.storing
}

func (in *incoming) isCancelled() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.cancelled
}

func (in *incoming) close() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.closed = true
}

// receive waits for the client, but not longer than silence. How long the store takes between two calls does not count.
func (in *incoming) receive(p []byte) (int, error) {
	done := false
	timer := time.AfterFunc(silence, func() {
		in.mu.Lock()
		defer in.mu.Unlock()
		if !done {
			in.c.Deadline(time.Now())
		}
	})
	defer func() { // Stop does not wait for the function
		timer.Stop()
		in.mu.Lock()
		defer in.mu.Unlock()
		done = true
	}()
	return in.c.Body.Read(p)
}

func (in *incoming) Read(p []byte) (int, error) {
	in.stall.Stop()
	defer in.stall.Reset(storeTimeout)
	if in.err == nil && in.isCancelled() {
		in.err = workflow.ErrNotAllowed
	}
	if in.err != nil {
		return 0, in.err
	}
	n, err := in.receive(p)
	if n > 0 {
		in.n += int64(n)
		_, _ = in.sum.Write(p[:n]) // it never fails
		if in.n > in.m.MaxBytes {
			in.err = ErrTooLarge
		} else {
			in.err = in.m.arrived(in.run, in.n)
		}
	}
	switch {
	case in.err != nil:
	case errors.Is(err, os.ErrDeadlineExceeded) && in.isCancelled():
		in.err = workflow.ErrNotAllowed
	case errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(in.ends):
		in.err = ErrLate
	case errors.Is(err, os.ErrDeadlineExceeded):
		in.err = ErrSilent
	case errors.Is(err, io.EOF):
		in.deadline(time.Time{}) // the answer may take longer
		if in.c.Digest != "" && in.c.Digest != hex.EncodeToString(in.sum.Sum(nil)) {
			in.err = ErrDigest
			break
		}
		return n, io.EOF
	case err != nil:
		in.err = fmt.Errorf("%w: %w", ErrBroken, err)
	}
	return n, in.err
}
