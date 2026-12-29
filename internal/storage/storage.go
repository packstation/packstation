// Package storage defines how Packstation keeps the bytes of files. The adapters are in its subpackages.
package storage

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"iter"
	"regexp"
	"time"
)

var (
	// ErrNotFound means there is no object with this key.
	ErrNotFound = errors.New("object not found")
	// ErrExists means there already is an object with this key.
	ErrExists = errors.New("object already exists")
)

// Object is an entry of a listing.
type Object struct {
	Key     string
	Created time.Time
}

// Store keeps objects that never change. Quarantine and released files are in separate stores.
type Store interface {
	// Create writes r under a new key. The object becomes visible when it is complete. It never replaces an
	// object: if the key is taken, it returns ErrExists.
	//
	// After an error there is usually no object. There can be a complete one if only the answer of the server
	// was lost, and then the error can also be ErrExists. List shows it. So take a new key for every attempt.
	//
	// If r is Sized, Create can need less memory.
	Create(ctx context.Context, key string, r io.Reader) error
	// Open reads an object. It returns ErrNotFound if there is none.
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	// Delete removes an object. It succeeds also when there is none.
	Delete(ctx context.Context, key string) error
	// List returns every object, in no particular order. It leaves out anything Packstation did not create.
	List(ctx context.Context) iter.Seq2[Object, error]
	// RemoveUnfinished removes what is left of writes that started before the given time and never finished,
	// for example because the process was killed. List does not show them. It returns how many it removed.
	RemoveUnfinished(ctx context.Context, before time.Time) (int, error)
	// Check reports whether the store can be reached.
	Check(ctx context.Context) error
}

// Sized is a reader that knows how many bytes it has.
type Sized interface {
	Size() int64 // -1 if it does not know
}

var keyPattern = regexp.MustCompile(`^[A-Z2-7]{26}$`)

// NewKey returns a random key. Never derive a key from a filename or a digest.
func NewKey() string { return rand.Text() }

// CheckKey refuses a key that NewKey cannot have made, such as a path.
func CheckKey(key string) error {
	if !keyPattern.MatchString(key) {
		return fmt.Errorf("invalid object key %q", key)
	}
	return nil
}

// Input is what an adapter reads instead of the caller's reader. It ends when ctx does, and every error other
// than io.EOF is wrapped. A connection that breaks gives io.ErrUnexpectedEOF, which io.ReadFull and the code
// built on it also use for the normal end of the data: passed on as it is, half a file would count as complete.
func Input(ctx context.Context, r io.Reader) io.Reader { return &input{ctx, r} }

type input struct {
	ctx context.Context
	r   io.Reader
}

func (i *input) Read(p []byte) (int, error) {
	if err := i.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := i.r.Read(p)
	if err != nil && err != io.EOF { //nolint:errorlint // a wrapped io.EOF is not the end of the data
		err = fmt.Errorf("read input: %w", err)
	}
	return n, err
}
