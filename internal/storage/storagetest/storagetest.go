// Package storagetest holds the tests every storage adapter has to pass.
package storagetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/storage"
	"strconv"
)

// Part is the largest amount an adapter sends at once. Sizes around it are where uploads in parts go wrong.
const Part = 5 << 20

const part = Part

var errLost = errors.New("connection lost")

// Run tests the store that open returns. Each test gets an empty one.
func Run(t *testing.T, open func(t *testing.T) storage.Store) {
	t.Run("returns the bytes it was given", func(t *testing.T) {
		s := open(t)
		for _, size := range []int{0, 1, 4096, part - 1, part, part + 1, 2 * part} {
			key, want := storage.NewKey(), data(size)
			create(t, s, key, want)
			if got := read(t, s, key); !bytes.Equal(got, want) {
				t.Errorf("%d bytes: got %d bytes that differ", size, len(got))
			}
		}
	})

	t.Run("never replaces an object", func(t *testing.T) {
		s, key := open(t), storage.NewKey()
		create(t, s, key, []byte("first"))
		for _, second := range [][]byte{[]byte("second"), nil, data(part + 1)} {
			if err := s.Create(t.Context(), key, bytes.NewReader(second)); !errors.Is(err, storage.ErrExists) {
				t.Errorf("creating the key again with %d bytes: got %v, want ErrExists", len(second), err)
			}
		}
		if got := read(t, s, key); string(got) != "first" {
			t.Errorf("the object is now %d bytes: %.20q", len(got), got)
		}
		nothingUnfinished(t, s)
	})

	t.Run("leaves nothing after a broken upload", func(t *testing.T) {
		s := open(t)
		for _, size := range []int{0, 100, part, part + 100} {
			// io.ErrUnexpectedEOF is what an HTTP request body returns when the client goes away.
			for _, cause := range []error{io.ErrUnexpectedEOF, errLost, fmt.Errorf("wrapped: %w", io.EOF)} {
				key := storage.NewKey()
				err := s.Create(t.Context(), key, io.MultiReader(bytes.NewReader(data(size)), failing{cause}))
				if !errors.Is(err, cause) {
					t.Errorf("%q after %d bytes: Create returned %v", cause, size, err)
				}
				missing(t, s, key)
			}
		}
		nothingUnfinished(t, s)
	})

	t.Run("can repeat a broken upload under the same key", func(t *testing.T) {
		s, key, want := open(t), storage.NewKey(), data(5000)
		if err := s.Create(t.Context(), key, io.MultiReader(bytes.NewReader(want[:100]), failing{errLost})); err == nil {
			t.Fatal("a broken upload succeeded")
		}
		create(t, s, key, want)
		if !bytes.Equal(read(t, s, key), want) {
			t.Error("the second upload stored other bytes")
		}
	})

	t.Run("leaves nothing after a cancelled upload", func(t *testing.T) {
		s, key := open(t), storage.NewKey()
		ctx, cancel := context.WithCancel(t.Context())
		err := s.Create(ctx, key, io.MultiReader(bytes.NewReader(data(part+100)), call(cancel), bytes.NewReader(data(100))))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want context.Canceled", err)
		}
		missing(t, s, key)
		nothingUnfinished(t, s)
	})

	// Whatever is visible at this moment is also what a crash at this moment leaves.
	t.Run("shows nothing before the object is complete", func(t *testing.T) {
		s, key, looked := open(t), storage.NewKey(), false
		look := call(func() { looked = true; missing(t, s, key) })
		if err := s.Create(t.Context(), key, io.MultiReader(bytes.NewReader(data(part+100)), look)); err != nil {
			t.Fatal(err)
		}
		if !looked {
			t.Fatal("the test did not look during the upload")
		}
		if len(read(t, s, key)) != part+100 {
			t.Error("the complete object is not there")
		}
	})

	t.Run("can be reached", func(t *testing.T) {
		if err := open(t).Check(t.Context()); err != nil {
			t.Error(err)
		}
	})

	t.Run("deletes", func(t *testing.T) {
		s, key, other := open(t), storage.NewKey(), storage.NewKey()
		create(t, s, key, []byte("a"))
		create(t, s, other, []byte("b"))
		for range 2 { // the second time there is nothing left to delete
			if err := s.Delete(t.Context(), key); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Open(t.Context(), key); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("open after delete: got %v, want ErrNotFound", err)
		}
		if string(read(t, s, other)) != "b" {
			t.Error("deleting one object changed another")
		}
	})

	// Whether the reader gets the rest depends on the server. What it must never get is a shorter or another file without
	// an error.
	t.Run("does not cut an object that is deleted while it is read", func(t *testing.T) {
		s, key, want := open(t), storage.NewKey(), data(2*part) // more than a connection takes at once
		create(t, s, key, want)
		r, err := s.Open(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close() //nolint:errcheck // it was only read
		got := make([]byte, 100)
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		missing(t, s, key)
		rest, err := io.ReadAll(r)
		got = append(got, rest...)
		if !bytes.HasPrefix(want, got) || err == nil && len(got) != len(want) {
			t.Errorf("%d of %d bytes, right: %t, error: %v", len(got), len(want), bytes.HasPrefix(want, got), err)
		}
		t.Logf("%d of %d bytes, error: %v", len(got), len(want), err)
	})

	t.Run("lists every object with its creation time", func(t *testing.T) {
		s, want := open(t), map[string]bool{}
		start := time.Now()
		for range 5 {
			key := storage.NewKey()
			create(t, s, key, []byte("x"))
			want[key] = true
		}
		for o, err := range s.List(t.Context()) {
			if err != nil {
				t.Fatal(err)
			}
			if !want[o.Key] {
				t.Errorf("listed %q, which is unknown or was listed before", o.Key)
			}
			delete(want, o.Key)
			if d := o.Created.Sub(start).Abs(); d > time.Minute {
				t.Errorf("creation time %v is %v off", o.Created, d)
			}
		}
		if len(want) > 0 {
			t.Errorf("not listed: %v", want)
		}
		for _, err := range s.List(t.Context()) {
			if err != nil {
				t.Error(err)
			}
			break // must not block or leak
		}
	})

	t.Run("refuses keys it did not make", func(t *testing.T) {
		s := open(t)
		for _, key := range []string{"", ".", "..", "../" + storage.NewKey(), "a/b", storage.NewKey() + "/x", "report.pdf", storage.NewKey() + "\n"} {
			if err := s.Create(t.Context(), key, bytes.NewReader(nil)); err == nil {
				t.Errorf("created %q", key)
			}
			if _, err := s.Open(t.Context(), key); err == nil || errors.Is(err, storage.ErrNotFound) {
				t.Errorf("open %q: got %v, want a refusal", key, err)
			}
			if err := s.Delete(t.Context(), key); err == nil {
				t.Errorf("deleted %q", key)
			}
		}
	})

	t.Run("handles uploads at the same time", func(t *testing.T) {
		s := open(t)
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				key, want := storage.NewKey(), data(1000+i)
				if err := s.Create(t.Context(), key, bytes.NewReader(want)); err != nil {
					t.Error(err)
					return
				}
				if !bytes.Equal(read(t, s, key), want) {
					t.Error("got the bytes of another upload")
				}
			})
		}
		wg.Wait()
	})
}

// RunRace checks that an upload does not replace an object that appeared while it was running. An S3 server
// without conditional writes cannot pass it.
func RunRace(t *testing.T, s storage.Store) {
	for _, size := range []int{100, part + 100} {
		key := storage.NewKey()
		other := call(func() { create(t, s, key, []byte("faster")) })
		err := s.Create(t.Context(), key, io.MultiReader(bytes.NewReader(data(size)), other))
		if !errors.Is(err, storage.ErrExists) {
			t.Errorf("%d bytes: got %v, want ErrExists", size, err)
		}
		if got := read(t, s, key); string(got) != "faster" {
			t.Errorf("%d bytes: the object was replaced", size)
		}
	}
	nothingUnfinished(t, s)
}

func create(t *testing.T, s storage.Store, key string, b []byte) {
	t.Helper()
	if err := s.Create(t.Context(), key, bytes.NewReader(b)); err != nil {
		t.Fatalf("create: %v", err)
	}
}

func read(t *testing.T, s storage.Store, key string) []byte {
	t.Helper()
	r, err := s.Open(t.Context(), key)
	if err != nil {
		t.Errorf("open: %v", err)
		return nil
	}
	b, err := io.ReadAll(r)
	if err := errors.Join(err, r.Close()); err != nil {
		t.Errorf("read: %v", err)
	}
	return b
}

// missing checks that nobody can see the object.
func missing(t *testing.T, s storage.Store, key string) {
	t.Helper()
	if r, err := s.Open(t.Context(), key); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("open: got %v, want ErrNotFound", err)
		if err == nil {
			_ = r.Close()
		}
	}
	for o, err := range s.List(t.Context()) {
		if err != nil || o.Key == key {
			t.Errorf("list shows %q, %v", o.Key, err)
		}
	}
}

func nothingUnfinished(t *testing.T, s storage.Store) {
	t.Helper()
	if n, err := s.RemoveUnfinished(t.Context(), time.Now().Add(time.Hour)); n != 0 || err != nil {
		t.Errorf("%d unfinished uploads left, %v", n, err)
	}
}

func data(size int) []byte {
	var seed [32]byte
	copy(seed[:], strconv.Itoa(size)) // other bytes for every size
	b := make([]byte, size)
	_, _ = rand.NewChaCha8(seed).Read(b)
	return b
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

// call runs when the bytes before it have been read, and adds none.
type call func()

func (c call) Read([]byte) (int, error) { c(); return 0, io.EOF }
