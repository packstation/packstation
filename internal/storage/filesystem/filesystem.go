// Package filesystem stores objects as files in a directory. It needs a local filesystem.
package filesystem

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"syscall"
	"time"

	"github.com/packstation/packstation/internal/storage"
)

const (
	objects = "objects" // complete objects, named by key
	partial = "partial" // files that are being written
)

// Store is a storage.Store in a directory.
type Store struct{ root *os.Root }

var _ storage.Store = (*Store)(nil)

// New opens the store in dir, which must exist. Only the user Packstation runs as can read the objects.
func New(dir string) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{root}
	if err := s.prepare(); err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return s, nil
}

func (s *Store) prepare() error {
	for _, name := range []string{objects, partial} {
		if err := s.root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, err := s.root.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s/%s must be a directory that only its owner can use (mode 0700), it is %s", s.root.Name(), name, info.Mode())
		}
	}
	return s.sync(".")
}

// Free returns how many bytes Packstation can still write to the disk.
func (s *Store) Free() (int64, error) {
	d, err := s.root.Open(".")
	if err != nil {
		return 0, err
	}
	defer func() { _ = d.Close() }() // read-only; nothing to lose on close
	var disk syscall.Statfs_t
	if err := syscall.Fstatfs(int(d.Fd()), &disk); err != nil {
		return 0, fmt.Errorf("free space: %w", err)
	}
	return int64(disk.Bavail) * int64(disk.Bsize), nil //nolint:gosec,unconvert // no disk is that large, and Bsize has another type on macOS
}

// Close releases the directory.
func (s *Store) Close() error { return s.root.Close() }

// Create writes a partial file and links it under its key once it is complete and on disk.
func (s *Store) Create(ctx context.Context, key string, r io.Reader) error {
	if err := storage.CheckKey(key); err != nil {
		return err
	}
	tmp := partial + "/" + rand.Text()
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// If this fails, RemoveUnfinished finds the file later.
	defer func() { _ = s.root.Remove(tmp) }()

	_, err = io.Copy(f, storage.Input(ctx, r))
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	name := objects + "/" + key
	if err := s.root.Link(tmp, name); err != nil { // unlike a rename, a link never replaces a file
		if errors.Is(err, fs.ErrExist) {
			return storage.ErrExists
		}
		return err
	}
	if err := s.sync(objects); err != nil {
		return errors.Join(err, s.root.Remove(name))
	}
	return nil
}

// Open reads an object.
func (s *Store) Open(_ context.Context, key string) (io.ReadCloser, error) {
	if err := storage.CheckKey(key); err != nil {
		return nil, err
	}
	f, err := s.root.Open(objects + "/" + key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// Delete removes an object.
func (s *Store) Delete(_ context.Context, key string) error {
	if err := storage.CheckKey(key); err != nil {
		return err
	}
	if err := s.root.Remove(objects + "/" + key); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return s.sync(objects) // also if it is gone already: the sync of the first attempt can have failed
}

// List returns every object.
func (s *Store) List(ctx context.Context) iter.Seq2[storage.Object, error] {
	return func(yield func(storage.Object, error) bool) {
		for info, err := range s.files(ctx, objects) {
			if err != nil {
				yield(storage.Object{}, err)
				return
			}
			if storage.CheckKey(info.Name()) != nil {
				continue
			}
			if !yield(storage.Object{Key: info.Name(), Created: info.ModTime()}, nil) {
				return
			}
		}
	}
}

// RemoveUnfinished removes partial files nobody has written to since before.
func (s *Store) RemoveUnfinished(ctx context.Context, before time.Time) (int, error) {
	n := 0
	for info, err := range s.files(ctx, partial) {
		if err != nil {
			return n, err
		}
		if !info.ModTime().Before(before) {
			continue
		}
		if err := s.root.Remove(partial + "/" + info.Name()); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return n, err
		}
		n++
	}
	return n, nil
}

// files returns the regular files in dir. It reads the directory in steps, because it can be large.
func (s *Store) files(ctx context.Context, dir string) iter.Seq2[fs.FileInfo, error] {
	return func(yield func(fs.FileInfo, error) bool) {
		d, err := s.root.Open(dir)
		if err != nil {
			yield(nil, err)
			return
		}
		defer func() { _ = d.Close() }() // read-only; nothing to lose on close
		for {
			entries, err := d.ReadDir(256)
			for _, e := range entries {
				info, err := e.Info()
				if errors.Is(err, fs.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
					continue // removed since the directory was read, or not ours
				}
				if err = errors.Join(err, ctx.Err()); err != nil {
					yield(nil, err)
					return
				}
				if !yield(info, nil) {
					return
				}
			}
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				yield(nil, err)
				return
			}
		}
	}
}

// sync makes the entries of a directory survive a power loss.
func (s *Store) sync(dir string) error {
	d, err := s.root.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Check looks for the directory of the objects. It is gone when a disk is no longer mounted.
func (s *Store) Check(_ context.Context) error {
	_, err := s.root.Stat(objects)
	return err
}
