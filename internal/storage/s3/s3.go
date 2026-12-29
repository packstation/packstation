// Package s3 stores objects in a bucket of an S3-compatible server.
package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/packstation/packstation/internal/storage"
)

const (
	partSize = 5 << 20 // how much of an upload is kept in memory. S3 allows no smaller part.
	maxParts = 10_000  // what S3 allows
)

// Config names a bucket and how to reach it.
type Config struct {
	Endpoint  string // URL of the server, for example https://s3.example.org
	Region    string // us-east-1 if empty
	Bucket    string // must exist and hold nothing else; versioning must be off, or deleted files stay
	AccessKey string
	SecretKey string
}

// Store is a storage.Store in a bucket.
type Store struct {
	client minio.Core
	bucket string
}

var _ storage.Store = (*Store)(nil)

// New prepares the client. It does not connect.
func New(cfg Config) (*Store, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("s3 endpoint: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return nil, errors.New("s3 endpoint: want a URL with only scheme and host, such as https://s3.example.org")
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	transport, err := minio.DefaultTransport(u.Scheme == "https")
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	transport.Proxy = nil // HTTPS_PROXY is for the identity provider. Every file would go through it.
	client, err := minio.NewCore(u.Host, &minio.Options{
		Creds:     credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure:    u.Scheme == "https",
		Region:    region,
		Transport: transport,
	})
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	return &Store{client: *client, bucket: cfg.Bucket}, nil
}

// Create sends r in parts. The object appears when the server has put them together.
func (s *Store) Create(ctx context.Context, key string, r io.Reader) error {
	if err := storage.CheckKey(key); err != nil {
		return err
	}
	// Servers without conditional writes ignore the condition in create, so look first.
	switch _, err := s.client.StatObject(ctx, s.bucket, key, minio.StatObjectOptions{}); {
	case err == nil:
		return storage.ErrExists
	case minio.ToErrorResponse(err).StatusCode != http.StatusNotFound:
		return fmt.Errorf("s3: %w", err)
	}
	size := int64(-1)
	if known, ok := r.(storage.Sized); ok {
		size = known.Size()
	}
	err := s.create(ctx, key, storage.Input(ctx, r), size)
	if minio.ToErrorResponse(err).StatusCode == http.StatusPreconditionFailed {
		return storage.ErrExists
	}
	if err != nil {
		return fmt.Errorf("s3: %w", err)
	}
	return nil
}

// create does what the client's PutObject does for a stream of unknown length. That one takes
// io.ErrUnexpectedEOF for the end of the data and does not send the condition when it completes the upload. size is -1
// if it is not known.
func (s *Store) create(ctx context.Context, key string, in io.Reader, size int64) (err error) {
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	opts.SetMatchETagExcept("*") // If-None-Match: * creates the object only if there is none

	// Never use this buffer for another upload: after an error, the client can still read it for a moment.
	small := size >= 0 && size < partSize
	need := int64(partSize)
	if small {
		need = size + 1 // to see the end
	}
	buf := make([]byte, need)
	n, last, err := fill(in, buf)
	if err != nil {
		return err
	}
	if small && !last { // the parts would be too small for S3
		if _, err := in.Read(buf[:1]); err != nil && !errors.Is(err, io.EOF) { // fill leaves out an error that comes with the last byte
			return err
		}
		return fmt.Errorf("longer than %d bytes", size)
	}
	if last { // it fits in one request
		_, err := s.client.PutObject(ctx, s.bucket, key, bytes.NewReader(buf[:n]), int64(n), "", "", opts)
		return err
	}

	id, err := s.client.NewMultipartUpload(ctx, s.bucket, key, minio.PutObjectOptions{ContentType: opts.ContentType})
	if err != nil {
		return err
	}
	defer func() {
		if err == nil {
			return
		}
		// ctx may be what ended the upload. If this fails, RemoveUnfinished finds the parts later.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = s.client.AbortMultipartUpload(ctx, s.bucket, key, id)
	}()

	var parts []minio.CompletePart
	for {
		if len(parts) == maxParts {
			return fmt.Errorf("larger than %d bytes", int64(maxParts)*partSize)
		}
		part, err := s.client.PutObjectPart(ctx, s.bucket, key, id, len(parts)+1, bytes.NewReader(buf[:n]), int64(n), minio.PutObjectPartOptions{})
		if err != nil {
			return err
		}
		parts = append(parts, minio.CompletePart{PartNumber: part.PartNumber, ETag: part.ETag})
		if last {
			break
		}
		if n, last, err = fill(in, buf); err != nil {
			return err
		}
		if n == 0 {
			break // the data ended exactly with the previous part
		}
	}
	_, err = s.client.CompleteMultipartUpload(ctx, s.bucket, key, id, parts, opts)
	return err
}

// fill reads until buf is full or the data ends. last is true when it ended.
func fill(in io.Reader, buf []byte) (n int, last bool, err error) {
	switch n, err := io.ReadFull(in, buf); err { //nolint:errorlint // Input wraps every other error, so these two are the end
	case nil:
		return n, false, nil
	case io.EOF, io.ErrUnexpectedEOF:
		return n, true, nil
	default:
		return 0, false, err
	}
}

// Open reads an object.
func (s *Store) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := storage.CheckKey(key); err != nil {
		return nil, err
	}
	body, _, _, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("s3: %w", err)
	}
	return body, nil
}

// Delete removes an object.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := storage.CheckKey(key); err != nil {
		return err
	}
	err := s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
	if err != nil && minio.ToErrorResponse(err).Code != minio.NoSuchKey {
		return fmt.Errorf("s3: %w", err)
	}
	return nil
}

// List returns every object.
func (s *Store) List(ctx context.Context) iter.Seq2[storage.Object, error] {
	return func(yield func(storage.Object, error) bool) {
		for o := range s.client.ListObjectsIter(ctx, s.bucket, minio.ListObjectsOptions{Recursive: true}) {
			if o.Err != nil {
				yield(storage.Object{}, fmt.Errorf("s3: %w", o.Err))
				return
			}
			if storage.CheckKey(o.Key) != nil {
				continue
			}
			if !yield(storage.Object{Key: o.Key, Created: o.LastModified}, nil) {
				return
			}
		}
	}
}

// RemoveUnfinished aborts uploads that were started before the given time.
func (s *Store) RemoveUnfinished(ctx context.Context, before time.Time) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the listing when we return early
	n := 0
	for u := range s.client.ListIncompleteUploads(ctx, s.bucket, "", true) {
		if u.Err != nil {
			return n, fmt.Errorf("s3: %w", u.Err)
		}
		if storage.CheckKey(u.Key) != nil || !u.Initiated.Before(before) {
			continue
		}
		err := s.client.AbortMultipartUpload(ctx, s.bucket, u.Key, u.UploadID)
		if err != nil && minio.ToErrorResponse(err).Code != minio.NoSuchUpload {
			return n, fmt.Errorf("s3: %w", err)
		}
		n++
	}
	return n, nil
}

// Check asks the server for the bucket.
func (s *Store) Check(ctx context.Context) error {
	ok, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("s3: %w", err)
	}
	if !ok {
		return fmt.Errorf("s3: there is no bucket %q", s.bucket)
	}
	return nil
}

// Versioned reports whether the bucket keeps a copy of every object that is deleted.
func (s *Store) Versioned(ctx context.Context) (bool, error) {
	v, err := s.client.GetBucketVersioning(ctx, s.bucket)
	if err != nil {
		return false, fmt.Errorf("s3: %w", err)
	}
	return v.Enabled(), nil // a bucket where it was suspended deletes new objects for good
}
