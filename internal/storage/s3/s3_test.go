package s3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/storagetest"
)

// newBucket returns a store in a new bucket of the server that `make test-s3` starts, or of any other server
// named by the same variables.
func newBucket(t *testing.T) *Store {
	t.Helper()
	endpoint := os.Getenv("PACKSTATION_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("PACKSTATION_TEST_S3_ENDPOINT is not set; run make test-s3")
	}
	s, err := New(Config{
		Endpoint:  endpoint,
		Region:    os.Getenv("PACKSTATION_TEST_S3_REGION"),
		Bucket:    "packstation-test-" + strings.ToLower(storage.NewKey()),
		AccessKey: os.Getenv("PACKSTATION_TEST_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("PACKSTATION_TEST_S3_SECRET_KEY"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.client.MakeBucket(t.Context(), s.bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	bucket := s.bucket // a test may change s.bucket
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // t.Context() has ended here
		defer cancel()
		for o := range s.client.ListObjectsIter(ctx, bucket, minio.ListObjectsOptions{Recursive: true}) {
			_ = s.client.RemoveObject(ctx, bucket, o.Key, minio.RemoveObjectOptions{})
		}
		if err := s.client.RemoveBucket(ctx, bucket); err != nil {
			t.Errorf("the test bucket stays on the server: %v", err)
		}
	})
	return s
}

func TestStore(t *testing.T) {
	storagetest.Run(t, func(t *testing.T) storage.Store { return newBucket(t) })
}

func TestCreateLosesARace(t *testing.T) { storagetest.RunRace(t, newBucket(t)) }

func TestRemoveUnfinished(t *testing.T) {
	s, key := newBucket(t), storage.NewKey()
	id, err := s.client.NewMultipartUpload(t.Context(), s.bucket, key, minio.PutObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.PutObjectPart(t.Context(), s.bucket, key, id, 1, strings.NewReader("half"), 4, minio.PutObjectPartOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		before time.Time
		want   int
	}{{time.Now().Add(-time.Hour), 0}, {time.Now().Add(time.Hour), 1}, {time.Now().Add(time.Hour), 0}} {
		if n, err := s.RemoveUnfinished(t.Context(), tt.before); n != tt.want || err != nil {
			t.Errorf("before %v: removed %d, %v; want %d", tt.before, n, err, tt.want)
		}
	}
}

// A missing bucket is a wrong configuration. Taken for a missing object, it would make every file look lost.
func TestMissingBucketIsNotAMissingObject(t *testing.T) {
	s := newBucket(t)
	s.bucket += "-gone"
	if _, err := s.Open(t.Context(), storage.NewKey()); err == nil || errors.Is(err, storage.ErrNotFound) {
		t.Errorf("open: got %v", err)
	}
	if err := s.Create(t.Context(), storage.NewKey(), strings.NewReader("x")); err == nil {
		t.Error("create succeeded")
	}
	if err := s.Check(t.Context()); err == nil {
		t.Error("the check passed")
	}
}

// fake returns a store on a server that has no object and leaves the request that would create it to finish.
func fake(t *testing.T, finish http.HandlerFunc) *Store {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>1</UploadId></InitiateMultipartUploadResult>`)
		case r.Method == http.MethodPut && q.Has("partNumber"):
			w.Header().Set("ETag", `"part"`)
		case r.Method == http.MethodPut, r.Method == http.MethodPost:
			finish(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	s, err := New(Config{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "b"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func taken(w http.ResponseWriter) {
	w.WriteHeader(http.StatusPreconditionFailed)
	_, _ = io.WriteString(w, `<Error><Code>PreconditionFailed</Code></Error>`)
}

func TestPartSize(t *testing.T) {
	if partSize != storagetest.Part {
		t.Errorf("the tests use parts of %d bytes, not %d", storagetest.Part, partSize)
	}
	if most := int64(maxParts) * partSize; most < 2_000_000_000 {
		t.Errorf("a file can only have %d bytes", most)
	}
}

type sized struct {
	io.Reader
	n int64
}

func (s sized) Size() int64 { return s.n }

// Many small files can arrive at once.
func TestCreateTakesOnlyTheMemoryItNeeds(t *testing.T) {
	s := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><Bucket>bucket</Bucket><ETag>"all"</ETag></CompleteMultipartUploadResult>`)
		}
	})
	const small = 1000
	for name, tt := range map[string]struct {
		has  int
		size int64 // what the reader says, or 0 if it says nothing
		most uint64
		want string
	}{
		"small":               {small, small, 1 << 20, ""},
		"empty":               {0, 0, 1 << 20, ""},
		"not known":           {small, -1, 2 * partSize, ""},
		"exactly one part":    {partSize, partSize, 2 * partSize, ""},
		"more than one part":  {partSize + 1, partSize + 1, 2 * partSize, ""},
		"more than it says":   {small + 1, small, 1 << 20, "longer than 1000 bytes"},
		"more than two parts": {2*partSize + 1, 2*partSize + 1, 2 * partSize, ""},
	} {
		content := bytes.NewReader(make([]byte, tt.has))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := s.Create(t.Context(), storage.NewKey(), sized{content, tt.size})
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > tt.most {
			t.Errorf("%s: %d bytes of memory, want at most %d", name, used, tt.most)
		}
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// The same as the race above, but without a server, so that it always runs.
func TestCreateAsksTheServerNotToReplace(t *testing.T) {
	for _, size := range []int{1, partSize + 1} {
		var condition string
		s := fake(t, func(w http.ResponseWriter, r *http.Request) {
			condition = r.Header.Get("If-None-Match")
			taken(w)
		})
		if err := s.Create(t.Context(), storage.NewKey(), bytes.NewReader(make([]byte, size))); !errors.Is(err, storage.ErrExists) {
			t.Errorf("%d bytes: got %v, want ErrExists", size, err)
		}
		if condition != "*" {
			t.Errorf("%d bytes: If-None-Match is %q, want *", size, condition)
		}
	}
}

// The server creates the object, but its answer is lost. The client asks again and hears that the key is taken.
// Create cannot know whose object that is, so it must not report success.
func TestCreateFailsWhenTheAnswerIsLost(t *testing.T) {
	for _, size := range []int{1, partSize + 1} {
		var requests atomic.Int32
		s := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			if requests.Add(1) == 1 {
				panic(http.ErrAbortHandler) // closes the connection without an answer
			}
			taken(w)
		})
		if err := s.Create(t.Context(), storage.NewKey(), bytes.NewReader(make([]byte, size))); !errors.Is(err, storage.ErrExists) {
			t.Errorf("%d bytes: got %v, want ErrExists", size, err)
		}
		if n := requests.Load(); n != 2 {
			t.Errorf("%d bytes: %d requests to create the object, want 2", size, n)
		}
	}
}

func TestNewRefusesABadEndpoint(t *testing.T) {
	for _, endpoint := range []string{"", "s3.example.org", "ftp://s3.example.org", "https://", "https://s3.example.org/bucket", "https://key:secret@s3.example.org"} {
		if _, err := New(Config{Endpoint: endpoint, Bucket: "bucket"}); err == nil {
			t.Errorf("accepted %q", endpoint)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

func TestVersioned(t *testing.T) {
	for _, tt := range []struct {
		status int
		answer string
		want   bool
		fails  bool
	}{
		{200, `<VersioningConfiguration/>`, false, false},
		{200, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, true, false},
		{200, `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`, false, false},
		{400, `<Error><Code>NotImplemented</Code></Error>`, false, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tt.status)
			_, _ = io.WriteString(w, tt.answer)
		}))
		s, err := New(Config{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "a", SecretKey: "b"})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := s.Versioned(t.Context()); got != tt.want || (err != nil) != tt.fails {
			t.Errorf("%s: got %v, %v", tt.answer, got, err)
		}
		srv.Close()
	}
}

// tooLong gives its error together with the last bytes, as the check of a file in quarantine does.
type tooLong struct{ left int }

var errTooLong = errors.New("not this file")

func (l *tooLong) Read(p []byte) (int, error) {
	n := min(len(p), l.left)
	if l.left -= n; l.left == 0 {
		return n, errTooLong
	}
	return n, nil
}

func (l *tooLong) Size() int64 { return 1000 }

func TestCreateKeepsTheReason(t *testing.T) {
	s := fake(t, func(http.ResponseWriter, *http.Request) {})
	if err := s.Create(t.Context(), storage.NewKey(), &tooLong{1001}); !errors.Is(err, errTooLong) {
		t.Error(err)
	}
}
