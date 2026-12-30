package httpscanner

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/packstation/packstation/internal/scanner"
)

const testTime = 5 * time.Minute // normally it takes a few seconds

var farSize int64 = 101 << 20 // of the zeros before the last test file. The test proves nothing about larger files.

// sample is a file whose result is known.
type sample struct {
	name string
	size int64
	file io.Reader
	want string // for the log
	ok   func(verdict string) bool
}

// nowhere is an address that no version of the contract has.
const nowhere = "/v1/not-found"

// Check scans small files whose results are known. It fails if the scanner calls everything malware or everything clean, or
// if it does not say that it cannot read a file. It also fails without a 404 for an address that the scanner does not know: a
// later version of the worker asks for something new and has to see that it is not there.
func (e *Engine) Check(ctx context.Context) error {
	inZip, err := virusInZip(true)
	if err != nil {
		return err
	}
	locked, err := encrypted()
	if err != nil {
		return err
	}
	is := func(want ...string) func(string) bool {
		return func(verdict string) bool { return slices.Contains(want, verdict) }
	}
	if err := e.unknownAddress(ctx); err != nil {
		return fmt.Errorf("test with the unknown address %s: %w", nowhere, err)
	}
	// Random parts, because a scanner can remember files.
	if err := e.try(ctx,
		small("a text", []byte("A text without malware, "+rand.Text()+"\n"), "CLEAN", is(scanner.Clean)),
		small("the EICAR test file", testVirus(), "MALICIOUS", is(scanner.Malicious)),
		small("a ZIP file with the EICAR test file", inZip, notClean, opened),
		small("an encrypted ZIP file", locked, "UNKNOWN or SUSPICIOUS", is(scanner.Unknown, scanner.Suspicious)),
		small("an empty file", nil, "anything but MALICIOUS", func(verdict string) bool { return verdict != scanner.Malicious }),
	); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.checked = time.Now()
	return nil
}

// Test is Check with a large file: it also fails if the scanner calls a file clean of which it has only seen the beginning.
func (e *Engine) Test(ctx context.Context) error {
	if err := e.Check(ctx); err != nil {
		return err
	}
	last, err := virusInZip(false)
	if err != nil {
		return err
	}
	return e.try(ctx, sample{
		"a large file with the EICAR test file in a ZIP file at the end", farSize + int64(len(last)),
		io.MultiReader(io.LimitReader(zeros{}, farSize), bytes.NewReader(last)), notClean, opened,
	})
}

func (e *Engine) unknownAddress(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	var got *statusError
	switch _, err := e.ask(ctx, http.MethodGet, nowhere, nil, 0, new(any)); {
	case errors.As(err, &got) && got.status == http.StatusNotFound:
		return nil
	case err != nil:
		return fmt.Errorf("the status must be 404: %w", err)
	}
	return errors.New("the status must be 404, but it is 200")
}

// notClean is what a scanner can say about an archive with a virus. UNSUPPORTED is not for archives.
const notClean = "MALICIOUS, SUSPICIOUS or UNKNOWN"

func opened(verdict string) bool {
	return slices.Contains([]string{scanner.Malicious, scanner.Suspicious, scanner.Unknown}, verdict)
}

func small(name string, content []byte, want string, ok func(string) bool) sample {
	return sample{name, int64(len(content)), bytes.NewReader(content), want, ok}
}

func (e *Engine) try(ctx context.Context, samples ...sample) error {
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	for _, s := range samples {
		r, err := e.scan(ctx, s.file, s.size)
		if err != nil {
			return fmt.Errorf("test with %s: %w", s.name, err)
		}
		if !s.ok(r.Verdict) {
			said := strings.Join(slices.Concat([]string{r.Verdict}, r.Names(), r.Gaps), ", ")
			return fmt.Errorf("test with %s: the result must be %s, but it is %s", s.name, s.want, said)
		}
	}
	return nil
}

// archive returns a ZIP file with this content of a file, which is already compressed or encrypted.
func archive(h zip.FileHeader, content []byte) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	h.Name, h.CompressedSize64 = rand.Text(), uint64(len(content))
	w, err := z.CreateRaw(&h)
	if err == nil {
		_, err = w.Write(content)
	}
	err = errors.Join(err, z.Close())
	return b.Bytes(), err
}

// virusInZip returns the EICAR test file in a ZIP file. Compressed, it can only be found by a scanner that opens the ZIP file:
// it is in two parts, because Go would leave such a short text as it is.
func virusInZip(compressed bool) ([]byte, error) {
	virus := testVirus()
	h := zip.FileHeader{CRC32: crc32.ChecksumIEEE(virus), UncompressedSize64: uint64(len(virus))}
	if !compressed {
		return archive(h, virus)
	}
	h.Method = zip.Deflate
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	half := len(virus) / 2
	_, err = w.Write(virus[:half])
	err = errors.Join(err, w.Flush())
	_, err2 := w.Write(virus[half:])
	if err = errors.Join(err, err2, w.Close()); err != nil {
		return nil, err
	}
	return archive(h, b.Bytes())
}

// encrypted returns a ZIP file that needs a password. Nobody knows it: the content is random.
func encrypted() ([]byte, error) {
	const header, size = 12, 52 // the encryption puts a header in front
	content := make([]byte, header+size)
	_, _ = rand.Read(content)
	return archive(zip.FileHeader{Flags: 1, CRC32: crc32.ChecksumIEEE(content), UncompressedSize64: size}, content)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// testVirus returns the EICAR test file. It is backwards here, so that virus scanners leave this program alone.
func testVirus() []byte {
	b := []byte(`*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X`)
	slices.Reverse(b)
	return b
}
