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

const (
	testTime    = 5 * time.Minute // normally it takes a few seconds
	maxOwnTests = 20
	maxOwnName  = 100
)

var shortTime = time.Minute // to list its own tests, and for EICAR if that is no condition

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

// Check scans small files whose results are known: those of the scanner, or EICAR if it has none. It fails if the scanner calls
// everything malware or everything clean, or if it does not say that it cannot read a file. It also fails without a 404 for an
// address that the scanner does not know: only then a 404 for its own tests, or for something new in a later version, says that
// they are not there.
func (e *Engine) Check(ctx context.Context) (scanner.Tested, error) {
	if err := e.unknownAddress(ctx); err != nil {
		return scanner.Tested{}, fmt.Errorf("test with the unknown address %s: %w", nowhere, err)
	}
	own, err := e.ownTests(ctx)
	if err != nil {
		return scanner.Tested{}, err
	}
	// Random parts, because a scanner can remember files.
	locked, err := encrypted()
	if err != nil {
		return scanner.Tested{}, err
	}
	files := []sample{
		small("an encrypted ZIP file", locked, "UNKNOWN or SUSPICIOUS", is(scanner.Unknown, scanner.Suspicious)),
		small("an empty file", nil, "anything but MALICIOUS", func(verdict string) bool { return verdict != scanner.Malicious }),
	}
	tested := scanner.Tested{Own: own != nil, Malware: true} // else it fails
	if tested.Own {
		// EICAR comes first: if it ends the scanner, the next tests fail, and not the next file of somebody.
		tested.Malware = e.findsVirus(ctx)
		inZip, err := ownInZip(own)
		if err != nil {
			return scanner.Tested{}, err
		}
		files = append(files, inZip, small("a text", []byte(words()), "CLEAN", is(scanner.Clean)))
		for _, o := range own {
			files = append(files, small(fmt.Sprintf("its own file %q", o.Name), o.Content, o.Verdict, is(o.Verdict)))
		}
	} else {
		inZip, err := inZip(testVirus(), true)
		if err != nil {
			return scanner.Tested{}, err
		}
		files = append([]sample{
			small("a text", []byte("A text without malware, "+rand.Text()+"\n"), "CLEAN", is(scanner.Clean)),
			small("the EICAR test file", testVirus(), "MALICIOUS", is(scanner.Malicious)),
			small("a ZIP file with the EICAR test file", inZip, notClean, opened),
		}, files...)
	}
	if err := e.try(ctx, files...); err != nil {
		return scanner.Tested{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.checked = time.Now()
	return tested, nil
}

// ownTest is a file of the scanner, with the verdict that it has to give.
type ownTest struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
	Verdict string `json:"verdict"`
}

func (o ownTest) finds() bool {
	return o.Verdict == scanner.Suspicious || o.Verdict == scanner.Malicious
}

// ownTests asks the scanner for its own tests. Nil: it has none. Only 404 says that: with any other error, a scanner that has lost
// its tests would pass with EICAR alone.
func (e *Engine) ownTests(ctx context.Context) ([]ownTest, error) {
	ctx, cancel := context.WithTimeout(ctx, shortTime)
	defer cancel()
	var in struct {
		Tests []ownTest `json:"tests"`
	}
	_, err := e.ask(ctx, http.MethodGet, "/v1/tests", nil, 0, &in)
	if got := (*statusError)(nil); errors.As(err, &got) && got.status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("its own tests: %w", err)
	}
	if n := len(in.Tests); n < 1 || n > maxOwnTests {
		return nil, fmt.Errorf("its own tests: there are %d, and it must be 1 to %d", n, maxOwnTests)
	}
	for i := range in.Tests {
		o := &in.Tests[i]
		o.Name = printable(o.Name, maxOwnName)
		switch {
		case o.Name == "":
			return nil, fmt.Errorf("its own tests: number %d has no name", i+1)
		case o.Content == nil:
			return nil, fmt.Errorf("its own tests: %q has no content", o.Name)
		case !slices.Contains(verdicts, o.Verdict):
			return nil, fmt.Errorf("its own tests: %q has the verdict %q", o.Name, printable(o.Verdict, maxText))
		}
	}
	if !slices.ContainsFunc(in.Tests, ownTest.finds) { // else it could call everything clean
		return nil, errors.New("its own tests: at least one file must be SUSPICIOUS or MALICIOUS")
	}
	return in.Tests, nil
}

// findsVirus reports whether the scanner calls the EICAR test file malware. An error is a no.
func (e *Engine) findsVirus(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, shortTime)
	defer cancel()
	virus := testVirus()
	r, err := e.scan(ctx, bytes.NewReader(virus), int64(len(virus)))
	return err == nil && r.Verdict == scanner.Malicious
}

// ownInZip is the first file with a finding in a ZIP file. It must not be clean, whether the scanner opens such files or not.
func ownInZip(own []ownTest) (sample, error) {
	o := own[slices.IndexFunc(own, ownTest.finds)]
	data, err := inZip(o.Content, true)
	return small(fmt.Sprintf("a ZIP file with its own file %q", o.Name), data, notClean, opened), err
}

// words is a text for scanners that look for more than malware: random characters can look like a password.
func words() string {
	all := strings.Fields(`apple bridge cloud door evening flower garden hill island jacket kitchen lake morning north orange paper
		quiet river stone table umbrella village water yellow bread candle desk forest grass house lamp mountain`)
	some := make([]byte, 8)
	_, _ = rand.Read(some)
	var text []string
	for _, n := range some {
		text = append(text, all[int(n)%len(all)])
	}
	return strings.Join(text, " ") + "\n"
}

// Test is Check with a large file: it also fails if the scanner calls a file clean of which it has only seen the beginning. A
// scanner with its own tests may not know what is in it.
func (e *Engine) Test(ctx context.Context) (scanner.Tested, error) {
	tested, err := e.Check(ctx)
	if err != nil || tested.Own {
		return tested, err
	}
	last, err := inZip(testVirus(), false)
	if err != nil {
		return scanner.Tested{}, err
	}
	if err := e.try(ctx, sample{
		"a large file with the EICAR test file in a ZIP file at the end", farSize + int64(len(last)),
		io.MultiReader(io.LimitReader(zeros{}, farSize), bytes.NewReader(last)), notClean, opened,
	}); err != nil {
		return scanner.Tested{}, err
	}
	return tested, nil
}

func is(want ...string) func(string) bool {
	return func(verdict string) bool { return slices.Contains(want, verdict) }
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

// notClean is what a scanner can say about an archive with something that it finds. UNSUPPORTED is not for archives.
const notClean = "MALICIOUS, SUSPICIOUS or UNKNOWN"

var opened = is(scanner.Malicious, scanner.Suspicious, scanner.Unknown)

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

// inZip returns a file in a ZIP file. Compressed, it can only be found by a scanner that opens the ZIP file: it is in two parts,
// because Go would leave a short text as it is.
func inZip(file []byte, compressed bool) ([]byte, error) {
	h := zip.FileHeader{CRC32: crc32.ChecksumIEEE(file), UncompressedSize64: uint64(len(file))}
	if !compressed {
		return archive(h, file)
	}
	h.Method = zip.Deflate
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	half := len(file) / 2
	_, err = w.Write(file[:half])
	err = errors.Join(err, w.Flush())
	_, err2 := w.Write(file[half:])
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
