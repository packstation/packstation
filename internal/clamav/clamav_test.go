package clamav_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/podcd/packstation/internal/clamav"
)

// daemon answers one command after the other the way that reply says, and returns its address.
func daemon(t *testing.T, reply func(command string, conn net.Conn, r *bufio.Reader)) *clamav.Engine {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close() //nolint:errcheck // a test
				r := bufio.NewReader(conn)
				command, _ := r.ReadString(0)
				reply(strings.Trim(command, "z\x00"), conn, r)
			}()
		}
	}()
	return engine(t, "tcp://"+l.Addr().String())
}

func engine(t *testing.T, address string) *clamav.Engine {
	t.Helper()
	e, err := clamav.New(address)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// received reads a file the way the daemon does. ok is false if the connection ends before the file does.
func received(r io.Reader) (file []byte, ok bool) {
	for {
		var n uint32
		if binary.Read(r, binary.BigEndian, &n) != nil {
			return file, false
		}
		if n == 0 {
			return file, true
		}
		part := make([]byte, n)
		if _, err := io.ReadFull(r, part); err != nil {
			return file, false
		}
		file = append(file, part...)
	}
}

func answers(t *testing.T, text string) *clamav.Engine {
	t.Helper()
	return daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		if _, ok := received(r); ok {
			_, _ = io.WriteString(conn, text)
		}
	})
}

func TestNew(t *testing.T) {
	for _, a := range []string{"unix:///run/clamav/clamd.sock", "tcp://clamav:3310", "tcp://[::1]:3310"} {
		if _, err := clamav.New(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"", "clamav:3310", "/run/clamd.sock", "unix://run/clamd.sock", "unix:///", "tcp://clamav", "tcp://:3310", "tcp://clamav:3310/x", "http://clamav:3310", "tcp://u:secret@clamav:3310", "tcp://clamav:3310?x=1", "tcp://%zz"} {
		if _, err := clamav.New(a); err == nil {
			t.Errorf("%q was accepted", a)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("the error shows the password: %v", err)
		}
	}
}

func TestVerdicts(t *testing.T) {
	for answer, want := range map[string]clamav.Result{
		"stream: OK\x00":                                            {Verdict: "CLEAN"},
		"stream: Eicar-Test-Signature FOUND\x00":                    {Verdict: "MALICIOUS", Finding: "Eicar-Test-Signature"},
		"stream: Win.Heuristics.Encrypted.Zip FOUND\x00":            {Verdict: "MALICIOUS", Finding: "Win.Heuristics.Encrypted.Zip"},
		"stream: Heuristics.Encrypted.Zip FOUND\x00":                {Verdict: "UNKNOWN", Finding: "Heuristics.Encrypted.Zip", Gap: "Encrypted content"},
		"stream: Heuristics.Limits.Exceeded.MaxFiles FOUND\x00":     {Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.MaxFiles", Gap: "Too many files in the archive"},
		"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND\x00":  {Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.MaxScanSize", Gap: "Content above 2 GB"},
		"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\x00":  {Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.MaxFileSize", Gap: "Content above 2 GB"},
		"stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\x00": {Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.MaxRecursion", Gap: "Archives nested too deeply"},
		"stream: Heuristics.Limits.Exceeded.Other FOUND\x00":        {Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.Other", Gap: "A part of the file"},
		"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00":  {}, // another attempt can work
		"stream: Heuristics.Phishing.Email.SSL-Spoof FOUND\x00":     {Verdict: "SUSPICIOUS", Finding: "Heuristics.Phishing.Email.SSL-Spoof"},
		"stream: OK FOUND\x00":                                      {Verdict: "MALICIOUS", Finding: "OK"},
		"stream: OK":                                                {}, // cut off
		"stream: OK\n\x00":                                          {},
		"stream: ok\x00":                                            {},
		"OK\x00":                                                    {},
		"stream:  FOUND\x00":                                        {},
		"stream: Eicar-Test-Signature\x00":                          {},
		"INSTREAM size limit exceeded. ERROR\x00":                   {},
		"stream: Can't allocate memory ERROR\x00":                   {},
		"\x00": {},
		"":     {},
		"stream: " + strings.Repeat("a", 1<<20) + " FOUND\x00": {}, // longer than any name
	} {
		got, err := answers(t, answer).Scan(t.Context(), strings.NewReader("file"), 0)
		if got != want || (err == nil) != (want.Verdict != "") {
			t.Errorf("%.60q: %+v, %v", answer, got, err)
		}
	}
}

func TestErrorsForPeople(t *testing.T) {
	for answer, want := range map[string]error{
		"INSTREAM size limit exceeded. ERROR\x00":                  clamav.ErrStreamSize,
		"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00": clamav.ErrScanTime,
	} {
		if _, err := answers(t, answer).Scan(t.Context(), strings.NewReader("file"), 0); !errors.Is(err, want) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

func TestTheDaemonGetsTheWholeFile(t *testing.T) {
	for _, size := range []int{0, 1, 64<<10 - 1, 64 << 10, 64<<10 + 1, 300_000} {
		want := bytes.Repeat([]byte("0123456"), size/7+1)[:size]
		got := make(chan []byte, 1)
		e := daemon(t, func(command string, conn net.Conn, r *bufio.Reader) {
			file, ok := received(r)
			if command == "INSTREAM" && ok {
				got <- file
				_, _ = io.WriteString(conn, "stream: OK\x00")
				_, _ = io.Copy(io.Discard, conn) // keeps the connection open
			}
		})
		if r, err := e.Scan(t.Context(), iotest.HalfReader(bytes.NewReader(want)), 0); err != nil || r.Verdict != clamav.Clean {
			t.Fatalf("%d bytes: %+v, %v", size, r, err)
		}
		if file := <-got; !bytes.Equal(file, want) {
			t.Errorf("%d bytes: the daemon got %d", size, len(file))
		}
	}
}

func TestAFileThatEndsTooEarlyIsNeverClean(t *testing.T) {
	broken := errors.New("connection lost")
	complete := make(chan bool, 1)
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		_, ok := received(r)
		complete <- ok
		_, _ = io.WriteString(conn, "stream: OK\x00")
	})
	r, err := e.Scan(t.Context(), io.MultiReader(strings.NewReader("half"), iotest.ErrReader(broken)), 0)
	if in := (*clamav.InputError)(nil); !errors.As(err, &in) || !errors.Is(err, broken) || r != (clamav.Result{}) {
		t.Errorf("%+v, %v", r, err)
	}
	if <-complete {
		t.Error("the daemon was told that the file is complete")
	}
}

// A daemon refuses a file that is too large before it has all of it.
func TestAnAnswerBeforeTheEnd(t *testing.T) {
	for answer, verdict := range map[string]string{"stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND\x00": "", "stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\x00": "UNKNOWN", "stream: OK\x00": "", "INSTREAM size limit exceeded. ERROR\x00": ""} {
		e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
			_, _ = io.ReadFull(r, make([]byte, 100))
			_, _ = io.WriteString(conn, answer)
			_ = conn.(*net.TCPConn).CloseWrite()
			time.Sleep(50 * time.Millisecond) // the answer arrives, then the connection is reset
		})
		r, err := e.Scan(t.Context(), io.LimitReader(zeros{}, 200<<20), 0)
		// The reset can overtake the answer. Then there is an error, which is safe as well.
		if err == nil && (verdict == "" || r.Verdict != verdict) {
			t.Errorf("%q: %+v", answer, r)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestADaemonThatDoesNotAnswer(t *testing.T) {
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) { _, _ = io.Copy(io.Discard, r) })
	tooLong := errors.New("the scan takes too long")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 100*time.Millisecond, tooLong)
	defer cancel()
	start := time.Now()
	if r, err := e.Scan(ctx, strings.NewReader("file"), 0); !errors.Is(err, tooLong) || r.Verdict != "" {
		t.Errorf("%+v, %v", r, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it took %s", d)
	}
	if _, err := engine(t, "unix://"+filepath.Join(t.TempDir(), "none")).Scan(t.Context(), strings.NewReader(""), 0); err == nil {
		t.Error("no error without a daemon")
	}
}

func TestVersion(t *testing.T) {
	version := func(answer string) (clamav.Version, error) {
		return daemon(t, func(command string, conn net.Conn, _ *bufio.Reader) {
			if command == "VERSION" {
				_, _ = io.WriteString(conn, answer)
			}
		}).Version(t.Context())
	}
	want := clamav.Version{Engine: "1.5.5", Signatures: "28210", SignatureTime: time.Date(2026, 12, 13, 6, 26, 32, 0, time.UTC)}
	if v, err := version("ClamAV 1.5.5/28210/Sun Dec 13 06:26:32 2026\x00"); err != nil || v != want {
		t.Errorf("%+v, %v", v, err)
	}
	if v, err := version("ClamAV 1.5.5/28210/Tue Dec  1 06:26:32 2026\x00"); err != nil || v.SignatureTime.Day() != 1 {
		t.Errorf("one digit: %+v, %v", v, err)
	}
	for _, answer := range []string{"ClamAV 1.5.5\x00", "ClamAV 1.5.5/28210\x00", "ClamAV 1.5.5/28210/yesterday\x00", "UNKNOWN COMMAND\x00", "x/1/Sun Dec 13 06:26:32 2026\x00", ""} {
		if v, err := version(answer); err == nil {
			t.Errorf("%q: %+v", answer, v)
		}
	}
}

func TestAFileAboveTheLimitIsNotSent(t *testing.T) {
	e := engine(t, "unix://"+filepath.Join(t.TempDir(), "none"))
	file := strings.NewReader("all of this is read")
	want := clamav.Result{Verdict: "UNKNOWN", Gap: "Content above 2 GB"}
	if r, err := e.Scan(t.Context(), file, clamav.MaxFile+1); err != nil || r != want || file.Len() != 0 {
		t.Errorf("%+v, %v, %d bytes left", r, err, file.Len())
	}
	broken := errors.New("connection lost")
	if r, err := e.Scan(t.Context(), iotest.ErrReader(broken), clamav.MaxFile+1); !errors.Is(err, broken) || r != (clamav.Result{}) {
		t.Errorf("%+v, %v", r, err)
	}
	if _, err := e.Scan(t.Context(), file, clamav.MaxFile); err == nil {
		t.Error("a file at the limit was not sent")
	}
}

// Each wrong setting makes the daemon call one of the files clean.
func TestTest(t *testing.T) {
	if *clamav.LargeSize != clamav.MaxFile {
		t.Errorf("the large file has %d bytes", *clamav.LargeSize)
	}
	*clamav.LargeSize = 1 << 20
	t.Cleanup(func() { *clamav.LargeSize = clamav.MaxFile })
	const virus, enc, size = "Eicar-Test-Signature", "Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded.MaxScanSize"
	for name, tt := range map[string]struct {
		answers [3]string
		want    string // "": the daemon works
	}{
		"right":                 {[3]string{virus, enc, size}, ""},
		"other size limit":      {[3]string{virus, enc, "Heuristics.Limits.Exceeded.MaxFileSize"}, ""},
		"no signatures":         {[3]string{"", enc, size}, "does not find the test virus (CLEAN)"},
		"all is suspicious":     {[3]string{"Heuristics.X", enc, size}, "does not find the test virus (SUSPICIOUS)"},
		"no AlertEncrypted":     {[3]string{virus, "", size}, "set AlertEncrypted to yes"},
		"encrypted as a virus":  {[3]string{virus, virus, size}, "set AlertEncrypted to yes"},
		"encrypted as a limit":  {[3]string{virus, size, size}, "set AlertEncrypted to yes"},
		"no AlertExceedsMax":    {[3]string{virus, enc, ""}, "set AlertExceedsMax to yes, and StreamMaxLength, MaxFileSize and MaxScanSize to 2047M"},
		"large as another gap":  {[3]string{virus, enc, enc}, "set AlertExceedsMax to yes"},
		"MaxScanTime too short": {[3]string{virus, enc, "Heuristics.Limits.Exceeded.MaxScanTime"}, "MaxScanTime"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int32
			err := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
				i := n.Add(1) - 1
				file, ok := received(r)
				if !ok {
					return
				}
				if i == 0 && string(file) != virusFile {
					t.Errorf("the test virus is %q", file)
				}
				if i > 0 {
					z, err := zip.NewReader(bytes.NewReader(file), int64(len(file)))
					if err != nil || len(z.File) != 1 {
						t.Errorf("archive %d: %v", i, err)
						return
					}
					f := z.File[0]
					if i == 1 && f.Flags&1 == 0 || i == 2 && f.UncompressedSize64 <= 1<<20 || i == 2 && len(file) > 10<<10 {
						t.Errorf("archive %d has %+v", i, f)
					}
				}
				if a := tt.answers[i]; a != "" {
					_, _ = io.WriteString(conn, "stream: "+a+" FOUND\x00")
				} else {
					_, _ = io.WriteString(conn, "stream: OK\x00")
				}
			}).Test(t.Context())
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("%v, want %q", err, tt.want)
			}
		})
	}
	if err := engine(t, "unix://"+filepath.Join(t.TempDir(), "none")).Test(t.Context()); err == nil {
		t.Error("no error without a daemon")
	}
}

// The daemon remembers clean files. If the test sent the same archives again, it would not notice a changed setting.
func TestTestIsNeverTheSame(t *testing.T) {
	*clamav.LargeSize = 1 << 10
	t.Cleanup(func() { *clamav.LargeSize = clamav.MaxFile })
	seen := make(chan string, 6)
	names := []string{"Eicar-Test-Signature", "Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded.MaxScanSize"}
	e := daemon(t, func(_ string, conn net.Conn, r *bufio.Reader) {
		file, _ := received(r)
		seen <- string(file)
		_, _ = io.WriteString(conn, "stream: "+names[(len(seen)-1)%3]+" FOUND\x00")
	})
	for range 2 {
		if err := e.Test(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	files := make([]string, 6)
	for i := range files {
		files[i] = <-seen
	}
	if files[1] == files[4] || files[2] == files[5] {
		t.Error("an archive is the same as before")
	}
}

// virusFile is the EICAR test file, in two parts so that virus scanners leave this file alone.
const virusFile = `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

// TestRealDaemon needs a daemon with the settings in scripts/clamd.conf. Run it with make test-clamav.
func TestRealDaemon(t *testing.T) {
	address := os.Getenv("PACKSTATION_TEST_CLAMAV")
	if address == "" {
		t.Skip("PACKSTATION_TEST_CLAMAV is not set")
	}
	e := engine(t, address)
	if v, err := e.Version(t.Context()); err != nil || v.Engine == "" || v.SignatureTime.Year() < 2026 {
		t.Fatalf("%+v, %v", v, err)
	}
	if err := e.Test(t.Context()); err != nil {
		t.Errorf("the test of the daemon: %v", err)
	}
	const limit = 20 << 20 // MaxFileSize and MaxScanSize
	filler := func(n int64) io.Reader { return io.LimitReader(zeros{}, n) }
	for name, tt := range map[string]struct {
		file io.Reader
		want clamav.Result
	}{
		"text":                    {strings.NewReader("hello"), clamav.Result{Verdict: "CLEAN"}},
		"empty":                   {strings.NewReader(""), clamav.Result{Verdict: "CLEAN"}},
		"at the limit":            {filler(limit), clamav.Result{Verdict: "CLEAN"}},
		"virus":                   {strings.NewReader(virusFile), clamav.Result{Verdict: "MALICIOUS", Finding: "Eicar-Test-Signature"}},
		"virus in a zip":          {zipped(t, false, strings.NewReader(virusFile)), clamav.Result{Verdict: "MALICIOUS", Finding: "Eicar-Test-Signature"}},
		"encrypted zip":           {zipped(t, true, strings.NewReader("0123456789abcdef")), clamav.Result{Verdict: "UNKNOWN", Finding: "Heuristics.Encrypted.Zip", Gap: "Encrypted content"}},
		"virus in a zip in a zip": {zipped(t, false, zipped(t, false, strings.NewReader(virusFile))), clamav.Result{Verdict: "MALICIOUS", Finding: "Eicar-Test-Signature"}},
		"entry above the limit":   {zipped(t, false, filler(limit+1)), clamav.Result{Verdict: "UNKNOWN", Finding: "Heuristics.Limits.Exceeded.MaxScanSize", Gap: "Content above 2 GB"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := e.Scan(t.Context(), tt.file, 0); err != nil || got != tt.want {
				t.Errorf("%+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
	if got, err := e.Scan(t.Context(), filler(limit+1), 0); err == nil || !errors.Is(err, clamav.ErrStreamSize) {
		t.Errorf("above the limit: %+v, %v", got, err)
	}
}

// zipped returns a zip with one entry. If it is marked as encrypted, its content is not really that.
func zipped(t *testing.T, encrypted bool, content io.Reader) io.Reader {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: "entry", Method: zip.Deflate}
	if encrypted {
		h.Method, h.Flags = zip.Store, 1
	}
	w, err := z.CreateHeader(h)
	if err == nil {
		_, err = io.Copy(w, content)
	}
	if err = errors.Join(err, z.Close()); err != nil {
		t.Fatal(err)
	}
	return &b
}
