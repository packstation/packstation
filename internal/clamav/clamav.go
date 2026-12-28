// Package clamav sends files to a ClamAV daemon and says what its answers mean.
package clamav

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

// The verdicts. A file that could not be scanned has none: Scan returns an error for it.
const (
	Clean      = "CLEAN"
	Malicious  = "MALICIOUS"
	Suspicious = "SUSPICIOUS"
	Unknown    = "UNKNOWN" // not all of it was scanned
)

const (
	dialTimeout  = 10 * time.Second
	shortTimeout = 30 * time.Second // for a question without a file. The daemon does not answer while it loads signatures.
	maxAnswer    = 4 << 10
	chunk        = 64 << 10
)

// MaxFile is the largest file that the daemon can read. StreamMaxLength, MaxFileSize and MaxScanSize must all have this
// value. ClamAV cannot read more than 2 GiB.
const MaxFile = 2047 << 20

// Errors that can be shown to the owner of the file. All others contain what the daemon or the network has said.
var (
	ErrScanTime   = errors.New("the scan took longer than the MaxScanTime of ClamAV")
	ErrStreamSize = errors.New("the StreamMaxLength of ClamAV is too low: it must be 2047M")
)

// InputError means that the file could not be read. The daemon is not the reason.
type InputError struct{ Err error }

func (e *InputError) Error() string { return "read file: " + e.Err.Error() }

// Unwrap returns the reason.
func (e *InputError) Unwrap() error { return e.Err }

// ConnectionError means that the daemon could not be reached, or that it has gone before it had an answer.
type ConnectionError struct{ Err error }

func (e *ConnectionError) Error() string { return "clamav: " + e.Err.Error() }

// Unwrap returns the reason.
func (e *ConnectionError) Unwrap() error { return e.Err }

// Engine is a ClamAV daemon.
type Engine struct{ network, address string }

// New returns the daemon at an address such as unix:///run/clamav/clamd.sock or tcp://clamav:3310. It does not connect.
func New(address string) (*Engine, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, errors.New("not an address")
	}
	switch {
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
	case u.Scheme == "unix" && u.Host == "" && len(u.Path) > 1:
		return &Engine{"unix", u.Path}, nil
	case u.Scheme == "tcp" && u.Hostname() != "" && u.Port() != "" && u.Path == "":
		return &Engine{"tcp", u.Host}, nil
	}
	return nil, errors.New("must be like unix:///run/clamav/clamd.sock or tcp://clamav:3310")
}

// Version is what the daemon scans with.
type Version struct {
	Engine        string
	Signatures    string
	SignatureTime time.Time
}

// Version asks the daemon for its version. A daemon without signatures finds nothing, so that is an error.
func (e *Engine) Version(ctx context.Context) (Version, error) {
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	answer, err := e.ask(ctx, "VERSION", nil)
	if err != nil {
		return Version{}, err
	}
	// ClamAV 1.5.5/28210/Sun Dec 13 06:26:32 2026
	engine, rest, _ := strings.Cut(answer, "/")
	signatures, at, _ := strings.Cut(rest, "/")
	number, isClamAV := strings.CutPrefix(engine, "ClamAV ")
	if !isClamAV {
		return Version{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	if signatures == "" {
		return Version{}, errors.New("clamav: the daemon has no signatures")
	}
	t, err := time.Parse(time.ANSIC, at) // it is the local time of the daemon, without the time zone
	if err != nil {
		return Version{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	if time.Until(t) > 24*time.Hour { // they would count as new for too long
		return Version{}, fmt.Errorf("clamav: the signatures are from the future (%s): check the clocks", at)
	}
	return Version{number, signatures, t}, nil
}

// Result is what the daemon says about a file.
type Result struct {
	Verdict string
	Finding string // the name that the daemon gives to what it found; can be empty
	Gap     string // what was not scanned, for people. Every Unknown has one.
}

const tooLarge = "Content above 2 GB"

// Scan sends a file to the daemon. The error is an *InputError if the file could not be read to its end. A file above
// MaxFile is read, but not sent.
func (e *Engine) Scan(ctx context.Context, file io.Reader, size int64) (Result, error) {
	if size > MaxFile {
		if _, err := io.Copy(io.Discard, file); err != nil {
			return Result{}, &InputError{err}
		}
		return Result{Verdict: Unknown, Gap: tooLarge}, nil
	}
	answer, err := e.ask(ctx, "INSTREAM", file)
	if err != nil {
		return Result{}, err
	}
	return meaning(answer)
}

// meaning is strict: only the exact answer for a clean file makes it clean.
func meaning(answer string) (Result, error) {
	if answer == "stream: OK" {
		return Result{Verdict: Clean}, nil
	}
	if strings.HasPrefix(answer, "INSTREAM size limit exceeded") {
		return Result{}, ErrStreamSize
	}
	name, ok := strings.CutPrefix(answer, "stream: ")
	name, found := strings.CutSuffix(name, " FOUND")
	if !ok || !found || name == "" {
		return Result{}, fmt.Errorf("clamav: unexpected answer %q", answer)
	}
	switch {
	case name == limits+"MaxScanTime": // a busy computer can be the reason, so another attempt can work
		return Result{}, ErrScanTime
	// The daemon reports these like a detection, although it means that it did not see everything.
	case strings.HasPrefix(name, "Heuristics.Limits."), strings.HasPrefix(name, encrypted), strings.HasPrefix(name, notScanned), strings.HasPrefix(name, notScannedRule):
		return Result{Unknown, name, gap(name)}, nil
	case strings.HasPrefix(name, "Heuristics."):
		return Result{Verdict: Suspicious, Finding: name}, nil
	}
	return Result{Verdict: Malicious, Finding: name}, nil
}

const (
	limits    = "Heuristics.Limits.Exceeded."
	encrypted = "Heuristics.Encrypted."
	// Our own signatures, in deploy/packstation.ldb and packstation.yar. The daemon says nothing about these files itself.
	notScanned     = "Heuristics.Packstation.NotScanned."
	notScannedRule = "YARA.Packstation_NotScanned_"
)

func gap(name string) string {
	switch name {
	case limits + "MaxFileSize", limits + "MaxScanSize":
		return tooLarge
	case limits + "MaxFiles":
		return "Too many files in the archive"
	case limits + "MaxRecursion":
		return "Archives nested too deeply"
	}
	if strings.HasPrefix(name, encrypted) {
		return "Encrypted content"
	}
	if strings.HasPrefix(name, notScanned) || strings.HasPrefix(name, notScannedRule) {
		return "An archive that ClamAV cannot open completely"
	}
	return "A part of the file"
}

// ask sends a command, with a file if there is one, and returns the answer.
func (e *Engine) ask(ctx context.Context, command string, file io.Reader) (string, error) {
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, e.network, e.address)
	if err != nil {
		return "", &ConnectionError{err}
	}
	defer conn.Close() //nolint:errcheck // everything was read, or there is an error already
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	because := func(err error) error {
		if ctx.Err() != nil {
			return fmt.Errorf("clamav: %w", context.Cause(ctx))
		}
		return &ConnectionError{err}
	}

	_, err = io.WriteString(conn, "z"+command+"\x00")
	if err == nil && file != nil {
		err = send(conn, file)
		if in := (*InputError)(nil); errors.As(err, &in) {
			return "", in // closing the connection now is what tells the daemon that the file is not complete
		}
	}
	// The daemon can refuse a file before all of it was sent. Then sending fails, and the answer says why.
	answer, readErr := bufio.NewReader(io.LimitReader(conn, maxAnswer)).ReadString(0)
	answer, complete := strings.CutSuffix(answer, "\x00")
	switch {
	case complete && (err == nil || answer != "stream: OK"):
		return answer, nil
	case err != nil:
		return "", because(err)
	case errors.Is(readErr, io.EOF):
		return "", because(errors.New("the answer is not complete"))
	}
	return "", because(readErr)
}

// send writes the file in pieces, each after its length. A length of zero is the end.
func send(w io.Writer, file io.Reader) error {
	buf := make([]byte, 4+chunk)
	for {
		n, err := io.ReadFull(file, buf[4:])
		end := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !end {
			return &InputError{err}
		}
		if n > 0 {
			binary.BigEndian.PutUint32(buf, uint32(n)) //nolint:gosec // at most chunk
			if _, err := w.Write(buf[:4+n]); err != nil {
				return err
			}
		}
		if end {
			_, err := w.Write(make([]byte, 4))
			return err
		}
	}
}
