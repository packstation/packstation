// Package httpscanner sends files to a scanner that somebody else wrote, as api/scanner.yaml describes. The scanner opens
// hostile files, so its answers can come from an attacker: every rule of the contract is checked here.
package httpscanner

import (
	"bufio"
	"cmp"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/packstation/packstation/internal/scanner"
)

const (
	dialTimeout = 10 * time.Second
	maxHeader   = 64 << 10
	maxAnswer   = 1 << 20
	maxTexts    = 100 // findings, and gaps. Central Packstation refuses a result with more, or with longer ones.
	maxText     = 200
	maxType     = 50
	maxVersion  = 100
	fresh       = time.Minute // how old a check can be when the scanner reports malware
)

var verdicts = []string{scanner.Clean, scanner.Malicious, scanner.Suspicious, scanner.Unknown, scanner.Unsupported}

// Engine is a scanner behind a few HTTP requests.
type Engine struct {
	name, host, address string

	mu      sync.Mutex
	checked time.Time // the last time that Check found no problem
}

// New returns the scanner at an address such as http://scanner:8000. It does not connect. The name is the one that the
// worker is registered with.
func New(name, address string) (*Engine, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || address != "http://"+u.Host {
		return nil, errors.New("must be like http://scanner:8000")
	}
	return &Engine{name: name, host: u.Host, address: net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "80"))}, nil
}

// Name returns the name that a worker is registered with.
func (e *Engine) Name() string { return e.name }

// Version asks the scanner for its version.
func (e *Engine) Version(ctx context.Context) (scanner.Version, error) {
	var in struct {
		Engine     string     `json:"engine_version"`
		Signatures string     `json:"signature_version"`
		Time       *time.Time `json:"signature_time"`
	}
	if _, err := e.ask(ctx, http.MethodGet, "/v1/version", nil, 0, &in); err != nil {
		return scanner.Version{}, err
	}
	if in.Engine == "" {
		return scanner.Version{}, errors.New("scanner: engine_version is missing")
	}
	v := scanner.Version{Engine: printable(in.Engine, maxVersion), Signatures: printable(in.Signatures, maxVersion)}
	if in.Time != nil {
		if time.Until(*in.Time) > 24*time.Hour { // they would count as new for too long
			return scanner.Version{}, fmt.Errorf("scanner: signature_time is in the future (%s): check the clocks", in.Time)
		}
		if in.Time.UTC().Year() < 2000 {
			return scanner.Version{}, fmt.Errorf("scanner: signature_time is before the year 2000 (%s)", in.Time)
		}
		v.SignatureTime = *in.Time
	}
	return v, nil
}

// Scan sends a file to the scanner. The error is a *scanner.InputError if the file could not be read to its end, and a
// *scanner.TimeError if the scanner has reached its own time limit.
//
// Two answers count only if the scanner has passed its test less than a minute ago, or passes it now. Malware is final: the
// file is deleted. And a proxy in front of a scanner that hangs says for every file that the time is over.
func (e *Engine) Scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error) {
	r, err := e.scan(ctx, file, size)
	said := "malware: " + strings.Join(r.Names(), ", ")
	if slow := (*scanner.TimeError)(nil); errors.As(err, &slow) {
		said = err.Error()
	} else if err != nil || r.Verdict != scanner.Malicious {
		return r, err
	}
	e.mu.Lock()
	checked := e.checked
	e.mu.Unlock()
	if time.Since(checked) < fresh {
		return r, err
	}
	if _, failed := e.Check(ctx); failed != nil {
		// Not a failed attempt: the scanner is the reason, not the file. It gets no files until it passes its test. The reason is
		// only a text here, because it can be a *scanner.TimeError itself.
		return scanner.Result{}, &scanner.ConnectionError{Err: fmt.Errorf("the scanner fails its test after its answer (%s): %v", said, failed)} //nolint:errorlint // see above
	}
	return r, err
}

type finding struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

func (e *Engine) scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error) {
	var in struct {
		Verdict  string    `json:"verdict"`
		Bytes    *int64    `json:"bytes"`
		Findings []finding `json:"findings"`
		Gaps     []string  `json:"coverage_gaps"`
	}
	sent, err := e.ask(ctx, http.MethodPost, "/v1/scan", file, size, &in)
	if err != nil {
		return scanner.Result{}, err
	}
	wrong := ""
	switch {
	case !slices.Contains(verdicts, in.Verdict):
		wrong = fmt.Sprintf("verdict is %q", printable(in.Verdict, maxText))
	case in.Bytes == nil:
		wrong = "bytes is missing"
	case *in.Bytes < 0 || *in.Bytes > sent:
		wrong = fmt.Sprintf("bytes is %d, but it got %d", *in.Bytes, sent)
	case *in.Bytes < size && in.Verdict != scanner.Malicious && len(in.Gaps) == 0:
		wrong = fmt.Sprintf("%s with %d of %d bytes and no coverage gap", in.Verdict, *in.Bytes, size)
	case slices.ContainsFunc(in.Findings, func(f finding) bool { return f.Type == "" || f.Name == "" }):
		wrong = "a finding needs a type and a name"
	case slices.Contains(in.Gaps, ""):
		wrong = "a coverage gap is empty"
	case in.Verdict == scanner.Clean && len(in.Findings)+len(in.Gaps) > 0:
		wrong = "CLEAN with findings or coverage gaps"
	case in.Verdict == scanner.Malicious && !slices.ContainsFunc(in.Findings, func(f finding) bool { return f.Type == scanner.Malware }):
		wrong = "MALICIOUS without a finding of the type malware"
	case in.Verdict == scanner.Suspicious && len(in.Findings) == 0:
		wrong = "SUSPICIOUS without a finding"
	case (in.Verdict == scanner.Unknown || in.Verdict == scanner.Unsupported) && len(in.Findings) > 0:
		wrong = in.Verdict + " with a finding: it must be SUSPICIOUS or MALICIOUS"
	case (in.Verdict == scanner.Unknown || in.Verdict == scanner.Unsupported) && len(in.Gaps) == 0:
		wrong = in.Verdict + " without a coverage gap"
	}
	if wrong != "" {
		return scanner.Result{}, errors.New("scanner: the result breaks the rules: " + wrong)
	}
	// This cuts what is too much. The verdict stays: a long name must not save malware.
	r := scanner.Result{Verdict: in.Verdict}
	for _, f := range in.Findings[:min(len(in.Findings), maxTexts)] {
		r.Findings = append(r.Findings, scanner.Finding{Type: printable(f.Type, maxType), Name: printable(f.Name, maxText)})
	}
	for _, g := range in.Gaps[:min(len(in.Gaps), maxTexts)] {
		r.Gaps = append(r.Gaps, printable(g, maxText))
	}
	return r, nil
}

// printable returns the first characters of a text, with ? for each one that Central Packstation refuses.
func printable(s string, longest int) string {
	var b strings.Builder
	for _, c := range s {
		if longest--; longest < 0 {
			break
		}
		if !unicode.IsPrint(c) || c == unicode.ReplacementChar {
			c = '?'
		}
		b.WriteRune(c)
	}
	return b.String()
}

// input remembers why a file could not be read, to tell it apart from a connection that ended.
type input struct {
	io.Reader
	err error
}

func (i *input) Read(p []byte) (int, error) {
	n, err := i.Reader.Read(p)
	if err != nil {
		i.err = err
	}
	return n, err
}

// statusError is an answer that is not a result.
type statusError struct {
	status int
	body   string
}

func (e *statusError) Error() string { return fmt.Sprintf("scanner: status %d: %q", e.status, e.body) }

// ask sends a request on a connection of its own, puts the answer into out, and returns how many bytes of the file were
// sent. There is no http.Client, because it often loses an answer that comes before the end of the file. This also follows no
// redirects, uses no proxy and unpacks nothing.
func (e *Engine) ask(ctx context.Context, method, path string, file io.Reader, size int64, out any) (sent int64, err error) {
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", e.address)
	if err != nil {
		return 0, &scanner.ConnectionError{Err: fmt.Errorf("scanner: %w", err)}
	}
	defer conn.Close() //nolint:errcheck // everything was read, or there is an error already
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	head := method + " " + path + " HTTP/1.1\r\nHost: " + e.host + "\r\nUser-Agent: packstation\r\nConnection: close\r\n"
	if file != nil {
		head += fmt.Sprintf("Content-Type: application/octet-stream\r\nContent-Length: %d\r\n", size)
	}
	_, err = io.WriteString(conn, head+"\r\n")
	if err == nil && file != nil {
		in := &input{Reader: file}
		sent, err = io.CopyN(conn, in, size)
		if in.err != nil && errors.Is(err, in.err) { // otherwise writing failed: the end of the file can come together with its last bytes
			if errors.Is(in.err, io.EOF) {
				in.err = io.ErrUnexpectedEOF
			}
			return sent, &scanner.InputError{Err: in.err} // closing the connection now tells the scanner that the file is not complete
		}
	}
	all := err == nil // written, which does not mean that the scanner has read it
	broken := func(err error) error {
		if ctx.Err() != nil {
			return fmt.Errorf("scanner: %w", context.Cause(ctx))
		}
		return &scanner.ConnectionError{Err: fmt.Errorf("scanner: %w", err), Sent: all}
	}

	// The scanner can answer before it has all of the file. Then sending fails, and the answer is still there.
	limited := &io.LimitedReader{R: conn, N: maxHeader}
	reader := bufio.NewReader(limited)
	res, readErr := http.ReadResponse(reader, &http.Request{Method: method})
	for readErr == nil && res.StatusCode < 200 && res.StatusCode != http.StatusSwitchingProtocols { // the real answer follows
		res, readErr = http.ReadResponse(reader, &http.Request{Method: method})
	}
	var body []byte
	if readErr == nil {
		defer res.Body.Close()    //nolint:errcheck // the connection is closed
		limited.N = 2 * maxAnswer // it can come in pieces, each with its length
		body, readErr = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	}
	var lost net.Error
	switch {
	case ctx.Err() != nil:
		return sent, broken(nil)
	case res != nil && res.StatusCode == http.StatusServiceUnavailable: // it is loading or busy, and the file is not the reason
		return sent, &scanner.ConnectionError{Err: fmt.Errorf("scanner: status 503: %q", printable(string(body), maxText))}
	case res != nil && res.StatusCode == http.StatusGatewayTimeout && file != nil:
		return sent, &scanner.TimeError{Err: fmt.Errorf("scanner: status 504: %q", printable(string(body), maxText))}
	case res != nil && res.StatusCode != http.StatusOK:
		return sent, &statusError{res.StatusCode, printable(string(body), maxText)}
	case readErr != nil && limited.N <= 0, len(body) > maxAnswer:
		return sent, errors.New("scanner: the answer is too long")
	case readErr != nil && (errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) || errors.As(readErr, &lost)):
		return sent, broken(cmp.Or(err, readErr))
	case readErr != nil:
		return sent, fmt.Errorf("scanner: not an answer in HTTP: %q", printable(readErr.Error(), maxText))
	}
	if err := jsonv2.Unmarshal(body, out, jsonv2.RejectUnknownMembers(true)); err != nil {
		return sent, fmt.Errorf("scanner: the answer breaks the rules: %s", printable(err.Error(), 2*maxText))
	}
	return sent, nil
}
