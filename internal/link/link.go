// Package link connects a component to the internal port of Central Packstation. It joins with a token, keeps the
// certificate on the disk and renews it.
package link

import (
	"bytes"
	"cmp"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/pki"
)

const (
	callTime  = 30 * time.Second // for a request that is answered at once
	maxAnswer = 1 << 20
)

var (
	checkEvery = time.Hour   // whether the certificate has to be renewed. The computer can have slept.
	firstRetry = time.Minute // after a failed renewal. It doubles up to checkEvery.
)

// Options say where Central Packstation is.
type Options struct {
	URL   string // of the internal port, for example https://packstation.internal:9443
	Dir   string // for the certificate and its key
	Token string // to join. It is used once and can stay here afterwards.
	Log   *slog.Logger
	Now   func() time.Time // nil: the clock
}

// Error is an answer of Central Packstation that is not a success.
type Error struct {
	Status        int    `json:"-"`
	Code          string `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation_id"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s (%s, correlation ID %s)", e.Message, e.Code, e.CorrelationID)
}

// Link is a component that has joined.
type Link struct {
	url, file string
	dir       *os.File // locked
	log       *slog.Logger
	now       func() time.Time

	mu    sync.Mutex
	state *state
	tr    *http.Transport // its connections show the certificate in state, or the one before for a while
}

// Host returns the host and the port in the URL of Central Packstation.
func Host(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return "", errors.New("the URL of Central Packstation must look like https://packstation.internal:9443")
	}
	return net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "443")), nil
}

// Open reads the certificate from the disk. Without one, or with a new token, it joins first.
func Open(ctx context.Context, o Options) (*Link, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	host, err := Host(o.URL)
	if err != nil {
		return nil, err
	}
	l := &Link{url: "https://" + host, file: filepath.Join(o.Dir, File), log: o.Log, now: o.Now}
	if l.dir, err = lock(o.Dir); err != nil {
		return nil, err
	}
	if err := l.start(ctx, o); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

// lock makes sure that no other process uses the directory. Two of them would replace each other's certificate.
func lock(path string) (*os.File, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.Open(path) // #nosec G304 -- the operator names the directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a descriptor is small
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errors.New("another process uses this directory: every worker needs its own")
		}
		return nil, errors.Join(fmt.Errorf("%s: %w", path, err), dir.Close())
	}
	return dir, nil
}

// Close lets another process use the directory.
func (l *Link) Close() error {
	if l.tr != nil {
		l.tr.CloseIdleConnections()
	}
	return l.dir.Close()
}

func (l *Link) start(ctx context.Context, o Options) (err error) {
	l.state, err = load(l.file)
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err // it does not join again: the token would be lost, and the reason too
	case err != nil && o.Token == "":
		return fmt.Errorf("%s does not exist, and there is no join token", l.file)
	case err != nil || o.Token != "" && !bytes.Equal(l.state.Token, hashOf(o.Token)):
		if l.state, err = l.join(ctx, o.Token); err != nil {
			return fmt.Errorf("join: %w", err)
		}
		o.Log.Info("joined", "component_id", l.state.ID, "name", l.state.Name, "certificate_expires", l.state.cert.Leaf.NotAfter)
	}
	l.tr = l.transport(pki.ClientTLS(l.state.ca, l.certificate, l.now))
	return nil
}

// Name returns the name of the component.
func (l *Link) Name() string { return l.current().Name }

// Scanners returns the scanners that the component is registered for.
func (l *Link) Scanners() []string { return slices.Clone(l.current().Scanners) }

// Expires returns when the certificate ends.
func (l *Link) Expires() time.Time { return l.current().cert.Leaf.NotAfter }

func (l *Link) current() *state {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

func (l *Link) certificate() (*tls.Certificate, error) {
	cert := l.current().cert
	if !l.now().Before(cert.Leaf.NotAfter) {
		return nil, fmt.Errorf("the certificate has expired on %s: create a new join token", cert.Leaf.NotAfter.Format(time.DateOnly))
	}
	return cert, nil
}

// transport ignores the proxy in the environment: it could not open these connections anyway.
func (l *Link) transport(c *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig: c, ForceAttemptHTTP2: true, TLSHandshakeTimeout: callTime, IdleConnTimeout: 90 * time.Second,
		// Without a ping, all requests would go on using a connection that a firewall has dropped.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 15 * time.Second},
	}
}

// Call sends a request with a body as JSON, and reads the answer into out. Both can be nil. An answer without content
// (204) leaves out as it is. The error is an *Error if Central Packstation has answered.
func (l *Link) Call(ctx context.Context, method, path string, in, out any) error {
	return l.call(ctx, l.connections(), method, path, in, out)
}

// Get returns the content at a path. Reading it has no time limit except ctx.
func (l *Link) Get(ctx context.Context, path string) (io.ReadCloser, error) {
	a, err := l.do(ctx, l.connections(), http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	return a.Body, nil
}

func (l *Link) connections() *http.Transport {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tr
}

func (l *Link) call(ctx context.Context, tr *http.Transport, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	a, err := l.do(ctx, tr, method, path, in)
	if err != nil {
		return err
	}
	defer func() { _ = a.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer))
	if err != nil || out == nil || a.StatusCode == http.StatusNoContent {
		return err
	}
	if err := json.Unmarshal(content, out); err != nil {
		return fmt.Errorf("the answer of Central Packstation: %w", err)
	}
	return nil
}

// do returns the answer to a request if it is a success. The caller closes its body.
func (l *Link) do(ctx context.Context, tr *http.Transport, method, path string, in any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		content, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(content)
	}
	r, err := http.NewRequestWithContext(ctx, method, l.url+path, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	a, err := tr.RoundTrip(r) // not a client, which would follow a redirect
	if err != nil || a.StatusCode/100 == 2 {
		return a, err
	}
	defer func() { _ = a.Body.Close() }()
	content, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer))
	if err != nil {
		return nil, err
	}
	e := &Error{}
	if json.Unmarshal(content, e) != nil || e.Code == "" {
		return nil, fmt.Errorf("status %d from Central Packstation", a.StatusCode)
	}
	e.Status = a.StatusCode
	return nil, e
}

func (l *Link) join(ctx context.Context, token string) (*state, error) {
	fingerprint, err := component.TokenCA(token)
	if err != nil {
		return nil, err
	}
	// Before the token is used up, find out whether the certificate can be stored.
	if err := pki.ReplacePrivate(l.file+".test", nil); err != nil {
		return nil, err
	}
	if err := os.Remove(l.file + ".test"); err != nil {
		return nil, err
	}
	var ca *x509.Certificate
	settings := pki.JoinTLS(fingerprint, l.now)
	check := settings.VerifyConnection
	settings.VerifyConnection = func(s tls.ConnectionState) error {
		if err := check(s); err != nil {
			return err
		}
		ca = s.PeerCertificates[1]
		return nil
	}
	tr := l.transport(settings)
	defer tr.CloseIdleConnections()
	key, request, err := newKey()
	if err != nil {
		return nil, err
	}
	var answer struct {
		ID          string   `json:"component_id"`
		Name        string   `json:"name"`
		Scanners    []string `json:"scanners"`
		Certificate []byte   `json:"certificate"`
	}
	if err := l.call(ctx, tr, http.MethodPost, "/internal/v1/join", map[string]any{"token": token, "certificate_request": request}, &answer); err != nil {
		return nil, err
	}
	s := &state{ID: answer.ID, Name: answer.Name, Scanners: answer.Scanners, Token: hashOf(token), CA: ca.Raw, Certificate: answer.Certificate, Key: key}
	if err := s.parse(); err != nil {
		return nil, err
	}
	return s, s.save(l.file)
}

func newKey() (private, request []byte, err error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	if private, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		return nil, nil, err
	}
	request, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	return private, request, err
}

// Run renews the certificate in time, until ctx ends.
func (l *Link) Run(ctx context.Context) {
	retry := firstRetry
	for {
		wait := checkEvery
		if err := l.Renew(ctx); err != nil && ctx.Err() == nil {
			l.log.Error("cannot renew the certificate", "error", err, "certificate_expires", l.current().cert.Leaf.NotAfter)
			wait = retry
			retry = min(2*retry, checkEvery)
		} else {
			retry = firstRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Renew gets the next certificate if it is time for that. If the answer is lost, or the process ends before it is
// stored, the current certificate still works and can be renewed again.
func (l *Link) Renew(ctx context.Context) error {
	old := l.current()
	end := old.cert.Leaf.NotAfter
	if old.ca.NotAfter.Before(end) { // the CA has got another certificate since the last renewal, and this brings it
		end = old.ca.NotAfter
	}
	if l.now().Before(end.Add(-pki.RenewBefore)) {
		return nil
	}
	if _, err := l.certificate(); err != nil { // a connection that is still open would hide the reason
		return err
	}
	key, request, err := newKey()
	if err != nil {
		return err
	}
	next := *old
	next.Key = key
	var answer struct {
		Certificate []byte `json:"certificate"`
		CA          []byte `json:"ca"`
	}
	if err := l.Call(ctx, http.MethodPost, "/internal/v1/renew", map[string]any{"certificate_request": request}, &answer); err != nil {
		return err
	}
	next.Certificate = answer.Certificate
	// The certificate of the CA ends too, and Central Packstation may have the next one. Another CA is never taken.
	if ca, err := x509.ParseCertificate(answer.CA); err == nil && pki.Same(ca, old.ca) {
		next.CA = ca.Raw
	}
	if err := next.parse(); err != nil {
		return err
	}
	if err := next.save(l.file); err != nil { // before its first use, which ends the current one
		return err
	}
	l.mu.Lock()
	before := l.tr
	l.state, l.tr = &next, l.transport(pki.ClientTLS(next.ca, l.certificate, l.now))
	l.mu.Unlock()
	before.CloseIdleConnections() // the others end with their requests
	l.log.Info("certificate renewed", "certificate_expires", next.cert.Leaf.NotAfter, "ca_expires", next.ca.NotAfter)
	return nil
}
