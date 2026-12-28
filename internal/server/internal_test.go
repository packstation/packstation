package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/pki"
)

// port is an internal port with TLS, and the public API with the same database.
type port struct {
	*testing.T
	public http.Handler
	db     *pgxpool.Pool // as its owner
	ca     *pki.CA
	url    string
	log    *lockedBuffer
	ahead  atomic.Int64 // how far the clock for certificates is ahead
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (p *port) now() time.Time        { return time.Now().Add(time.Duration(p.ahead.Load())) }
func (p *port) later(d time.Duration) { p.ahead.Add(int64(d)) }

func newPort(t *testing.T) *port {
	t.Helper()
	p := &port{T: t, log: &lockedBuffer{}}
	p.public, p.db, p.ca = newComponentAPI(t)
	h := InternalHandler(InternalOptions{DB: p.db, CA: p.ca, Log: slog.New(slog.NewTextHandler(p.log, nil)), Now: p.now})
	s := httptest.NewUnstartedServer(checkAgainst(t, loadFile(t, "../../api/internal.yaml"), h))
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	s.TLS = p.ca.ServerTLS(p.now, slog.New(slog.DiscardHandler))
	s.StartTLS()
	t.Cleanup(s.Close)
	p.url = s.URL
	return p
}

// worker is one that uses the port. Its certificate can be changed between requests.
type worker struct {
	*port
	id   string
	key  *mldsa.PrivateKey
	cert *tls.Certificate
}

func (p *port) request(key any) string {
	p.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		p.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func (p *port) key() *mldsa.PrivateKey {
	p.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		p.Fatal(err)
	}
	return key
}

// send makes a request on a new connection, with a certificate or without.
func (p *port) send(cert *tls.Certificate, method, path, body string) answer {
	p.Helper()
	if cert == nil {
		cert = &tls.Certificate{}
	}
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(p.ca.Certificate, func() (*tls.Certificate, error) { return cert, nil }, p.now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	return p.sendWith(tr, method, path, body)
}

func (p *port) sendWith(tr *http.Transport, method, path, body string) answer {
	p.Helper()
	r, err := http.NewRequestWithContext(p.Context(), method, p.url+path, strings.NewReader(body))
	if err != nil {
		p.Fatal(err)
	}
	res, err := tr.RoundTrip(r)
	if err != nil {
		p.Errorf("%s %s: %v", method, path, err)
		return answer{ResponseRecorder: httptest.NewRecorder()}
	}
	defer func() { _ = res.Body.Close() }()
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	data, _ := io.ReadAll(res.Body)
	for k, v := range res.Header {
		a.Header()[k] = v
	}
	a.WriteHeader(res.StatusCode)
	_, _ = a.Write(data)
	_ = json.Unmarshal(data, &a.body)
	return a
}

func (p *port) join(token string, key any) answer {
	p.Helper()
	return p.send(nil, "POST", "/internal/v1/join", fmt.Sprintf(`{"token":%q,"certificate_request":%q}`, token, p.request(key)))
}

func (p *port) certificate(a answer, key *mldsa.PrivateKey) *tls.Certificate {
	p.Helper()
	der, err := base64.StdEncoding.DecodeString(text(a, "certificate"))
	if err != nil {
		p.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		p.Fatalf("%v in %s", err, a.Body)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func (p *port) joined(name string) *worker {
	p.Helper()
	id, token := newWorker(p.T, p.public, name)
	w := &worker{port: p, id: id, key: p.key()}
	a := p.join(token, w.key)
	expect(p.T, "join "+name, a, 201, "")
	w.cert = p.certificate(a, w.key)
	return w
}

func (w *worker) again() {
	w.Helper()
	a := call(w.T, w.public, admin, "POST", components+"/"+w.id+"/join-token", "")
	expect(w.T, "new token", a, 201, "")
	a = w.join(text(a, "value"), w.key)
	expect(w.T, "join again", a, 201, "")
	w.cert = w.certificate(a, w.key)
}

// use shows a certificate. The request itself is wrong, so it changes nothing: 422 means that the certificate is good.
func (w *worker) use(what string, cert *tls.Certificate, want string) {
	w.Helper()
	status := 403
	if want == "" {
		status, want = 422, "invalid"
	}
	expect(w.T, what, w.send(cert, "POST", "/internal/v1/renew", `{"certificate_request":"eA=="}`), status, want)
}

func (w *worker) renew(cert *tls.Certificate) *tls.Certificate {
	w.Helper()
	a := w.send(cert, "POST", "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key)))
	expect(w.T, "renew", a, 201, "")
	return w.certificate(a, w.key)
}

func (p *port) events(action string) (all []audit.Event) {
	p.Helper()
	all, err := audit.List(p.Context(), p.db, audit.Filter{Action: action}, nil, 50)
	if err != nil {
		p.Fatal(err)
	}
	return all
}

func TestInternalRoutes(t *testing.T) {
	doc := loadFile(t, "../../api/internal.yaml")
	served := map[string]string{}
	for _, r := range (&internal{}).routes() {
		who := strings.Join(r.kinds, " ")
		if r.joining != nil {
			who = "none"
		}
		if who == "" || (r.joining == nil) == (r.handler == nil) || r.joining != nil && len(r.kinds) > 0 {
			t.Errorf("%s does not say who may use it", r.pattern)
		}
		if r.handler != nil && r.action == "" {
			t.Errorf("%s has no name for the audit trail", r.pattern)
		}
		served[r.pattern] = who
	}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			var who []string
			list, _ := op.Extensions["x-components"].([]any)
			for _, kind := range list {
				who = append(who, kind.(string))
			}
			pattern := method + " " + path
			if got := served[pattern]; got == "" || got != strings.Join(who, " ") {
				t.Errorf("%s: %q may use it, the contract says %q", pattern, got, who)
			}
			delete(served, pattern)
		}
	}
	if len(served) > 0 {
		t.Errorf("not in the contract: %v", served)
	}
}

func TestPortsAreSeparate(t *testing.T) {
	p := newPort(t)
	for _, r := range (&internal{}).routes() {
		method, path, _ := strings.Cut(r.pattern, " ")
		r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		r.Header.Set("Authorization", "Bearer "+admin)
		w := httptest.NewRecorder()
		Handler(Options{DB: p.db, CA: p.ca, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)}).ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Errorf("public port, %s: %d", path, w.Code)
		}
	}
	h := InternalHandler(InternalOptions{DB: p.db, CA: p.ca, Log: slog.New(slog.DiscardHandler)})
	for _, r := range append((&api{}).routes(), route{pattern: "GET /"}, route{pattern: "GET /files"}) {
		method, path, _ := strings.Cut(r.pattern, " ")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, strings.ReplaceAll(path, "{id}", "x_1"), nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("internal port, %s: %d", r.pattern, w.Code)
		}
	}
}

func TestJoin(t *testing.T) {
	p := newPort(t)
	id, token := newWorker(t, p.public, "scan-1")
	key := p.key()
	a := p.join(token, key)
	expect(t, "join", a, 201, "")
	if a.body["component_id"] != id || a.body["kind"] != "worker" || a.body["name"] != "scan-1" || fmt.Sprint(a.body["scanners"]) != "[clamav]" {
		t.Errorf("joined: %s", a.Body)
	}
	w := &worker{port: p, id: id, key: key, cert: p.certificate(a, key)}
	w.use("the new certificate", w.cert, "")

	c := call(t, p.public, admin, "GET", components+"/"+id, "").body
	end, _ := time.Parse(time.RFC3339, fmt.Sprint(c["certificate_expires_at"]))
	if c["state"] != "joined" || c["join_token_expires_at"] != nil || c["joined_at"] == nil || !end.Equal(w.cert.Leaf.NotAfter) || c["last_used_from"] != "127.0.0.1" || c["last_used_at"] == nil {
		t.Errorf("the API shows %v", c)
	}
	// The time of the last request is written once a minute, and not for each one.
	for _, tt := range []struct {
		ago  string
		want bool
	}{{"50 seconds", false}, {"70 seconds", true}} {
		var before, after time.Time
		if err := p.db.QueryRow(t.Context(), "UPDATE components SET used_at = now() - $1::text::interval RETURNING used_at", tt.ago).Scan(&before); err != nil {
			t.Fatal(err)
		}
		w.use("again", w.cert, "")
		if err := p.db.QueryRow(t.Context(), "SELECT used_at FROM components").Scan(&after); err != nil || after.After(before) != tt.want {
			t.Errorf("a request %s after the last one: %s, then %s (%v)", tt.ago, before, after, err)
		}
	}
	e := p.events("component.join")
	if len(e) != 1 || e[0].Actor != (audit.Actor{Type: audit.Worker, ID: id, Name: "scan-1"}) || e[0].Details["component_id"] != id || e[0].IP != "127.0.0.1" {
		t.Errorf("events: %+v", e)
	}
	if strings.Contains(p.log.String()+dump(t, p.db), token) {
		t.Error("the token is in the log or the database")
	}
}

func TestJoinTokenRefused(t *testing.T) {
	p := newPort(t)
	used, usedToken := newWorker(t, p.public, "used")
	expect(t, "first use", p.join(usedToken, p.key()), 201, "")
	replaced, replacedToken := newWorker(t, p.public, "replaced")
	expect(t, "replace", call(t, p.public, admin, "POST", components+"/"+replaced+"/join-token", ""), 201, "")
	removed, removedToken := newWorker(t, p.public, "removed")
	expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+removed, ""), 204, "")
	expired, expiredToken := newWorker(t, p.public, "expired")
	if _, err := p.db.Exec(t.Context(), "UPDATE join_tokens SET expires_at = now() WHERE component_id = $1", expired); err != nil {
		t.Fatal(err)
	}
	var first string
	for _, tt := range []struct{ token, component, reason string }{
		{usedToken, used, "used before"}, {replacedToken, replaced, "replaced"}, {removedToken, removed, "removed"}, {expiredToken, expired, "has expired"},
		{"pkj_unknown", "", "not known"}, {"", "", "not known"},
	} {
		before := len(p.log.String())
		a := p.join(tt.token, p.key())
		expect(t, tt.reason, a, 403, "join_refused")
		if first == "" {
			first = text(a, "message")
		}
		if text(a, "message") != first {
			t.Errorf("%s: the answer tells why: %s", tt.reason, a.Body)
		}
		if line := p.log.String()[before:]; !strings.Contains(line, "level=WARN") || !strings.Contains(line, tt.reason) || !strings.Contains(line, "component_id="+tt.component) {
			t.Errorf("%s: the log has %q", tt.reason, line)
		}
	}
	if n := len(p.events("component.join")); n != 1 {
		t.Errorf("%d joins are recorded, want 1", n)
	}
}

func TestOneTokenJoinsOnce(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if p.join(token, p.key()).Code == 201 {
				ok.Add(1)
			}
		})
	}
	if wg.Wait(); ok.Load() != 1 {
		t.Errorf("%d joined with one token", ok.Load())
	}
}

func TestInvalidJoin(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "ECDSA", p.join(token, ec), 422, "invalid")
	send := func(body string) answer { return p.send(nil, "POST", "/internal/v1/join", body) }
	expect(t, "no request", send(fmt.Sprintf(`{"token":%q}`, token)), 422, "invalid")
	expect(t, "not base64", send(fmt.Sprintf(`{"token":%q,"certificate_request":"?"}`, token)), 422, "invalid")
	expect(t, "another field", send(`{"name":"x"}`), 422, "invalid")
	expect(t, "too large", send(`{"token":"`+strings.Repeat("x", 32<<10)+`"}`), 413, "too_large")
	expect(t, "the token still works", p.join(token, p.key()), 201, "")
}

func TestTooManyJoins(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	h := InternalHandler(InternalOptions{DB: p.db, CA: p.ca, Log: slog.New(slog.DiscardHandler), Now: p.now})
	request := p.request(p.key())
	join := func(token, ip string) answer {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/internal/v1/join", strings.NewReader(fmt.Sprintf(`{"token":%q,"certificate_request":%q}`, token, request)))
		r.RemoteAddr = ip + ":1"
		a := answer{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(a.ResponseRecorder, r)
		_ = json.Unmarshal(a.Body.Bytes(), &a.body)
		return a
	}
	for range 100 {
		expect(t, "guess", join("pkj_x", "192.0.2.1"), 403, "join_refused")
	}
	a := join(token, "192.0.2.1")
	expect(t, "after 100 guesses", a, 429, "too_many_attempts")
	if a.Header().Get("Retry-After") != "5" {
		t.Errorf("Retry-After: %q", a.Header().Get("Retry-After"))
	}
	for range 99 {
		expect(t, "guess", join("pkj_x", "192.0.2.2"), 403, "join_refused")
	}
	expect(t, "from another network", join(token, "192.0.2.2"), 201, "")
	expect(t, "a join that worked does not count", join("pkj_x", "192.0.2.2"), 403, "join_refused")
	expect(t, "after 100 guesses there", join("pkj_x", "192.0.2.2"), 429, "too_many_attempts")
}

func TestWithoutACertificate(t *testing.T) {
	p := newPort(t)
	expect(t, "none", p.send(nil, "POST", "/internal/v1/renew", "{}"), 403, "certificate_required")
	w := p.joined("scan-1")
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(p.ca.Certificate, func() (*tls.Certificate, error) { return w.cert, nil }, p.now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	expect(t, "valid", p.sendWith(tr, "POST", "/internal/v1/renew", "{}"), 422, "invalid")
	p.later(pki.Lifetime + time.Minute)
	expect(t, "expired on an open connection", p.sendWith(tr, "POST", "/internal/v1/renew", "{}"), 403, "certificate_required")
	w.again()
	w.use("joined again", w.cert, "")
}

func TestRenewCertificate(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	first := w.cert
	p.later(20 * 24 * time.Hour)
	lost, second := w.renew(first), w.renew(first)
	w.use("a renewal whose answer was lost", lost, "certificate_replaced")
	w.use("the first, before the second is used", first, "")
	w.use("the second", second, "")
	c := call(t, p.public, admin, "GET", components+"/"+w.id, "").body
	if end, _ := time.Parse(time.RFC3339, fmt.Sprint(c["certificate_expires_at"])); !end.Equal(second.Leaf.NotAfter) {
		t.Errorf("the API shows the end %v, want %v", end, second.Leaf.NotAfter)
	}
	w.use("the first, within ten minutes", first, "")
	expect(t, "the first cannot be renewed any more", w.send(first, "POST", "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key))), 403, "certificate_replaced")
	p.later(10 * time.Minute)
	before := len(p.log.String())
	for range 3 {
		w.use("the first, after ten minutes", first, "certificate_replaced")
	}
	if n := strings.Count(p.log.String()[before:], "component_id="+w.id); n != 3 {
		t.Errorf("the log has %d of 3 attempts", n)
	}
	e := p.events("component.connect")
	if len(e) != 1 || e[0].Result != audit.Refused || e[0].Actor.ID != w.id || e[0].Details["reason"] != "replaced_certificate" || e[0].Details["component_id"] != w.id {
		t.Errorf("recorded: %+v", e)
	}
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET refused_at = refused_at - interval '61 minutes'"); err != nil {
		t.Fatal(err)
	}
	w.use("an hour later", first, "certificate_replaced")
	if e := p.events("component.connect"); len(e) != 2 {
		t.Errorf("recorded %d times, want 2", len(e))
	}
	w.use("the second", second, "")
}

// Many requests start with the new certificate at once.
func TestFirstUseAtTheSameTime(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	second := w.renew(w.cert)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { w.use("second", second, "") })
		wg.Go(func() { w.use("first", w.cert, "") })
	}
	wg.Wait()
}

func TestJoinAgainEndsCertificates(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	first := w.cert
	w.again()
	w.use("from before", first, "certificate_replaced")
	w.use("the new one", w.cert, "")
}

func TestRemovedComponent(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	tr := &http.Transport{TLSClientConfig: pki.ClientTLS(p.ca.Certificate, func() (*tls.Certificate, error) { return w.cert, nil }, p.now), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	expect(t, "before", p.sendWith(tr, "POST", "/internal/v1/renew", "{}"), 422, "invalid")
	expect(t, "remove", call(t, p.public, admin, "DELETE", components+"/"+w.id, ""), 204, "")
	expect(t, "on the open connection", p.sendWith(tr, "POST", "/internal/v1/renew", "{}"), 403, "not_registered")
	other := p.joined("scan-1")
	w.use("another component has its name", w.cert, "not_registered")
	other.use("the other one", other.cert, "")
}

func TestKindOfAComponent(t *testing.T) {
	p := newPort(t)
	w := p.joined("edge")
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET kind = 'proxy', scanners = '{}'"); err != nil {
		t.Fatal(err)
	}
	w.use("a proxy", w.cert, "forbidden")
	e := p.events("component.renew")
	if len(e) != 1 || e[0].Result != audit.Refused || e[0].Actor != (audit.Actor{Type: audit.Proxy, ID: w.id, Name: "edge"}) {
		t.Errorf("recorded: %+v", e)
	}
}

// The database is from a backup, and the component has renewed its certificate since then.
func TestCertificateAfterARestore(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(context.WithoutCancel(t.Context()), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var backup []byte
	if err := p.db.QueryRow(t.Context(), "SELECT certificates FROM components").Scan(&backup); err != nil {
		t.Fatal(err)
	}
	second := w.renew(w.cert)
	w.use("second", second, "")
	exec("UPDATE components SET certificates = $1::jsonb || '{\"last\": 1001, \"forgotten_after\": 1, \"forgotten_to\": 1001}'", string(backup))
	w.use("second, after the restore", second, "")
	p.later(10 * time.Minute)
	w.use("the one from the backup", w.cert, "certificate_replaced")
	third := w.renew(second)
	w.use("third", third, "")
	w.again()
	for i, old := range []*tls.Certificate{second, third} {
		w.use(fmt.Sprint("old one ", i), old, "certificate_replaced")
	}
}

func TestInternalPortWithoutDatabase(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	p.db.Close()
	a := w.send(w.cert, "POST", "/internal/v1/renew", "{}")
	if !slices.Contains([]int{500, 503}, a.Code) {
		t.Errorf("answered %d: %s", a.Code, a.Body)
	}
}
