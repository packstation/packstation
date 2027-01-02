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
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/link"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
)

// port is an internal port with TLS, and the public API with the same database.
type port struct {
	*testing.T
	public     http.Handler
	db         *pgxpool.Pool // as its owner, for the tests
	users      *pgxpool.Pool // of the public port
	own        *pgxpool.Pool // of the internal port
	store      storage.Store
	dir        string        // of the store
	scanTime   time.Duration // the longest time for a scan
	checkEvery time.Duration // how often a download checks its job; not at all if a test does not set it
	ca         *pki.CA
	url        string
	address    string           // for the next start. Empty: any free port.
	server     *httptest.Server // the one that start has opened last
	links      []*link.Link     // of the workers
	log        *lockedBuffer
	ahead      atomic.Int64 // how far the clock for certificates is ahead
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
	p := &port{T: t, log: &lockedBuffer{}, scanTime: 30 * time.Minute, checkEvery: time.Hour}
	p.public, p.users, p.db, p.ca = newPublicPort(t)
	var err error
	if p.own, err = database.Reserve(t.Context(), p.users, InternalConns); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.own.Close)
	p.dir = t.TempDir()
	if p.store, err = filesystem.New(p.dir); err != nil {
		t.Fatal(err)
	}
	p.policy("clamav", "48h")
	p.start()
	return p
}

// direct is the header of requests whose answer is not checked against the contract: the check needs all of it first,
// so the handler would never see a slow or a lost connection.
const direct = "X-Test-Direct"

// start opens the port with the CA that p has now.
func (p *port) start() {
	t := p.T
	t.Helper()
	h := InternalHandler(InternalOptions{
		DB: p.own, CA: p.ca, Log: slog.New(slog.NewTextHandler(p.log, nil)), Now: p.now, Store: p.store,
		Jobs:       queue.Config{Hold: 5 * time.Minute, MaxScanTime: p.scanTime, Attempts: 3},
		checkEvery: p.checkEvery,
	})
	checked := checkAgainst(t, loadFile(t, "../../api/internal.yaml"), h)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(direct) != "" {
			h.ServeHTTP(w, r)
			return
		}
		checked.ServeHTTP(w, r)
	}))
	s.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	if p.address != "" {
		_ = s.Listener.Close()
		var err error
		if s.Listener, err = (&net.ListenConfig{}).Listen(t.Context(), "tcp", p.address); err != nil {
			t.Fatal(err)
		}
	}
	s.TLS = p.ca.ServerTLS(p.now, slog.New(slog.DiscardHandler))
	s.StartTLS()
	t.Cleanup(s.Close)
	p.url, p.server = s.URL, s
}

// restart closes the port and opens it with the certificate and key of another CA, at the address that the workers know.
func (p *port) restart(ca *pki.CA) {
	p.Helper()
	address := p.server.Listener.Addr().String()
	p.server.Close()
	for _, l := range p.links {
		_ = l.Close() // or its next request could go into a connection that the server has just closed
	}
	*p.ca = *ca // the public port creates join tokens with it
	p.address = address
	p.start()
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
	inContact := func(when string, want bool) {
		t.Helper()
		one := call(t, p.public, admin, "GET", components+"/"+id, "").body["in_contact"]
		all := call(t, p.public, admin, "GET", components, "").body["items"].([]any)[0].(map[string]any)["in_contact"]
		if one != want || all != want {
			t.Errorf("%s: in contact is %v, in the list %v, want %v", when, one, all, want)
		}
	}
	inContact("before the first request", true)
	w.use("the new certificate", w.cert, "")

	c := call(t, p.public, admin, "GET", components+"/"+id, "").body
	end, _ := time.Parse(time.RFC3339, fmt.Sprint(c["certificate_expires_at"]))
	if c["state"] != "joined" || c["join_token_expires_at"] != nil || c["joined_at"] == nil || !end.Equal(w.cert.Leaf.NotAfter) || c["last_used_from"] != "127.0.0.1" || c["last_used_at"] == nil {
		t.Errorf("the API shows %v", c)
	}
	for ago, want := range map[string]bool{"170 seconds": true, "181 seconds": false} {
		if _, err := p.db.Exec(t.Context(), "UPDATE components SET used_at = now() - $1::text::interval", ago); err != nil {
			t.Fatal(err)
		}
		inContact("last request "+ago+" ago", want)
	}
	// This is what a worker sends during a long test or pause.
	expect(t, "no job", p.send(w.cert, "POST", jobs, `{"scanners":[{"name":"clamav","works":false}]}`), 204, "")
	inContact("without a scanner that works", true)
	// A job that is lost is contact too.
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET used_at = now() - interval '181 seconds'"); err != nil {
		t.Fatal(err)
	}
	expect(t, "a lost job", p.send(w.cert, "POST", jobs+"/job_1/attempts/1/extend", ""), 409, "not_held")
	inContact("after a lost job", true)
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

// post sends a request that can wait for something, and says later what the answer was.
func (p *port) post(ctx context.Context, cert *tls.Certificate, path, body string) <-chan answer {
	if cert == nil {
		cert = &tls.Certificate{}
	}
	done := make(chan answer, 1)
	go func() {
		tr := &http.Transport{TLSClientConfig: pki.ClientTLS(p.ca.Certificate, func() (*tls.Certificate, error) { return cert, nil }, p.now), ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		a := answer{ResponseRecorder: httptest.NewRecorder()}
		r, _ := http.NewRequestWithContext(ctx, "POST", p.url+path, strings.NewReader(body))
		if res, err := tr.RoundTrip(r); err != nil {
			if ctx.Err() == nil {
				p.Errorf("%s: %v", path, err)
			}
		} else {
			a.WriteHeader(res.StatusCode)
			_, _ = io.Copy(a, res.Body)
			_ = res.Body.Close()
			a.Header().Set("Retry-After", res.Header.Get("Retry-After"))
			_ = json.Unmarshal(a.Body.Bytes(), &a.body)
		}
		done <- a
	}()
	return done
}

// eventually waits until something is true.
func (p *port) eventually(what string, is func() bool) {
	p.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			p.Fatalf("not in time: %s", what)
		}
	}
}

// hold locks all components until the returned function is called.
func (p *port) hold(change string) (release func()) {
	p.Helper()
	ctx := context.WithoutCancel(p.Context())
	tx, err := p.db.Begin(ctx)
	if err == nil {
		_, err = tx.Exec(ctx, "SELECT FROM components FOR UPDATE")
	}
	if err == nil && change != "" {
		_, err = tx.Exec(ctx, change)
	}
	if err != nil {
		p.Fatal(err)
	}
	p.Cleanup(func() { _ = tx.Rollback(ctx) }) // if the test ends early, the server can still stop
	return func() {
		p.Helper()
		if err := tx.Commit(ctx); err != nil {
			p.Fatal(err)
		}
	}
}

// waiting counts the statements that wait for a lock. It has a connection of its own, as the user of the server: others
// do not see what its statements wait for.
func (p *port) waiting() (n int) {
	p.Helper()
	conn, err := pgx.ConnectConfig(p.Context(), p.users.Config().ConnConfig)
	if err != nil {
		p.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(p.Context())) }()
	if err := conn.QueryRow(p.Context(), "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").Scan(&n); err != nil {
		p.Fatal(err)
	}
	return n
}

func TestManyJoins(t *testing.T) {
	p := newPort(t)
	const workers = 12
	var bodies []string
	for i := range workers {
		_, token := newWorker(t, p.public, fmt.Sprint("scan-", i))
		bodies = append(bodies, fmt.Sprintf(`{"token":%q,"certificate_request":%q}`, token, p.request(p.key())))
	}
	release := p.hold("")
	var answers []<-chan answer
	for _, b := range bodies[1:] {
		answers = append(answers, p.post(t.Context(), nil, "/internal/v1/join", b))
	}
	p.eventually("the first joins", func() bool { return p.waiting() >= maxJoins })
	ctx, hangUp := context.WithCancel(t.Context())
	gone := p.post(ctx, nil, "/internal/v1/join", bodies[0])
	time.Sleep(200 * time.Millisecond)
	if n := p.waiting(); n != maxJoins {
		t.Errorf("%d joins use the database, not %d", n, maxJoins)
	}
	if n := p.own.Stat().AcquiredConns(); n > maxJoins {
		t.Errorf("%d connections are in use", n)
	}
	hangUp()
	<-gone
	time.Sleep(50 * time.Millisecond) // until the server knows
	release()
	for i, a := range answers {
		expect(t, fmt.Sprint("join ", i+1), <-a, 201, "")
	}
	expect(t, "the one that hung up did not use its token", <-p.post(t.Context(), nil, "/internal/v1/join", bodies[0]), 201, "")
}

// The components wait for something in the database with every connection they have. Users do not notice.
func TestUsersDoNotWaitForComponents(t *testing.T) {
	p := newPort(t)
	var workers []*worker
	for i := range InternalConns + 2 {
		w := p.joined(fmt.Sprint("scan-", i))
		w.use("before", w.cert, "")
		workers = append(workers, w)
	}
	release := p.hold("")
	var renewals []<-chan answer
	for _, w := range workers {
		renewals = append(renewals, p.post(t.Context(), w.cert, "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key))))
	}
	p.eventually("all connections in use", func() bool { return p.waiting() == InternalConns })
	start := time.Now()
	for range 20 {
		expect(t, "a user", call(t, p.public, admin, "GET", components, ""), 200, "")
	}
	// If they waited for a connection, that would be until the components give up, after signInTimeout.
	if d := time.Since(start); d > signInTimeout/2 {
		t.Errorf("20 requests of a user took %s", d)
	}
	release()
	for i, r := range renewals {
		expect(t, fmt.Sprint("renewal ", i), <-r, 201, "")
	}
}

func TestWrongTokensDoNotKeepOthersOut(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	key := p.key()
	for range 150 {
		expect(t, "guess", p.join("pkj_x", key), 403, "join_refused")
	}
	if n := strings.Count(p.log.String(), "component refused"); n != maxLines {
		t.Errorf("%d lines in the log, not %d", n, maxLines)
	}
	expect(t, "the right token", p.join(token, key), 201, "")
	for range maxLines + 5 {
		expect(t, "the same token again", p.join(token, key), 403, "join_refused")
	}
	if n := strings.Count(p.log.String(), "it was used before"); n != maxLines {
		t.Errorf("%d refusals of a known token are in the log, not %d", n, maxLines)
	}
}

func TestFewLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := &lockedBuffer{}
		f := fewLines{log: slog.New(slog.NewTextHandler(out, nil)), of: "known"}
		lines := func(want int, last string) {
			t.Helper()
			all := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(all) != want || !strings.Contains(all[len(all)-1], last) {
				t.Errorf("%d lines, not %d. The last one is %s", len(all), want, all[len(all)-1])
			}
		}
		for range 100 {
			f.warn("refused")
		}
		lines(60, "refused")
		time.Sleep(time.Minute + time.Second)
		lines(61, "about=known left_out=40")
		for range 60 {
			f.warn("refused")
		}
		time.Sleep(2 * time.Minute)
		lines(121, "refused")
	})
}

func TestOneRenewalAtATime(t *testing.T) {
	p := newPort(t)
	w, other := p.joined("scan-1"), p.joined("scan-2")
	previous := w.cert
	w.cert = w.renew(previous)
	w.use("before", w.cert, "") // the first request of a minute is recorded, which would wait for the lock
	other.use("before", other.cert, "")
	body := fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key))
	release := p.hold("")
	first := p.post(t.Context(), w.cert, "/internal/v1/renew", body)
	p.eventually("a renewal", func() bool { return p.waiting() == 1 })
	second := <-p.post(t.Context(), w.cert, "/internal/v1/renew", body)
	expect(t, "a second one", second, 429, "too_many_attempts")
	if got := second.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After: %q", got)
	}
	others := p.post(t.Context(), other.cert, "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, other.request(other.key)))
	p.eventually("the renewal of another component", func() bool { return p.waiting() == 2 })
	// A copy of an older certificate cannot keep the component from renewing, and the other way round.
	copied := p.post(t.Context(), previous, "/internal/v1/renew", body)
	p.eventually("the renewal with another certificate", func() bool { return p.waiting() == 3 })
	release()
	expect(t, "the copy", <-copied, 403, "certificate_replaced")
	expect(t, "the first one", <-first, 201, "")
	expect(t, "the other component", <-others, 201, "")
	w.renew(w.cert)
}

func TestRemovedWhileRenewing(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	w.use("before", w.cert, "")
	release := p.hold("UPDATE components SET removed_at = now()")
	renewal := p.post(t.Context(), w.cert, "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key)))
	p.eventually("the renewal", func() bool { return p.waiting() == 1 })
	release()
	expect(t, "renew", <-renewal, 403, "not_registered")
	if _, refused, _ := strings.Cut(p.log.String(), "component refused"); !strings.Contains(refused, w.id) {
		t.Errorf("the log does not name the component: %s", p.log)
	}
}

// The previous certificate still works for a while, but it cannot be renewed: that can be a copy.
func TestRenewalWithThePreviousCertificate(t *testing.T) {
	p := newPort(t)
	w := p.joined("scan-1")
	second := w.renew(w.cert)
	w.use("second", second, "")
	w.use("the previous one", w.cert, "")
	for range 2 {
		a := w.send(w.cert, "POST", "/internal/v1/renew", fmt.Sprintf(`{"certificate_request":%q}`, w.request(w.key)))
		expect(t, "renew the previous one", a, 403, "certificate_replaced")
	}
	if n := strings.Count(p.log.String(), "component refused"); n != 2 {
		t.Errorf("%d refusals in the log", n)
	}
	e := p.events("component.connect")
	if len(e) != 1 || e[0].Result != audit.Refused || e[0].Actor.ID != w.id || e[0].Details["reason"] != "replaced_certificate" {
		t.Errorf("recorded: %+v", e) // once an hour
	}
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
	identify := func(what string, cert *tls.Certificate) { // a renewal would allow only one at a time
		state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}, VerifiedChains: [][]*x509.Certificate{{cert.Leaf, p.ca.Certificate}}}
		identity, leaf, err := pki.Component(state, p.now())
		if err == nil {
			_, err = component.Identify(t.Context(), p.own, p.ca, component.Shown{Identity: identity, Certificate: leaf}, p.now(), audit.Source{CorrelationID: "c"})
		}
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { identify("second", second) })
		wg.Go(func() { identify("first", w.cert) })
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
	if _, err := p.db.Exec(t.Context(), "UPDATE components SET kind = 'substation', scanners = '{}'"); err != nil {
		t.Fatal(err)
	}
	w.use("a Substation", w.cert, "forbidden")
	e := p.events("component.renew")
	if len(e) != 1 || e[0].Result != audit.Refused || e[0].Actor != (audit.Actor{Type: audit.Substation, ID: w.id, Name: "edge"}) {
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
	exec("UPDATE components SET certificates = $1::jsonb", string(backup))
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
	p.own.Close()
	a := w.send(w.cert, "POST", "/internal/v1/renew", "{}")
	if !slices.Contains([]int{500, 503}, a.Code) {
		t.Errorf("answered %d: %s", a.Code, a.Body)
	}
}
