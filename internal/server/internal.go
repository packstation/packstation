package server

import (
	"cmp"
	"context"
	"crypto/mldsa"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/storage"
)

// maxCertificateBody is for the requests with a certificate request, which has about 7 KB as base64.
const maxCertificateBody = 32 << 10

// InternalConns is how many connections to the database the internal port needs. It has them for itself, so that no
// component can keep users waiting.
const InternalConns = 4

// maxJoins is how many components can join at the same time. The others wait before they take a connection, because
// anybody who reaches the port can try to join. The rest is for components that have joined.
const maxJoins = 2

// InternalOptions are what the internal port needs.
type InternalOptions struct {
	DB *pgxpool.Pool // with InternalConns connections, not the pool of the public port
	CA *pki.CA
	// Jobs is how long and how often a scan is tried, as for the queue of Central Packstation.
	Jobs  queue.Config
	Store storage.Store // the quarantine
	Log   *slog.Logger
	Now   func() time.Time // for certificates. Nil: the clock.

	checkEvery time.Duration // for tests
}

// internal is the port for workers and Substations. It has no endpoint for users, and the public port has none of these.
type internal struct {
	api         // for the answers
	jobs        *queue.Queue
	inspections *inspection.Inspections
	store       storage.Store
	maxScanTime time.Duration
	downloads   downloads
	now         func() time.Time
	joins       chan struct{} // one place for each join that is running
	running     sync.Map      // requests that a component can only have once at a time: by certificate, or by job
	strangers   fewLines      // refusals of somebody who is not a component
	components  fewLines      // refusals of components, so that the others cannot hide them
	storage     fewLines      // failures of the storage: a worker can ask for a file without limit
	checkEvery  time.Duration // how often a download checks that the worker still holds the job
	recorded    recorded
}

// peer is the component that sent a request.
type peer struct {
	component.Component
	shown  component.Shown
	source audit.Source
}

type internalRoute struct {
	pattern string
	action  string   // names a refused attempt in the audit trail
	kinds   []string // which components may use it. It has no default: every component would be too many.
	handler func(w http.ResponseWriter, r *http.Request, p peer) error
	joining func(w http.ResponseWriter, r *http.Request) error // without a certificate, instead of handler
	single  bool                                               // one request at a time with the same certificate
}

// routes lists the endpoints of the internal port. Each one is described in api/internal.yaml.
func (a *internal) routes() []internalRoute {
	return []internalRoute{
		{pattern: "POST /internal/v1/join", joining: a.join},
		{pattern: "POST /internal/v1/jobs", action: "job.take", kinds: []string{component.Worker}, handler: a.takeJob},
		{pattern: "GET /internal/v1/jobs/{id}/attempts/{attempt}/file", action: "job.read", kinds: []string{component.Worker}, handler: a.readFile},
		{pattern: "POST /internal/v1/jobs/{id}/attempts/{attempt}/extend", action: "job.extend", kinds: []string{component.Worker}, handler: a.extendJob},
		{pattern: "POST /internal/v1/jobs/{id}/attempts/{attempt}/result", action: "job.finish", kinds: []string{component.Worker}, handler: a.finishJob},
		{pattern: "POST /internal/v1/jobs/{id}/attempts/{attempt}/failure", action: "job.fail", kinds: []string{component.Worker}, handler: a.failJob},
		{pattern: "POST /internal/v1/jobs/{id}/attempts/{attempt}/return", action: "job.return", kinds: []string{component.Worker}, handler: a.returnJob},
		{pattern: "POST /internal/v1/renew", action: "component.renew", kinds: []string{component.Worker}, handler: a.renew, single: true},
	}
}

// InternalHandler returns the API of the internal port. Serve it with the TLS settings of the CA only.
func InternalHandler(o InternalOptions) http.Handler {
	if o.Now == nil {
		o.Now = time.Now
	}
	jobs := queue.New(o.DB, o.Jobs)
	a := &internal{api: api{Options{DB: o.DB, CA: o.CA, Log: o.Log}}, now: o.Now,
		jobs: jobs, inspections: &inspection.Inspections{DB: o.DB, Queue: jobs}, store: o.Store, maxScanTime: o.Jobs.MaxScanTime,
		joins: make(chan struct{}, maxJoins), strangers: fewLines{log: o.Log, of: "unknown"}, components: fewLines{log: o.Log, of: "known"}, storage: fewLines{log: o.Log, of: "storage"},
		checkEvery: cmp.Or(o.checkEvery, 5*time.Second)}
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		mux.HandleFunc(r.pattern, a.answer(func(w http.ResponseWriter, req *http.Request) error {
			// Before anything else: a removed component is registered again after a restore, and a used join token is unused.
			if err := database.Available(req.Context(), a.DB); err != nil {
				return err
			}
			if r.joining != nil {
				return r.joining(w, req)
			}
			return a.certified(w, req, r)
		}))
	}
	return withCorrelationID(a.known(mux))
}

// certified checks which component calls and what it may do, before anything else in the request is looked at.
func (a *internal) certified(w http.ResponseWriter, r *http.Request, rt internalRoute) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout) // as for users
	defer cancel()
	p := peer{source: audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, nil)}}
	identity, cert, err := pki.Component(r.TLS, a.now())
	if err != nil {
		a.refusedComponent(p.source, err, "")
		return &problem{status: http.StatusForbidden, code: "certificate_required", message: "This needs a valid client certificate."}
	}
	if rt.single {
		// They would wait for each other in the database, and each would hold a connection that users need. Another
		// certificate of the same component does not count: it can be a stolen one.
		if _, running := a.running.LoadOrStore(identity, nil); running {
			w.Header().Set("Retry-After", "1")
			return &problem{status: http.StatusTooManyRequests, code: "too_many_attempts", message: "The same request of this component is still running."}
		}
		defer a.running.Delete(identity)
	}
	p.shown = component.Shown{Identity: identity, Certificate: cert}
	p.Component, err = component.Identify(ctx, a.DB, a.CA, p.shown, a.now(), p.source)
	switch {
	case errors.Is(err, component.ErrNone):
		a.refusedComponent(p.source, err, identity.ID)
		return notRegistered()
	case errors.Is(err, component.ErrReplaced):
		a.refusedComponent(p.source, err, identity.ID)
		return certificateReplaced()
	case err != nil:
		return err
	}
	p.source.Actor = p.Actor()
	if !slices.Contains(rt.kinds, p.Kind) {
		if err := a.refuseComponent(ctx, p, audit.Event{Action: rt.action, Details: refusedDetails(r)}); err != nil {
			return err
		}
		return &problem{status: http.StatusForbidden, code: "forbidden", message: "A " + p.Kind + " cannot do this."}
	}
	if err := checkIDs(r); err != nil {
		return err
	}
	if err := checkQuery(r, nil); err != nil {
		return err
	}
	return rt.handler(w, r, p)
}

// recorded is when a refusal of a component was last written to the audit trail.
type recorded struct {
	mu sync.Mutex
	at map[string]time.Time
}

// refuseComponent records that a component asked for something it may not do. The same action of the same component is
// recorded once an hour: a worker can repeat it without limit. The log has more of them.
func (a *internal) refuseComponent(ctx context.Context, p peer, e audit.Event) error {
	a.components.warn("a component may not do this", "component_id", p.ID, "action", e.Action, "reason", e.Reason, "correlation_id", p.source.CorrelationID)
	key := p.ID + " " + e.Action
	if !a.recorded.due(key, time.Now()) {
		return nil
	}
	e.Source, e.Result = p.source, audit.Refused
	err := audit.Record(ctx, a.DB, e)
	if err != nil {
		a.recorded.forget(key) // the next one tries again
	}
	return err
}

func (r *recorded) due(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, there := r.at[key]; there && now.Sub(at) < time.Hour {
		return false
	}
	if r.at == nil {
		r.at = map[string]time.Time{}
	}
	r.at[key] = now
	return true
}

func (r *recorded) forget(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.at, key)
}

// refusedComponent logs who was refused. Without an ID it can be anybody who reaches the port.
func (a *internal) refusedComponent(source audit.Source, reason error, id string) {
	log := &a.components
	if id == "" {
		log = &a.strangers
	}
	log.warn("component refused", "reason", reason, "component_id", id, "source_ip", source.IP, "correlation_id", source.CorrelationID)
}

// maxLines is how many lines fewLines writes in a minute.
const maxLines = 60

// fewLines is a log for what somebody can cause without limit. What it leaves out, it counts.
type fewLines struct {
	log *slog.Logger
	of  string // what the lines are about
	mu  sync.Mutex
	n   int // in this minute
}

func (f *fewLines) warn(message string, args ...any) { f.write(slog.LevelWarn, message, args...) }

func (f *fewLines) write(level slog.Level, message string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n++; f.n == 1 {
		time.AfterFunc(time.Minute, f.count)
	}
	if f.n <= maxLines {
		f.log.Log(context.Background(), level, message, args...)
	}
}

func (f *fewLines) count() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n > maxLines {
		f.log.Warn("the log leaves out lines of the last minute", "about", f.of, "left_out", f.n-maxLines)
	}
	f.n = 0
}

func notRegistered() error {
	return &problem{status: http.StatusForbidden, code: "not_registered", message: "This component is not registered any more."}
}

func certificateReplaced() error {
	return &problem{status: http.StatusForbidden, code: "certificate_replaced", message: "A newer certificate has replaced this one."}
}

// join gives a component its certificate. It is the only request without one.
func (a *internal) join(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token   string `json:"token"`
		Request []byte `json:"certificate_request"`
	}
	if _, err := decodeUpTo(maxCertificateBody, w, r, &in); err != nil {
		return err
	}
	key, err := requestedKey(in.Request)
	if err != nil {
		return err
	}
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, nil)}
	// Who hangs up leaves the queue. After that, the join goes on: ending it early costs the connection to the database.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
	defer cancel()
	select {
	case a.joins <- struct{}{}:
		defer func() { <-a.joins }()
	case <-r.Context().Done():
		return r.Context().Err()
	case <-ctx.Done():
		return unavailable()
	}
	issued, err := component.Join(ctx, a.DB, a.CA, in.Token, key, a.now(), source)
	if no := (*component.TokenError)(nil); errors.As(err, &no) {
		a.refusedComponent(source, err, no.ComponentID)
		return &problem{status: http.StatusForbidden, code: "join_refused", message: "This join token is not valid. Create a new one."} // the same for every reason
	}
	if err != nil {
		return err
	}
	a.Log.Info("component joined", "component_id", issued.ID, "name", issued.Name, "certificate_expires", issued.Certificate.NotAfter)
	write(w, http.StatusCreated, struct {
		ID          string   `json:"component_id"`
		Kind        string   `json:"kind"`
		Name        string   `json:"name"`
		Scanners    []string `json:"scanners"`
		Certificate []byte   `json:"certificate"`
	}{issued.ID, issued.Kind, issued.Name, issued.Scanners, issued.Certificate.Raw})
	return nil
}

func (a *internal) renew(w http.ResponseWriter, r *http.Request, p peer) error {
	var in struct {
		Request []byte `json:"certificate_request"`
	}
	if _, err := decodeUpTo(maxCertificateBody, w, r, &in); err != nil {
		return err
	}
	key, err := requestedKey(in.Request)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
	defer cancel()
	cert, err := component.Renew(ctx, a.DB, a.CA, p.shown, key, a.now(), p.source)
	switch {
	case errors.Is(err, component.ErrNone): // removed since the check
		a.refusedComponent(p.source, err, p.ID)
		return notRegistered()
	case errors.Is(err, component.ErrReplaced):
		a.refusedComponent(p.source, err, p.ID)
		return certificateReplaced()
	case err != nil:
		return err
	}
	a.Log.Info("certificate renewed", "component_id", p.ID, "name", p.Name, "certificate_expires", cert.NotAfter)
	out := map[string][]byte{"certificate": cert.Raw}
	// A worker that has a good certificate of the CA must not replace it by one that does not work.
	if err := a.CA.Check(a.now()); err == nil {
		out["ca"] = a.CA.Certificate.Raw
	}
	write(w, http.StatusCreated, out)
	return nil
}

func requestedKey(der []byte) (*mldsa.PublicKey, error) {
	key, err := pki.ParseRequest(der)
	if errors.Is(err, pki.ErrKey) {
		return nil, invalid(field{"certificate_request", "The key must be ML-DSA-65."})
	}
	if err != nil {
		return nil, invalid(field{"certificate_request", "This is not a certificate request, or its signature is wrong."})
	}
	return key, nil
}
