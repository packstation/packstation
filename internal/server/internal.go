package server

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/component"
	"github.com/podcd/packstation/internal/local"
	"github.com/podcd/packstation/internal/pki"
)

// maxCertificateBody is for the requests with a certificate request, which has about 7 KB as base64.
const maxCertificateBody = 32 << 10

// InternalOptions are what the internal port needs.
type InternalOptions struct {
	DB  *pgxpool.Pool
	CA  *pki.CA
	Log *slog.Logger
	Now func() time.Time // for certificates. Nil: the clock.
}

// internal is the port for workers and proxies. It has no endpoint for users, and the public port has none of these.
type internal struct {
	api   // for the answers
	now   func() time.Time
	joins *local.Networks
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
}

// routes lists the endpoints of the internal port. Each one is described in api/internal.yaml.
func (a *internal) routes() []internalRoute {
	return []internalRoute{
		{pattern: "POST /internal/v1/join", joining: a.join},
		{pattern: "POST /internal/v1/renew", action: "component.renew", kinds: []string{component.Worker}, handler: a.renew},
	}
}

// InternalHandler returns the API of the internal port. Serve it with the TLS settings of the CA only.
func InternalHandler(o InternalOptions) http.Handler {
	if o.Now == nil {
		o.Now = time.Now
	}
	a := &internal{api: api{Options{DB: o.DB, CA: o.CA, Log: o.Log}}, now: o.Now, joins: local.NewNetworks(o.Now)}
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		mux.HandleFunc(r.pattern, a.answer(func(w http.ResponseWriter, req *http.Request) error {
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
	p.shown = component.Shown{Identity: identity, Certificate: cert}
	p.Component, err = component.Identify(ctx, a.DB, p.shown, a.now(), p.source)
	switch {
	case errors.Is(err, component.ErrNone):
		a.refusedComponent(p.source, err, identity.ID)
		return &problem{status: http.StatusForbidden, code: "not_registered", message: "This component is not registered any more."}
	case errors.Is(err, component.ErrReplaced):
		a.refusedComponent(p.source, err, identity.ID)
		return certificateReplaced()
	case err != nil:
		return err
	}
	p.source.Actor = p.Actor()
	if !slices.Contains(rt.kinds, p.Kind) {
		if err := audit.Record(ctx, a.DB, audit.Event{Source: p.source, Action: rt.action, Result: audit.Refused, Details: refusedDetails(r)}); err != nil {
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

func (a *internal) refusedComponent(source audit.Source, reason error, id string) {
	a.Log.Warn("component refused", "reason", reason, "component_id", id, "source_ip", source.IP, "correlation_id", source.CorrelationID)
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
	if wait := a.joins.Begin(source.IP); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		a.refusedComponent(source, errors.New("too many attempts"), "")
		return &problem{status: http.StatusTooManyRequests, code: "too_many_attempts", message: "There were too many attempts. Wait before you try again."}
	}
	issued, err := component.Join(r.Context(), a.DB, a.CA, in.Token, key, a.now(), source)
	if no := (*component.TokenError)(nil); errors.As(err, &no) {
		a.refusedComponent(source, err, no.ComponentID)
		return &problem{status: http.StatusForbidden, code: "join_refused", message: "This join token is not valid. Create a new one."} // the same for every reason
	}
	a.joins.Undo(source.IP)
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
	var cert *x509.Certificate
	cert, err = component.Renew(r.Context(), a.DB, a.CA, p.shown, key, a.now())
	if errors.Is(err, component.ErrReplaced) {
		return certificateReplaced()
	}
	if err != nil {
		return err
	}
	a.Log.Info("certificate renewed", "component_id", p.ID, "name", p.Name, "certificate_expires", cert.NotAfter)
	write(w, http.StatusCreated, map[string][]byte{"certificate": cert.Raw})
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
