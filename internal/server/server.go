// Package server runs the HTTP API.
package server

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	shutdownTimeout = 30 * time.Second
	readyTimeout    = 5 * time.Second
)

type route struct {
	pattern string // as http.ServeMux takes it: method and path
	handler http.HandlerFunc
}

// routes lists the endpoints of the public API. Each one is described in api/openapi.yaml.
func routes(ready func(context.Context) error, log *slog.Logger) []route {
	return []route{
		{"GET /healthz", health},
		{"GET /readyz", readiness(ready, log)},
	}
}

// Handler returns the public API. ready reports whether the database and the stores can be reached.
func Handler(ready func(context.Context) error, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	for _, r := range routes(ready, log) {
		mux.HandleFunc(r.pattern, r.handler)
	}
	return withCorrelationID(mux)
}

// withCorrelationID gives every response, errors included, an ID to look the request up by.
func withCorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Correlation-Id", rand.Text())
		next.ServeHTTP(w, r)
	})
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// readiness does not tell the caller what is wrong, because it needs no token. The log names it.
func readiness(ready func(context.Context) error, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := ready(ctx); err != nil {
			if r.Context().Err() == nil { // else the caller left
				log.Warn("not ready", "error", err)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// Run serves handler on ln until ctx ends, then lets open requests finish.
func Run(ctx context.Context, ln net.Listener, handler http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Handler: handler,
		// No ReadTimeout: a large upload may take long. Slow headers and idle connections are cut.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		return errors.Join(err, srv.Close())
	}
	return nil
}
