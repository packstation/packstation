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

const shutdownTimeout = 30 * time.Second

type route struct {
	pattern string // as http.ServeMux takes it: method and path
	handler http.HandlerFunc
}

// routes lists the endpoints of the public API. Each one is described in api/openapi.yaml.
func routes() []route {
	return []route{
		{"GET /healthz", health},
	}
}

// Handler returns the public API.
func Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range routes() {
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

// Run serves on ln until ctx ends, then lets open requests finish.
func Run(ctx context.Context, ln net.Listener, log *slog.Logger) error {
	srv := &http.Server{
		Handler: Handler(),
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
