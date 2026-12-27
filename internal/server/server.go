// Package server runs the HTTP API.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/auth"
)

const (
	shutdownTimeout = 30 * time.Second
	readyTimeout    = 5 * time.Second
)

// Options is what the API works with.
type Options struct {
	DB *pgxpool.Pool
	// Tokens checks access tokens.
	Tokens interface {
		Verify(ctx context.Context, raw string) (auth.Token, error)
	}
	// Ready reports whether the database and the stores can be reached.
	Ready func(context.Context) error
	// Proxies are the reverse proxies whose X-Forwarded-For names the client.
	Proxies []netip.Prefix
	Log     *slog.Logger
}

type api struct{ Options }

type route struct {
	pattern string // as http.ServeMux takes it: method and path
	// needs lists permissions; one of them is enough. Empty: every signed-in user.
	needs []access.Permission
	// action names a refused attempt in the audit trail.
	action  string
	query   []string // the parameters it takes; any other one is refused
	handler handler
	public  http.HandlerFunc // instead of handler, for an endpoint without sign-in
}

// routes lists the endpoints of the public API. Each one is described in api/openapi.yaml.
func (a *api) routes() []route {
	return []route{
		{pattern: "GET /healthz", public: health},
		{pattern: "GET /readyz", public: a.readiness},

		{pattern: "GET /api/v1/me", action: "user.read", handler: a.me},
		{pattern: "GET /api/v1/users", action: "user.list", query: []string{"q", "limit", "cursor"}, handler: a.searchUsers, needs: []access.Permission{access.SubmissionsRelease, access.AuditRead}},
		{pattern: "GET /api/v1/groups", action: "group.list", query: []string{"q", "limit", "cursor"}, handler: a.searchGroups, needs: []access.Permission{access.SubmissionsCreate, access.SubmissionsRelease}},

		{pattern: "GET /api/v1/grants", action: "grant.list", query: []string{"limit", "cursor"}, handler: a.listGrants, needs: []access.Permission{access.RBACManage}},
		{pattern: "POST /api/v1/grants", action: "grant.create", handler: a.createGrant, needs: []access.Permission{access.RBACManage}},
		{pattern: "DELETE /api/v1/grants/{id}", action: "grant.delete", handler: a.deleteGrant, needs: []access.Permission{access.RBACManage}},

		{
			pattern: "GET /api/v1/events", action: "event.list", handler: a.listEvents, needs: []access.Permission{access.AuditRead},
			query: []string{"since", "until", "actor_id", "action", "result", "filename", "digest", "submission_id", "release_id", "limit", "cursor"},
		},
	}
}

// Handler returns the public API.
func Handler(o Options) http.Handler {
	a := &api{o}
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		if r.public != nil {
			mux.HandleFunc(r.pattern, r.public)
		} else {
			mux.HandleFunc(r.pattern, a.signedIn(r))
		}
	}
	return withCorrelationID(mux)
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// readiness does not tell the caller what is wrong, because it needs no token. The log names it.
func (a *api) readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	if err := a.Ready(ctx); err != nil {
		if r.Context().Err() == nil { // else the caller left
			a.Log.Warn("not ready", "error", err)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
