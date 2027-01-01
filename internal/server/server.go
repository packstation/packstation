// Package server runs the HTTP API.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/compliance"
	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/signin"
	"github.com/packstation/packstation/internal/submission"
)

const (
	shutdownTimeout = 30 * time.Second
	readyTimeout    = 5 * time.Second
	maxShown        = 200 // characters of a text from outside in the log
)

// Options is what the API works with.
type Options struct {
	DB *pgxpool.Pool
	// Tokens checks access tokens.
	Tokens interface {
		Verify(ctx context.Context, raw string) (auth.Token, error)
	}
	// Browsers is nil if people cannot sign in with a browser.
	Browsers *Browsers
	// Local is nil if local users are turned off. It needs Browsers.
	Local *local.Users
	// Directories are the LDAP directories in use. Nil: there is none. Sessions.Directory has to know the same ones.
	Directories *lookup.Sources
	// DirectoryUsers returns the sign-in for an LDAP directory, or nil as long as it has not answered. Nil: there is no directory.
	// It needs Browsers and Directories.
	DirectoryUsers func() *signin.Users
	DirectoryName  string // on the sign-in page
	// SignInSources returns the configured identity providers and directories with their state. It must not wait for anything.
	SignInSources func() []SignInSource
	// CA is nil if there is no internal port, so no component can join.
	CA *pki.CA
	// Submissions are the uploaded files.
	Submissions *submission.Submissions
	// Releases are the files that have left quarantine.
	Releases *release.Releases
	// MaxScanTime is the longest time for one attempt at a scan.
	MaxScanTime time.Duration
	// Downloads are the running ones. Nil: nobody else needs to know them.
	Downloads *Downloads
	// Values are for the statistics, whose days are those of Zone.
	Values *metrics.Central
	Zone   *time.Location
	// Ready reports whether the database and the stores can be reached.
	Ready func(context.Context) error
	// Proxies are the reverse proxies whose X-Forwarded-For names the client.
	Proxies []netip.Prefix
	// Pages puts the pages for browsers around the API. It is nil if people cannot sign in with a browser.
	Pages func(api http.Handler) http.Handler
	// HSTSMaxAge is how long browsers use only HTTPS for this host name. Nil: they are not told.
	HSTSMaxAge *time.Duration
	Log        *slog.Logger

	tests   *directoryTests
	waiting time.Duration // for tests: see waitTime
	stalled time.Duration // for tests: see stallTime
	recheck time.Duration // for tests: see recheckTime
	longest time.Duration // for tests: see longestDownload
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
	// ownLimit is set for uploads and downloads. They do not count as running requests.
	ownLimit bool
	// paused endpoints do not work in restore mode. The others work for admins only.
	paused bool
}

// routes lists the endpoints of the public API. Each one is described in api/openapi.yaml.
func (a *api) routes() []route {
	return []route{
		{pattern: "GET /healthz", public: health},
		{pattern: "GET /readyz", public: a.readiness},

		{pattern: "GET /sign-in", query: []string{"return_to", "provider"}, public: a.answer(a.signIn)},
		{pattern: "GET " + callbackPath, public: a.answer(a.finishSignIn)},
		{pattern: "GET " + callbackPath + "/{provider}", public: a.answer(a.finishSignIn)},
		{pattern: "GET /api/v1/session", action: "session.read", handler: a.readSession},
		{pattern: "POST /api/v1/session", public: a.answer(a.signInPassword)},
		{pattern: "GET /api/v1/sign-in-methods", public: a.answer(a.signInMethods)},
		{pattern: "POST /api/v1/setup", public: a.answer(a.startSetup)},
		{pattern: "POST /api/v1/setup/finish", public: a.answer(a.finishSetup)},
		{pattern: "DELETE /api/v1/session", public: a.answer(a.signOut)},

		{pattern: "GET /api/v1/me", action: "user.read", handler: a.me},
		{pattern: "GET /api/v1/sign-in-sources", action: "sign_in_source.list", handler: a.listSignInSources, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/users", action: "user.list", query: []string{"q", "source", "group", "limit", "cursor"}, handler: a.searchUsers, needs: []access.Permission{access.SubmissionsCreate, access.SubmissionsRelease, access.AuditRead, access.AccessManage}},
		{pattern: "PATCH /api/v1/users/{id}", action: "user.block", handler: a.updateUser, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/users/{id}/access", action: "user.read_access", handler: a.userAccess, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/users/{id}/failed-sign-ins", action: "user.reset_failed_sign_ins", handler: a.resetFailedSignIns, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/roles", action: "role.list", handler: a.listRoles},
		{pattern: "POST /api/v1/roles", action: "role.create", handler: a.createRole, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/roles/{id}", action: "role.read", handler: a.readRole, needs: []access.Permission{access.AccessManage}},
		{pattern: "PUT /api/v1/roles/{id}", action: "role.update", query: []string{"replaces"}, handler: a.replaceRole, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/roles/{id}", action: "role.delete", handler: a.deleteRole, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/groups", action: "group.list", query: []string{"q", "limit", "cursor"}, handler: a.searchGroups, needs: []access.Permission{access.SubmissionsCreate, access.SubmissionsRelease, access.PolicyManage, access.AccessManage}},
		{pattern: "POST /api/v1/groups", action: "group.create", handler: a.createGroup, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/directory-groups", action: "group.search_directory", query: []string{"source", "q"}, handler: a.searchDirectoryGroups, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/directory-test", action: "directory.test", handler: a.testDirectory, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/directory-test/reset-failed-sign-ins", action: "user.reset_failed_sign_ins", handler: a.resetFailedInDirectory, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/groups/{id}", action: "group.read", handler: a.readGroup, needs: []access.Permission{access.AccessManage}},
		{pattern: "PATCH /api/v1/groups/{id}", action: "group.update", handler: a.updateGroup, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/groups/{id}", action: "group.delete", handler: a.deleteGroup, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/groups/{id}/members", action: "group.list_members", query: []string{"limit", "cursor"}, handler: a.listMembers, needs: []access.Permission{access.SubmissionsRelease, access.AccessManage}},
		{pattern: "POST /api/v1/groups/{id}/members", action: "group.add_member", handler: a.addMember, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/groups/{id}/members/{member}", action: "group.remove_member", handler: a.removeMember, needs: []access.Permission{access.AccessManage}},

		{pattern: "GET /api/v1/compliance-form", action: "form.read", handler: a.readForm(compliance.Upload), needs: []access.Permission{access.SubmissionsCreate, access.SubmissionsRead, access.FormsManage}},
		{pattern: "PUT /api/v1/compliance-form", action: "form.save", query: []string{"replaces"}, handler: a.replaceForm, needs: []access.Permission{access.FormsManage}},
		{pattern: "GET /api/v1/approval-form", action: "form.read", handler: a.readForm(compliance.Approval), needs: []access.Permission{access.SubmissionsRelease, access.FormsManage}},
		{pattern: "PUT /api/v1/approval-form", action: "form.save", query: []string{"replaces"}, handler: a.replaceApprovalForm, needs: []access.Permission{access.FormsManage}},
		{pattern: "GET /api/v1/policy", action: "policy.read", handler: a.readPolicy, needs: []access.Permission{access.PolicyManage}},
		{pattern: "PUT /api/v1/policy", action: "policy.save", query: []string{"replaces"}, handler: a.replacePolicy, needs: []access.Permission{access.PolicyManage}},
		{pattern: "POST /api/v1/policy/preview", action: "policy.preview", handler: a.previewPolicy, needs: []access.Permission{access.PolicyManage}},

		{pattern: "GET /api/v1/grants", action: "grant.list", query: []string{"limit", "cursor"}, handler: a.listGrants, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/grants", action: "grant.create", handler: a.createGrant, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/grants/{id}", action: "grant.delete", handler: a.deleteGrant, needs: []access.Permission{access.AccessManage}},

		{pattern: "GET /api/v1/local-users", action: "local_user.list", query: []string{"limit", "cursor"}, handler: a.listLocalUsers, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/local-users", action: "local_user.create", handler: a.createLocalUser, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/local-users/{id}", action: "local_user.read", handler: a.readLocalUser, needs: []access.Permission{access.AccessManage}},
		{pattern: "PATCH /api/v1/local-users/{id}", action: "local_user.update", handler: a.updateLocalUser, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/local-users/{id}/setup-code", action: "local_user.setup_code", handler: a.createSetupCode, needs: []access.Permission{access.AccessManage}},

		{pattern: "GET /api/v1/service-accounts", action: "service_account.list", query: []string{"responsible_user", "limit", "cursor"}, handler: a.listServices, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/service-accounts", action: "service_account.create", handler: a.createService, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/service-accounts/{id}", action: "service_account.read", handler: a.readService, needs: []access.Permission{access.AccessManage}},
		{pattern: "PATCH /api/v1/service-accounts/{id}", action: "service_account.update", handler: a.updateService, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/service-accounts/{id}/confirmation", action: "service_account.read", handler: a.readConfirmation, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/service-accounts/{id}/confirm", action: "service_account.confirm", handler: a.confirmService, needs: []access.Permission{access.AccessManage}},
		{pattern: "GET /api/v1/service-accounts/{id}/tokens", action: "token.list", query: []string{"limit", "cursor"}, handler: a.listTokens, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/service-accounts/{id}/tokens", action: "token.create", handler: a.createToken, needs: []access.Permission{access.AccessManage}},
		{pattern: "DELETE /api/v1/service-accounts/{id}/tokens/{token}", action: "token.revoke", handler: a.revokeToken, needs: []access.Permission{access.AccessManage}},

		{pattern: "GET /api/v1/statistics", action: "statistics.read", query: []string{"period"}, handler: a.readStatistics, needs: []access.Permission{access.StatisticsRead}},
		{pattern: "GET /api/v1/components", action: "component.list", query: []string{"limit", "cursor"}, handler: a.listComponents, needs: []access.Permission{access.ComponentsManage}},
		{pattern: "POST /api/v1/components", action: "component.create", handler: a.createComponent, needs: []access.Permission{access.ComponentsManage}},
		{pattern: "GET /api/v1/components/{id}/scans", action: "component.list_scans", query: []string{"state", "limit", "cursor"}, handler: a.listWorkerScans, needs: []access.Permission{access.ComponentsManage}},
		{pattern: "GET /api/v1/components/{id}", action: "component.read", handler: a.readComponent, needs: []access.Permission{access.ComponentsManage}},
		{pattern: "DELETE /api/v1/components/{id}", action: "component.delete", handler: a.removeComponent, needs: []access.Permission{access.ComponentsManage}},
		{pattern: "POST /api/v1/components/{id}/join-token", action: "component.token", handler: a.createJoinToken, needs: []access.Permission{access.ComponentsManage}},

		{pattern: "POST /api/v1/submissions", action: "submission.create", handler: a.createSubmission, needs: []access.Permission{access.SubmissionsCreate}, paused: true},
		{
			pattern: "GET /api/v1/submissions", action: "submission.list", handler: a.listSubmissions, needs: seeSubmissions,
			query: []string{"state", "uploader", "filename", "digest", "uploader_group", "uploaded_by", "requested_destination", "releasable", "include_own", "current", "order", "limit", "cursor"},
		},
		{pattern: "GET /api/v1/submissions/counts", action: "submission.count", query: []string{"state", "releasable", "include_own", "max"}, handler: a.countSubmissions, needs: seeSubmissions},
		{pattern: "GET /api/v1/submissions/{id}", action: "submission.read", handler: a.readSubmission, needs: seeSubmissions},
		{pattern: "GET /api/v1/submissions/{id}/history", action: "submission.read_history", query: []string{"limit", "cursor"}, handler: a.listHistory, needs: seeSubmissions},
		{pattern: "GET /api/v1/submissions/{id}/inspections", action: "submission.read_inspections", query: []string{"limit", "cursor"}, handler: a.listInspections, needs: seeSubmissions},
		{pattern: "GET /api/v1/scans", action: "scan.list", query: []string{"verdict", "scanner", "since", "until", "limit", "cursor"}, handler: a.listScans, needs: []access.Permission{access.SubmissionsRead}},
		{pattern: "POST /api/v1/submissions/{id}/retry", action: "submission.retry", handler: a.retrySubmission, needs: []access.Permission{access.SubmissionsRetry}, paused: true},
		{pattern: "POST /api/v1/submissions/{id}/release", action: "submission.release", handler: a.releaseSubmission, needs: []access.Permission{access.SubmissionsRelease}, paused: true},
		{pattern: "POST /api/v1/submissions/{id}/reject", action: "submission.reject", handler: a.rejectSubmission, needs: []access.Permission{access.SubmissionsReject}},
		{pattern: "PUT /api/v1/submissions/{id}/content", action: "submission.store", handler: a.uploadContent, needs: []access.Permission{access.SubmissionsCreate}, ownLimit: true, paused: true},
		{pattern: "POST /api/v1/submissions/{id}/cancel", action: "submission.cancel", handler: a.cancelSubmission, needs: []access.Permission{access.SubmissionsCancelOwn}},

		{pattern: "GET /api/v1/releases", action: "release.list", query: []string{"submission_id", "filename", "status", "downloadable", "received", "current", "releasable", "limit", "cursor"}, handler: a.listReleases},
		{pattern: "GET /api/v1/releases/{id}", action: "release.read", handler: a.readRelease},
		{pattern: "GET /api/v1/releases/{id}/content", action: "release.download", handler: a.download, ownLimit: true, paused: true},
		{pattern: "HEAD /api/v1/releases/{id}/content", action: "release.download", handler: a.checkDownload, paused: true},
		{pattern: "POST /api/v1/releases/confirm", action: "release.confirm", handler: a.confirmReleases, needs: []access.Permission{access.ReleasesConfirmAll}, paused: true},
		{pattern: "POST /api/v1/releases/{id}/confirm", action: "release.confirm", handler: a.confirmRelease, needs: []access.Permission{access.SubmissionsRelease}, paused: true},
		{pattern: "POST /api/v1/releases/{id}/revoke", action: "release.revoke", handler: a.revokeRelease, needs: []access.Permission{access.ReleasesRevoke}},

		{pattern: "GET /api/v1/restore", action: "instance.read", handler: a.readRestore, needs: []access.Permission{access.AccessManage}},
		{pattern: "POST /api/v1/restore/finish", action: "instance.finish_restore", handler: a.finishRestore, needs: []access.Permission{access.AccessManage}},

		{
			pattern: "GET /api/v1/events", action: "event.list", handler: a.listEvents, needs: []access.Permission{access.AuditRead},
			query: []string{"since", "until", "actor_id", "action", "result", "filename", "digest", "submission_id", "release_id", "limit", "cursor"},
		},
		{pattern: "GET /api/v1/events/{id}", action: "event.read", handler: a.readEvent, needs: []access.Permission{access.AuditRead}},
	}
}

// Handler returns the public API.
func Handler(o Options) http.Handler {
	o.tests = &directoryTests{of: map[string]*testsOf{}}
	if o.Downloads == nil {
		o.Downloads = &Downloads{}
	}
	if o.stalled == 0 {
		o.stalled = stallTime
	}
	if o.recheck == 0 {
		o.recheck = recheckTime
	}
	if o.longest == 0 {
		o.longest = longestDownload
	}
	if o.waiting == 0 {
		o.waiting = waitTime
	}
	a := &api{o}
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		if r.public != nil {
			mux.HandleFunc(r.pattern, r.public)
		} else {
			mux.HandleFunc(r.pattern, a.signedIn(r))
		}
	}
	h := a.sameSite(a.known(mux))
	if o.Pages != nil {
		h = o.Pages(h)
	}
	return withHSTS(o.HSTSMaxAge, withCorrelationID(withPlace(&running{of: map[string]*slots{}, wait: o.waiting}, h)))
}

// withHSTS adds the header also to requests without TLS. Browsers ignore it there, and a reverse proxy can have the TLS.
func withHSTS(age *time.Duration, next http.Handler) http.Handler {
	if age == nil {
		return next
	}
	value := fmt.Sprintf("max-age=%d", int64(*age/time.Second))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", value)
		next.ServeHTTP(w, r)
	})
}

// answer lets a public handler return its error.
func (a *api) answer(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			a.fail(w, r, err)
		}
	}
}

// known answers a request for which there is no route with an error in the format of all others.
func (a *api) known(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		refusal := &onlyHeader{header: http.Header{}}
		mux.ServeHTTP(refusal, r)
		if refusal.status != http.StatusMethodNotAllowed {
			a.fail(w, r, &problem{status: http.StatusNotFound, code: "not_found", message: "There is nothing at this address."})
			return
		}
		w.Header().Set("Allow", refusal.header.Get("Allow"))
		a.fail(w, r, &problem{status: http.StatusMethodNotAllowed, code: "method_not_allowed", message: r.Method + " is not possible here."})
	})
}

// onlyHeader keeps the status and the header of an answer and drops the rest.
type onlyHeader struct {
	header http.Header
	status int
}

func (o *onlyHeader) Header() http.Header         { return o.header }
func (o *onlyHeader) WriteHeader(status int)      { o.status = status }
func (o *onlyHeader) Write(p []byte) (int, error) { return len(p), nil }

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

// Run serves handler on ln until ctx ends, then lets open requests finish. Without secure, it is plain HTTP.
func Run(ctx context.Context, ln net.Listener, secure *tls.Config, handler http.Handler, log *slog.Logger) error {
	return run(ctx, ln, secure, handler, log, shutdownTimeout)
}

func run(ctx context.Context, ln net.Listener, secure *tls.Config, handler http.Handler, log *slog.Logger, timeout time.Duration) error {
	var running sync.WaitGroup
	srv := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		running.Add(1)
		defer running.Done()
		handler.ServeHTTP(w, r)
	}), log, stallTime)
	srv.TLSConfig = secure
	failed := make(chan error, 1)
	go func() {
		if secure != nil {
			failed <- srv.ServeTLS(ln, "", "")
		} else {
			failed <- srv.Serve(ln)
		}
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		err = errors.Join(err, srv.Close())
		running.Wait() // for the requests that were cut to record how they ended
		return err
	}
	return nil
}

// serverLog takes the messages of the HTTP server and keeps them short.
type serverLog struct{ log *slog.Logger }

func (l serverLog) Write(message []byte) (int, error) {
	text := strings.TrimSuffix(string(message), "\n")
	if !strings.HasPrefix(text, "http: panic serving ") && !strings.HasPrefix(text, "http2: panic serving ") { // these have the place in the code
		text = legible.Start(text, 2*maxShown)
	}
	l.log.Warn(text)
	return len(message), nil
}

// newServer closes an HTTP/2 connection that takes nothing for the time stalled. The deadline of a single response is not
// enough: its end is a message too, and waits behind the others.
func newServer(handler http.Handler, log *slog.Logger, stalled time.Duration) *http.Server {
	return &http.Server{
		Handler: handler,
		// No ReadTimeout: a large upload may take long. Slow headers and idle connections are cut.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// How much of an upload can be on its way at once. The default of 1 MB makes uploads slow over longer distances:
		// with 20 ms there and back, 50 MB/s at most.
		HTTP2:    &http.HTTP2Config{MaxReceiveBufferPerConnection: 4 << 20, MaxReceiveBufferPerStream: 4 << 20, WriteByteTimeout: stalled},
		ErrorLog: stdlog.New(serverLog{log}, "", 0),
	}
}
