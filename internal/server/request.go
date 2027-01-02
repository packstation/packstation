package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/legible"
	"github.com/packstation/packstation/internal/lookup"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/workflow"
)

const (
	maxBody       = 1 << 20 // of a JSON request
	maxParameter  = 255     // characters in the query
	maxCursor     = 8192
	signInTimeout = 20 * time.Second // to check who calls; the provider and the database have shorter limits
	waitTime      = 5 * time.Second  // for other requests of the same user to finish
)

var bodyTimeout = 30 * time.Second // to send a request; an upload sets its own

// handler answers a request of a signed-in user who has the permission for it.
type handler func(w http.ResponseWriter, r *http.Request, c caller) error

// caller is who sent a request.
type caller struct {
	access.User
	source  audit.Source
	route   route
	session *session.Session // nil: the caller has sent a token
	upload  string           // the submission they want to change, once it is known that they can
	release string           // the release they want to change, if it exists
}

type correlationKey struct{}

// withCorrelationID gives every response, errors included, an ID to look the request up by.
func withCorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()
		w.Header().Set("X-Correlation-Id", id)
		if r.ContentLength != 0 {
			// Also for a request that is refused: the HTTP server waits for the rest of the body before it answers.
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyTimeout)) // fails only in tests without a connection
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), correlationKey{}, id)))
	})
}

func correlationID(r *http.Request) string {
	id, _ := r.Context().Value(correlationKey{}).(string)
	return id
}

// signedIn checks who calls and what they may do, before anything else in the request is looked at.
func (a *api) signedIn(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// A caller who hangs up must not get around the record of a refused attempt.
		c, err := a.admit(w, r, rt)
		c.route = rt
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
		defer cancel()
		if err == nil && c.Restoring && (rt.paused || c.Source == access.Service || !c.Can(access.AccessManage)) {
			err = database.ErrRestoring
		}
		if err == nil && len(rt.needs) > 0 && !c.Can(rt.needs...) {
			err = a.refuse(ctx, r, c)
		}
		if err == nil {
			err = checkIDs(r)
		}
		if err == nil {
			err = checkQuery(r, rt.query)
		}
		if err == nil {
			err = rt.handler(w, r, c)
		}
		if err != nil {
			a.fail(w, r, err)
		}
	}
}

// admit identifies the caller and waits for a place if too many of their requests are running.
func (a *api) admit(w http.ResponseWriter, r *http.Request, rt route) (caller, error) {
	identify := func() (caller, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
		defer cancel()
		return a.identify(ctx, r)
	}
	c, err := identify()
	if err != nil {
		return c, err
	}
	if waited, err := a.takePlace(w, r, rt, c.ID); err != nil || !waited {
		return c, err
	}
	return identify() // the rights can have changed in the meantime
}

// takePlace waits until the user has less than maxUserRequests running.
func (a *api) takePlace(w http.ResponseWriter, r *http.Request, rt route, user string) (waited bool, err error) {
	p, _ := r.Context().Value(placeKey{}).(*place)
	if rt.ownLimit {
		p.free() // a page has taken one to find out who asks
		return false, nil
	}
	if waited, err = p.take(r.Context(), user); errors.As(err, new(*problem)) {
		w.Header().Set("Retry-After", "1")
	}
	return waited, err
}

// refuse records an attempt without the permission and returns the answer to it: forbidden, or not found if it is about
// a submission or a release that the caller cannot see.
func (a *api) refuse(ctx context.Context, r *http.Request, c caller) error {
	err := a.recordRefusal(ctx, r, c, audit.Event{SubmissionID: c.upload, ReleaseID: c.release, Details: refusedDetails(r)})
	if err != nil {
		return err
	}
	// Whoever cannot see a submission or a release gets the same answer whether there is one or not.
	if id, path := r.PathValue("id"), r.Pattern[strings.Index(r.Pattern, " ")+1:]; validID(id) {
		switch {
		case strings.HasPrefix(path, "/api/v1/submissions/{id}"):
			_, err = a.visible(r.WithContext(ctx), c)
		case strings.HasPrefix(path, "/api/v1/releases/{id}"):
			_, err = a.Releases.Read(ctx, a.DB, c.User, id)
			err = noDownload(err)
		}
		if err != nil {
			return err
		}
	}
	return &problem{status: http.StatusForbidden, code: "forbidden", message: "You do not have the permission for this."}
}

// recordRefusal fills in who was refused and what. A release has two names, see workflow.ReleaseEvent.
func (a *api) recordRefusal(ctx context.Context, r *http.Request, c caller, e audit.Event) (err error) {
	e.Source, e.Action, e.Result = c.source, c.route.action, audit.Refused
	if id := r.PathValue("id"); e.Action == "submission.release" && validID(id) {
		if e.Action, e.ReleaseID, err = workflow.ReleaseEvent(ctx, a.DB, id); err != nil {
			return err
		}
	}
	return audit.Record(ctx, a.DB, e)
}

// checkIDs keeps text that cannot be an ID away from the database.
func checkIDs(r *http.Request) error {
	for _, name := range []string{"id", "member", "token"} {
		if id := r.PathValue(name); id != "" && !validID(id) {
			return &problem{status: http.StatusNotFound, code: "not_found", message: "There is nothing with this ID."}
		}
	}
	return nil
}

// checkQuery accepts only the named parameters, each with a value, and at most once except for state and status. A filter that is misspelled or
// broken must not count as no filter.
func checkQuery(r *http.Request, names []string) error {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return badRequest("The query is malformed.")
	}
	for name, values := range query {
		longest := maxParameter
		switch name {
		case "cursor":
			longest = maxCursor
		case "return_to":
			longest = maxReturn
		}
		if !slices.Contains(names, name) {
			return badRequest(fmt.Sprintf("There is no parameter %q.", name))
		}
		if len(values) > 1 && name != "state" && name != "status" {
			return badRequest(name + " is there more than once.")
		}
		for _, value := range values {
			if n := utf8.RuneCountInString(value); n < 1 || n > longest {
				return badRequest(fmt.Sprintf("%s must have 1 to %d characters.", name, longest))
			}
			if !utf8.ValidString(value) || strings.ContainsRune(value, 0) { // the database cannot search for it
				return badRequest(name + " contains a character that is not allowed.")
			}
		}
	}
	return nil
}

// change makes a change in one transaction. It checks the rights of the caller again: since the first check, they may
// have taken a long time to send the rest of the request.
//
// f can run twice: the database ends one of two transactions that wait for each other, such as those of an admin who
// changes their own account in two tabs.
func (a *api) change(r *http.Request, c caller, f func(tx pgx.Tx) error) error {
	run := func() error {
		return pgx.BeginFunc(r.Context(), a.DB, func(tx pgx.Tx) error {
			if err := access.Recheck(r.Context(), tx, c.User, c.route.needs...); err != nil {
				return err
			}
			return f(tx)
		})
	}
	err := run()
	if pg := (*pgconn.PgError)(nil); errors.As(err, &pg) && pg.Code == "40P01" { // deadlock_detected
		err = run()
	}
	if errors.Is(err, access.ErrPasswordChanged) {
		return a.unauthenticated(c.source, access.ErrPasswordChanged.Error(), "user_id", c.ID)
	}
	if errors.Is(err, access.ErrBlocked) {
		return a.unauthenticated(c.source, "blocked", "user_id", c.ID)
	}
	if errors.Is(err, access.ErrNotPermitted) {
		return a.refuseLater(r, c)
	}
	return err
}

// refuseLater is for a refusal that only the handler can decide. It is recorded also if the client has hung up.
func (a *api) refuseLater(r *http.Request, c caller) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
	defer cancel()
	return a.refuse(ctx, r, c)
}

// refusedDetails names what somebody tried to reach.
func refusedDetails(r *http.Request) map[string]any {
	if id := r.PathValue("id"); validID(id) {
		return map[string]any{"id": id}
	}
	return nil
}

var idPattern = regexp.MustCompile(`^[a-z]+_[A-Za-z0-9]{1,64}$`)

func validID(id string) bool { return idPattern.MatchString(id) }

// unauthenticated logs why somebody is refused. The log is the place for this, not the audit trail: anybody can cause
// as many of these as they like.
func (a *api) unauthenticated(source audit.Source, reason string, more ...any) error {
	a.refusedSignIn(source, reason, more...)
	return &problem{status: http.StatusUnauthorized, code: "unauthenticated", message: "You are not signed in. The token or the session is missing, expired or not accepted."}
}

func (a *api) refusedSignIn(source audit.Source, reason string, more ...any) {
	a.Log.Warn("sign-in refused", append([]any{"reason", reason, "source_ip", source.IP, "correlation_id", source.CorrelationID}, more...)...)
}

func (a *api) identify(ctx context.Context, r *http.Request) (caller, error) {
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	if value := bearer(r); access.IsServiceToken(value) { // never sent to the provider, whatever is wrong with it
		return a.service(ctx, value, source)
	}
	token, open, err := a.token(ctx, r)
	if errors.Is(err, auth.ErrUnavailable) {
		a.Log.Error("tokens cannot be checked", "error", err)
		return caller{}, unavailable()
	}
	if err != nil {
		var no refusedToken
		if errors.As(err, &no) {
			return caller{}, a.unauthenticated(source, err.Error())
		}
		return caller{}, err
	}
	var user access.User
	switch d := a.Directories.Of(token.Issuer); {
	case open != nil && token.Issuer == access.Local:
		user, err = access.IdentifyLocal(ctx, a.DB, open.UserID, open.Setups, background(r))
	case open != nil && d != nil:
		if err = d.Current(ctx, open.UserID); err == nil {
			user, err = access.IdentifyDirectory(ctx, a.DB, open.UserID, open.PasswordChanged, background(r))
		}
	default:
		user, err = access.Identify(ctx, a.DB, token, background(r))
	}
	if errors.Is(err, lookup.ErrUnavailable) { // Lookups has logged why
		return caller{}, &problem{status: http.StatusServiceUnavailable, code: directoryUnavailable, message: "Packstation cannot check your account, because the directory does not answer. Try again later."}
	}
	if errors.Is(err, access.ErrNotActive) || errors.Is(err, access.ErrPasswordChanged) {
		return caller{}, a.unauthenticated(source, err.Error(), "user_id", user.ID)
	}
	if errors.Is(err, access.ErrBlocked) {
		return caller{}, a.unauthenticated(source, "blocked", "user_id", user.ID)
	}
	if errors.Is(err, access.ErrNoSource) {
		return caller{}, a.unauthenticated(source, err.Error(), "issuer", token.Issuer)
	}
	if err != nil {
		return caller{}, err
	}
	source.Actor = audit.Actor{Type: audit.User, ID: user.ID, Name: user.Name, Username: user.Username, Source: user.Source}
	source.ClientID = token.ClientID
	return caller{User: user, source: source, session: open}, nil
}

// service identifies a service account by its token.
func (a *api) service(ctx context.Context, value string, source audit.Source) (caller, error) {
	user, token, err := access.IdentifyService(ctx, a.DB, value, source.IP)
	if no := (*access.TokenError)(nil); errors.As(err, &no) {
		return caller{}, a.unauthenticated(source, err.Error(), "token_id", no.TokenID)
	}
	if err != nil {
		return caller{}, err
	}
	source.Actor = audit.Actor{Type: audit.User, ID: user.ID, Name: user.Name, Username: user.Username, Source: user.Source}
	source.ClientID = token
	return caller{User: user, source: source}, nil
}

// bearer returns the token in the request, or nothing.
func bearer(r *http.Request) string {
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(raw)
}

// refusedToken says why a token or a session is not accepted.
type refusedToken struct{ error }

// background reports whether a page made this request on its own, without the person.
func background(r *http.Request) bool { return r.Header.Get("X-Packstation-Background") == "true" }

// token returns what is known about the caller from the token in the request, or from the session of the browser.
func (a *api) token(ctx context.Context, r *http.Request) (auth.Token, *session.Session, error) {
	if a.withSession(r) {
		s, err := a.Browsers.Sessions.Open(ctx, sessionID(r), background(r))
		if errors.Is(err, session.ErrEnded) {
			err = refusedToken{err}
		}
		return s.Token, &s, err
	}
	raw := bearer(r)
	if raw == "" {
		return auth.Token{}, nil, refusedToken{errors.New("no token")}
	}
	t, err := a.Tokens.Verify(ctx, raw)
	if err != nil && !errors.Is(err, auth.ErrUnavailable) {
		err = refusedToken{err}
	}
	return t, nil, err
}

// clientIP returns the address a request came from. X-Forwarded-For counts only as far as named proxies wrote it:
// everything before that can be made up by the client. Over a Unix socket, only a proxy connects.
func clientIP(r *http.Request, proxies []netip.Prefix) string {
	var addr netip.Addr
	if _, socket := r.Context().Value(http.LocalAddrContextKey).(*net.UnixAddr); !socket {
		both, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return ""
		}
		addr = both.Addr().Unmap().WithZone("")
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		if addr.IsValid() && !slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			break
		}
		next, ok := parseHop(strings.TrimSpace(hop))
		if !ok {
			break
		}
		addr = next.Unmap().WithZone("")
	}
	if !addr.IsValid() { // the proxy sent no usable header
		return ""
	}
	return addr.String()
}

// parseHop reads an address as different proxies write it: 192.0.2.1, 192.0.2.1:80, 2001:db8::1, [2001:db8::1] or
// [2001:db8::1]:80.
func parseHop(s string) (netip.Addr, bool) {
	if both, err := netip.ParseAddrPort(s); err == nil {
		return both.Addr(), true
	}
	if inner, ok := strings.CutPrefix(s, "["); ok {
		if s, ok = strings.CutSuffix(inner, "]"); !ok {
			return netip.Addr{}, false
		}
	}
	addr, err := netip.ParseAddr(s)
	return addr, err == nil
}

// problem is an error the caller learns about.
type problem struct {
	status        int
	code, message string
	fields        []field
	limit         *limit
	rule          **string      // which rule of the policy it was; nil: the problem is another one
	grant         *access.Grant // which one does not allow the change of a role
	reason        string        // why it does not
}

// limit says which limit was reached.
type limit struct {
	Name string `json:"name"`
	Max  int64  `json:"max"`
	Used int64  `json:"used"`
}

type field struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p *problem) Error() string { return p.code + ": " + p.message }

func badRequest(message string) error {
	return &problem{status: http.StatusBadRequest, code: "bad_request", message: message}
}

func invalid(fields ...field) error {
	return &problem{status: http.StatusUnprocessableEntity, code: "invalid", message: "The request is not valid.", fields: fields}
}

func unavailable() error {
	return &problem{status: http.StatusServiceUnavailable, code: "unavailable", message: "Something Packstation needs is not available. Try again later."}
}

const (
	restoreMode          = "restore_mode"
	directoryUnavailable = "directory_unavailable"
)

// restoring says nothing about rights: a user who had lost them before the restore could have them again.
func restoring() error {
	return &problem{status: http.StatusServiceUnavailable, code: restoreMode, message: "Packstation was restored from a backup and is being checked. Try again later."}
}

// fail answers with an error. What the caller cannot do anything about goes to the log only.
func (a *api) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, database.ErrRestoring) || errors.Is(err, database.ErrRestored) { // the log says so once
		err = restoring()
	}
	var p *problem
	if !errors.As(err, &p) {
		p = &problem{status: http.StatusInternalServerError, code: "internal", message: "Packstation could not process the request."}
		gone := r.Context().Err() != nil // the caller hung up, at least on one side, and may still read
		if gone || databaseDown(err) {
			errors.As(unavailable(), &p)
		}
		if !gone {
			a.Log.Error("request failed", "method", legible.Start(r.Method, maxShown), "path", legible.Start(r.URL.Path, maxShown), "correlation_id", correlationID(r), "error", err)
		}
	}
	switch {
	case p.code == restoreMode:
		w.Header().Set("Retry-After", "60")
	case (p.code == "unavailable" || p.code == directoryUnavailable) && w.Header().Get("Retry-After") == "": // some have set a longer time
		w.Header().Set("Retry-After", "5")
	}
	if p.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	write(w, p.status, struct {
		Code          string        `json:"code"`
		Message       string        `json:"message"`
		Fields        []field       `json:"fields,omitempty"`
		Limit         *limit        `json:"limit,omitempty"`
		Rule          **string      `json:"rule,omitempty"`
		Grant         *access.Grant `json:"grant,omitempty"`
		Reason        string        `json:"reason,omitempty"`
		CorrelationID string        `json:"correlation_id"`
	}{p.code, p.message, p.fields, p.limit, p.rule, p.grant, p.reason, correlationID(r)})
}

// databaseDown also covers a call that ran into a time limit, for example because all connections are in use.
func databaseDown(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var connect *pgconn.ConnectError
	var pg *pgconn.PgError
	return errors.As(err, &connect) || errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "57") || strings.HasPrefix(pg.Code, "53")) // ended by the server or by the time limit, or out of resources
}

func write(w http.ResponseWriter, status int, body any) { writeJSON(w, status, encoded(body)) }

func encoded(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // a type in this package that JSON cannot express
	}
	return data
}

// writeTimeout is for sending a whole answer. A client that does not read it would keep it in memory, and with it the
// place of the request. The next request on the connection starts without a limit.
const writeTimeout = time.Minute

func writeJSON(w http.ResponseWriter, status int, data []byte) {
	begin(w, status)
	_, _ = w.Write(data) //nolint:gosec // it is JSON, see begin
}

// begin sends the header of an answer in JSON.
func begin(w http.ResponseWriter, status int) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout)) // fails only in tests and for a page, without a connection
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
}

// decode reads a JSON object into v and returns its bytes.
func decode(w http.ResponseWriter, r *http.Request, v any) ([]byte, error) {
	return decodeUpTo(maxBody, w, r, v)
}

// readBody returns the bytes of a request that is not a file.
func readBody(longest int64, w http.ResponseWriter, r *http.Request) ([]byte, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, longest))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return nil, &problem{status: http.StatusRequestEntityTooLarge, code: "too_large", message: fmt.Sprintf("The request is larger than %d bytes.", tooLarge.Limit)}
	}
	if err != nil {
		return nil, badRequest("The request ended early, or it took too long.")
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{}) // the answer may take longer
	return data, nil
}

func decodeUpTo(longest int64, w http.ResponseWriter, r *http.Request, v any) ([]byte, error) {
	data, err := readBody(longest, w, r)
	if err != nil {
		return nil, err
	}
	if bytes.Contains(data, []byte(`\u0000`)) {
		return nil, badRequest("The request contains a character that is not allowed.")
	}
	var wrong *jsonv2.SemanticError
	var broken *jsontext.SyntacticError
	err = jsonv2.Unmarshal(data, v, jsonv2.RejectUnknownMembers(true))
	switch {
	case err == nil:
		return data, nil
	case errors.Is(err, jsonv2.ErrUnknownName) && errors.As(err, &wrong):
		return nil, invalid(field{fieldPath(wrong.JSONPointer), "There is no such field."})
	case errors.As(err, &wrong) && wrong.JSONPointer != "":
		return nil, invalid(field{fieldPath(wrong.JSONPointer), "This has the wrong type or format."})
	case errors.Is(err, jsontext.ErrDuplicateName) && errors.As(err, &broken):
		return nil, badRequest(fmt.Sprintf("%q is there more than once.", fieldPath(broken.JSONPointer)))
	}
	return nil, badRequest("The request is not a valid JSON object.")
}

// fieldPath writes /audience/groups/0 as audience.groups[0].
func fieldPath(p jsontext.Pointer) string {
	var path strings.Builder
	for name := range p.Tokens() {
		if _, err := strconv.ParseUint(name, 10, 64); err == nil {
			name = "[" + name + "]"
		} else if path.Len() > 0 {
			name = "." + name
		}
		path.WriteString(name)
	}
	return path.String()
}

// once makes a change in one transaction and answers with what it returns. With an Idempotency-Key, a repeat of the
// same request gets the same answer and changes nothing.
//
// If change returns a *problem as its result, and not as its error, the caller gets it and the change is kept.
func (a *api) once(w http.ResponseWriter, r *http.Request, c caller, body []byte, status int, change func(pgx.Tx) (any, error)) error {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) > 1 || len(keys) == 1 && (keys[0] == "" || len(keys[0]) > 255 || !utf8.ValidString(keys[0])) {
		return badRequest("The Idempotency-Key must have 1 to 255 characters.")
	}
	sum := sha256.New()
	fmt.Fprintf(sum, "%s %s\n", r.Method, r.URL.RequestURI())
	sum.Write(body)
	request := sum.Sum(nil)

	var answer []byte
	var refused *problem
	err := a.change(r, c, func(tx pgx.Tx) error {
		if len(keys) == 1 {
			// A repeat waits here until the first request is done. The space keeps ID and key apart.
			if _, err := tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", c.ID+" "+keys[0]); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), "DELETE FROM idempotency_keys WHERE created_at < now() - interval '24 hours'"); err != nil {
				return err
			}
			var before []byte
			err := tx.QueryRow(r.Context(), "SELECT request, status, response FROM idempotency_keys WHERE user_id = $1 AND key = $2", c.ID, keys[0]).
				Scan(&before, &status, &answer)
			if err == nil && !bytes.Equal(before, request) {
				return &problem{status: http.StatusConflict, code: "idempotency_key_reused", message: "This Idempotency-Key was used for a different request."}
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		result, err := change(tx)
		if err != nil {
			return err // nothing is kept, so the key can be used again
		}
		if refused, _ = result.(*problem); refused != nil {
			return nil //nolint:nilerr // the change is kept
		}
		if answer, err = json.Marshal(result); err != nil {
			return err
		}
		if len(keys) == 1 {
			_, err = tx.Exec(r.Context(), "INSERT INTO idempotency_keys (user_id, key, request, status, response) VALUES ($1, $2, $3, $4, $5)",
				c.ID, keys[0], request, status, answer)
		}
		return err
	})
	if err != nil {
		return err
	}
	if refused != nil {
		return refused
	}
	writeJSON(w, status, answer)
	return nil
}

// writePage answers with up to limit items. The caller asks for one more than that, to know whether there is a next
// page. position returns what the next page starts after. A page can have many megabytes, so only one item at a time is
// turned into JSON.
func writePage[T, P any](w http.ResponseWriter, items []T, limit int, position func(last T) P) {
	writePageOf(w, struct{}{}, items, limit, position)
}

// writePageOf is writePage with the fields of about, a struct, before the items.
func writePageOf[T, P any](w http.ResponseWriter, about any, items []T, limit int, position func(last T) P) {
	var next *string
	if len(items) > limit {
		items = items[:limit]
		cursor := base64.RawURLEncoding.EncodeToString(encoded(position(items[limit-1])))
		next = &cursor
	}
	begin(w, http.StatusOK)
	start := strings.TrimSuffix(string(encoded(about)), "}")
	if start != "{" {
		start += ","
	}
	_, _ = io.WriteString(w, start+`"items":[`)
	for i, item := range items {
		if i > 0 {
			_, _ = io.WriteString(w, ",")
		}
		if _, err := w.Write(encoded(item)); err != nil { //nolint:gosec // it is JSON, see begin
			return // the client is gone, or it took too long
		}
	}
	_, _ = fmt.Fprintf(w, `],"next_cursor":%s}`, encoded(next))
}

// paging reads limit and cursor. The position is nil for the first page.
func paging[P any](r *http.Request) (limit int, after *P, err error) {
	q := r.URL.Query()
	limit = 50
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > 200 {
			return 0, nil, badRequest("limit must be a number from 1 to 200.")
		}
	}
	if s := q.Get("cursor"); s != "" {
		data, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || bytes.Contains(data, []byte(`\u0000`)) || json.Unmarshal(data, &after) != nil || after == nil {
			return 0, nil, badRequest("cursor is not one that Packstation has returned.")
		}
	}
	return limit, after, nil
}
