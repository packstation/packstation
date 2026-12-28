package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
)

const (
	maxBody       = 1 << 20 // of a JSON request
	maxParameter  = 255     // characters in the query
	maxCursor     = 8192
	signInTimeout = 20 * time.Second // to check who calls; the provider and the database have shorter limits
)

var bodyTimeout = 30 * time.Second // to send a request; an upload sets its own

// handler answers a request of a signed-in user who has the permission for it.
type handler func(w http.ResponseWriter, r *http.Request, c caller) error

// caller is who sent a request.
type caller struct {
	access.User
	source audit.Source
	route  route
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
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
		defer cancel()
		c, err := a.identify(ctx, r)
		c.route = rt
		if err == nil && len(rt.needs) > 0 && !c.Can(rt.needs...) {
			err = a.refuse(ctx, r, c)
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

// refuse records an attempt without the permission and returns the answer to it.
func (a *api) refuse(ctx context.Context, r *http.Request, c caller) error {
	err := audit.Record(ctx, a.DB, audit.Event{Source: c.source, Action: c.route.action, Result: audit.Refused, Details: refusedDetails(r)})
	if err != nil {
		return err
	}
	return &problem{status: http.StatusForbidden, code: "forbidden", message: "You do not have the permission for this."}
}

// checkQuery accepts only the named parameters, each at most once and with a value. A filter that is misspelled or
// broken must not count as no filter.
func checkQuery(r *http.Request, names []string) error {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return badRequest("The query is malformed.")
	}
	for name, values := range query {
		longest := maxParameter
		if name == "cursor" {
			longest = maxCursor
		}
		switch n := utf8.RuneCountInString(values[0]); {
		case !slices.Contains(names, name):
			return badRequest(fmt.Sprintf("There is no parameter %q.", name))
		case len(values) > 1:
			return badRequest(name + " is there more than once.")
		case n < 1 || n > longest:
			return badRequest(fmt.Sprintf("%s must have 1 to %d characters.", name, longest))
		case !utf8.ValidString(values[0]) || strings.ContainsRune(values[0], 0): // the database cannot search for it
			return badRequest(name + " contains a character that is not allowed.")
		}
	}
	return nil
}

// change makes a change in one transaction. It checks the rights of the caller again: since the first check, they may
// have taken a long time to send the rest of the request.
func (a *api) change(r *http.Request, c caller, f func(tx pgx.Tx) error) error {
	err := pgx.BeginFunc(r.Context(), a.DB, func(tx pgx.Tx) error {
		if err := access.Recheck(r.Context(), tx, c.User, c.route.needs...); err != nil {
			return err
		}
		return f(tx)
	})
	if errors.Is(err, access.ErrBlocked) {
		return a.unauthenticated(c.source, "blocked", "user_id", c.ID)
	}
	if errors.Is(err, access.ErrNotPermitted) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
		defer cancel()
		return a.refuse(ctx, r, c)
	}
	return err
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
	a.Log.Warn("sign-in refused", append([]any{"reason", reason, "source_ip", source.IP, "correlation_id", source.CorrelationID}, more...)...)
	return &problem{status: http.StatusUnauthorized, code: "unauthenticated", message: "The token is missing, expired or not accepted."}
}

func (a *api) identify(ctx context.Context, r *http.Request) (caller, error) {
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || raw == "" {
		return caller{}, a.unauthenticated(source, "no token")
	}
	token, err := a.Tokens.Verify(ctx, strings.TrimSpace(raw))
	if errors.Is(err, auth.ErrUnavailable) {
		a.Log.Error("tokens cannot be checked", "error", err)
		return caller{}, unavailable()
	}
	if err != nil {
		return caller{}, a.unauthenticated(source, err.Error())
	}
	user, err := access.Identify(ctx, a.DB, token)
	if errors.Is(err, access.ErrBlocked) {
		return caller{}, a.unauthenticated(source, "blocked", "user_id", user.ID)
	}
	if err != nil {
		return caller{}, err
	}
	source.Actor = audit.Actor{Type: audit.User, ID: user.ID, Name: user.Name}
	source.ClientID = token.ClientID
	return caller{User: user, source: source}, nil
}

// clientIP returns the address a request came from. X-Forwarded-For counts only as far as named proxies wrote it:
// everything before that can be made up by the client.
func clientIP(r *http.Request, proxies []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	addr = addr.Unmap().WithZone("")
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		if !slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			break
		}
		next, ok := parseHop(strings.TrimSpace(hop))
		if !ok {
			break
		}
		addr = next.Unmap().WithZone("")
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

// fail answers with an error. What the caller cannot do anything about goes to the log only.
func (a *api) fail(w http.ResponseWriter, r *http.Request, err error) {
	var p *problem
	if !errors.As(err, &p) {
		p = &problem{status: http.StatusInternalServerError, code: "internal", message: "Packstation could not process the request."}
		gone := r.Context().Err() != nil // the caller hung up, at least on one side, and may still read
		if gone || databaseDown(err) {
			errors.As(unavailable(), &p)
		}
		if !gone {
			a.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "correlation_id", correlationID(r), "error", err)
		}
	}
	if p.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	write(w, p.status, struct {
		Code          string  `json:"code"`
		Message       string  `json:"message"`
		Fields        []field `json:"fields,omitempty"`
		CorrelationID string  `json:"correlation_id"`
	}{p.code, p.message, p.fields, correlationID(r)})
}

func databaseDown(err error) bool {
	var connect *pgconn.ConnectError
	var pg *pgconn.PgError
	return errors.As(err, &connect) || errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "57") || strings.HasPrefix(pg.Code, "53")) // ended by the server or by the time limit, or out of resources
}

func write(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		panic(err) // a type in this package that JSON cannot express
	}
	writeJSON(w, status, data)
}

func writeJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// decode reads a JSON object into v and returns its bytes.
func decode(w http.ResponseWriter, r *http.Request, v any) ([]byte, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return nil, &problem{status: http.StatusRequestEntityTooLarge, code: "too_large", message: fmt.Sprintf("The request is larger than %d bytes.", tooLarge.Limit)}
	}
	if err != nil {
		return nil, badRequest("The request ended early, or it took too long.")
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{}) // the answer may take longer
	if bytes.Contains(data, []byte(`\u0000`)) {
		return nil, badRequest("The request contains a character that is not allowed.")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err = dec.Decode(v)
	var wrong *json.UnmarshalTypeError
	switch {
	case errors.As(err, &wrong) && wrong.Field != "":
		return nil, invalid(field{wrong.Field, "This has the wrong type."})
	case err != nil && strings.HasPrefix(err.Error(), "json: unknown field "):
		name, _ := strconv.Unquote(strings.TrimPrefix(err.Error(), "json: unknown field "))
		return nil, invalid(field{name, "There is no such field."})
	case err != nil:
		return nil, badRequest("The request is not valid JSON.")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, badRequest("There is something after the JSON object.")
	}
	if key, ok := repeatedKey(data); ok {
		return nil, badRequest(fmt.Sprintf("%q is there more than once.", key))
	}
	return data, nil
}

// repeatedKey returns a key that an object in valid JSON has more than once. encoding/json would use the last one and
// say nothing. It does not tell upper and lower case apart, so neither does this.
func repeatedKey(data []byte) (string, bool) {
	type value struct {
		keys map[string]bool // nil: not an object
		next bool            // a key has been read, its value comes next
	}
	var open []*value
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // else a very large number is an error
	for {
		token, err := dec.Token()
		if err != nil {
			return "", false // the end
		}
		in := &value{}
		if len(open) > 0 {
			in = open[len(open)-1]
		}
		if key, ok := token.(string); ok && in.keys != nil && !in.next {
			folded := strings.ToLower(strings.ToUpper(key))
			if in.keys[folded] {
				return key, true
			}
			in.keys[folded], in.next = true, true
			continue
		}
		switch token {
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
			continue
		case json.Delim('{'):
			open = append(open, &value{keys: map[string]bool{}})
		case json.Delim('['):
			open = append(open, &value{})
		}
		in.next = false
	}
}

// once makes a change in one transaction and answers with what it returns. With an Idempotency-Key, a repeat of the
// same request gets the same answer and changes nothing.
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
	writeJSON(w, status, answer)
	return nil
}

// page is one page of a list.
type page[T any] struct {
	Items []T     `json:"items"`
	Next  *string `json:"next_cursor"`
}

// writePage answers with up to limit items. The caller asks for one more than that, to know whether there is a next
// page. position returns what the next page starts after.
func writePage[T, P any](w http.ResponseWriter, items []T, limit int, position func(last T) P) {
	p := page[T]{Items: items}
	if len(items) > limit {
		p.Items = items[:limit]
		data, err := json.Marshal(position(items[limit-1]))
		if err != nil {
			panic(err)
		}
		next := base64.RawURLEncoding.EncodeToString(data)
		p.Next = &next
	}
	if p.Items == nil {
		p.Items = []T{}
	}
	write(w, http.StatusOK, p)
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
