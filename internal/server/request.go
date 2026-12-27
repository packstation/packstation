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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
)

const maxBody = 1 << 20 // of a JSON request

// handler answers a request of a signed-in user who has the permission for it.
type handler func(w http.ResponseWriter, r *http.Request, c caller) error

// caller is who sent a request.
type caller struct {
	access.User
	source audit.Source
}

type correlationKey struct{}

// withCorrelationID gives every response, errors included, an ID to look the request up by.
func withCorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()
		w.Header().Set("X-Correlation-Id", id)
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
		c, err := a.identify(r)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		if len(rt.needs) > 0 && !c.Can(rt.needs...) {
			err := audit.Record(r.Context(), a.DB, audit.Event{Source: c.source, Action: rt.action, Result: audit.Refused, Details: refusedDetails(r)})
			if err == nil {
				err = &problem{status: http.StatusForbidden, code: "forbidden", message: "You do not have the permission for this."}
			}
			a.fail(w, r, err)
			return
		}
		for _, values := range r.URL.Query() {
			for _, v := range values {
				if !utf8.ValidString(v) || strings.ContainsRune(v, 0) { // the database cannot search for it
					a.fail(w, r, badRequest("A parameter contains a character that is not allowed."))
					return
				}
			}
		}
		if err := rt.handler(w, r, c); err != nil {
			a.fail(w, r, err)
		}
	}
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

func (a *api) identify(r *http.Request) (caller, error) {
	source := audit.Source{CorrelationID: correlationID(r), IP: clientIP(r, a.Proxies)}
	// The log is the place for this, not the audit trail: anybody can cause as many of these as they like.
	refused := func(reason string, more ...any) error {
		a.Log.Info("sign-in refused", append([]any{"reason", reason, "source_ip", source.IP, "correlation_id", source.CorrelationID}, more...)...)
		return &problem{status: http.StatusUnauthorized, code: "unauthenticated", message: "The token is missing, expired or not accepted."}
	}
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || raw == "" {
		return caller{}, refused("no token")
	}
	token, err := a.Tokens.Verify(r.Context(), strings.TrimSpace(raw))
	if errors.Is(err, auth.ErrUnavailable) {
		a.Log.Error("tokens cannot be checked", "error", err)
		return caller{}, unavailable()
	}
	if err != nil {
		return caller{}, refused(err.Error())
	}
	user, err := access.Identify(r.Context(), a.DB, token)
	if errors.Is(err, access.ErrBlocked) {
		return caller{}, refused("blocked", "user_id", user.ID)
	}
	if err != nil {
		return caller{}, err
	}
	source.Actor = audit.Actor{Type: audit.User, ID: user.ID, Name: user.Name}
	source.ClientID = token.ClientID
	return caller{user, source}, nil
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
		next, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			break
		}
		addr = next.Unmap().WithZone("")
	}
	return addr.String()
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
		if r.Context().Err() != nil { // the caller left
			return
		}
		a.Log.Error("request failed", "method", r.Method, "path", r.URL.Path, "correlation_id", correlationID(r), "error", err)
		p = &problem{status: http.StatusInternalServerError, code: "internal", message: "Packstation could not process the request."}
		if databaseDown(err) {
			errors.As(unavailable(), &p)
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
	return errors.As(err, &connect) || errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "57P") || strings.HasPrefix(pg.Code, "53"))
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
		return nil, badRequest("The request ended early.")
	}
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
	return data, nil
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
	err := pgx.BeginFunc(r.Context(), a.DB, func(tx pgx.Tx) error {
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
