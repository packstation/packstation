package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/submission"
)

// tokens accepts "NAME" or "NAME:GROUP" as a token.
type tokens struct{ prefix string }

func (k tokens) Verify(_ context.Context, raw string) (auth.Token, error) {
	name, groups, _ := strings.Cut(raw, ":")
	switch name {
	case "bad":
		return auth.Token{}, errors.New("bad token")
	case "down":
		return auth.Token{}, auth.ErrUnavailable
	}
	t := auth.Token{Issuer: "i", Prefix: k.prefix, Subject: name, Name: name, ClientID: "cli"}
	if groups != "" {
		t.Groups = strings.Split(groups, ",")
	}
	return t, nil
}

func newAPI(t *testing.T) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	h, db := newAPIWithoutContract(t)
	return checkContract(t, h), db
}

func newAPIWithoutContract(t *testing.T) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	return newAPIThatWaits(t, 0)
}

// newAPIThatWaits is an API in which requests above the limit wait this long, or as long as usual.
func newAPIThatWaits(t *testing.T, waiting time.Duration) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	return handlerThatWaits(db, waiting), db
}

func handlerThatWaits(db *pgxpool.Pool, waiting time.Duration) http.Handler {
	return Handler(Options{DB: db, Submissions: files(db), Releases: &release.Releases{DB: db}, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, waiting: waiting,
		Values: &metrics.Central{DB: db, Log: slog.New(slog.DiscardHandler), Failed: &metrics.Counter{}}, Zone: time.UTC})
}

func files(db *pgxpool.Pool) *submission.Submissions {
	return &submission.Submissions{DB: db, Store: &memory{}, Log: slog.New(slog.DiscardHandler), MaxBytes: 1 << 20, MaxOpen: 100, MaxRunning: 50, MaxRunningPerUser: 10, MaxUserBytes: 4 << 20, Timeout: time.Hour, KeepFinished: time.Hour, KeepWaiting: 30 * 24 * time.Hour}
}

type answer struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func (a answer) items() []any { l, _ := a.body["items"].([]any); return l }

func call(t *testing.T, h http.Handler, token, method, path, body string, headers ...string) answer {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for pair := range slices.Chunk(headers, 2) {
		if pair[0] == "Host" {
			r.Host = pair[1]
		}
		r.Header.Add(pair[0], pair[1])
	}
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(a.ResponseRecorder, r)
	_ = json.Unmarshal(a.Body.Bytes(), &a.body)
	return a
}

func expect(t *testing.T, what string, a answer, status int, code string) {
	t.Helper()
	if got, _ := a.body["code"].(string); a.Code != status || got != code {
		t.Errorf("%s: got %d %.200s, want %d %s", what, a.Code, a.Body, status, code)
	}
}

const admin = "root:admins"

func TestSignIn(t *testing.T) {
	h, db := newAPI(t)
	expect(t, "no token", call(t, h, "", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	expect(t, "bad token", call(t, h, "bad", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	expect(t, "provider down", call(t, h, "down", "GET", "/api/v1/me", ""), 503, "unavailable")
	expect(t, "another scheme", call(t, h, "", "GET", "/api/v1/me", "", "Authorization", "Basic YTpi"), 401, "unauthenticated")
	me := call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	expect(t, "me", me, 200, "")
	if got := me.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control: %q", got)
	}
	for what, a := range map[string]answer{"an answer": me, "an error": call(t, h, "", "GET", "/api/v1/me", "")} {
		if got := a.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options: %q", what, got)
		}
	}
	if groups, _ := me.body["groups"].([]any); me.body["name"] != "ada" || me.body["source"] != "i" || len(groups) != 2 || groups[0].(map[string]any)["name"] != "local:everyone" || groups[1].(map[string]any)["name"] != "staff" || fmt.Sprint(me.body["permissions"]) != "[]" {
		t.Errorf("me: %s", me.Body)
	}
	if _, err := access.Block(t.Context(), db, "ada", true, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	expect(t, "blocked", call(t, h, "ada:admins", "GET", "/api/v1/grants", ""), 401, "unauthenticated")
}

func TestRefusedAttemptIsRecorded(t *testing.T) {
	h, _ := newAPI(t)
	expect(t, "delete", call(t, h, "eve", "DELETE", "/api/v1/grants/grt_1", "", "X-Forwarded-For", "203.0.113.9"), 403, "forbidden")
	a := call(t, h, admin, "GET", "/api/v1/events?result=refused", "")
	if len(a.items()) != 1 {
		t.Fatalf("got %s", a.Body)
	}
	e := a.items()[0].(map[string]any)
	got := fmt.Sprint(e["action"], e["actor"].(map[string]any)["name"], e["details"], e["client_id"], e["source_ip"])
	// The test connects from 192.0.2.1, which is not a trusted proxy, so the header does not count.
	if want := "grant.deleteevemap[id:grt_1]cli192.0.2.1"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// A caller who hangs up is refused and recorded like everybody else.
func TestRefusedAfterHangingUp(t *testing.T) {
	h, _ := newAPI(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, path := range []string{"/api/v1/grants", "/api/v1/users?q=ab"} {
		r := httptest.NewRequestWithContext(ctx, "GET", path, nil)
		r.Header.Set("Authorization", "Bearer eve")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: got %d %s", path, w.Code, w.Body)
		}
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/events?result=refused", "").items()); n != 2 {
		t.Errorf("%d attempts are recorded, want 2", n)
	}
	r := httptest.NewRequestWithContext(ctx, "GET", "/api/v1/grants", nil)
	r.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() == 0 {
		t.Errorf("permitted: got %d %q, want an error", w.Code, w.Body)
	}
}

// slowly runs a function when the body is read, which is after the first check of the rights.
type slowly struct {
	io.Reader
	meanwhile func()
}

func (s *slowly) Read(p []byte) (int, error) {
	if s.meanwhile != nil {
		s.meanwhile()
		s.meanwhile = nil
	}
	return s.Reader.Read(p)
}

func TestRightsLostDuringTheRequest(t *testing.T) {
	h, db := newAPI(t)
	by := audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}
	grantsNow := func() int { return len(call(t, h, admin, "GET", "/api/v1/grants", "").items()) }
	group, _ := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"lab"}`).body["id"].(string)
	request := func(method, path, token, body string, meanwhile func()) answer {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, path, &slowly{strings.NewReader(body), meanwhile})
		r.Header.Set("Authorization", "Bearer "+token)
		a := answer{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(a.ResponseRecorder, r)
		_ = json.Unmarshal(a.Body.Bytes(), &a.body)
		return a
	}
	send := func(token, body string, meanwhile func()) answer {
		t.Helper()
		return request("POST", "/api/v1/grants", token, body, meanwhile)
	}
	block := func() {
		if found, err := access.Block(t.Context(), db, "boss", true, by); err != nil || len(found) != 1 {
			t.Errorf("block: %v, %v", found, err)
		}
	}
	expect(t, "group", request("PATCH", "/api/v1/groups/"+group, "boss:admins", `{"display_name":"Lab"}`, nil), 200, "")
	expect(t, "blocked while sending a name", request("PATCH", "/api/v1/groups/"+group, "boss:admins", `{"display_name":"Other"}`, block), 401, "unauthenticated")
	if _, err := access.Block(t.Context(), db, "boss", false, by); err != nil {
		t.Fatal(err)
	}
	expect(t, "blocked while sending", send("boss:admins", `{"role":"auditor","group":"g1"}`, block), 401, "unauthenticated")

	var grant string
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		g, err := access.AddGrant(t.Context(), tx, access.NewGrant{Role: "admin", Group: "helpers"}, by)
		grant = g.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before := grantsNow()
	remove := func() {
		if err := access.RemoveGrant(t.Context(), db, grant, by); err != nil {
			t.Error(err)
		}
	}
	expect(t, "no permission any more", send("kim:helpers", `{"role":"auditor","group":"g2"}`, remove), 403, "forbidden")
	if n := grantsNow(); n != before-1 {
		t.Errorf("%d grants, want %d", n, before-1)
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/events?result=refused&action=grant.create", "").items()); n != 1 {
		t.Errorf("%d refused attempts are recorded, want 1", n)
	}

	// The same for a change without a body. The caller is one from before the block.
	a := &api{Options{DB: db, Log: slog.New(slog.DiscardHandler)}}
	user, err := access.Identify(t.Context(), db, auth.Token{Issuer: "i", Subject: "root", Groups: []string{"admins"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := access.Block(t.Context(), db, "root", true, by); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "DELETE", "/", nil)
	r.SetPathValue("id", "grt_1")
	err = a.deleteGrant(httptest.NewRecorder(), r, caller{User: user, source: by, route: route{needs: []access.Permission{access.AccessManage}}})
	if p := new(problem); !errors.As(err, &p) || p.status != http.StatusUnauthorized {
		t.Errorf("delete: %v", err)
	}
}

func TestSlowBody(t *testing.T) {
	old := bodyTimeout
	bodyTimeout = 200 * time.Millisecond
	defer func() { bodyTimeout = old }()
	h, _ := newAPIWithoutContract(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for token, want := range map[string]int{admin: http.StatusBadRequest, "eve": http.StatusForbidden, "bad": http.StatusUnauthorized} {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "POST /api/v1/grants HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 50\r\n\r\n{", token)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: no answer to a request that does not end: %v", token, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: got %s, want %d", token, res.Status, want)
		}
		_ = conn.Close()
	}
}

func TestClientIP(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}
	for _, tt := range []struct {
		remote string
		header []string
		want   string
	}{
		{"203.0.113.5:1000", nil, "203.0.113.5"},
		{"203.0.113.5:1000", []string{"198.51.100.1"}, "203.0.113.5"}, // not from a proxy
		{"10.0.0.1:1000", nil, "10.0.0.1"},
		{"10.0.0.1:1000", []string{"198.51.100.1"}, "198.51.100.1"},
		{"10.0.0.1:1000", []string{"1.1.1.1, 198.51.100.1, 10.0.0.2"}, "198.51.100.1"}, // the first one is made up
		{"10.0.0.1:1000", []string{"1.1.1.1", "198.51.100.1"}, "198.51.100.1"},
		{"10.0.0.1:1000", []string{"198.51.100.1, unknown"}, "10.0.0.1"},
		{"10.0.0.1:1000", []string{"10.0.0.3"}, "10.0.0.3"},
		{"[2001:db8::1]:1000", []string{"2001:DB9::7"}, "2001:db9::7"},
		{"[::ffff:10.0.0.1]:1000", []string{"::ffff:198.51.100.1"}, "198.51.100.1"},
		{"@", nil, ""},
		{"10.0.0.1:1000", []string{"198.51.100.1:4711"}, "198.51.100.1"},
		{"10.0.0.1:1000", []string{"[2001:db9::7]:4711"}, "2001:db9::7"},
		{"10.0.0.1:1000", []string{"[2001:db9::7]"}, "2001:db9::7"},
		{"10.0.0.1:1000", []string{"1.1.1.1, [2001:db8::7]:80, 10.0.0.2:80"}, "1.1.1.1"},
		{"10.0.0.1:1000", []string{"[2001:db9::7"}, "10.0.0.1"},
		{"10.0.0.1:1000", []string{"[]"}, "10.0.0.1"},
	} {
		r := &http.Request{RemoteAddr: tt.remote, Header: http.Header{"X-Forwarded-For": tt.header}}
		if got := clientIP(r, proxies); got != tt.want {
			t.Errorf("%s with %q: got %q, want %q", tt.remote, tt.header, got, tt.want)
		}
	}
	for header, want := range map[string]string{ // over a Unix socket
		"198.51.100.1":                    "198.51.100.1",
		"1.1.1.1, 198.51.100.1":           "198.51.100.1", // the first one is made up
		"1.1.1.1, 198.51.100.1, 10.0.0.2": "198.51.100.1",
		"unknown":                         "",
		"":                                "",
	} {
		ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, &net.UnixAddr{Name: "/run/p", Net: "unix"})
		r := (&http.Request{RemoteAddr: "@", Header: http.Header{"X-Forwarded-For": {header}}}).WithContext(ctx)
		if got := clientIP(r, proxies); got != want {
			t.Errorf("over a socket with %q: got %q, want %q", header, got, want)
		}
	}
}

func TestCreateGrant(t *testing.T) {
	h, _ := newAPI(t)
	robot, _ := call(t, h, "robot", "GET", "/api/v1/me", "").body["id"].(string)
	for _, tt := range []struct {
		body   string
		status int
		code   string
		field  string
	}{
		{`{"role":"auditor","group":"g"}`, 201, "", ""},
		{`{"role":"auditor","group":"g"}`, 409, "already_exists", ""},
		{`{"role":"auditor","user_id":"` + robot + `","expires_at":"` + time.Now().AddDate(9, 0, 0).Format(time.RFC3339) + `"}`, 201, "", ""},
		{`{"role":"auditor","user_id":"usr_X"}`, 422, "invalid", "user_id"},
		{`{"role":"auditor","user_id":""}`, 422, "invalid", "user_id"},
		{`{"role":"auditor","group":"g","user_id":"` + robot + `"}`, 422, "invalid", "user_id"},
		{`{"role":"auditor"}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":""}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":"` + strings.Repeat("x", 256) + `"}`, 422, "invalid", "group"},
		{`{"role":"boss","group":"g"}`, 422, "invalid", "role"},
		{`{"role":"auditor","group":"h","expires_at":"2020-01-01T00:00:00Z"}`, 422, "invalid", "expires_at"},
		{`{"role":"auditor","group":"h","expires_at":"9999-12-31T23:00:00-05:00"}`, 422, "invalid", "expires_at"},
		{`{"role":"auditor","group":"h","role":"auditor"}`, 400, "bad_request", ""},
		{`{"role":"auditor","group":"h","Role":"admin"}`, 422, "invalid", "Role"},
		{`{"role":"auditor","group":7}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":"h","extra":1}`, 422, "invalid", "extra"},
		{`{"role":"auditor","group":"h","expires_at":"soon"}`, 422, "invalid", "expires_at"},
		{`{"role":"auditor","group":"a\u0000b"}`, 400, "bad_request", ""},
		{`{"role":"auditor"`, 400, "bad_request", ""},
		{`{"role":"auditor","group":"h"} {}`, 400, "bad_request", ""},
		{`[]`, 400, "bad_request", ""},
		{``, 400, "bad_request", ""},
	} {
		a := call(t, h, admin, "POST", "/api/v1/grants", tt.body)
		expect(t, tt.body, a, tt.status, tt.code)
		if fields, _ := a.body["fields"].([]any); tt.field != "" && (len(fields) != 1 || fields[0].(map[string]any)["field"] != tt.field) {
			t.Errorf("%s: names %v, want %s", tt.body, fields, tt.field)
		}
	}
	// Times are in UTC, whatever the client or the host uses.
	end := time.Now().AddDate(1, 0, 0).Truncate(time.Second)
	a := call(t, h, admin, "POST", "/api/v1/grants", `{"role":"auditor","group":"utc","expires_at":"`+end.In(time.FixedZone("", 7200)).Format(time.RFC3339)+`"}`)
	if at, _ := a.body["created_at"].(string); a.body["expires_at"] != end.UTC().Format(time.RFC3339) || !strings.HasSuffix(at, "Z") {
		t.Errorf("not in UTC: %s", a.Body)
	}
	me := call(t, h, admin, "GET", "/api/v1/me", "").body["id"]
	if by, _ := a.body["created_by"].(map[string]any); by["id"] != me || by["source"] != "i" {
		t.Errorf("created by %v, want %v", by, me)
	}
	expect(t, "large body", call(t, h, admin, "POST", "/api/v1/grants", strings.Repeat(" ", maxBody+1)), 413, "too_large")
}

func init() { time.Local = time.FixedZone("test", 3*60*60) }

func TestDecode(t *testing.T) {
	for body, want := range map[string]string{
		`{"audience":{"groups":["a","b"]},"more":{"a":1,"b":[{"a":1},{"a":1}]}}`: "",
		`{"audience":{"groups":["a",1]}}`:                                        "audience.groups[1]",
		`{"audience":{"group":["a"]}}`:                                           "audience.group",
		`{"Audience":{}}`:                                                        "Audience",
		`{"audience":[]}`:                                                        "audience",
		`{"audience":{},"audience":{}}`:                                          `"audience" is there more than once.`,
		`{"audience":{"groups":[],"groups":3}}`:                                  `"audience.groups" is there more than once.`,
		`{"more":{"a":[{"b":1e999,"b":null}]}}`:                                  `"more.a[0].b" is there more than once.`,
		`{"more":{"\u0061":1,"a":2}}`:                                            `"more.a" is there more than once.`,
		"{\"more\":\"\xff\"}":                                                    "The request is not a valid JSON object.",
		`"text"`:                                                                 "The request is not a valid JSON object.",
		`{} {}`:                                                                  "The request is not a valid JSON object.",
	} {
		var in struct {
			Audience struct {
				Groups []string `json:"groups"`
			} `json:"audience"`
			More json.RawMessage `json:"more"`
		}
		_, err := decode(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader(body)), &in)
		got := ""
		if p := new(problem); errors.As(err, &p) {
			if got = p.message; p.status == http.StatusUnprocessableEntity {
				got = p.fields[0].Field
			}
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
}

func TestUnknownRoutes(t *testing.T) {
	h := Handler(Options{Log: slog.New(slog.DiscardHandler)})
	for _, tt := range []struct {
		method, path string
		status       int
		code, allow  string
	}{
		{"GET", "/", 404, "not_found", ""},
		{"GET", "/api/v1/nothing", 404, "not_found", ""},
		{"GET", "/api/v1//nothing", 404, "not_found", ""},
		{"PUT", "/api/v1/grants", 405, "method_not_allowed", "GET, HEAD, POST"},
		{"GET", "/api/v1/grants/grt_1", 405, "method_not_allowed", "DELETE"},
	} {
		a := call(t, h, "", tt.method, tt.path, "")
		expect(t, tt.method+" "+tt.path, a, tt.status, tt.code)
		if a.Header().Get("Allow") != tt.allow || a.body["correlation_id"] != a.Header().Get("X-Correlation-Id") {
			t.Errorf("%s %s: %v %s", tt.method, tt.path, a.Header(), a.Body)
		}
	}
	if a := call(t, h, "", "HEAD", "/healthz", ""); a.Code != http.StatusNoContent {
		t.Errorf("HEAD: %d", a.Code)
	}
}

// A refused attempt is recorded under the name that the change itself would have. Every new endpoint is added here.
func TestActionsOfTheRoutes(t *testing.T) {
	h, db := newAPI(t)
	want := map[string]string{
		"GET /api/v1/users": "user.list", "GET /api/v1/users/{id}/access": "user.read_access", "PATCH /api/v1/users/{id}": "user.block", "DELETE /api/v1/users/{id}/failed-sign-ins": "user.reset_failed_sign_ins", "GET /api/v1/sign-in-sources": "sign_in_source.list", "GET /api/v1/groups": "group.list", "GET /api/v1/directory-groups": "group.search_directory", "POST /api/v1/directory-test": "directory.test", "POST /api/v1/directory-test/reset-failed-sign-ins": "user.reset_failed_sign_ins", "POST /api/v1/submissions": "submission.create", "GET /api/v1/submissions": "submission.list", "GET /api/v1/submissions/counts": "submission.count",
		"GET /api/v1/submissions/{id}": "submission.read", "GET /api/v1/submissions/{id}/history": "submission.read_history", "GET /api/v1/submissions/{id}/inspections": "submission.read_inspections", "GET /api/v1/scans": "scan.list", "POST /api/v1/submissions/{id}/retry": "submission.retry", "POST /api/v1/submissions/{id}/cancel": "submission.cancel", "POST /api/v1/submissions/{id}/release": "submission.release", "POST /api/v1/submissions/{id}/reject": "submission.reject", "PUT /api/v1/submissions/{id}/content": "submission.store",
		"GET /api/v1/compliance-form": "form.read", "PUT /api/v1/compliance-form": "form.save", "GET /api/v1/approval-form": "form.read", "PUT /api/v1/approval-form": "form.save",
		"GET /api/v1/policy": "policy.read", "PUT /api/v1/policy": "policy.save", "POST /api/v1/policy/preview": "policy.preview",
		"GET /api/v1/events": "event.list", "GET /api/v1/events/{id}": "event.read",
		"GET /api/v1/restore": "instance.read", "POST /api/v1/restore/finish": "instance.finish_restore",
		"POST /api/v1/roles": "role.create", "GET /api/v1/roles/{id}": "role.read", "PUT /api/v1/roles/{id}": "role.update", "DELETE /api/v1/roles/{id}": "role.delete",
		"GET /api/v1/grants": "grant.list", "POST /api/v1/grants": "grant.create", "DELETE /api/v1/grants/{id}": "grant.delete",
		"POST /api/v1/groups": "group.create", "GET /api/v1/groups/{id}": "group.read", "PATCH /api/v1/groups/{id}": "group.update",
		"DELETE /api/v1/groups/{id}": "group.delete", "GET /api/v1/groups/{id}/members": "group.list_members",
		"POST /api/v1/groups/{id}/members": "group.add_member", "DELETE /api/v1/groups/{id}/members/{member}": "group.remove_member",
		"GET /api/v1/local-users": "local_user.list", "POST /api/v1/local-users": "local_user.create", "GET /api/v1/local-users/{id}": "local_user.read",
		"PATCH /api/v1/local-users/{id}": "local_user.update", "POST /api/v1/local-users/{id}/setup-code": "local_user.setup_code",
		"GET /api/v1/service-accounts": "service_account.list", "POST /api/v1/service-accounts": "service_account.create",
		"GET /api/v1/service-accounts/{id}": "service_account.read", "PATCH /api/v1/service-accounts/{id}": "service_account.update",
		"GET /api/v1/service-accounts/{id}/confirmation": "service_account.read", "POST /api/v1/service-accounts/{id}/confirm": "service_account.confirm",
		"GET /api/v1/service-accounts/{id}/tokens": "token.list", "POST /api/v1/service-accounts/{id}/tokens": "token.create",
		"DELETE /api/v1/service-accounts/{id}/tokens/{token}": "token.revoke",
		"GET /api/v1/statistics":                              "statistics.read",
		"GET /api/v1/components":                              "component.list", "POST /api/v1/components": "component.create", "GET /api/v1/components/{id}": "component.read", "GET /api/v1/components/{id}/scans": "component.list_scans",
		"DELETE /api/v1/components/{id}": "component.delete", "POST /api/v1/components/{id}/join-token": "component.token",
		"POST /api/v1/releases/confirm": "release.confirm", "POST /api/v1/releases/{id}/confirm": "release.confirm", "POST /api/v1/releases/{id}/revoke": "release.revoke",
	}
	for _, rt := range (&api{}).routes() {
		if len(rt.needs) == 0 {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		status, code := 403, "forbidden"
		if strings.HasPrefix(path, submissions+"/{id}") || strings.HasPrefix(path, "/api/v1/releases/{id}") { // one that they cannot see
			status, code = 404, "not_found"
		}
		expect(t, rt.pattern, call(t, h, "eve", method, strings.NewReplacer("{id}", "x_1", "{member}", "x_1", "{token}", "x_1").Replace(path), ""), status, code)
		last, err := audit.List(t.Context(), db, audit.Filter{Result: audit.Refused}, nil, 1)
		if err != nil || len(last) != 1 || last[0].Action != want[rt.pattern] {
			t.Errorf("%s: recorded %+v, %v, want %q", rt.pattern, last, err, want[rt.pattern])
		}
	}
}

// Whoever grants a role can look for its user or group.
func TestWhoCanSearch(t *testing.T) {
	want := map[string]string{"/api/v1/users": "admin auditor releaser security_officer submitter", "/api/v1/groups": "admin releaser security_officer submitter"}
	h, _ := newAPI(t)
	got := map[string][]string{}
	for _, role := range []string{"admin", "auditor", "releaser", "security_officer", "submitter"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, role, role)), 201, "")
		for path := range want {
			if call(t, h, "x:"+role, "GET", path+"?q=ab", "").Code == http.StatusOK {
				got[path] = append(got[path], role)
			}
		}
	}
	for path, roles := range want {
		if strings.Join(got[path], " ") != roles {
			t.Errorf("%s: %q, want %q", path, got[path], roles)
		}
	}
	for _, rt := range (&api{}).routes() {
		if _, search := want[strings.TrimPrefix(rt.pattern, "GET ")]; search && !slices.Contains(rt.needs, access.AccessManage) {
			t.Errorf("%s: missing access:manage, which another role than admin may get", rt.pattern)
		}
	}
}

// A rule of the policy names groups. Whoever edits the policy finds them, and learns nothing else about groups and users.
func TestPolicyEditorsFindGroups(t *testing.T) {
	h, _ := newAPI(t)
	call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	for _, name := range []string{"policy", "forms"} {
		role := call(t, h, admin, "POST", "/api/v1/roles", fmt.Sprintf(`{"name":%q,"permissions":[%q]}`, name, name+":manage"))
		expect(t, name, role, 201, "")
		expect(t, name, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, text(role, "id"), name)), 201, "")
	}
	staff, _ := call(t, h, admin, "GET", "/api/v1/groups?q=staff", "").items()[0].(map[string]any)["id"].(string)
	const who = "bob:policy"
	a := call(t, h, who, "GET", "/api/v1/groups?q=staff", "")
	if expect(t, who, a, 200, ""); len(a.items()) != 1 {
		t.Fatalf("%s: %s", who, a.Body)
	}
	g := a.items()[0].(map[string]any)
	if g["name"] != "staff" {
		t.Errorf("%s found %v", who, g)
	}
	for _, key := range []string{"grants", "member_count"} {
		if _, there := g[key]; there {
			t.Errorf("%s sees %s", who, key)
		}
	}
	for _, path := range []string{"/api/v1/groups", "/api/v1/groups?limit=1", "/api/v1/groups/" + staff, "/api/v1/groups/" + staff + "/members", "/api/v1/users?q=ada", "/api/v1/users"} {
		expect(t, who+" "+path, call(t, h, who, "GET", path, ""), 403, "forbidden")
	}
	for _, who := range []string{"bob:forms", "bob"} {
		expect(t, who, call(t, h, who, "GET", "/api/v1/groups?q=staff", ""), 403, "forbidden")
	}
}

func TestDatabaseDown(t *testing.T) {
	db, err := pgxpool.New(t.Context(), "postgres://u:p@127.0.0.1:1/db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := Handler(Options{DB: db, Submissions: files(db), Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)})
	down := call(t, h, "ada", "GET", "/api/v1/me", "")
	if expect(t, "no connection", down, 503, "unavailable"); down.Header().Get("Retry-After") != "5" {
		t.Errorf("Retry-After %q", down.Header().Get("Retry-After"))
	}
	if bad := call(t, h, "", "GET", "/api/v1/me", ""); bad.Header().Get("Retry-After") != "" {
		t.Errorf("a refusal has Retry-After %q", bad.Header().Get("Retry-After"))
	}

	a := &api{Options{Log: slog.New(slog.DiscardHandler)}}
	fail := func(err error) answer {
		w := httptest.NewRecorder()
		a.fail(w, httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/me", nil), err)
		res := answer{ResponseRecorder: w}
		_ = json.Unmarshal(w.Body.Bytes(), &res.body)
		return res
	}
	got := fail(fmt.Errorf("query: %w", pgconn.ErrConnClosed))
	if expect(t, "closed conn", got, 503, "unavailable"); got.Header().Get("Retry-After") != "5" {
		t.Errorf("closed conn Retry-After %q", got.Header().Get("Retry-After"))
	}
	for name, err := range map[string]error{
		"bare eof":   io.ErrUnexpectedEOF,
		"bare reset": &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")},
	} {
		got := fail(err)
		if expect(t, name, got, 500, "internal"); got.Header().Get("Retry-After") != "" {
			t.Errorf("%s has Retry-After %q", name, got.Header().Get("Retry-After"))
		}
	}
	// A client that stops sending gets 400 bad_request, not 503.
	_, err = decode(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/groups", iotest.ErrReader(io.ErrUnexpectedEOF)), new(map[string]any))
	stopped := fail(err)
	if expect(t, "client stopped", stopped, 400, "bad_request"); stopped.Header().Get("Retry-After") != "" {
		t.Errorf("client stopped has Retry-After %q", stopped.Header().Get("Retry-After"))
	}
}

type dbProxy struct {
	addr      string
	cutNext   atomic.Bool
	cutCommit atomic.Bool
}

func startDBProxy(t *testing.T, network, target string) *dbProxy {
	t.Helper()
	ctx := t.Context()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &dbProxy{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { p.forward(ctx, client, network, target) })
		}
	})
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return p
}

func (p *dbProxy) forward(ctx context.Context, client net.Conn, network, target string) {
	server, err := (&net.Dialer{}).DialContext(ctx, network, target)
	if err != nil {
		_ = client.Close()
		return
	}
	closeBoth := func() { _ = client.Close(); _ = server.Close() }
	defer closeBoth()
	var dropCommit atomic.Bool
	var pair sync.WaitGroup
	pair.Go(func() {
		for buf := make([]byte, 32*1024); ; {
			n, err := client.Read(buf)
			if n > 0 {
				if p.cutNext.CompareAndSwap(true, false) {
					closeBoth()
					return
				}
				if bytes.Contains(buf[:n], []byte("commit\x00")) && p.cutCommit.CompareAndSwap(true, false) {
					dropCommit.Store(true)
				}
				if _, werr := server.Write(buf[:n]); werr != nil {
					closeBoth()
					return
				}
			}
			if err != nil {
				closeBoth()
				return
			}
		}
	})
	for buf := make([]byte, 32*1024); ; {
		n, err := server.Read(buf)
		if n > 0 {
			if dropCommit.Load() && bytes.Contains(buf[:n], []byte("COMMIT\x00")) {
				closeBoth()
				break
			}
			if _, werr := client.Write(buf[:n]); werr != nil {
				closeBoth()
				break
			}
		}
		if err != nil {
			closeBoth()
			break
		}
	}
	pair.Wait()
}

func TestBrokenDatabaseConnection(t *testing.T) {
	direct := dbtest.New(t)
	if _, err := access.Init(t.Context(), direct, "admins", audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	cfg := direct.Config().ConnConfig
	network, target := pgconn.NetworkAddress(cfg.Host, cfg.Port)
	proxy := startDBProxy(t, network, target)
	u := &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(cfg.User, cfg.Password),
		Host:     proxy.addr,
		Path:     cfg.Database,
		RawQuery: "sslmode=disable",
	}
	db, err := database.Open(t.Context(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	h := handlerThatWaits(db, 0)
	expect(t, "me", call(t, h, admin, "GET", "/api/v1/me", ""), 200, "")

	proxy.cutNext.Store(true)
	broken := call(t, h, admin, "GET", "/api/v1/groups", "")
	if expect(t, "broken query", broken, 503, "unavailable"); broken.Header().Get("Retry-After") != "5" {
		t.Errorf("broken query Retry-After %q", broken.Header().Get("Retry-After"))
	}
	if proxy.cutNext.Load() {
		t.Fatal("proxy did not cut the query")
	}
	expect(t, "after query", call(t, h, admin, "GET", "/api/v1/groups", ""), 200, "")

	proxy.cutCommit.Store(true)
	first := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"id/cut"}`, "Idempotency-Key", "k")
	if expect(t, "broken commit", first, 503, "unavailable"); first.Header().Get("Retry-After") != "5" {
		t.Errorf("broken commit Retry-After %q", first.Header().Get("Retry-After"))
	}
	if proxy.cutCommit.Load() {
		t.Fatal("proxy did not cut the commit")
	}
	again := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"id/cut"}`, "Idempotency-Key", "k")
	if expect(t, "repeated commit", again, 201, ""); again.body["name"] != "id/cut" {
		t.Errorf("repeated commit: %s", again.Body)
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/groups?q=id/cut", "").items()); n != 1 {
		t.Errorf("groups created: %d, want 1", n)
	}

	r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/groups", iotest.ErrReader(io.ErrUnexpectedEOF))
	r.Header.Set("Authorization", "Bearer "+admin)
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(a.ResponseRecorder, r)
	_ = json.Unmarshal(a.Body.Bytes(), &a.body)
	if expect(t, "client stopped", a, 400, "bad_request"); a.Header().Get("Retry-After") != "" {
		t.Errorf("client stopped has Retry-After %q", a.Header().Get("Retry-After"))
	}
}

func TestEventFilters(t *testing.T) {
	h, db := newAPI(t) // it makes one event
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, e := range []audit.Event{{Action: "a.one", ReleaseID: "rel_1"}, {Action: "a.two", ReleaseID: "rel_2"}, {Action: "a.one", ReleaseID: "rel_3"}} {
		e.Source, e.Result, e.Time = audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, audit.OK, start.Add(time.Duration(i)*time.Hour)
		if err := audit.Record(t.Context(), db, e); err != nil {
			t.Fatal(err)
		}
	}
	for query, want := range map[string]string{
		"until=2026-01-01T01:00:00Z":                                   "[rel_1]",
		"since=2026-01-01T01:00:00Z&until=2026-01-01T09:00:00Z":        "[rel_3 rel_2]",
		"since=2026-01-01T03:00:00%2B02:00&until=2026-01-02T00:00:00Z": "[rel_3 rel_2]",
		"action=a.one":     "[rel_3 rel_1]",
		"release_id=rel_2": "[rel_2]",
		"action=a.":        "[]",
	} {
		var got []any
		for _, e := range call(t, h, admin, "GET", "/api/v1/events?"+query, "").items() {
			got = append(got, e.(map[string]any)["release_id"])
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: got %v, want %s", query, got, want)
		}
	}
}

func TestGroups(t *testing.T) {
	h, _ := newAPI(t)
	id, _ := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"id/1"}`).body["id"].(string)
	for _, tt := range []struct {
		method, path, body string
		status             int
		code, field        string
	}{
		{"POST", "", `{"name":"id/2","display_name":"Lab"}`, 201, "", ""},
		{"POST", "", `{"name":"id/3","display_name":null}`, 201, "", ""},
		{"POST", "", `{"name":"id/1"}`, 409, "already_exists", ""},
		{"POST", "", `{"name":"lab"}`, 422, "invalid", "name"},
		{"POST", "", `{"name":""}`, 422, "invalid", "name"},
		{"POST", "", `{"name":"local:Staff"}`, 422, "invalid", "name"},
		{"POST", "", `{"name":" Service:x"}`, 422, "invalid", "name"},
		{"POST", "", `{"name":"id/4","display_name":"Local:staff"}`, 422, "invalid", "display_name"},
		{"POST", "", `{"display_name":"X"}`, 422, "invalid", "name"},
		{"POST", "", `{"name":"id/4","display_name":"LAB"}`, 422, "invalid", "display_name"},
		{"POST", "", `{"name":"id/4","display_name":""}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"display_name":"Research"}`, 200, "", ""},
		{"PATCH", "/" + id, `{"display_name":" x"}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"display_name":""}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"display_name":"Finance\u3164"}`, 422, "invalid", "display_name"},
		{"POST", "", `{"name":"id/4","display_name":"\u2800"}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"display_name":"Lab"}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"display_name":7}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{}`, 422, "invalid", "display_name"},
		{"PATCH", "/" + id, `{"name":"x","display_name":"y"}`, 422, "invalid", "name"},
		{"PATCH", "/grp_X", `{"display_name":"y"}`, 404, "not_found", ""},
		{"POST", "/../grants", `{"role":"auditor","group":"Lab"}`, 422, "invalid", "group"},
		{"POST", "/../grants", `{"role":"auditor","group":"local:staff"}`, 422, "invalid", "group"},
	} {
		path := "/api/v1/groups" + tt.path
		if tt.path == "/../grants" {
			path = "/api/v1/grants"
		}
		a := call(t, h, admin, tt.method, path, tt.body)
		expect(t, tt.method+" "+tt.path+" "+tt.body, a, tt.status, tt.code)
		if fields, _ := a.body["fields"].([]any); tt.field != "" && (len(fields) != 1 || fields[0].(map[string]any)["field"] != tt.field) {
			t.Errorf("%s: names %v, want %s", tt.body, fields, tt.field)
		}
	}
	if a := call(t, h, "ada:id/1", "GET", "/api/v1/me", ""); fmt.Sprint(a.body["groups"]) != "[map[display_name:Research id:"+id+" kind:directory name:id/1] map[display_name:<nil> id:grp_everyone kind:packstation name:local:everyone]]" {
		t.Errorf("me: %v", a.body["groups"])
	}
	if a := call(t, h, admin, "PATCH", "/api/v1/groups/"+id, `{"display_name":null}`); a.Code != 200 || a.body["display_name"] != nil {
		t.Errorf("remove the display name: %d %s", a.Code, a.Body)
	}
	seen := func() string {
		var all []string
		for _, g := range call(t, h, admin, "GET", "/api/v1/groups?q=id/", "").items() {
			g := g.(map[string]any)
			all = append(all, fmt.Sprint(g["name"], " ", g["seen"]))
		}
		slices.Sort(all)
		return strings.Join(all, ", ")
	}
	if got := seen(); got != "id/1 true, id/2 false, id/3 false" {
		t.Errorf("seen: %s", got)
	}
	expect(t, "without the role", call(t, h, "ada", "POST", "/api/v1/groups", `{"name":"x"}`), 403, "forbidden")
}

func TestUserAccess(t *testing.T) {
	h, _ := newAPI(t)
	ada, _ := call(t, h, "ada:leads", "GET", "/api/v1/me", "").body["id"].(string)
	read := func() answer {
		t.Helper()
		a := call(t, h, admin, "GET", "/api/v1/users/"+ada+"/access", "")
		expect(t, "read", a, 200, "")
		return a
	}
	if a := read(); fmt.Sprint(a.body["permissions"], a.body["grants"], a.body["blocked"]) != "[] [] false" || a.body["groups_as_of"] == nil {
		t.Errorf("without a grant: %s", a.Body)
	} else if fmt.Sprint(a.body["limits"]) != "[]" {
		t.Errorf("a limit without a grant: %s", a.Body)
	}
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"leads","uploads_from":{"groups":["finance"]}}`), 201, "")
	a, me := read(), call(t, h, "ada:leads", "GET", "/api/v1/me", "")
	for _, key := range []string{"groups", "permissions", "limits"} {
		if got, want := fmt.Sprint(a.body[key]), fmt.Sprint(me.body[key]); got != want || a.body[key] == nil {
			t.Errorf("%s: got %s, want %s", key, got, want)
		}
	}
	if grants, _ := a.body["grants"].([]any); len(grants) != 1 || grants[0].(map[string]any)["group"].(map[string]any)["name"] != "leads" {
		t.Errorf("grants: %v", a.body["grants"])
	}
	expect(t, "unknown", call(t, h, admin, "GET", "/api/v1/users/usr_X/access", ""), 404, "not_found")
	expect(t, "not an ID", call(t, h, admin, "GET", "/api/v1/users/%00/access", ""), 404, "not_found")
	expect(t, "the user", call(t, h, "ada:leads", "GET", "/api/v1/users/"+ada+"/access", ""), 403, "forbidden")

	roles := call(t, h, "new", "GET", "/api/v1/roles", "")
	expect(t, "roles", roles, 200, "")
	var names []string
	for _, r := range roles.items() {
		r := r.(map[string]any)
		names = append(names, fmt.Sprint(r["id"], " ", len(r["permissions"].([]any))))
	}
	if got := strings.Join(names, ", "); got != "submitter 3, releaser 6, auditor 1, security_officer 8, admin 17" {
		t.Errorf("roles: %s", got)
	}
}

// Only an admin gets the whole list, the filter by group, and what the lists say about roles and use.
func TestListsForAdmins(t *testing.T) {
	h, _ := newAPI(t)
	call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	for _, role := range []string{"releaser", "auditor", "submitter"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, role, role)), 201, "")
	}
	staff, _ := call(t, h, admin, "GET", "/api/v1/groups?q=staff", "").items()[0].(map[string]any)["id"].(string)
	for _, tt := range []struct {
		path   string
		others []string // who can search there
		keys   []string
	}{
		{"/api/v1/users?q=ada", []string{"bob:releaser", "bob:auditor"}, []string{"blocked", "last_used_at", "groups_as_of", "grants", "other_accounts", "more_accounts"}},
		{"/api/v1/groups?q=staff", []string{"bob:releaser", "bob:submitter"}, []string{"member_count", "grants"}},
	} {
		for _, who := range append(tt.others, admin) {
			a := call(t, h, who, "GET", tt.path, "")
			expect(t, who+" "+tt.path, a, 200, "")
			for _, key := range tt.keys {
				if _, there := a.items()[0].(map[string]any)[key]; there != (who == admin) {
					t.Errorf("%s, %s: %s is there: %v", who, tt.path, key, there)
				}
			}
		}
	}
	expect(t, "groups for an auditor", call(t, h, "bob:auditor", "GET", "/api/v1/groups?q=staff", ""), 403, "forbidden")
	for _, path := range []string{"/api/v1/users", "/api/v1/users?group=" + staff, "/api/v1/users?q=ada&group=" + staff} {
		for _, who := range []string{"bob:releaser", "bob:auditor", "bob:submitter"} {
			expect(t, who+" "+path, call(t, h, who, "GET", path, ""), 403, "forbidden")
		}
		if a := call(t, h, admin, "GET", path, ""); a.Code != 200 || strings.Contains(path, "group") && len(a.items()) != 1 {
			t.Errorf("%s: %d %s", path, a.Code, a.Body)
		}
	}
	for who, status := range map[string]int{admin: 404, "bob:releaser": 403, "bob:auditor": 403} { // without the permission, nobody can try IDs
		expect(t, who+", a group that does not exist", call(t, h, who, "GET", "/api/v1/users?q=ada&group=grp_X", ""), status, map[int]string{403: "forbidden", 404: "not_found"}[status])
	}
	expect(t, "an empty group", call(t, h, admin, "GET", "/api/v1/users?group=", ""), 400, "bad_request")
	if a := call(t, h, admin, "GET", "/api/v1/groups/"+staff, ""); a.Code != 200 || fmt.Sprint(a.body["member_count"], a.body["grants"]) != "<nil> []" {
		t.Errorf("one group: %d %s", a.Code, a.Body)
	}
}

// With only the right to upload, somebody finds people by name, and never learns an email address.
func TestUploadersFindPeople(t *testing.T) {
	h, db := newAPI(t)
	for _, role := range []string{"releaser", "auditor", "submitter"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, role, role)), 201, "")
	}
	expect(t, "service account", call(t, h, admin, "POST", services, `{"name":"jo-robot","responsible":{"groups":["admins"]}}`), 201, "")
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, _, err := access.AddLocalUser(t.Context(), tx, access.NewLocalUser{Username: "jlocal", Name: "Jo Local", Email: "secret-jo@example.org"}, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for name, email := range map[string]string{"Jo Example": "secret-one@example.org", "Jo Blocked": "secret-two@example.org", "jo@example.org": "jo@example.org", "Jo (secret-three@example.org)": "", "Kim": "jo.kim@example.org"} {
		call(t, h, name, "GET", "/api/v1/me", "")
		if _, err := db.Exec(t.Context(), "UPDATE users SET email = nullif($2, ''), blocked_at = CASE WHEN name = 'Jo Blocked' THEN now() END WHERE name = $1", name, email); err != nil {
			t.Fatal(err)
		}
	}
	const who = "bob:submitter"
	find := func(query string) string {
		t.Helper()
		a := call(t, h, who, "GET", "/api/v1/users?"+query, "")
		expect(t, query, a, 200, "")
		if strings.Contains(a.Body.String(), "@") || strings.Contains(a.Body.String(), "email") || a.body["next_cursor"] != nil {
			t.Errorf("%s: %s", query, a.Body)
		}
		var names []string
		for _, item := range a.items() {
			user, _ := item.(map[string]any)
			names = append(names, fmt.Sprint(user["name"]))
			want := []string{"id", "name", "same_name", "source", "username"}
			if keys := slices.Sorted(maps.Keys(user)); !slices.Equal(keys, want) {
				t.Errorf("%s: the fields %q, want %q", query, keys, want)
			}
		}
		return strings.Join(names, ", ")
	}
	for query, want := range map[string]string{
		"q=jo": "Jo Example, Jo Local", "q=EXAMPLE": "Jo Example", "q=jlocal": "Jo Local", "q=jo&source=local": "Jo Local", "q=jo&source=people": "Jo Example, Jo Local",
		"q=jo&source=service": "", "q=jo&limit=1": "Jo Example",
		// Addresses and parts of them, also of a user whose name is one.
		"q=secret-one%40example.org": "", "q=secret-jo%40example.org": "", "q=jo%40example.org": "", "q=jo.kim": "", "q=secret": "", "q=%40example": "", "q=example.org": "",
	} {
		if got := find(query); got != want {
			t.Errorf("%s finds %q, want %q", query, got, want)
		}
	}
	for i := range 12 {
		call(t, h, fmt.Sprintf("many %02d", i), "GET", "/api/v1/me", "")
	}
	for _, query := range []string{"q=many", "q=many&limit=200"} {
		if got := strings.Count(find(query), "many"); got != 10 {
			t.Errorf("%s: %d results, want 10", query, got)
		}
	}
	// A short name comes first, also if more than ten others contain it and sort before it.
	for i := range 11 {
		call(t, h, fmt.Sprintf("Ali %02d", i), "GET", "/api/v1/me", "")
	}
	call(t, h, "Li", "GET", "/api/v1/me", "")
	if _, err := db.Exec(t.Context(), "UPDATE users SET name = 'Zoe' WHERE name = 'Jo Local'"); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{"q=li": "Li, Ali 00, ", "q=LI": "Li, Ali 00, ", "q=JLOCAL": "Zoe"} {
		if got := find(query); !strings.HasPrefix(got, want) {
			t.Errorf("%s finds %q, want %q first", query, got, want)
		}
	}
	page := call(t, h, admin, "GET", "/api/v1/users?q=many&limit=1", "")
	cursor, _ := page.body["next_cursor"].(string)
	for query, status := range map[string]int{"": 403, "source=people": 403, "q=jo&group=grp_X": 403, "group=grp_X": 403, "q=": 400, "q=j": 400, "q=many&cursor=" + cursor: 400} {
		expect(t, "query "+query, call(t, h, who, "GET", "/api/v1/users?"+query, ""), status, map[int]string{400: "bad_request", 403: "forbidden"}[status])
	}
	// Whoever has another right too gets the same as without the right to upload.
	for _, role := range []string{"releaser", "auditor", "admins"} {
		const path = "/api/v1/users?q=jo&limit=3"
		without, with := call(t, h, "eve:"+role, "GET", path, ""), call(t, h, "eve:"+role+",submitter", "GET", path, "")
		if without.Code != 200 || without.Body.String() != with.Body.String() || !strings.Contains(without.Body.String(), "@example.org") || without.body["next_cursor"] == nil {
			t.Errorf("%s: %s, and with the right to upload: %s", role, without.Body, with.Body)
		}
	}
}

// A username that looks like an email address, or is one, is found and shown as a username. The field for the address stays away.
func TestUploadersFindUsernamesLikeAddresses(t *testing.T) {
	h, db := newAPI(t)
	expect(t, "submitter", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"submitter","group":"submitter"}`), 201, "")
	if _, err := db.Exec(t.Context(), `INSERT INTO users (id, issuer, subject, name, username, email) VALUES
		('usr_1', 'i', '1', 'Kim One', 'one@example.org', 'one@example.org'), ('usr_2', 'i', '2', 'two@example.org', 'kim.two', 'two@example.org'),
		('usr_3', 'i', '3', 'three@example.org', NULL, 'three@example.org')`); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{
		"one%40example": `[{"id":"usr_1","name":"Kim One","source":"i","username":"one@example.org","same_name":false}]`,
		"kim.two":       `[{"id":"usr_2","name":"kim.two","source":"i","username":"kim.two","same_name":false}]`, // the name is an address
		"two%40example": `[]`, "three": `[]`,
	} {
		a := call(t, h, "bob:submitter", "GET", "/api/v1/users?q="+query, "")
		expect(t, query, a, 200, "")
		if got := strings.TrimSpace(a.Body.String()); got != `{"items":`+want+`,"next_cursor":null}` {
			t.Errorf("%s: %s, want the items %s", query, got, want)
		}
	}
}

// Two people who look the same to an uploader are marked, also if only one of them is in the answer.
func TestUploadersSeeTheSameName(t *testing.T) {
	h, db := newAPI(t)
	expect(t, "submitter", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"submitter","group":"submitter"}`), 201, "")
	call(t, h, "bob:submitter", "GET", "/api/v1/me", "")
	if _, err := db.Exec(t.Context(), `INSERT INTO users (id, issuer, subject, name, blocked_at) VALUES
		('usr_twin1', 'i', 'twin1', 'Kim Twin', NULL), ('usr_twin2', 'i', 'twin2', 'KIM TWIN', NULL),
		('usr_far1', 'i', 'far1', 'Kim Far', NULL), ('usr_far2', 'other', 'far2', 'Kim Far', NULL),
		('usr_local1', 'local', 'kim1', 'Kim Local', NULL), ('usr_local2', 'local', 'kim2', 'Kim Local', NULL),
		('usr_blocked1', 'i', 'blocked1', 'Kim Blocked', NULL), ('usr_blocked2', 'i', 'blocked2', 'Kim Blocked', now()),
		('usr_service1', 'i', 'service1', 'kim-robot', NULL), ('usr_service2', 'service', 'kim-robot', 'kim-robot', NULL),
		('usr_before', 'i', 'before', 'Kim Again', NULL), ('usr_since', 'i', 'since', 'kim again', NULL),
		('usr_half2', 'i', 'half2', 'Kim Half', NULL), ('usr_half1', 'i', 'half1', 'Kim Half', NULL)`); err != nil {
		t.Fatal(err)
	}
	// The provider gave the username of somebody who has left to a new user with the same name.
	if _, err := db.Exec(t.Context(), `UPDATE users SET username = CASE id WHEN 'usr_before' THEN 'kagain' WHEN 'usr_since' THEN 'KAgain' WHEN 'usr_half2' THEN 'x.two' ELSE subject END
		WHERE issuer = 'local' OR id IN ('usr_before', 'usr_since', 'usr_half2')`); err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		call(t, h, fmt.Sprintf("many %02d", i), "GET", "/api/v1/me", "")
	}
	if _, err := db.Exec(t.Context(), "UPDATE users SET name = 'many' WHERE name LIKE 'many%'"); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{
		"twin": "usr_twin1 usr_twin2", "twin&limit=1": "one", "far": "", "local": "", "kim1": "", "again": "usr_before usr_since", "kagain": "usr_before usr_since", "half": "usr_half1", "half&limit=1": "usr_half1", "blocked": "", "robot": "", "many": "all",
	} {
		a := call(t, h, "bob:submitter", "GET", "/api/v1/users?q="+query, "")
		expect(t, query, a, 200, "")
		var same []string
		for _, item := range a.items() {
			if user := item.(map[string]any); user["same_name"] == true {
				same = append(same, fmt.Sprint(user["id"]))
			}
		}
		slices.Sort(same)
		if got := strings.Join(same, " "); len(a.items()) == 0 || got != want && (want != "one" || len(same) != 1) && (want != "all" || len(same) != 10) {
			t.Errorf("%s: the same name for %q, want %q: %s", query, got, want, a.Body)
		}
	}
}

func TestLimitedReleaser(t *testing.T) {
	h, _ := newAPI(t)
	ada, _ := call(t, h, "ada", "GET", "/api/v1/me", "").body["id"].(string)
	uploads := func(token string) string {
		t.Helper()
		me := call(t, h, token, "GET", "/api/v1/me", "")
		limits, there := me.body["limits"].([]any)
		if !there {
			return "missing"
		}
		if len(limits) != 1 {
			return fmt.Sprint(limits)
		}
		limit := limits[0].(map[string]any)
		if got := fmt.Sprint(limit["permissions"]); got != "[releases:read releases:revoke submissions:read submissions:reject submissions:release submissions:retry]" {
			t.Errorf("the limit is for %s", got)
		}
		text, _ := json.Marshal(limit["uploads_from"])
		return string(text)
	}
	if got := uploads("rob:leads") + " " + uploads(admin); got != "[] []" {
		t.Errorf("before the grant: %s", got)
	}
	created := call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"leads","uploads_from":{"users":["`+ada+`"],"groups":["finance"]}}`)
	expect(t, "create", created, 201, "")
	listed := call(t, h, admin, "GET", "/api/v1/grants?limit=1", "")
	from, _ := json.Marshal(created.body["uploads_from"])
	if again, _ := json.Marshal(listed.items()[0].(map[string]any)["uploads_from"]); !strings.Contains(string(from), `"name":"finance"`) || !strings.Contains(string(from), `"name":"ada"`) || string(again) != string(from) || uploads("rob:leads") != string(from) {
		t.Errorf("created %s, listed %s, me %s", from, again, uploads("rob:leads"))
	}
	if got := uploads("root:leads"); got == "[]" {
		t.Error("a user of the group has no limit")
	}
	event := call(t, h, admin, "GET", "/api/v1/events?action=grant.create", "").items()[0].(map[string]any)["details"].(map[string]any)
	if got := fmt.Sprint(event["uploads_from"]); got != "map[groups:[finance] users:["+ada+"]]" {
		t.Errorf("event: %s", got)
	}
	expect(t, "without a limit, it is another grant", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"leads","uploads_from":null}`), 201, "")
	if got := uploads("rob:leads"); got != "[]" {
		t.Errorf("with both grants: %s", got)
	}
	for _, tt := range []struct {
		body, field string
	}{
		{`{"role":"auditor","group":"x","uploads_from":{"groups":["finance"]}}`, "uploads_from"},
		{`{"role":"admin","group":"x","uploads_from":{"groups":["finance"]}}`, "uploads_from"},
		{`{"role":"releaser","group":"x","uploads_from":{}}`, "uploads_from"},
		{`{"role":"releaser","group":"x","uploads_from":{"groups":[],"users":[]}}`, "uploads_from"},
		{`{"role":"releaser","group":"x","uploads_from":{"groups":["a",""]}}`, "uploads_from.groups[1]"},
		{`{"role":"releaser","group":"x","uploads_from":{"groups":["a","local:unknown"]}}`, "uploads_from.groups[1]"},
		{`{"role":"releaser","group":"x","uploads_from":{"groups":["a","grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"]}}`, "uploads_from.groups[1]"},
		{`{"role":"releaser","group":"grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"}`, "group"},
		{`{"role":"releaser","group":"x","uploads_from":{"users":["usr_X"]}}`, "uploads_from.users[0]"},
		{`{"role":"releaser","group":"x","uploads_from":{"group":["a"]}}`, "uploads_from.group"},
		{`{"role":"releaser","group":"local:unknown","uploads_from":{"groups":["a"]}}`, "group"},
	} {
		a := call(t, h, admin, "POST", "/api/v1/grants", tt.body)
		expect(t, tt.body, a, 422, "invalid")
		if fields, _ := a.body["fields"].([]any); len(fields) != 1 || fields[0].(map[string]any)["field"] != tt.field {
			t.Errorf("%s: names %v, want %s", tt.body, fields, tt.field)
		}
	}
	expect(t, "the same limit in another order", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"leads","uploads_from":{"groups":["finance","finance"],"users":["`+ada+`"]}}`), 409, "already_exists")
}

func TestPackstationGroups(t *testing.T) {
	h, db := newAPI(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		return policy.Init(t.Context(), tx, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"})
	}); err != nil {
		t.Fatal(err)
	}
	created := call(t, h, admin, "POST", "/api/v1/groups", `{"name":"local:team","display_name":"Team"}`)
	expect(t, "create", created, 201, "")
	team, _ := created.body["id"].(string)
	if created.body["kind"] != "packstation" || created.body["seen"] != true {
		t.Errorf("created %s", created.Body)
	}
	ada, _ := call(t, h, "ada", "GET", "/api/v1/me", "").body["id"].(string)
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"auditor","group":"local:team"}`), 201, "")
	expect(t, "before", call(t, h, "ada", "GET", "/api/v1/events", ""), 403, "forbidden")

	members := "/api/v1/groups/" + team + "/members"
	added := call(t, h, admin, "POST", members, `{"user_id":"`+ada+`"}`, "Idempotency-Key", "k")
	expect(t, "add a user", added, 201, "")
	again := call(t, h, admin, "POST", members, `{"user_id":"`+ada+`"}`, "Idempotency-Key", "k")
	if expect(t, "the same request again", again, 201, ""); added.body["id"] != again.body["id"] {
		t.Errorf("got %s and %s", added.Body, again.Body)
	}
	expect(t, "add a group", call(t, h, admin, "POST", members, `{"group":"finance"}`), 201, "")
	expect(t, "a member", call(t, h, "ada", "GET", "/api/v1/events", ""), 200, "")
	expect(t, "a member through a group", call(t, h, "eve:finance", "GET", "/api/v1/events", ""), 200, "")

	first := call(t, h, admin, "GET", members+"?limit=1", "")
	cursor, _ := first.body["next_cursor"].(string)
	second := call(t, h, admin, "GET", members+"?limit=1&cursor="+url.QueryEscape(cursor), "")
	if len(first.items()) != 1 || len(second.items()) != 1 || second.body["next_cursor"] != nil ||
		first.items()[0].(map[string]any)["user"] == nil || second.items()[0].(map[string]any)["group"] == nil {
		t.Errorf("pages: %s, then %s", first.Body, second.Body)
	}

	e := call(t, h, admin, "GET", "/api/v1/events?action=group.add_member", "").items()
	if len(e) != 2 || e[0].(map[string]any)["actor"].(map[string]any)["source"] != "i" {
		t.Errorf("events: %v", e)
	}
	if e := call(t, h, admin, "GET", "/api/v1/events?action=grant.create", "").items(); e[len(e)-1].(map[string]any)["actor"].(map[string]any)["source"] != nil {
		t.Errorf("the event of the host: %v", e)
	}

	for _, tt := range []struct {
		method, path, body string
		status             int
		code, field        string
	}{
		{"POST", members, `{}`, 422, "invalid", "user_id"},
		{"POST", members, `{"user_id":"` + ada + `","group":"finance"}`, 422, "invalid", "group"},
		{"POST", members, `{"user_id":""}`, 422, "invalid", "user_id"},
		{"POST", members, `{"user_id":"usr_X"}`, 422, "invalid", "user_id"},
		{"POST", members, `{"group":""}`, 422, "invalid", "group"},
		{"POST", members, `{"group":"` + strings.Repeat("x", 256) + `"}`, 422, "invalid", "group"},
		{"POST", members, `{"group":"local:everyone"}`, 422, "invalid", "group"},
		{"POST", members, `{"group":"grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"}`, 422, "invalid", "group"},
		{"POST", "/api/v1/groups", `{"name":"grp_K5XJDQ7RZT2WNVH3MBYCPLF6GA"}`, 422, "invalid", "name"},
		{"POST", members, `{"group":"TEAM"}`, 422, "invalid", "group"},
		{"POST", members, `{"group":"finance"}`, 409, "already_exists", ""},
		{"POST", "/api/v1/groups/grp_X/members", `{"group":"finance"}`, 404, "not_found", ""},
		{"POST", "/api/v1/groups/grp_everyone/members", `{"group":"finance"}`, 409, "not_managed", ""},
		{"GET", "/api/v1/groups/grp_everyone/members", "", 409, "not_managed", ""},
		{"GET", "/api/v1/groups/%00/members", "", 404, "not_found", ""},
		{"GET", members + "?limit=1&cursor=x", "", 400, "bad_request", ""},
		{"DELETE", members + "/mbr_X", "", 404, "not_found", ""},
		{"DELETE", members + "/%ff", "", 404, "not_found", ""},
		{"PATCH", "/api/v1/groups/grp_everyone", `{"display_name":"All"}`, 409, "not_managed", ""},
		{"DELETE", "/api/v1/groups/grp_everyone", "", 409, "not_managed", ""},
		{"DELETE", "/api/v1/groups/grp_X", "", 404, "not_found", ""},
		{"DELETE", "/api/v1/groups/" + team, "", 409, "in_use", ""},
		{"POST", "/api/v1/grants", `{"role":"releaser","group":"local:everyone"}`, 422, "invalid", "role"},
		{"POST", "/api/v1/grants", `{"role":"releaser","group":"local:unknown"}`, 422, "invalid", "group"},
		{"POST", "/api/v1/grants", `{"role":"submitter","group":"local:everyone"}`, 201, "", ""},
	} {
		a := call(t, h, admin, tt.method, tt.path, tt.body)
		expect(t, tt.method+" "+tt.path+" "+tt.body, a, tt.status, tt.code)
		if fields, _ := a.body["fields"].([]any); tt.field != "" && (len(fields) != 1 || fields[0].(map[string]any)["field"] != tt.field) {
			t.Errorf("%s: names %v, want %s", tt.body, fields, tt.field)
		}
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO groups (id, name, seen) SELECT 'grp_' || n, 'g' || n, true FROM generate_series(1, 998) n"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO group_members (id, group_name, member_group) SELECT 'mbr_' || n, 'local:team', 'g' || n FROM generate_series(1, 998) n"); err != nil {
		t.Fatal(err)
	}
	full := call(t, h, admin, "POST", members, `{"group":"one-more"}`)
	if expect(t, "too many members", full, 409, "limit_reached"); fmt.Sprint(full.body["limit"]) != "map[max:1000 name:group_members used:1000]" {
		t.Errorf("got %s", full.Body)
	}
	for _, id := range []any{added.body["id"], second.items()[0].(map[string]any)["id"]} {
		expect(t, "remove", call(t, h, admin, "DELETE", fmt.Sprint(members, "/", id), ""), 204, "")
	}
	expect(t, "not a member any more", call(t, h, "ada", "GET", "/api/v1/events", ""), 403, "forbidden")

	grants := call(t, h, admin, "GET", "/api/v1/grants", "").items()
	for _, g := range grants {
		if g := g.(map[string]any); g["role"] == "auditor" {
			expect(t, "remove the grant", call(t, h, admin, "DELETE", fmt.Sprint("/api/v1/grants/", g["id"]), ""), 204, "")
		}
	}
	save := func(document string, replaces int) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			_, err := policy.Save(t.Context(), tx, document, replaces, audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	save(policy.First+"rules: [{name: r, to: {groups: [local:team]}, action: deny}]\n", 1)
	usedBy := func(what, id, want string) {
		t.Helper()
		a := call(t, h, admin, "GET", "/api/v1/groups/"+id, "")
		if got, _ := json.Marshal(a.body["used_by"]); a.Code != 200 || string(got) != want {
			t.Errorf("%s: %d %s, want %s", what, a.Code, a.Body, want)
		}
	}
	usedBy("in the policy", team, `["policy"]`)
	a := call(t, h, admin, "DELETE", "/api/v1/groups/"+team, "")
	if expect(t, "in the policy", a, 409, "in_use"); a.body["message"] != "This group is still used by the policy." {
		t.Errorf("got %s", a.Body)
	}
	save(policy.First, 2)
	usedBy("not in use", team, `[]`)
	expect(t, "delete", call(t, h, admin, "DELETE", "/api/v1/groups/"+team, ""), 204, "")
	expect(t, "read a deleted group", call(t, h, admin, "GET", "/api/v1/groups/"+team, ""), 404, "not_found")
	expect(t, "the name again", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"local:team"}`), 422, "invalid")
}

func TestIdempotencyKey(t *testing.T) {
	h, db := newAPI(t)
	post := func(token, key, body string) answer {
		return call(t, h, token, "POST", "/api/v1/grants", body, "Idempotency-Key", key)
	}
	const body = `{"role":"auditor","group":"g"}`

	// The same request several times at once, as after a lost answer.
	var wg sync.WaitGroup
	var mu sync.Mutex
	answers := map[string]int{}
	for range 6 {
		wg.Go(func() {
			a := post(admin, "k1", body)
			mu.Lock()
			defer mu.Unlock()
			answers[fmt.Sprint(a.Code, a.Body)]++
		})
	}
	wg.Wait()
	if len(answers) != 1 {
		t.Fatalf("different answers to the same request: %v", answers)
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/events?action=grant.create&actor_id="+call(t, h, admin, "GET", "/api/v1/me", "").body["id"].(string), "").items()); n != 1 {
		t.Errorf("one request made %d grants", n)
	}

	// Two that arrive before either has made its change. The lock on grants, which both need, holds them up.
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "SELECT pg_advisory_xact_lock(72258473)"); err != nil {
		t.Fatal(err)
	}
	both := make(chan answer, 2)
	for range cap(both) {
		go func() { both <- post(admin, "k0", `{"role":"auditor","group":"both"}`) }()
	}
	for waiting := 0; waiting < 2; time.Sleep(10 * time.Millisecond) {
		if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
			WHERE locktype = 'advisory' AND NOT granted AND datname = current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a, b := <-both, <-both; a.Code != 201 || a.Body.String() != b.Body.String() {
		t.Errorf("two at once: %s and %s", a.Body, b.Body)
	}

	// A key is kept for 24 hours.
	me := call(t, h, admin, "GET", "/api/v1/me", "").body["id"]
	if _, err := db.Exec(t.Context(), `INSERT INTO idempotency_keys (user_id, key, request, status, response, created_at)
		VALUES ($1, 'day', 'x', 201, '{}', now() - interval '23 hours 50 minutes'), ($1, 'old', 'x', 201, '{}', now() - interval '24 hours 10 minutes')`, me); err != nil {
		t.Fatal(err)
	}
	expect(t, "a key from today", post(admin, "day", `{"role":"auditor","group":"day"}`), 409, "idempotency_key_reused")
	expect(t, "a key from yesterday", post(admin, "old", `{"role":"auditor","group":"day"}`), 201, "")

	// The same body for another endpoint is another request.
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/other", nil)
	r.Header.Set("Idempotency-Key", "k1")
	err = (&api{Options{DB: db}}).once(httptest.NewRecorder(), r, caller{User: access.User{ID: me.(string)}}, []byte(body), 201, func(pgx.Tx) (any, error) { return nil, nil })
	if p := new(problem); !errors.As(err, &p) || p.code != "idempotency_key_reused" {
		t.Errorf("another endpoint: %v", err)
	}

	expect(t, "another body", post(admin, "k1", `{"role":"auditor","group":"h"}`), 409, "idempotency_key_reused")
	expect(t, "the key of somebody else", post("boss:admins", "k1", `{"role":"auditor","group":"h"}`), 201, "")
	expect(t, "an error", post(admin, "k2", `{"role":"auditor","user_id":"usr_X"}`), 422, "invalid")
	expect(t, "the same key after an error", post(admin, "k2", `{"role":"auditor","group":"i"}`), 201, "")
	expect(t, "an empty key", post(admin, "", body), 400, "bad_request")
	expect(t, "a long key", post(admin, strings.Repeat("k", 256), body), 400, "bad_request")

	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM idempotency_keys").Scan(&n); err != nil || n != 6 {
		t.Errorf("%d keys are kept, %v, want 6", n, err)
	}
}

func TestLists(t *testing.T) {
	h, _ := newAPI(t)
	for i := range 5 {
		expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","group":"team %d"}`, i)), 201, "")
		expect(t, "member", call(t, h, fmt.Sprintf("member%d:team %d", i, i), "GET", "/api/v1/me", ""), 200, "")
	}
	for path, want := range map[string]int{
		"/api/v1/grants?": 6, "/api/v1/events?": 6, "/api/v1/users?q=member": 5, "/api/v1/users?": 6, "/api/v1/users?source=people": 6, "/api/v1/groups?": 7, "/api/v1/groups?q=TEAM": 5, "/api/v1/events?action=grant.create&since=2020-01-01T00:00:00Z": 6,
	} {
		seen := map[string]bool{}
		for cursor, pages := "", 1; ; pages++ {
			a := call(t, h, admin, "GET", path+"&limit=2"+cursor, "")
			expect(t, path, a, 200, "")
			for _, item := range a.items() {
				seen[fmt.Sprint(item)] = true
			}
			next, more := a.body["next_cursor"].(string)
			if !more {
				if pages != (want+1)/2 {
					t.Errorf("%s: %d pages for %d entries", path, pages, want)
				}
				break
			}
			cursor = "&cursor=" + url.QueryEscape(next)
		}
		if len(seen) != want {
			t.Errorf("%s: %d different entries, want %d", path, len(seen), want)
		}
	}
	if a := call(t, h, admin, "GET", "/api/v1/users?q=nobody", ""); !strings.Contains(a.Body.String(), `"items":[]`) {
		t.Errorf("nothing found: %s", a.Body)
	}
	for _, path := range []string{
		"/api/v1/grants?limit=0", "/api/v1/grants?limit=201", "/api/v1/grants?limit=x", "/api/v1/grants?cursor=x", "/api/v1/grants?cursor=bnVsbA",
		"/api/v1/users?q=ab&cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"id":"usr_1","name":"a\u0000"}`)),
		"/api/v1/users?q=", "/api/v1/users?source=person", "/api/v1/users?q=a", "/api/v1/users?q=a%00b", "/api/v1/users?q=%ff%ff", "/api/v1/events?since=yesterday",
		"/api/v1/events?actor=usr_1", "/api/v1/events?Result=ok", "/api/v1/events?result=ok;x=1", "/api/v1/events?result=%zz", "/api/v1/events?result=",
		"/api/v1/events?result", "/api/v1/events?result=ok&result=failed", "/api/v1/me?x=1", "/api/v1/grants?=", "/api/v1/users?q=ab&id=x",
		"/api/v1/events?filename=" + strings.Repeat("%25", 256), "/api/v1/events?action=" + strings.Repeat("a", 256), "/api/v1/grants?cursor=" + strings.Repeat("a", maxCursor+1),
		"/api/v1/events?result=maybe", "/api/v1/events?digest=xyz", "/api/v1/events?until=2020",
	} {
		expect(t, path, call(t, h, admin, "GET", path, ""), 400, "bad_request")
	}
}

func TestEventsOfAFile(t *testing.T) {
	h, db := newAPI(t)
	uploader := call(t, h, "ada", "GET", "/api/v1/me", "").body["id"]
	digest := strings.Repeat("ab", 32)
	for i, name := range []string{"Report 100%.pdf", "report_2.pdf", "other.txt"} {
		sub := fmt.Sprintf("sub_%d", i)
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', $3, '{central}', now(), 'RECEIVING', now())`, sub, uploader, name); err != nil {
			t.Fatal(err)
		}
		if err := audit.Record(t.Context(), db, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, Action: "submission.create", Result: audit.OK, SubmissionID: sub}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_1', 'sub_1', $1, 1, 'K')", digest); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]string{
		"filename=REPORT": "report_2.pdf Report 100%.pdf", "filename=100%25": "Report 100%.pdf", "filename=t_": "report_2.pdf",
		"digest=" + digest: "report_2.pdf", "digest=" + strings.Repeat("0", 64): "", "filename=report&submission_id=sub_0": "Report 100%.pdf",
	} {
		var names []string
		for _, e := range call(t, h, admin, "GET", "/api/v1/events?"+query, "").items() {
			names = append(names, e.(map[string]any)["filename"].(string))
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("%s: got %q, want %q", query, got, want)
		}
	}

	// With very many matching files the search takes another way.
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'sub_more' || i, $1, '{}', 'report', '{central}', now(), 'RECEIVING', now() FROM generate_series(1, 1200) i`, uploader); err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(t.Context(), db, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, Action: "submission.create", Result: audit.OK, SubmissionID: "sub_more1200"}); err != nil {
		t.Fatal(err)
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/events?filename=REPORT", "").items()); n != 3 {
		t.Errorf("with many files: %d events, want 3", n)
	}
}
