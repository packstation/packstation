package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// notBuilt lists the operations of the contract that the server does not have yet. Remove an operation
// when you add its route.
var notBuilt = []string{}

func loadContract(t *testing.T) *openapi3.T {
	t.Helper()
	return loadFile(t, "../../api/openapi.yaml")
}

// loaded has the files that loadFile has read. Nearly every test needs one, and to read and check it takes a second or more
// with the race detector. Nobody may change it.
var loaded = struct {
	sync.Mutex
	docs map[string]*openapi3.T
}{docs: map[string]*openapi3.T{}}

func loadFile(t *testing.T, path string) *openapi3.T {
	t.Helper()
	loaded.Lock()
	defer loaded.Unlock()
	if doc := loaded.docs[path]; doc != nil {
		return doc
	}
	doc, err := openapi3.NewLoader().LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatal(err)
	}
	loaded.docs[path] = doc
	return doc
}

// scripts/build-release.sh writes the version of the release into copies of the API files. A number here would soon be wrong.
func TestAPIFilesHaveNoRelease(t *testing.T) {
	for _, name := range []string{"openapi", "internal", "scanner"} {
		b, err := os.ReadFile("../../api/" + name + ".yaml") //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "\n  version: 0.0.0-dev #"); n != 1 {
			t.Errorf("api/%s.yaml: %d lines with the version 0.0.0-dev", name, n)
		}
	}
}

func TestServerHasTheRoutesOfTheContract(t *testing.T) {
	served := map[string]bool{}
	needs := map[string]string{}
	query := map[string][]string{}
	for _, r := range (&api{}).routes() {
		served[r.pattern] = true
		query[r.pattern] = r.query
		var names []string
		for _, p := range r.needs {
			names = append(names, string(p))
		}
		if needs[r.pattern] = strings.Join(names, " or "); names == nil {
			needs[r.pattern] = "none"
		}
		if r.public == nil && r.action == "" {
			t.Errorf("%s has no name for the audit trail", r.pattern)
		}
	}
	doc := loadContract(t)
	permissions := []any{"none"} // the operation needs no permission; it may still need a token
	permissions = append(permissions, doc.Components.Schemas["Permission"].Value.Enum...)
	ids := map[string]bool{}
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			pattern := method + " " + path
			if op.OperationID == "" || ids[op.OperationID] {
				t.Errorf("%s: operationId %q is empty or used twice", pattern, op.OperationID)
			}
			ids[op.OperationID] = true
			permission, _ := op.Extensions["x-permission"].(string)
			if served[pattern] && needs[pattern] != permission {
				t.Errorf("%s asks for %q, the contract says %q", pattern, needs[pattern], permission)
			}
			if served[pattern] && strings.HasPrefix(path, "/api/") {
				checkParameters(t, pattern, op, query[pattern])
			}
			for p := range strings.SplitSeq(permission, " or ") {
				if !slices.Contains(permissions, any(p)) {
					t.Errorf("%s: x-permission %q is not a known permission", pattern, p)
				}
			}
			for status, res := range op.Responses.Map() {
				want := []string{"X-Correlation-Id"}
				if status == "401" {
					want = append(want, "WWW-Authenticate")
				}
				for _, name := range want {
					if h := res.Value.Headers[name]; h == nil || !h.Value.Required {
						t.Errorf("%s: response %s does not promise the header %s", pattern, status, name)
					}
				}
			}
			switch waiting := slices.Contains(notBuilt, op.OperationID); {
			case served[pattern] && waiting:
				t.Errorf("%s is served: remove %s from notBuilt", pattern, op.OperationID)
			case !served[pattern] && !waiting:
				t.Errorf("%s is in the contract, but the server does not have it", pattern)
			}
			delete(served, pattern)
		}
	}
	for pattern := range served {
		t.Errorf("%s is served, but not in the contract", pattern)
	}
	for _, id := range notBuilt {
		if !ids[id] {
			t.Errorf("notBuilt lists %s, which is not in the contract", id)
		}
	}
}

// checkParameters compares the query parameters of an operation with those the server takes, and their lengths with
// what checkQuery enforces.
func checkParameters(t *testing.T, pattern string, op *openapi3.Operation, takes []string) {
	t.Helper()
	var promised []string
	for _, ref := range op.Parameters {
		p := ref.Value
		if p.In != "query" {
			continue
		}
		promised = append(promised, p.Name)
		s := p.Schema.Value
		longest := uint64(maxParameter)
		if p.Name == "cursor" {
			longest = maxCursor
		}
		if s.Type.Is("string") && s.Format == "" && s.Pattern == "" && len(s.Enum) == 0 && (s.MinLength < 1 || s.MaxLength == nil || *s.MaxLength != longest) {
			t.Errorf("%s: %s has no minLength or not the maxLength %d", pattern, p.Name, longest)
		}
	}
	slices.Sort(promised)
	takes = slices.Sorted(slices.Values(takes))
	if !slices.Equal(promised, takes) {
		t.Errorf("%s takes %q, the contract says %q", pattern, takes, promised)
	}
}

func TestResponsesMatchTheContract(t *testing.T) {
	for _, tt := range []struct {
		path   string
		ready  error
		status int
	}{
		{"/healthz", errors.New("down"), http.StatusNoContent},
		{"/readyz", nil, http.StatusNoContent},
		{"/readyz", errors.New("down"), http.StatusServiceUnavailable},
	} {
		h := checkContract(t, Handler(Options{Ready: func(context.Context) error { return tt.ready }, Log: slog.New(slog.DiscardHandler)}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, nil))
		if rec.Code != tt.status || rec.Body.Len() != 0 {
			t.Errorf("%s with error %v: got %d %q, want %d and no text", tt.path, tt.ready, rec.Code, rec.Body, tt.status)
		}
	}
}

// checkContract wraps h and fails the test when a response is not what the contract describes. It does not
// judge requests, so a test can send a wrong one and check the answer.
func checkContract(t *testing.T, h http.Handler) http.Handler {
	t.Helper()
	return checkAgainst(t, loadContract(t), h)
}

func checkAgainst(t *testing.T, doc *openapi3.T, h http.Handler) http.Handler {
	t.Helper()
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if err := checkResponse(router, r, rec); err != nil {
			t.Errorf("%s %s answered %d: %v", r.Method, r.URL.Path, rec.Code, err)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func checkResponse(router routers.Router, r *http.Request, rec *httptest.ResponseRecorder) error {
	route, params, err := router.FindRoute(r)
	if err != nil {
		return err
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: r, PathParams: params, Route: route},
		Status:                 rec.Code,
		Header:                 rec.Header(),
		Options:                &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(bytes.Clone(rec.Body.Bytes()))
	return openapi3filter.ValidateResponse(r.Context(), in)
}

// The check itself must notice a wrong response, or it proves nothing.
func TestCheckResponseFindsMistakes(t *testing.T) {
	router, err := gorillamux.NewRouter(loadContract(t))
	if err != nil {
		t.Fatal(err)
	}
	const good = `{"code":"not_found","message":"No such release.","correlation_id":"1"}`
	tests := []struct {
		name   string
		path   string
		status int
		body   string
		noID   bool
		ok     bool
	}{
		{name: "error as described", path: "/api/v1/releases/rel_1", status: http.StatusNotFound, body: good, ok: true},
		{name: "no correlation ID", path: "/api/v1/releases/rel_1", status: http.StatusNotFound, body: good, noID: true},
		{name: "unknown error code", path: "/api/v1/releases/rel_1", status: http.StatusNotFound, body: `{"code":"oops","message":"","correlation_id":"1"}`},
		{name: "field missing", path: "/api/v1/releases/rel_1", status: http.StatusNotFound, body: `{"code":"not_found"}`},
		{name: "release without its fields", path: "/api/v1/releases/rel_1", status: http.StatusOK, body: `{"id":"rel_1"}`},
		{name: "counts is not read as an ID", path: "/api/v1/submissions/counts", status: http.StatusOK, body: `{"counts":{"RELEASING":1},"more":[],"paused_releases":0}`, ok: true},
		{name: "path not in the contract", path: "/api/v1/nothing", status: http.StatusNotFound, body: good},
		{name: "status not in the contract", path: "/healthz", status: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			if !tt.noID {
				rec.Header().Set("X-Correlation-Id", "1")
			}
			rec.WriteHeader(tt.status)
			_, _ = rec.WriteString(tt.body)
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, nil)
			if err := checkResponse(router, r, rec); (err == nil) != tt.ok {
				t.Fatalf("got error %v, want ok = %v", err, tt.ok)
			}
		})
	}
}
