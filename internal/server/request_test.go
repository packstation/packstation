package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/access"
	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/database/dbtest"
)

// tokens accepts "NAME" or "NAME:GROUP" as a token.
type tokens struct{}

func (tokens) Verify(_ context.Context, raw string) (auth.Token, error) {
	name, group, _ := strings.Cut(raw, ":")
	switch name {
	case "bad":
		return auth.Token{}, errors.New("bad token")
	case "down":
		return auth.Token{}, auth.ErrUnavailable
	}
	t := auth.Token{Issuer: "i", Subject: name, Name: name, ClientID: "cli"}
	if group != "" {
		t.Groups = []string{group}
	}
	return t, nil
}

func newAPI(t *testing.T) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	db := dbtest.New(t)
	if _, err := access.Init(t.Context(), db, "admins", audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}); err != nil {
		t.Fatal(err)
	}
	h := Handler(Options{DB: db, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler), Proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	return checkContract(t, h), db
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
	if me.body["name"] != "ada" || fmt.Sprint(me.body["groups"], me.body["permissions"]) != "[staff] []" {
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
	} {
		r := &http.Request{RemoteAddr: tt.remote, Header: http.Header{"X-Forwarded-For": tt.header}}
		if got := clientIP(r, proxies); got != tt.want {
			t.Errorf("%s with %q: got %q, want %q", tt.remote, tt.header, got, tt.want)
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
		{`{"role":"auditor","user_id":"` + robot + `","expires_at":"2999-01-01T00:00:00Z"}`, 201, "", ""},
		{`{"role":"auditor","user_id":"usr_X"}`, 422, "invalid", "user_id"},
		{`{"role":"auditor","user_id":""}`, 422, "invalid", "user_id"},
		{`{"role":"auditor","group":"g","user_id":"` + robot + `"}`, 422, "invalid", "user_id"},
		{`{"role":"auditor"}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":""}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":"` + strings.Repeat("x", 256) + `"}`, 422, "invalid", "group"},
		{`{"role":"boss","group":"g"}`, 422, "invalid", "role"},
		{`{"role":"auditor","group":"h","expires_at":"2020-01-01T00:00:00Z"}`, 422, "invalid", "expires_at"},
		{`{"role":"auditor","group":7}`, 422, "invalid", "group"},
		{`{"role":"auditor","group":"h","extra":1}`, 422, "invalid", "extra"},
		{`{"role":"auditor","group":"h","expires_at":"soon"}`, 400, "bad_request", ""},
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
	expect(t, "large body", call(t, h, admin, "POST", "/api/v1/grants", strings.Repeat(" ", maxBody+1)), 413, "too_large")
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

	expect(t, "another body", post(admin, "k1", `{"role":"auditor","group":"h"}`), 409, "idempotency_key_reused")
	expect(t, "the key of somebody else", post("boss:admins", "k1", `{"role":"auditor","group":"h"}`), 201, "")
	expect(t, "an error", post(admin, "k2", `{"role":"auditor","user_id":"usr_X"}`), 422, "invalid")
	expect(t, "the same key after an error", post(admin, "k2", `{"role":"auditor","group":"i"}`), 201, "")
	expect(t, "an empty key", post(admin, "", body), 400, "bad_request")
	expect(t, "a long key", post(admin, strings.Repeat("k", 256), body), 400, "bad_request")

	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM idempotency_keys").Scan(&n); err != nil || n != 3 {
		t.Errorf("%d keys are kept, %v, want 3", n, err)
	}
}

func TestLists(t *testing.T) {
	h, _ := newAPI(t)
	for i := range 5 {
		expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"auditor","group":"team %d"}`, i)), 201, "")
		expect(t, "member", call(t, h, fmt.Sprintf("member%d:team %d", i, i), "GET", "/api/v1/me", ""), 200, "")
	}
	for path, want := range map[string]int{
		"/api/v1/grants?": 6, "/api/v1/events?": 6, "/api/v1/users?q=member": 5, "/api/v1/groups?q=TEAM": 5, "/api/v1/events?action=grant.create&since=2020-01-01T00:00:00Z": 6,
	} {
		seen := map[string]bool{}
		for cursor, pages := "", 1; ; pages++ {
			a := call(t, h, admin, "GET", path+"&limit=2&cursor="+url.QueryEscape(cursor), "")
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
			cursor = next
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
		"/api/v1/users", "/api/v1/users?q=a", "/api/v1/users?q=a%00b", "/api/v1/users?q=%ff%ff", "/api/v1/events?since=yesterday",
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
			VALUES ($1, $2, '{}', $3, '{main}', now(), 'RECEIVING', now())`, sub, uploader, name); err != nil {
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
		SELECT 'sub_more' || i, $1, '{}', 'report', '{main}', now(), 'RECEIVING', now() FROM generate_series(1, 1200) i`, uploader); err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(t.Context(), db, audit.Event{Source: audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}, Action: "submission.create", Result: audit.OK, SubmissionID: "sub_more1200"}); err != nil {
		t.Fatal(err)
	}
	if n := len(call(t, h, admin, "GET", "/api/v1/events?filename=REPORT", "").items()); n != 3 {
		t.Errorf("with many files: %d events, want 3", n)
	}
}
