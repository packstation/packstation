package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/attempts"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
)

const block, unblock = `{"blocked":true}`, `{"blocked":false}`

func TestBlockUser(t *testing.T) {
	h, db := newAPI(t)
	ada := text(call(t, h, "ada:staff", "GET", "/api/v1/me", ""), "id")
	boss := text(call(t, h, admin, "GET", "/api/v1/me", ""), "id")
	path := "/api/v1/users/" + ada
	change := func(body string) answer { t.Helper(); return call(t, h, admin, "PATCH", path, body) }

	for _, role := range []string{"auditor", "releaser", "security_officer", "self_release", "submitter"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, role, role)), 201, "")
		expect(t, role, call(t, h, "x:"+role, "PATCH", path, block), 403, "forbidden")
	}
	expect(t, "the user", call(t, h, "ada:staff", "PATCH", path, block), 403, "forbidden")
	expect(t, "without a token", call(t, h, "", "PATCH", path, block), 401, "unauthenticated")
	expect(t, "still works", call(t, h, "ada:staff", "GET", "/api/v1/me", ""), 200, "")

	a := change(block)
	expect(t, "block", a, 200, "")
	if by, _ := a.body["blocked_by"].(map[string]any); a.body["blocked"] != true || a.body["blocked_at"] == nil || by["id"] != boss || a.body["disabled"] != false {
		t.Errorf("blocked: %s", a.Body)
	}
	if read := call(t, h, admin, "GET", path+"/access", ""); read.Body.String() != a.Body.String() {
		t.Errorf("the answer is not the access of the user:\n%s\n%s", a.Body, read.Body)
	}
	expect(t, "a valid token", call(t, h, "ada:staff", "GET", "/api/v1/me", ""), 401, "unauthenticated")
	expect(t, "block again", change(block), 200, "")
	if again := change(block); again.body["blocked_at"] != a.body["blocked_at"] {
		t.Errorf("the time of the block has changed: %s", again.Body)
	}
	if a = change(unblock); a.Code != 200 || a.body["blocked"] != false || a.body["blocked_at"] != nil || a.body["blocked_by"] != nil {
		t.Errorf("unblocked: %s", a.Body)
	}
	expect(t, "unblock again", change(unblock), 200, "")
	expect(t, "works again", call(t, h, "ada:staff", "GET", "/api/v1/me", ""), 200, "")

	// Only the changes are recorded, with the admin and the user.
	var got []string
	events, err := audit.List(t.Context(), db, audit.Filter{Result: audit.OK}, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if strings.HasPrefix(e.Action, "user.") {
			got = append(got, fmt.Sprint(e.Action, " ", e.Actor.ID, " ", e.Details["user_id"]))
		}
	}
	if want := fmt.Sprintf("[user.unblock %[1]s %[2]s user.block %[1]s %[2]s]", boss, ada); fmt.Sprint(got) != want {
		t.Errorf("events %v, want %s", got, want)
	}

	expect(t, "unknown", call(t, h, admin, "PATCH", "/api/v1/users/usr_X", block), 404, "not_found")
	expect(t, "nothing to change", change(`{}`), 422, "invalid")
	expect(t, "null", change(`{"blocked":null}`), 422, "invalid")

	expect(t, "the admin", call(t, h, admin, "PATCH", "/api/v1/users/"+boss, block), 200, "")
	expect(t, "undo it", call(t, h, admin, "PATCH", "/api/v1/users/"+boss, unblock), 401, "unauthenticated")
}

func TestBlockOnTheHostStays(t *testing.T) {
	h, db := newAPI(t)
	person := text(call(t, h, "ada:staff", "GET", "/api/v1/me", ""), "id")
	account := newAccount(t, h, "robot")
	const local = "usr_jane"
	if _, err := db.Exec(t.Context(), "INSERT INTO users (id, issuer, subject, name) VALUES ($1, 'local', 'jane', 'Jane')", local); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{person, account, local} {
		path := "/api/v1/users/" + id
		expect(t, "block", call(t, h, admin, "PATCH", path, block), 200, "")
		if _, err := access.Block(t.Context(), db, id, true, operator); err != nil {
			t.Fatal(err)
		}
		if a := call(t, h, admin, "PATCH", path, block); a.Code != 200 || a.body["blocked"] != true || a.body["blocked_by"] != nil {
			t.Errorf("an admin took over the block: %s", a.Body)
		}
		expect(t, "unblock", call(t, h, admin, "PATCH", path, unblock), 409, "state_conflict")
		if a := call(t, h, admin, "GET", path+"/access", ""); a.body["blocked"] != true || a.body["blocked_by"] != nil {
			t.Errorf("after the attempt: %s", a.Body)
		}
	}
	expect(t, "the token", call(t, h, "ada:staff", "GET", "/api/v1/me", ""), 401, "unauthenticated")
}

// An account works only if it is neither blocked nor turned off. Undoing one leaves the other.
func TestBlockServiceAccount(t *testing.T) {
	h, _ := newAPI(t)
	id := newAccount(t, h, "robot")
	_, value := newToken(t, h, id, "")
	state := func(what string, blocked, disabled bool) {
		t.Helper()
		for _, path := range []string{services + "/" + id, "/api/v1/users/" + id + "/access"} {
			if a := call(t, h, admin, "GET", path, ""); a.body["blocked"] != blocked || a.body["disabled"] != disabled {
				t.Errorf("%s, %s: %s", what, path, a.Body)
			}
		}
		want, code := 200, ""
		if blocked || disabled {
			want, code = 401, "unauthenticated"
		}
		expect(t, what, call(t, h, value, "GET", "/api/v1/me", ""), want, code)
	}
	set := func(path, body string) { t.Helper(); expect(t, body, call(t, h, admin, "PATCH", path, body), 200, "") }
	state("new", false, false)
	set("/api/v1/users/"+id, block)
	state("blocked", true, false)
	set(services+"/"+id, `{"disabled":true}`)
	state("also off", true, true)
	set("/api/v1/users/"+id, unblock)
	state("only off", false, true)
	set("/api/v1/users/"+id, block)
	set(services+"/"+id, `{"disabled":false}`)
	state("only blocked", true, false)
	set("/api/v1/users/"+id, unblock)
	state("works again", false, false)
}

func TestBlockEndsSessionsAndRunningRequests(t *testing.T) {
	s := newSite(t)
	s.provider.Access["groups"] = []string{"admins"}
	j := signedInBrowser(t, s)
	ada := text(j.call(t, s, "GET", "/api/v1/me"), "id")
	o := s.options
	o.Tokens = tokens{"i:"}
	h := checkContract(t, Handler(o)) // the same database, for the other admin
	for _, q := range []string{
		"INSERT INTO sources (issuer, prefix, claim) VALUES ('i', 'i:', '')",
		"INSERT INTO groups (name, id, seen) VALUES ('i:admins', 'grp_i', true)",
		"INSERT INTO grants (id, role, group_name) VALUES ('grt_i', 'admin', 'i:admins')",
	} {
		if _, err := s.db.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}

	r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/grants", &slowly{strings.NewReader(`{"role":"auditor","group":"g1"}`), func() {
		expect(t, "block", call(t, h, "root:i:admins", "PATCH", "/api/v1/users/"+ada, block), 200, "")
	}})
	for name, value := range j {
		r.Header.Add("Cookie", name+"="+value)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	s.ServeHTTP(a.ResponseRecorder, r)
	_ = json.Unmarshal(a.Body.Bytes(), &a.body)
	expect(t, "blocked while sending", a, 401, "unauthenticated")
	if n := s.count(t); n != 0 {
		t.Errorf("%d sessions are left", n)
	}
	expect(t, "unblock", call(t, h, "root:i:admins", "PATCH", "/api/v1/users/"+ada, unblock), 200, "")
	expect(t, "the old session", j.call(t, s, "GET", "/api/v1/me"), 401, "unauthenticated")
}

func TestResetFailedSignIns(t *testing.T) {
	h, db := newAPI(t)
	me := call(t, h, admin, "GET", "/api/v1/me", "").body["id"]
	dbtest.AsOwner(t, db, "INSERT INTO users (id, issuer, claim, subject, name) VALUES ('usr_01JBZ0000000000000000000AN', 'd1', 'entryUUID', 'ann', 'Ann')")
	const path = "/api/v1/users/usr_01JBZ0000000000000000000AN"
	begin := func() *attempts.Attempt {
		t.Helper()
		a, err := attempts.Entries{DB: db}.Begin(t.Context(), "d1", "ann", false, attempts.Rules{Attempts: 3, Quiet: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	read := func() any {
		t.Helper()
		a := call(t, h, admin, "GET", path+"/access", "")
		expect(t, "read", a, 200, "")
		return a.body["failed_sign_ins"]
	}
	if got := read(); got != nil {
		t.Errorf("none: %v", got)
	}
	for range 2 {
		if err := begin().Wrong(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := read().(map[string]any); got["count"] != 2.0 || got["sign_in"] != "known_browser" || got["until"] == nil {
		t.Errorf("two: %v", got)
	}

	const reset = path + "/failed-sign-ins"
	expect(t, "no admin", call(t, h, "ada:staff", "DELETE", reset, ""), 403, "forbidden")
	expect(t, "without a token", call(t, h, "", "DELETE", reset, ""), 401, "unauthenticated")
	expect(t, "unknown", call(t, h, admin, "DELETE", "/api/v1/users/usr_X/failed-sign-ins", ""), 404, "not_found")
	if a := call(t, h, admin, "DELETE", reset, ""); a.Code != 200 || a.body["failed_sign_ins"] != nil {
		t.Errorf("reset: %d %s", a.Code, a.Body)
	}
	expect(t, "again", call(t, h, admin, "DELETE", reset, ""), 200, "")
	begin()
	expect(t, "running", call(t, h, admin, "DELETE", reset, ""), 409, "sign_in_running")

	events, err := audit.List(t.Context(), db, audit.Filter{Result: audit.OK}, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Action == "user.reset_failed_sign_ins" {
			got = append(got, fmt.Sprint(e.Actor.ID, " ", e.Details["user_id"], " ", e.Details["count"]))
		}
	}
	if want := []string{fmt.Sprint(me, " usr_01JBZ0000000000000000000AN 2")}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}
