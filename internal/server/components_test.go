package server

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/release"
)

const components = "/api/v1/components"

// newComponentAPI also returns the database as its owner, who can change the times in it.
func newComponentAPI(t *testing.T) (http.Handler, *pgxpool.Pool, *pki.CA) {
	t.Helper()
	h, _, owner, ca := newPublicPort(t)
	return h, owner, ca
}

// newPublicPort also returns the pool of the public port. It has few connections, as on a small host.
func newPublicPort(t *testing.T) (h http.Handler, users, owner *pgxpool.Pool, ca *pki.CA) {
	t.Helper()
	serverURL, ownerURL := dbtest.Empty(t)
	if _, _, err := database.Migrate(t.Context(), ownerURL, serverURL); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "4")
	u.RawQuery = q.Encode()
	if users, err = database.Open(t.Context(), u.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(users.Close)
	config, err := pgxpool.ParseConfig(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["jit"] = "off" // as database.Open does: some tests send requests with this pool
	if owner, err = pgxpool.NewWithConfig(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	if _, err := access.Init(t.Context(), users, "admins", operator); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), users, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	ca, err = pki.Create(filepath.Join(t.TempDir(), pki.File), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return checkContract(t, Handler(Options{DB: users, Submissions: files(users), Releases: &release.Releases{DB: users}, CA: ca, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)})), users, owner, ca
}

func count(t *testing.T, db *pgxpool.Pool, sql string, args ...any) (n int) {
	t.Helper()
	if err := db.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newWorker(t *testing.T, h http.Handler, name string) (id, token string) {
	t.Helper()
	a := call(t, h, admin, "POST", components, fmt.Sprintf(`{"kind":"worker","name":%q,"scanners":["clamav"]}`, name))
	expect(t, "create "+name, a, 201, "")
	join, _ := a.body["join_token"].(map[string]any)
	token, _ = join["value"].(string)
	return text(a, "id"), token
}

func TestComponent(t *testing.T) {
	h, db, ca := newComponentAPI(t)
	created := call(t, h, admin, "POST", components, `{"kind":"worker","name":"scan-1","scanners":["yara","clamav"]}`)
	expect(t, "create", created, 201, "")
	if got := created.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("the join token can be cached: %q", got)
	}
	id := text(created, "id")
	join := created.body["join_token"].(map[string]any)
	value := join["value"].(string)
	content, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "pkj_"))
	if want := pki.Fingerprint(ca.Certificate); err != nil || len(content) != 64 || string(content[:32]) != string(want[:]) {
		t.Errorf("the token does not contain the fingerprint of the CA: %x, %v", content, err)
	}
	if end := expiry(t, join); time.Until(end) < 59*time.Minute || time.Until(end) > time.Hour {
		t.Errorf("the token ends at %v", end)
	}
	if created.body["join_token_expires_at"] != join["expires_at"] {
		t.Errorf("two times for one token: %v and %v", created.body["join_token_expires_at"], join["expires_at"])
	}

	read := call(t, h, admin, "GET", components+"/"+id, "")
	expect(t, "read", read, 200, "")
	if text(read, "state") != "waiting" || text(read, "name") != "scan-1" || fmt.Sprint(read.body["scanners"]) != "[clamav yara]" || read.body["join_token"] != nil {
		t.Errorf("read: %v", read.body)
	}

	// A new token replaces the one before.
	next := call(t, h, admin, "POST", components+"/"+id+"/join-token", "")
	expect(t, "new token", next, 201, "")
	if text(next, "value") == value || next.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("new token: %v", next.body)
	}
	if n := count(t, db, "SELECT count(*) FROM join_tokens WHERE replaced_at IS NOT NULL"); n != 1 {
		t.Errorf("%d tokens were replaced, want 1", n)
	}
	if n := count(t, db, "SELECT count(*) FROM join_tokens WHERE hash IN (sha256($1::text::bytea), sha256($2::text::bytea))", value, text(next, "value")); n != 2 {
		t.Errorf("%d of 2 tokens are stored as a hash", n)
	}
	if all := dump(t, db); strings.Contains(all, value) || strings.Contains(all, text(next, "value")) {
		t.Error("the database contains a join token")
	}

	// The times and the state that a page shows.
	for _, tt := range []struct{ change, state, tokenEnd string }{
		{"UPDATE join_tokens SET expires_at = now()", "waiting", "<nil>"},
		{"UPDATE components SET joined_at = now(), certificate_expires_at = now() + interval '1 day'", "joined", "<nil>"},
		{"UPDATE components SET certificate_expires_at = now()", "expired", "<nil>"},
	} {
		if _, err := db.Exec(t.Context(), tt.change); err != nil {
			t.Fatal(err)
		}
		if got := call(t, h, admin, "GET", components+"/"+id, "").body; got["state"] != tt.state || fmt.Sprint(got["join_token_expires_at"]) != tt.tokenEnd {
			t.Errorf("%s: %v", tt.change, got)
		}
	}
	expect(t, "the name of an expired component", call(t, h, admin, "POST", components, `{"kind":"worker","name":"scan-1","scanners":["clamav"]}`), 409, "already_exists")

	for range 2 {
		expect(t, "remove", call(t, h, admin, "DELETE", components+"/"+id, ""), 204, "")
	}
	expect(t, "read a removed one", call(t, h, admin, "GET", components+"/"+id, ""), 404, "not_found")
	expect(t, "token for a removed one", call(t, h, admin, "POST", components+"/"+id+"/join-token", ""), 404, "not_found")
	expect(t, "remove an unknown one", call(t, h, admin, "DELETE", components+"/cmp_X", ""), 404, "not_found")
	if again, _ := newWorker(t, h, "scan-1"); again == id {
		t.Error("the ID was used again")
	}
	if got := call(t, h, admin, "GET", components, "").items(); len(got) != 1 {
		t.Errorf("the list has %d components, want 1", len(got))
	}

	events, err := audit.List(t.Context(), db, audit.Filter{}, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if strings.HasPrefix(e.Action, "component.") {
			got = append(got, e.Action)
			if e.Details["component_id"] == nil || e.Details["name"] != "scan-1" || e.Details["kind"] != "worker" || e.Actor.Type != audit.User {
				t.Errorf("%s: %+v", e.Action, e)
			}
		}
	}
	if want := "[component.create component.delete component.token component.create]"; fmt.Sprint(got) != want {
		t.Errorf("events %v, want %v", got, want)
	}
}

func TestComponentInvalid(t *testing.T) {
	h, db, _ := newComponentAPI(t)
	many := strings.Repeat(`"a",`, 20) + `"b"`
	for body, wrong := range map[string]string{
		`{}`: "kind name scanners",
		`{"kind":"substation","name":"a","scanners":["clamav"]}`:                      "kind",
		`{"kind":"worker","name":"Scan","scanners":["clamav"]}`:                       "name",
		`{"kind":"worker","name":"a","scanners":[]}`:                                  "scanners",
		`{"kind":"worker","name":"a","scanners":[` + many + `]}`:                      "scanners",
		`{"kind":"worker","name":"a","scanners":["x","ClamAV","x",""]}`:               "scanners[1] scanners[2] scanners[3]",
		`{"kind":"worker","name":"a","scanners":["` + strings.Repeat("a", 65) + `"]}`: "scanners[0]",
	} {
		a := call(t, h, admin, "POST", components, body)
		expect(t, body, a, 422, "invalid")
		var got []string
		list, _ := a.body["fields"].([]any)
		for _, f := range list {
			got = append(got, f.(map[string]any)["field"].(string))
		}
		if strings.Join(got, " ") != wrong {
			t.Errorf("%s: wrong are %v, want %s", body, got, wrong)
		}
	}
	good := `{"kind":"worker","name":"a","scanners":["clamav"]}`
	expect(t, "unknown field", call(t, h, admin, "POST", components, `{"kind":"worker","name":"a","scanners":["clamav"],"destination":"lab"}`), 422, "invalid")
	expect(t, "idempotency key", call(t, h, admin, "POST", components, good, "Idempotency-Key", "k"), 400, "bad_request")
	id, _ := newWorker(t, h, "a")
	expect(t, "idempotency key for a token", call(t, h, admin, "POST", components+"/"+id+"/join-token", "", "Idempotency-Key", "k"), 400, "bad_request")

	off := checkContract(t, Handler(Options{DB: db, Tokens: tokens{}, Log: slog.New(slog.DiscardHandler)}))
	expect(t, "without a CA", call(t, off, admin, "POST", components, good), 409, "internal_port_off")
	expect(t, "token without a CA", call(t, off, admin, "POST", components+"/"+id+"/join-token", ""), 409, "internal_port_off")
	expect(t, "remove without a CA", call(t, off, admin, "DELETE", components+"/"+id, ""), 204, "")
}

func TestManyComponents(t *testing.T) {
	h, db, _ := newComponentAPI(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for range 8 { // at the same time, with one name
		wg.Go(func() {
			a := call(t, h, admin, "POST", components, `{"kind":"worker","name":"same","scanners":["clamav"]}`)
			mu.Lock()
			defer mu.Unlock()
			got[a.Code]++
		})
	}
	wg.Wait()
	if got[201] != 1 || got[409] != 7 {
		t.Errorf("answers %v, want one 201 and seven 409", got)
	}

	id, _ := newWorker(t, h, "tokens")
	for range 8 {
		wg.Go(func() {
			expect(t, "token", call(t, h, admin, "POST", components+"/"+id+"/join-token", ""), 201, "")
		})
	}
	wg.Wait()
	if n := count(t, db, "SELECT count(*) FROM join_tokens WHERE component_id = $1 AND replaced_at IS NULL", id); n != 1 {
		t.Errorf("%d tokens can be used, want 1", n)
	}

	for i := range 3 {
		newWorker(t, h, fmt.Sprintf("w%d", i))
	}
	var names []string
	for cursor := ""; ; {
		path := components + "?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		page := call(t, h, admin, "GET", path, "")
		expect(t, "page", page, 200, "")
		for _, c := range page.items() {
			names = append(names, c.(map[string]any)["name"].(string))
		}
		if cursor = text(page, "next_cursor"); cursor == "" {
			break
		}
	}
	if want := "w2 w1 w0 tokens same"; strings.Join(names, " ") != want {
		t.Errorf("pages have %v, want %s", names, want)
	}
}
