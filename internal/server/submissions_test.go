package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

const submissions = "/api/v1/submissions"

// newUploads is an API where the group staff can upload and the group leads can release.
func newUploads(t *testing.T) (http.Handler, *pgxpool.Pool) {
	t.Helper()
	h, db := newAPI(t)
	for role, group := range map[string]string{"submitter": "staff", "releaser": "leads"} {
		expect(t, role, call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":%q}`, role, group)), 201, "")
	}
	return h, db
}

func create(t *testing.T, h http.Handler, who, filename string) (id string) {
	t.Helper()
	a := call(t, h, who, "POST", submissions, fmt.Sprintf(`{"filename":%q}`, filename))
	expect(t, "create "+filename, a, 201, "")
	return text(a, "id")
}

func move(t *testing.T, db *pgxpool.Pool, id string, to ...workflow.State) {
	t.Helper()
	for _, state := range to {
		by := operator
		by.Actor.Type = map[workflow.State]string{workflow.Inspecting: "worker"}[state]
		if by.Actor.Type == "" {
			by.Actor.Type = "system"
		}
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			return workflow.Move(t.Context(), tx, workflow.Step{Source: by, Submission: id, To: state, Reason: "because"})
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func names(a answer, key string) string {
	var all []string
	for _, item := range a.items() {
		all = append(all, fmt.Sprint(item.(map[string]any)[key]))
	}
	return strings.Join(all, " ")
}

func TestCreateSubmission(t *testing.T) {
	h, db := newUploads(t)
	bob := text(call(t, h, "bob:leads", "GET", "/api/v1/me", ""), "id")
	before := time.Now()
	body := fmt.Sprintf(`{"filename":"report 1.pdf","requested_audience":{"users":[%q,%q],"groups":["leads","leads"]}}`, bob, bob)
	a := call(t, h, "ada:staff", "POST", submissions, body, "Idempotency-Key", "k")
	expect(t, "create", a, 201, "")
	id, ada := text(a, "id"), a.body["uploader"].(map[string]any)["id"].(string)
	upload := a.body["upload"].(map[string]any)
	ends, err := time.Parse(time.RFC3339Nano, upload["expires_at"].(string))
	if err != nil || ends.Before(before.Add(59*time.Minute)) || ends.After(before.Add(61*time.Minute)) || upload["path"] != submissions+"/"+id+"/content" || upload["max_bytes"] != 1048576.0 {
		t.Errorf("upload: %v, %v", upload, err)
	}
	if a.body["state"] != "RECEIVING" || a.body["object"] != nil || a.body["release_id"] != nil || fmt.Sprint(a.body["requested_destinations"]) != "[central]" || fmt.Sprint(a.body["compliance"]) != "map[answers:[] form_version:form-1]" {
		t.Errorf("created: %s", a.Body)
	}
	if u := a.body["uploader"].(map[string]any); u["name"] != "ada" || u["source"] != "i" || len(u) != 4 { // no email for the uploader
		t.Errorf("uploader: %v", u)
	}
	audience := a.body["requested_audience"].(map[string]any)
	if len(audience["users"].([]any)) != 1 || len(audience["groups"].([]any)) != 1 || audience["uploader"] != false || audience["users"].([]any)[0].(map[string]any)["name"] != "bob" {
		t.Errorf("audience: %v", audience)
	}
	if groups := fmt.Sprint(a.body["uploader_groups"]); !strings.Contains(groups, "name:staff") || !strings.Contains(groups, "name:local:everyone") {
		t.Errorf("groups: %s", groups)
	}
	again := call(t, h, "ada:staff", "POST", submissions, body, "Idempotency-Key", "k")
	if again.Code != 201 || again.Body.String() != a.Body.String() {
		t.Errorf("repeated: %d %s", again.Code, again.Body)
	}
	read := call(t, h, "ada:staff", "GET", submissions+"/"+id, "")
	if fmt.Sprint(read.body) != fmt.Sprint(a.body) {
		t.Errorf("read: %s\ncreated: %s", read.Body, a.Body)
	}
	if u := call(t, h, "bob:leads", "GET", submissions+"/"+id, "").body["uploader"].(map[string]any); len(u) != 5 || u["email"] != nil || u["id"] != ada {
		t.Errorf("uploader for a releaser: %v", u)
	}
	var n int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'submission.create' AND submission_id = $1 AND actor_id = $2 AND new_state = 'RECEIVING'", id, ada).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d events, %v", n, err)
	}
}

// Only those who can release a file see the email addresses of the people it was requested for.
func TestEmailInRequestedAudience(t *testing.T) {
	h, db := newUploads(t)
	for _, grant := range []string{`{"role":"auditor","group":"audit"}`, `{"role":"releaser","group":"few","uploads_from":{"groups":["other"]}}`, `{"role":"releaser","group":"some","uploads_from":{"groups":["staff"]}}`} {
		expect(t, grant, call(t, h, admin, "POST", "/api/v1/grants", grant), 201, "")
	}
	kim, lee := text(call(t, h, "kim", "GET", "/api/v1/me", ""), "id"), text(call(t, h, "lee", "GET", "/api/v1/me", ""), "id")
	if _, err := db.Exec(t.Context(), "UPDATE users SET email = 'kim@example.org' WHERE id = $1", kim); err != nil {
		t.Fatal(err)
	}
	file := func(who string) string {
		t.Helper()
		a := call(t, h, who, "POST", submissions, fmt.Sprintf(`{"filename":"a","requested_audience":{"users":[%q,%q]}}`, kim, lee))
		expect(t, "create as "+who, a, 201, "")
		if strings.Contains(a.Body.String(), "kim@example.org") != (who == "ada:staff,leads") {
			t.Errorf("%s creates: %s", who, a.Body)
		}
		return text(a, "id")
	}
	of := map[string]string{}
	for _, who := range []string{"ada:staff", "ada:staff,leads", "ada:staff,few"} {
		of[who] = file(who)
	}
	for _, tt := range []struct {
		who, file string
		status    int
		sees      bool
	}{
		{"ada:staff", "ada:staff", 200, false},         // the uploader
		{"ada:staff,audit", "ada:staff", 200, false},   // who can also read the audit log
		{"ada:staff,few", "ada:staff,few", 200, false}, // who can release other files
		{"ada:staff,leads", "ada:staff", 200, true},    // who can release the file
		{"bob:leads", "ada:staff", 200, true},
		{"bob:some", "ada:staff", 200, true},
		{admin, "ada:staff", 200, true},
		{"bob:few", "ada:staff", 404, false},
		{"bob:audit", "ada:staff", 404, false},
	} {
		what := tt.who + " reads the file of " + tt.file
		a := call(t, h, tt.who, "GET", submissions+"/"+of[tt.file], "")
		expect(t, what, a, tt.status, map[int]string{404: "not_found"}[tt.status])
		if strings.Contains(a.Body.String(), "kim@example.org") != tt.sees {
			t.Errorf("%s: %s", what, a.Body)
		}
		if tt.status != 200 {
			continue
		}
		users := a.body["requested_audience"].(map[string]any)["users"].([]any)
		for i, want := range []any{"kim@example.org", nil} {
			if email, there := users[i].(map[string]any)["email"]; there != tt.sees || there && email != want {
				t.Errorf("%s: user %d has the address %v, %v", what, i, email, there)
			}
		}
		if list := call(t, h, tt.who, "GET", submissions, ""); list.Code != 200 || !strings.Contains(list.Body.String(), kim) || strings.Contains(list.Body.String(), "kim@example.org") {
			t.Errorf("%s lists: %d %s", tt.who, list.Code, list.Body)
		}
	}
}

func TestCreateSubmissionInvalid(t *testing.T) {
	h, db := newUploads(t)
	call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	for name, ok := range map[string]bool{
		"a": true, ".profile": true, "gr\u00f6\u00dfe 1.pdf": true, "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.pdf": true, "\U0001F468\u200d\U0001F4BB.txt": true, strings.Repeat("\u00e4", 255): true, "a..b": true,
		"": false, ".": false, "..": false, "a/b": false, `a\b`: false, " a": false, "a ": false, "a\nb": false, "a\u202eb": false, "a\u200fb": false, "a\u0085": false, "\u200d": false, ".\u200d": false, "a\u2028b": false, strings.Repeat("a", 256): false, "a" + strings.Repeat("\u200d", 255): false,
	} {
		a := call(t, h, "ada:staff", "POST", submissions, `{"filename":"`+strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(name)+`"}`)
		if want := map[bool]int{true: 201, false: 422}[ok]; a.Code != want || ok && a.body["filename"] != name {
			t.Errorf("%q: got %d %s, want %d", name, a.Code, a.Body, want)
		}
	}
	many := strings.TrimSuffix(strings.Repeat(`"g",`, submission.MaxAudience+1), ",")
	for body, field := range map[string]string{
		`{}`: "filename", `{"filename":"a","state":"RELEASED"}`: "state",
		`{"filename":"a","requested_audience":{}}`:                          "requested_audience",
		`{"filename":"a","requested_audience":{"users":["usr_x"]}}`:         "requested_audience.users[0]",
		`{"filename":"a","requested_audience":{"users":["x' OR 1"]}}`:       "requested_audience.users[0]",
		`{"filename":"a","requested_audience":{"groups":["staff","none"]}}`: "requested_audience.groups[1]",
		`{"filename":"a","requested_audience":{"groups":[` + many + `]}}`:   "requested_audience.groups",
		`{"filename":"a","requested_destinations":[]}`:                      "requested_destinations",
		`{"filename":"a","requested_destinations":["central","lab"]}`:       "requested_destinations[1]",
		`{"filename":"a","requested_destinations":["central","central"]}`:   "requested_destinations[1]",
	} {
		a := call(t, h, "ada:staff", "POST", submissions, body)
		expect(t, body[:min(len(body), 90)], a, 422, "invalid")
		if fields, _ := a.body["fields"].([]any); len(fields) != 1 || fields[0].(map[string]any)["field"] != field {
			t.Errorf("%.90s: %s, want %s", body, a.Body, field)
		}
	}
	expect(t, "create a group", call(t, h, admin, "POST", "/api/v1/groups", `{"name":"local:gone"}`), 201, "")
	if _, err := db.Exec(t.Context(), "UPDATE groups SET deleted_at = now() WHERE name = 'local:gone'"); err != nil {
		t.Fatal(err)
	}
	expect(t, "deleted group", call(t, h, "ada:staff", "POST", submissions, `{"filename":"a","requested_audience":{"groups":["local:gone"]}}`), 422, "invalid")
	expect(t, "not a submitter", call(t, h, "bob:leads", "POST", submissions, `{"filename":"a"}`), 403, "forbidden")
}

func TestOpenSubmissionsAreLimited(t *testing.T) {
	h, db := newUploads(t)
	s := files(db)
	s.MaxOpen = 3
	small := checkContract(t, Handler(Options{DB: db, Submissions: s, Tokens: tokens{}}))
	var wg sync.WaitGroup
	codes := make([]int, 12)
	for i := range codes {
		wg.Go(func() {
			a := call(t, small, "ada:staff", "POST", submissions, `{"filename":"a"}`)
			if codes[i] = a.Code; a.Code == 429 && (a.body["code"] != "limit_reached" || fmt.Sprint(a.body["limit"]) != "map[max:3 name:open_submissions used:3]") {
				t.Errorf("refused: %s", a.Body)
			}
		})
	}
	wg.Wait()
	if slices.Sort(codes); fmt.Sprint(codes[:4]) != "[201 201 201 429]" {
		t.Errorf("many at once: %v", codes)
	}
	expect(t, "somebody else", call(t, small, "eve:staff", "POST", submissions, `{"filename":"a"}`), 201, "")
	mine := call(t, h, "ada:staff", "GET", submissions, "").items()
	expect(t, "cancel", call(t, small, "ada:staff", "POST", submissions+"/"+mine[0].(map[string]any)["id"].(string)+"/cancel", ""), 200, "")
	expect(t, "after that", call(t, small, "ada:staff", "POST", submissions, `{"filename":"a"}`), 201, "")
}

// bothWays runs a test as it is, and once as if the limit of a releaser matched many files.
func bothWays(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	t.Run("few files", test)
	defer func(few int) { access.Few = few }(access.Few)
	access.Few = -1
	t.Run("many files", test)
}

func TestListSubmissions(t *testing.T) { bothWays(t, testListSubmissions) }

func testListSubmissions(t *testing.T) {
	h, db := newUploads(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil { // the counts of an admin need one
		t.Fatal(err)
	}
	a1, a2, e1 := create(t, h, "ada:staff", "Alpha 1.pdf"), create(t, h, "ada:staff", "alpha_2.pdf"), create(t, h, "eve:staff", "beta%.pdf")
	digest := strings.Repeat("ab", 32)
	if _, err := db.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_1', $1, $2, 5, 'k')", a2, digest); err != nil {
		t.Fatal(err)
	}
	move(t, db, a2, workflow.Quarantined)
	move(t, db, e1, workflow.Cancelled)
	expect(t, "limited releaser", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"releaser","group":"some","uploads_from":{"users":[%q]}}`, text(call(t, h, "eve:staff", "GET", "/api/v1/me", ""), "id"))), 201, "")
	short := strings.NewReplacer(a1, "a1", a2, "a2", e1, "e1")
	for _, tt := range []struct{ who, query, want string }{
		{"bob:leads", "", "e1 a2 a1"}, {admin, "", "e1 a2 a1"}, {"ada:staff", "", "a2 a1"}, {"eve:staff", "", "e1"}, {"kim:some", "", "e1"},
		{admin, "order=oldest", "a1 a2 e1"}, {admin, "order=newest", "e1 a2 a1"},
		{admin, "state=RECEIVING", "a1"}, {admin, "state=RECEIVING&state=CANCELLED", "e1 a1"}, {admin, "state=RELEASED", ""},
		{admin, "filename=ALPHA", "a2 a1"}, {admin, "filename=%25", "e1"}, {admin, "filename=_", "a2"}, {"eve:staff", "filename=alpha", ""},
		{admin, "digest=" + digest, "a2"}, {admin, "digest=" + strings.Repeat("0", 64), ""}, {"eve:staff", "digest=" + digest, ""},
		{admin, "uploader_group=staff", "e1 a2 a1"}, {admin, "uploader_group=STAFF", ""}, {admin, "requested_destination=central", "e1 a2 a1"}, {admin, "requested_destination=lab", ""},
		{admin, "uploader=me", ""}, {"ada:staff", "uploader=me", "a2 a1"}, {"bob:leads", "releasable=true", "e1 a2 a1"}, {"ada:staff", "releasable=true", ""}, {"ada:staff", "releasable=false", "a2 a1"}, {"kim:some", "releasable=true", "e1"},
		{admin, "state=QUARANTINED&filename=alpha&uploader_group=staff", "a2"},
	} {
		a := call(t, h, tt.who, "GET", submissions+"?"+tt.query, "")
		if got := short.Replace(names(a, "id")); a.Code != 200 || got != tt.want {
			t.Errorf("%s %s: %d [%s], want [%s]", tt.who, tt.query, a.Code, got, tt.want)
		}
	}
	for _, query := range []string{"state=released", "state=RELEASED&state=x", "order=up", "releasable=yes", "digest=x", "uploader=me&uploader=me", "limit=0", "cursor=x", "sort=x", "current=1", "current=true&current=true"} {
		expect(t, query, call(t, h, admin, "GET", submissions+"?"+query, ""), 400, "bad_request")
	}
	if a := call(t, h, admin, "GET", submissions+"/"+a2, ""); a.body["upload"] != nil || a.body["state_reason"] != "because" || fmt.Sprint(a.body["object"]) != "map[bytes:5 deleted_at:<nil> digest:map[algorithm:sha256 value:"+digest+"] id:obj_1]" {
		t.Errorf("a stored file: %s", a.Body)
	}
	for _, tt := range []struct{ who, order, want string }{
		{admin, "newest", "e1 a2 a1"}, {admin, "oldest", "a1 a2 e1"}, {"ada:staff", "newest", "a2 a1"}, {"eve:staff", "oldest", "e1"}, {"kim:some", "oldest", "e1"},
	} {
		var got []string
		for cursor, i := "", 0; i < 4; i++ {
			page := call(t, h, tt.who, "GET", submissions+"?limit=1&order="+tt.order+cursor, "")
			got = append(got, names(page, "id"))
			next, _ := page.body["next_cursor"].(string)
			if next == "" {
				break
			}
			cursor = "&cursor=" + next
		}
		if short.Replace(strings.Join(got, " ")) != tt.want {
			t.Errorf("%s, %s first, one at a time: %v, want %s", tt.who, tt.order, got, tt.want)
		}
	}
	for query, want := range map[string]string{
		"state=RECEIVING": "map[RECEIVING:1]", "state=RELEASING": "map[RELEASING:0]", "state=RECEIVING&state=QUARANTINED&state=RECEIVING": "map[QUARANTINED:1 RECEIVING:1]", "releasable=true&state=RECEIVING": "map[RECEIVING:1]",
	} {
		if a := call(t, h, admin, "GET", submissions+"/counts?"+query, ""); fmt.Sprint(a.body["counts"]) != want {
			t.Errorf("%s: %s, want %s", query, a.Body, want)
		}
	}
	// Without a state, all open ones and no other.
	for _, tt := range []struct {
		who, query string
		want       int
	}{{admin, "", 1}, {"ada:staff", "", 1}, {"eve:staff", "", 0}, {"kim:some", "", 0}, {"bob:leads", "?releasable=true", 1}, {"ada:staff", "?releasable=true", 0}, {"ada:staff", "?releasable=true&include_own=true", 1}} {
		want := fmt.Sprintf("map[EVALUATING:0 INSPECTING:0 INSPECTION_FAILED:0 PENDING_RELEASE:0 QUARANTINED:%[1]d RECEIVING:%[1]d RELEASE_FAILED:0 RELEASING:0]", tt.want)
		if a := call(t, h, tt.who, "GET", submissions+"/counts"+tt.query, ""); fmt.Sprint(a.body["counts"]) != want {
			t.Errorf("%s%s: %s, want %s", tt.who, tt.query, a.Body, want)
		}
	}
	for _, query := range []string{"state=RELEASED", "state=PENDING_RELEASE&state=REJECTED", "state=CANCELLED&state=RECEIVING", "releasable=true&state=REVOKED", "releasable=true&state=RECEIVING&state=EXPIRED", "state=released", "state=RECEIVING&state=x"} {
		a := call(t, h, admin, "GET", submissions+"/counts?"+query, "")
		if expect(t, "counts with "+query, a, 400, "bad_request"); !strings.Contains(a.Body.String(), "can be counted: RECEIVING, QUARANTINED, INSPECTING, INSPECTION_FAILED, EVALUATING, PENDING_RELEASE, RELEASING, RELEASE_FAILED.") {
			t.Errorf("the answer does not name the possible states: %s", a.Body)
		}
	}
	for _, query := range []string{"state=", "releasable=yes", "order=oldest"} {
		expect(t, "counts with "+query, call(t, h, admin, "GET", submissions+"/counts?"+query, ""), 400, "bad_request")
	}
	expect(t, "without a role", call(t, h, "zoe", "GET", submissions, ""), 403, "forbidden")
}

func TestCountsUpToAMaximum(t *testing.T) {
	h, db := newUploads(t)
	call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	dbtest.AsOwner(t, db, `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		SELECT 'sub_n' || i, id, '{staff}', 'f', '{central}', now(), CASE WHEN i <= 3 THEN 'PENDING_RELEASE' WHEN i <= 5 THEN 'RELEASE_FAILED' ELSE 'RELEASED' END, now() FROM users, generate_series(1, 9) i WHERE name = 'ada'`)
	const states = "/counts?state=PENDING_RELEASE&state=RELEASE_FAILED&state=RELEASING"
	for query, want := range map[string]string{
		"":                           "map[PENDING_RELEASE:3 RELEASE_FAILED:2 RELEASING:0] []",
		"&max=1":                     "map[PENDING_RELEASE:1 RELEASE_FAILED:1 RELEASING:0] [PENDING_RELEASE RELEASE_FAILED]",
		"&max=2":                     "map[PENDING_RELEASE:2 RELEASE_FAILED:2 RELEASING:0] [PENDING_RELEASE]",
		"&max=3":                     "map[PENDING_RELEASE:3 RELEASE_FAILED:2 RELEASING:0] []",
		"&max=10000&releasable=true": "map[PENDING_RELEASE:3 RELEASE_FAILED:2 RELEASING:0] []",
	} {
		a := call(t, h, "bob:leads", "GET", submissions+states+query, "")
		if got := fmt.Sprint(a.body["counts"], " ", a.body["more"]); got != want {
			t.Errorf("%q: %d %s, want %s", query, a.Code, got, want)
		}
	}
	for _, most := range []string{"0", "-1", "10001", "x", "1.5"} {
		expect(t, "max="+most, call(t, h, "bob:leads", "GET", submissions+states+"&max="+most, ""), 400, "bad_request")
	}
}

// The page with the numbers stops waiting for them. The database must stop too, or each reload adds one more query.
func TestCountsStopInTheDatabase(t *testing.T) {
	h, db := newUploads(t)
	call(t, h, "bob:leads", "GET", submissions+"/counts", "")
	cfg := db.Config().ConnConfig
	cfg.User += "_owner"
	owner, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.WithoutCancel(t.Context())) //nolint:errcheck // this ends the lock
	tx, err := owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), "LOCK TABLE submissions IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	waiting := func() (n int) {
		t.Helper()
		if err := tx.QueryRow(t.Context(), "SELECT count(*) FROM pg_locks WHERE relation = 'submissions'::regclass AND NOT granted").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan int)
	go func() {
		w, r := httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, submissions+"/counts?max=1000", http.NoBody)
		r.Header.Set("Authorization", "Bearer bob:leads")
		h.ServeHTTP(w, r)
		done <- w.Code
	}()
	until := func(what string, n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); waiting() != n; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %d queries wait in the database, want %d", what, waiting(), n)
			}
		}
	}
	until("asked", 1)
	stop()
	if code := <-done; code != http.StatusServiceUnavailable {
		t.Errorf("stopped: %d", code)
	}
	until("stopped", 0)
}

// With include_own, releasers also see what they cannot release because it is their own, and their uploads outside the limit.
func TestIncludeOwn(t *testing.T) { bothWays(t, testIncludeOwn) }

func testIncludeOwn(t *testing.T) {
	h, db := newUploads(t)
	expect(t, "limited releaser", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"some","uploads_from":{"groups":["red"]}}`), 201, "")
	expect(t, "own uploads", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":%q,"group":"self","uploads_from":{"groups":["red"]}}`, customRole(t, h, access.SubmissionsRead, access.SubmissionsRelease, access.SubmissionsReleaseOwn, access.ReleasesRead))), 201, "")
	digest := strings.Repeat("ab", 32)
	for i, f := range []struct{ name, who, group string }{
		{"ada-red", "ada:staff", "red"}, {"ada-blue", "ada:staff", "blue"}, {"kim-red", "kim:some,staff", "red"}, {"kim-blue", "kim:some,staff", "blue"}, {"lee-red", "lee:some", "red"}, {"lee-blue", "lee:some", "blue"}, {"new-red", "ada:staff", "red"},
	} {
		dbtest.AsOwner(t, db, fmt.Sprintf(`
			INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
				VALUES ('sub_%[6]s', '%[2]s', '{%[3]s}', '%[1]s', '{central}', '2026-01-01'::timestamptz + interval '%[4]d hours', 'PENDING_RELEASE', now());
			INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_%[6]s', 'sub_%[6]s', '%[5]s', 5, '%[1]s')`,
			f.name, text(call(t, h, f.who, "GET", "/api/v1/me", ""), "id"), f.group, i/6, digest, strings.ReplaceAll(f.name, "-", ""))) // all but the last at the same time
	}
	dbtest.AsOwner(t, db, "UPDATE submissions SET state = 'EXPIRED', state_changed_at = now() - interval '40 days' WHERE filename = 'lee-red'")
	for _, tt := range []struct{ who, without, with string }{
		{"kim:some,staff", "ada-red lee-red new-red", "ada-red kim-blue kim-red lee-red new-red"},
		{"kim:some,staff,self", "ada-red kim-red lee-red new-red", "ada-red kim-blue kim-red lee-red new-red"},
		{"lee:some", "ada-red kim-red new-red", "ada-red kim-red lee-red new-red"}, // cannot read their own outside the limit
		{"bob:leads", "ada-blue ada-red kim-blue kim-red lee-blue lee-red new-red", "ada-blue ada-red kim-blue kim-red lee-blue lee-red new-red"},
		{"ada:staff", "", "ada-blue ada-red new-red"},
	} {
		for query, want := range map[string]string{
			"": tt.without, "&include_own=false": tt.without, "&include_own=true": tt.with, "&include_own=true&digest=" + digest: tt.with,
			"&include_own=true&state=EXPIRED": only(tt.with, "lee-red"), "&include_own=true&current=false": only(tt.with, "lee-red"), "&include_own=true&uploader_group=blue": only(tt.with, "ada-blue", "kim-blue", "lee-blue"),
		} {
			pages := []string{"200"}
			if query == "&include_own=true" {
				pages = []string{"200", "1", "2"}
			}
			for _, page := range pages {
				for _, order := range []string{"oldest", "newest"} {
					var got []string
					for cursor, more := "", true; more && len(got) < 20; {
						a := call(t, h, tt.who, "GET", submissions+"?releasable=true&limit="+page+"&order="+order+query+cursor, "")
						expect(t, tt.who+query, a, 200, "")
						got = append(got, strings.Fields(names(a, "filename"))...)
						cursor, more = a.body["next_cursor"].(string)
						cursor = "&cursor=" + cursor
					}
					if order == "newest" {
						slices.Reverse(got)
					}
					if strings.Join(got, " ") != want {
						t.Errorf("%s%s, pages of %s, %s first: %q, want %q", tt.who, query, page, order, got, want)
					}
				}
			}
		}
		for query, want := range map[string]string{"": tt.without, "&include_own=true": tt.with} {
			counts, _ := call(t, h, tt.who, "GET", submissions+"/counts?releasable=true&state=PENDING_RELEASE"+query, "").body["counts"].(map[string]any)
			if waiting := strings.Fields(strings.ReplaceAll(want, "lee-red", "")); counts["PENDING_RELEASE"] != float64(len(waiting)) {
				t.Errorf("%s%s: %v in the counts, want %q", tt.who, query, counts, waiting)
			}
		}
	}
	for who, want := range map[string]string{"kim:some,staff": "kim-blue kim-red", "lee:some": "lee-red", "ada:staff": "ada-blue ada-red new-red"} { // lee has no permission for their own outside the limit
		got := strings.Fields(names(call(t, h, who, "GET", submissions+"?uploader=me", ""), "filename"))
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("own files of %s: %q, want %q", who, got, want)
		}
	}
	for _, path := range []string{submissions, submissions + "/counts"} {
		expect(t, path, call(t, h, "bob:leads", "GET", path+"?include_own=true", ""), 400, "bad_request")
		expect(t, path, call(t, h, "bob:leads", "GET", path+"?releasable=true&state=PENDING_RELEASE&include_own=yes", ""), 400, "bad_request")
		expect(t, path, call(t, h, "bob:leads", "GET", path+"?include_own=false", ""), 200, "")
	}

	// To see a file is not to be allowed to do something with it.
	for id, want := range map[string]string{"sub_kimred": "own_upload", "sub_kimblue": "forbidden"} {
		expect(t, "release "+id, call(t, h, "kim:some,staff", "POST", submissions+"/"+id+"/release", `{"evaluation_id":"evl_1","reason":"Mine","audience":{"groups":["staff"]}}`), 403, want)
	}
	expect(t, "reject", call(t, h, "kim:some,staff", "POST", submissions+"/sub_kimblue/reject", `{"reason":"No"}`), 403, "forbidden")
	expect(t, "retry", call(t, h, "kim:some,staff", "POST", submissions+"/sub_kimblue/retry", `{"reason":"Again"}`), 403, "forbidden")
}

// only returns those of the names in list that are among some.
func only(list string, some ...string) string {
	return strings.Join(slices.DeleteFunc(strings.Fields(list), func(s string) bool { return !slices.Contains(some, s) }), " ")
}

// Those that have not ended are always current, the others for 30 days.
func TestCurrentSubmissions(t *testing.T) {
	h, db := newUploads(t)
	call(t, h, "ada:staff", "GET", "/api/v1/me", "")
	for i, state := range workflow.States {
		for age, days := range map[string]string{"new": "29 days 23 hours", "old": "30 days 1 minute"} {
			dbtest.AsOwner(t, db, fmt.Sprintf(`INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
				SELECT 'sub_%s%d', id, '{staff}', '%s %s', '{central}', now() - interval '1 year', '%s', now() - interval '%s' FROM users WHERE name = 'ada'`, age, i, age, state, state, days))
		}
	}
	var old []string
	for _, query := range []string{"", "current=true", "current=false"} {
		a := call(t, h, "ada:staff", "GET", submissions+"?limit=200&"+query, "")
		var got []string
		for _, i := range a.items() {
			got = append(got, i.(map[string]any)["filename"].(string))
		}
		slices.Sort(got)
		if query == "current=false" {
			old = got
		} else if want := map[string]int{"": 26, "current=true": 22}[query]; len(got) != want {
			t.Errorf("%q: %d %v, want %d", query, a.Code, got, want)
		}
	}
	if got := strings.Join(old, ", "); got != "old CANCELLED, old EXPIRED, old REJECTED, old REVOKED" {
		t.Errorf("not current: %s", got)
	}
}

func TestSubmissionsUploadedBy(t *testing.T) {
	h, db := newUploads(t)
	ids := map[string]string{}
	for _, name := range []string{"ada", "eve", "liz", "bot"} {
		ids[name] = create(t, h, name+":staff", name)
	}
	for _, q := range []string{
		"UPDATE users SET name = 'Ada Lovelace', email = 'Ada.L@mail.example.org' WHERE id = (SELECT uploader FROM submissions WHERE filename = 'ada')",
		"UPDATE users SET name = 'Eve 100%', username = 'E.Miller' WHERE id = (SELECT uploader FROM submissions WHERE filename = 'eve')",
		"INSERT INTO users (id, issuer, claim, subject, username, name) VALUES ('usr_liz', 'local', 'sub', 'e.smith', 'e.smith', 'Liz'), ('usr_bot', 'service', 'sub', 'svc_1', NULL, 'Nightly build')",
		"INSERT INTO groups (id, name, display_name, seen) VALUES ('grp_1', 'research/lab', 'Physics', true), ('grp_2', 'local:cats', NULL, true), ('grp_3', 'local:dogs', NULL, true)",
		"UPDATE submissions SET uploader = 'usr_' || filename WHERE filename IN ('liz', 'bot')",
		"UPDATE submissions SET uploader_groups = '{research/lab,local:everyone}' WHERE filename = 'ada'",
		"UPDATE submissions SET uploader_groups = '{staff,local:cats,local:everyone}' WHERE filename = 'eve'",
		"UPDATE submissions SET uploader_groups = '{local:dogs}' WHERE filename = 'liz'",
		"UPDATE submissions SET uploader_groups = '{}' WHERE filename = 'bot'",
	} {
		dbtest.AsOwner(t, db, q)
	}
	expect(t, "limited releaser", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"releaser","group":"some","uploads_from":{"groups":["staff"]}}`), 201, "")
	for _, tt := range []struct{ who, text, want string }{
		{admin, "LOVE", "ada"}, {admin, "a l", "ada"}, {admin, "0%", "eve"}, {admin, "%%", ""}, {admin, "__", ""},
		{admin, "SMITH", "liz"}, {admin, "mill", "eve"}, {admin, "nightly", "bot"}, {admin, "svc_1", ""}, {admin, "usr_", ""},
		{admin, "ada.l@MAIL.example.org", "ada"}, {admin, "ada.l@mail.example.or", ""}, {admin, "mail.example", ""}, {admin, "@mail.example.org", ""},
		{admin, "rch/L", "ada"}, {admin, "physic", "ada"}, {admin, "staff", "eve"}, {admin, "research/lab", "ada"},
		{admin, "cat", "eve"}, {admin, "cal", ""}, {admin, "local:", "liz eve"}, {admin, "Local:do", "liz"},
		{admin, "everyone", ""}, {admin, "local:everyone", ""}, {admin, "nobody", ""},
		{"kim:some", "local:", "eve"}, {"kim:some", "love", ""}, {"kim:some", "eve", "eve"},
		{"ada:staff", "ada", "ada"}, {"ada:staff", "eve", ""}, {"ada:staff", "staff", ""}, {"ada:staff", "physics", "ada"},
	} {
		a := call(t, h, tt.who, "GET", submissions+"?uploaded_by="+url.QueryEscape(tt.text), "")
		if got := names(a, "filename"); a.Code != 200 || got != tt.want {
			t.Errorf("%s %q: %d [%s], want [%s]", tt.who, tt.text, a.Code, got, tt.want)
		}
	}
	a := call(t, h, admin, "GET", submissions+"?uploaded_by=local:&uploader_group=staff&filename=e", "")
	if got := names(a, "filename"); got != "eve" {
		t.Errorf("with other filters: [%s]", got)
	}
	for _, query := range []string{"uploaded_by=", "uploaded_by=a", "uploaded_by=%C3%A4", "uploaded_by=a%00b", "uploaded_by=ada&uploaded_by=eve", "uploaded_by=" + strings.Repeat("a", 256)} {
		expect(t, query[:min(len(query), 40)], call(t, h, admin, "GET", submissions+"?"+query, ""), 400, "bad_request")
	}
	expect(t, "two characters", call(t, h, admin, "GET", submissions+"?uploaded_by=%C3%A4%C3%A4", ""), 200, "")
}

func TestSubmissionOfSomebodyElse(t *testing.T) {
	h, db := newUploads(t)
	id := create(t, h, "ada:staff", "a.pdf")
	path := submissions + "/" + id
	for _, sub := range []string{"", "/history"} {
		expect(t, "another submitter"+sub, call(t, h, "eve:staff", "GET", path+sub, ""), 404, "not_found")
		expect(t, "releaser"+sub, call(t, h, "bob:leads", "GET", path+sub, ""), 200, "")
		expect(t, "unknown"+sub, call(t, h, admin, "GET", submissions+"/sub_x"+sub, ""), 404, "not_found")
	}
	hidden, unknown := call(t, h, "eve:staff", "POST", path+"/cancel", ""), call(t, h, "eve:staff", "POST", submissions+"/sub_x/cancel", "")
	expect(t, "cancel unseen", hidden, 404, "not_found")
	if unknown.Code != hidden.Code || unknown.body["message"] != hidden.body["message"] {
		t.Errorf("a hidden submission: %s, an unknown one: %s", hidden.Body, unknown.Body)
	}
	expect(t, "cancel seen", call(t, h, admin, "POST", path+"/cancel", ""), 403, "forbidden")
	expect(t, "without the permission", call(t, h, "bob:leads", "POST", path+"/cancel", ""), 403, "forbidden")
	var refused int
	if err := db.QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE action = 'submission.cancel' AND result = 'refused' AND submission_id = $1", id).Scan(&refused); err != nil || refused != 2 {
		t.Errorf("%d refused attempts recorded, %v, want 2", refused, err)
	}

	done := call(t, h, "ada:staff", "POST", path+"/cancel", "", "Idempotency-Key", "k")
	expect(t, "cancel", done, 200, "")
	if done.body["state"] != "CANCELLED" || done.body["upload"] != nil {
		t.Errorf("cancelled: %s", done.Body)
	}
	expect(t, "repeated", call(t, h, "ada:staff", "POST", path+"/cancel", "", "Idempotency-Key", "k"), 200, "")
	expect(t, "again", call(t, h, "ada:staff", "POST", path+"/cancel", ""), 409, "state_conflict")
}

func TestHistory(t *testing.T) {
	h, db := newUploads(t)
	id := create(t, h, "ada:staff", "a.pdf")
	move(t, db, id, workflow.Quarantined, workflow.Inspecting)
	expect(t, "refused, not part of it", call(t, h, admin, "POST", submissions+"/"+id+"/cancel", ""), 403, "forbidden")
	expect(t, "cancel", call(t, h, "ada:staff", "POST", submissions+"/"+id+"/cancel", ""), 200, "")
	show := func(a answer) string {
		var all []string
		for _, item := range a.items() {
			c := item.(map[string]any)
			u, there := c["user"]
			if m, ok := u.(map[string]any); ok {
				u = m["name"]
			}
			all = append(all, fmt.Sprint(c["from"], ">", c["to"], " ", c["by"], " ", c["reason"], " ", u, " ", there))
		}
		return strings.Join(all, ", ")
	}
	if got, want := show(call(t, h, "bob:leads", "GET", submissions+"/"+id+"/history", "")), "INSPECTING>CANCELLED person <nil> ada true, QUARANTINED>INSPECTING system because <nil> true, RECEIVING>QUARANTINED system because <nil> true, <nil>>RECEIVING person <nil> ada true"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	first := call(t, h, "ada:staff", "GET", submissions+"/"+id+"/history?limit=3", "")
	next, _ := first.body["next_cursor"].(string)
	if got := show(call(t, h, "ada:staff", "GET", submissions+"/"+id+"/history?limit=3&cursor="+next, "")); len(first.items()) != 3 || got != "<nil>>RECEIVING person <nil> <nil> false" {
		t.Errorf("second page: %s", got)
	}
}

// own_upload is only for those who can release the file, and says whether they need the permission for own uploads.
func TestOwnUpload(t *testing.T) {
	h, db := newUploads(t)
	id := func(who string) string { return text(call(t, h, who, "GET", "/api/v1/me", ""), "id") }
	ada := id("ada:staff")
	for _, grant := range []string{
		fmt.Sprintf(`{"role":%q,"group":"self","uploads_from":{"users":[%q]}}`, customRole(t, h, access.SubmissionsRead, access.SubmissionsRelease, access.SubmissionsReleaseOwn, access.ReleasesRead), ada), `{"role":"releaser","group":"some","uploads_from":{"users":["` + ada + `"]}}`,
	} {
		expect(t, grant, call(t, h, admin, "POST", "/api/v1/grants", grant), 201, "")
	}
	byAda := create(t, h, "ada:staff", "a.pdf")
	service := call(t, h, admin, "POST", services, `{"name":"robot","responsible":{"groups":["ops"]}}`)
	expect(t, "service account", service, 201, "")
	insertOld(t, db, "sub_robot", text(service, "id"), "1 hour", "PENDING_RELEASE")
	short := strings.NewReplacer(byAda, "ada", "sub_robot", "robot")
	for who, want := range map[string]string{ // in the list, newest first
		"ada:staff": "ada <nil>", "bob:leads": "ada false, robot false", "bob:leads,ops": "ada false, robot true", "bob:leads,ops,self": "ada false, robot true",
		"ada:leads": "ada true, robot false", "ada:leads,self": "ada true, robot false", "ada:staff,self": "ada true",
		"kim:some": "ada false", "ada:some": "ada true", "ada:admins": "ada true, robot false",
	} {
		var got []string
		for _, item := range call(t, h, who, "GET", submissions, "").items() {
			s := item.(map[string]any)
			own, there := s["own_upload"]
			if there == (own == nil) {
				t.Errorf("%s: own_upload is null", who)
			}
			got = append(got, short.Replace(fmt.Sprint(s["id"], " ", own)))
			if one := call(t, h, who, "GET", submissions+"/"+fmt.Sprint(s["id"]), ""); one.body["own_upload"] != own {
				t.Errorf("%s: %v in the list, alone %s", who, own, one.Body)
			}
		}
		if strings.Join(got, ", ") != want {
			t.Errorf("%s: %q, want %q", who, got, want)
		}
	}
}

// The reason of a release can name people or a finding, and the one for waiting can be about another file. The uploader must not see them.
func TestReasonOfAReleaseIsHidden(t *testing.T) {
	h, db := newUploads(t)
	const secret = "the finding is known"
	step := func(id string, to workflow.State, actor, reason string) {
		t.Helper()
		by := audit.Source{Actor: audit.Actor{Type: actor}, CorrelationID: "c"}
		if actor == "user" {
			by.Actor.ID, by.Actor.Source = "usr_bob", "i"
		}
		if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
			return workflow.Move(t.Context(), tx, workflow.Step{Source: by, Submission: id, To: to, Reason: reason})
		}); err != nil {
			t.Fatal(err)
		}
	}
	id := create(t, h, "ada:staff", "a.pdf")
	move(t, db, id, workflow.Quarantined, workflow.Inspecting, workflow.Evaluating)
	look := func(when string, hidden bool) {
		t.Helper()
		for who, sees := range map[string]bool{"ada:staff": !hidden, "bob:leads": true, "ada:leads": true} {
			for _, path := range []string{"", "/history"} {
				if a := call(t, h, who, "GET", submissions+"/"+id+path, ""); a.Code != 200 || strings.Contains(a.Body.String(), secret) != sees {
					t.Errorf("%s, %s%s: %d %s", when, who, path, a.Code, a.Body)
				}
			}
			if a := call(t, h, who, "GET", submissions, ""); strings.Contains(a.Body.String(), secret) != sees {
				t.Errorf("%s, list of %s: %s", when, who, a.Body)
			}
		}
	}
	step(id, workflow.PendingRelease, "system", secret)
	look("waiting", true)
	step(id, workflow.Releasing, "user", secret)
	look("releasing", true)
	step(id, workflow.Released, "system", secret)
	look("released", true)
	step(id, workflow.Revoked, "user", secret) // the uploader has to know why
	look("revoked", false)
}

// The setting counts for the answer, for an upload and for the cleanup.
func TestUploadTimeout(t *testing.T) {
	u := newContent(t)
	ada := text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id")
	for _, tt := range []struct {
		id, age string
		timeout time.Duration
		late    bool
	}{
		{"sub_short", "1 minute", 5 * time.Minute, false}, {"sub_shortlate", "6 minutes", 5 * time.Minute, true},
		{"sub_long", "11 hours 50 minutes", 12 * time.Hour, false}, {"sub_longlate", "12 hours 1 minute", 12 * time.Hour, true},
	} {
		u.files.Timeout = tt.timeout
		insertOld(t, u.db, tt.id, ada, tt.age, "RECEIVING")
		a := call(t, u, "ada:staff", "GET", submissions+"/"+tt.id, "")
		var s struct {
			CreatedAt time.Time `json:"created_at"`
			Upload    struct {
				ExpiresAt time.Time `json:"expires_at"`
			}
		}
		if err := json.Unmarshal(a.Body.Bytes(), &s); err != nil || s.CreatedAt.IsZero() || !s.Upload.ExpiresAt.Equal(s.CreatedAt.Add(tt.timeout)) {
			t.Errorf("%s: %v, %s", tt.id, err, a.Body)
		}
		status, code, cancelled := 200, "", 0
		if tt.late {
			status, code, cancelled = 409, "state_conflict", 1
		}
		expect(t, tt.id, call(t, u, "ada:staff", "PUT", contentOf(tt.id), "x"), status, code)
		insertOld(t, u.db, tt.id+"2", ada, tt.age, "RECEIVING")
		if tt.late {
			cancelled++ // the first one too
		}
		if n, err := u.files.CancelLate(t.Context()); n != cancelled || err != nil {
			t.Errorf("%s: cancelled %d, %v, want %d", tt.id, n, err, cancelled)
		}
	}
}

func TestLateUploadsAreCancelled(t *testing.T) {
	h, db := newUploads(t)
	fresh := create(t, h, "ada:staff", "fresh")
	ada := text(call(t, h, "ada:staff", "GET", "/api/v1/me", ""), "id")
	for id, age := range map[string]string{"sub_late1": "61 minutes", "sub_late2": "2 days", "sub_intime": "59 minutes"} {
		if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
			VALUES ($1, $2, '{}', 'f', '{central}', now() - $3::interval, 'RECEIVING', now())`, id, ada, age); err != nil {
			t.Fatal(err)
		}
	}
	insertOld(t, db, "sub_stored", ada, "2 days", "QUARANTINED")
	for _, want := range []int{2, 0} {
		if n, err := files(db).CancelLate(context.WithoutCancel(t.Context())); err != nil || n != want {
			t.Errorf("cancelled %d, %v, want %d", n, err, want)
		}
	}
	for id, want := range map[string]string{fresh: "RECEIVING", "sub_intime": "RECEIVING", "sub_stored": "QUARANTINED", "sub_late1": "CANCELLED", "sub_late2": "CANCELLED"} {
		a := call(t, h, "ada:staff", "GET", submissions+"/"+id, "")
		if a.body["state"] != want || want == "CANCELLED" && a.body["state_reason"] == nil {
			t.Errorf("%s: %s", id, a.Body)
		}
	}
}
