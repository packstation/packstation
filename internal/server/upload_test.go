package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/workflow"
)

// memory is a store that keeps the files in memory and can fail.
type memory struct {
	mu       sync.Mutex
	objects  map[string][]byte
	created  map[string]time.Time
	fail     error  // of Create, after the bytes
	complete func() // after an object is stored, before Create returns
	noDelete bool
	size     int64 // what the reader of the last Create said, see storage.Sized
	// The argument of the last RemoveUnfinished.
	unfinished time.Time
}

func (m *memory) Create(ctx context.Context, key string, r io.Reader) error {
	sized, ok := r.(storage.Sized)
	if !ok {
		return errors.New("the store cannot know the size")
	}
	size := sized.Size()
	data, err := io.ReadAll(storage.Input(ctx, r))
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.size = size
	m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.put(key, data, time.Now())
	if m.complete != nil {
		m.complete()
	}
	return nil
}

func (m *memory) put(key string, data []byte, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects, m.created = map[string][]byte{}, map[string]time.Time{}
	}
	m.objects[key], m.created[key] = data, at
}

func (m *memory) Open(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if data, ok := m.objects[key]; ok {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return nil, storage.ErrNotFound
}

func (m *memory) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.noDelete {
		return errors.New("the store is away")
	}
	delete(m.objects, key)
	return nil
}

func (m *memory) List(context.Context) iter.Seq2[storage.Object, error] {
	m.mu.Lock()
	defer m.mu.Unlock()
	created := map[string]time.Time{}
	for key := range m.objects {
		created[key] = m.created[key]
	}
	return func(yield func(storage.Object, error) bool) {
		for key, at := range created {
			if !yield(storage.Object{Key: key, Created: at}, nil) {
				return
			}
		}
	}
}
func (m *memory) RemoveUnfinished(_ context.Context, before time.Time) (int, error) {
	m.unfinished = before
	return 0, nil
}
func (m *memory) Check(context.Context) error { return nil }

func (m *memory) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.objects))
}

// uploads is an API with a policy, whose store and limits a test can change.
type uploads struct {
	http.Handler
	plain http.Handler // without the check of the contract, which hides the connection
	db    *pgxpool.Pool
	store *memory
	files *submission.Submissions
	log   *bytes.Buffer

	releases *release.Releases
	released *memory // the release store
}

func newContent(t *testing.T) *uploads {
	t.Helper()
	_, db := newUploads(t)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil {
		t.Fatal(err)
	}
	u := &uploads{db: db, store: &memory{}, files: files(db), log: &bytes.Buffer{}}
	log := slog.New(slog.NewTextHandler(u.log, nil))
	u.files.Store, u.files.Log = u.store, log
	u.released = &memory{}
	u.releases = &release.Releases{DB: db, Queue: queue.New(db, queue.Config{Hold: time.Minute, Attempts: 2}), Quarantine: u.store, Store: u.released, KeepEnded: u.files.KeepFinished, Log: slog.New(slog.DiscardHandler)}
	u.plain = Handler(Options{DB: db, Submissions: u.files, Releases: u.releases, MaxScanTime: time.Hour, Tokens: tokens{}, Log: log})
	u.Handler = checkContract(t, u.plain)
	return u
}

func contentOf(id string) string { return submissions + "/" + id + "/content" }

func (u *uploads) objects(t *testing.T) (n int) {
	t.Helper()
	if err := u.db.QueryRow(t.Context(), "SELECT count(*) FROM objects").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUpload(t *testing.T) {
	u := newContent(t)
	id := create(t, u, "ada:staff", "a.pdf")
	data := strings.Repeat("0123456789", 5000)
	sum := sha256.Sum256([]byte(data))
	digest := hex.EncodeToString(sum[:])
	a := call(t, u, "ada:staff", "PUT", contentOf(id), data, "X-Checksum-Sha256", strings.ToUpper(digest), "Content-Type", "application/pdf")
	expect(t, "upload", a, 200, "")
	object, _ := a.body["object"].(map[string]any)
	if a.body["state"] != "QUARANTINED" || a.body["upload"] != nil || object["bytes"] != 50000.0 || fmt.Sprint(object["digest"]) != "map[algorithm:sha256 value:"+digest+"]" {
		t.Errorf("stored: %s", a.Body)
	}
	if keys := u.store.keys(); len(keys) != 1 || string(u.store.objects[keys[0]]) != data || u.store.size != 50000 {
		t.Errorf("%d files in the store, the last with %d bytes", len(keys), u.store.size)
	}
	var jobs, event string
	if err := u.db.QueryRow(t.Context(), `SELECT (SELECT string_agg(kind || ' ' || scanner || ' ' || status, ', ') FROM jobs WHERE submission_id = $1),
		(SELECT concat_ws(' ', actor_type, action, result, old_state, new_state, digest) FROM audit_events WHERE submission_id = $1 ORDER BY seq DESC LIMIT 1)`, id).Scan(&jobs, &event); err != nil ||
		jobs != "scan clamav waiting" || event != "system submission.store ok RECEIVING QUARANTINED "+digest {
		t.Errorf("jobs %q, event %q, %v", jobs, event, err)
	}
	expect(t, "again", call(t, u, "ada:staff", "PUT", contentOf(id), data), 409, "state_conflict")

	id = create(t, u, "ada:staff", "empty")
	expect(t, "an empty file", call(t, u, "ada:staff", "PUT", contentOf(id), ""), 200, "")
	id = create(t, u, "ada:staff", "b.pdf")
	expect(t, "without a digest", call(t, u, "ada:staff", "PUT", contentOf(id), "other"), 200, "")
	if len(u.store.keys()) != 3 || u.objects(t) != 3 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}
	// The record says what is stored, whatever the client sent as a digest.
	for key, data := range u.store.objects {
		var digest string
		var bytes int
		sum := sha256.Sum256(data)
		if err := u.db.QueryRow(t.Context(), "SELECT digest, bytes FROM objects WHERE storage_key = $1", key).Scan(&digest, &bytes); err != nil || digest != hex.EncodeToString(sum[:]) || bytes != len(data) {
			t.Errorf("%d bytes are recorded as %s with %d bytes, %v", len(data), digest, bytes, err)
		}
	}
}

// Two uploads for one submission: the second one is refused at once, and only the bytes of the first are kept.
func TestTwoUploadsAtTheSameTime(t *testing.T) {
	u := newContent(t)
	id := create(t, u, "ada:staff", "a.pdf")
	send, end := u.start(t, "ada:staff", id, -1)
	send("first")
	expect(t, "second", call(t, u, "ada:staff", "PUT", contentOf(id), "second"), 409, "upload_in_progress")
	expect(t, "first", end(), 200, "")
	keys := u.store.keys()
	if len(keys) != 1 || u.store.size != -1 || string(u.store.objects[keys[0]]) != "first" || u.objects(t) != 1 {
		t.Errorf("%d files in the store, %d records", len(keys), u.objects(t))
	}
}

// The upload is over in time, but another transaction cancels the submission before this one records the file.
func TestUploadOfALateSubmission(t *testing.T) {
	u := newContent(t)
	insertOld(t, u.db, "sub_old", text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id"), "59 minutes 58 seconds", "RECEIVING")
	u.store.complete = func() {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if n, err := u.files.CancelLate(t.Context()); n == 1 || err != nil {
				return
			}
		}
	}
	expect(t, "late", call(t, u, "ada:staff", "PUT", contentOf("sub_old"), "x"), 409, "state_conflict")
	if a := call(t, u, "ada:staff", "GET", submissions+"/sub_old", ""); a.body["state"] != "CANCELLED" || len(u.store.keys()) != 0 || u.objects(t) != 0 {
		t.Errorf("%s, %d files in the store, %d records", a.Body, len(u.store.keys()), u.objects(t))
	}
}

func TestUploadRefused(t *testing.T) {
	u := newContent(t)
	id := create(t, u, "ada:staff", "a.pdf")
	path := contentOf(id)
	sum := sha256.Sum256([]byte("other"))
	for name, tt := range map[string]struct {
		who, body string
		headers   []string
		status    int
		code      string
	}{
		"form":                 {"ada:staff", "x", []string{"Content-Type", "multipart/form-data; boundary=x"}, 400, "bad_request"},
		"form of curl":         {"ada:staff", "x", []string{"Content-Type", " Application/X-WWW-Form-Urlencoded ;charset=x"}, 400, "bad_request"},
		"compressed":           {"ada:staff", "x", []string{"Content-Encoding", "gzip"}, 400, "bad_request"},
		"a part":               {"ada:staff", "x", []string{"Content-Range", "bytes 0-1/5"}, 400, "bad_request"},
		"two digests":          {"ada:staff", "x", []string{"X-Checksum-Sha256", hex.EncodeToString(sum[:]), "X-Checksum-Sha256", strings.Repeat("a", 64)}, 400, "bad_request"},
		"two types":            {"ada:staff", "x", []string{"Content-Type", "application/pdf", "Content-Type", "multipart/form-data; boundary=x"}, 400, "bad_request"},
		"two encodings":        {"ada:staff", "x", []string{"Content-Encoding", "", "Content-Encoding", "gzip"}, 400, "bad_request"},
		"two ranges":           {"ada:staff", "x", []string{"Content-Range", "", "Content-Range", "bytes 0-0/2"}, 400, "bad_request"},
		"no digest":            {"ada:staff", "x", []string{"X-Checksum-Sha256", "abc"}, 400, "bad_request"},
		"an empty digest":      {"ada:staff", "x", []string{"X-Checksum-Sha256", ""}, 400, "bad_request"},
		"other digest":         {"ada:staff", "x", []string{"X-Checksum-Sha256", hex.EncodeToString(sum[:])}, 422, "digest_mismatch"},
		"too large":            {"ada:staff", strings.Repeat("x", 1<<20+1), nil, 413, "too_large"},
		"of somebody else":     {"eve:staff", "x", nil, 404, "not_found"},
		"without the role":     {"bob:leads", "x", nil, 403, "forbidden"},
		"seen but not the own": {"kim:staff,leads", "x", nil, 403, "forbidden"},
	} {
		expect(t, name, call(t, u, tt.who, "PUT", path, tt.body, tt.headers...), tt.status, tt.code)
	}
	expect(t, "unknown", call(t, u, "ada:staff", "PUT", contentOf("sub_x"), "x"), 404, "not_found")
	if len(u.store.keys()) != 0 || u.objects(t) != 0 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}
	exactly := call(t, u, "ada:staff", "PUT", path, strings.Repeat("x", 1<<20))
	expect(t, "after all that, the largest file", exactly, 200, "")

	late := create(t, u, "ada:staff", "late")
	insertOld(t, u.db, "sub_old", text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id"), "61 minutes", "RECEIVING")
	expect(t, "too late", call(t, u, "ada:staff", "PUT", contentOf("sub_old"), "x"), 409, "state_conflict")
	expect(t, "cancel", call(t, u, "ada:staff", "POST", submissions+"/"+late+"/cancel", ""), 200, "")
	expect(t, "cancelled", call(t, u, "ada:staff", "PUT", contentOf(late), "x"), 409, "state_conflict")
}

// Whatever goes wrong after the last byte: no file stays without a record, and no record without its file.
func TestUploadFailsAtTheEnd(t *testing.T) {
	u := newContent(t)
	id := create(t, u, "ada:staff", "a.pdf")
	path := contentOf(id)

	u.store.fail = errors.New("no answer")
	expect(t, "store", call(t, u, "ada:staff", "PUT", path, "x"), 503, "unavailable")
	u.store.fail = fmt.Errorf("write: %w", syscall.ENOSPC)
	expect(t, "disk full", call(t, u, "ada:staff", "PUT", path, "x"), 503, "storage_full")
	u.store.fail = nil
	if !strings.Contains(u.log.String(), "no answer") || !strings.Contains(u.log.String(), "no space left") {
		t.Errorf("log: %s", u.log)
	}

	u.store.complete = func() {
		expect(t, "cancel", call(t, u, "ada:staff", "POST", submissions+"/"+id+"/cancel", ""), 200, "")
	}
	expect(t, "cancelled meanwhile", call(t, u, "ada:staff", "PUT", path, "x"), 409, "state_conflict")
	if len(u.store.keys()) != 0 || u.objects(t) != 0 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}

	id = create(t, u, "ada:staff", "b.pdf")
	u.store.complete, u.store.noDelete = func() {
		if _, err := u.db.Exec(t.Context(), "UPDATE users SET blocked_at = now() WHERE subject = 'ada'"); err != nil {
			t.Error(err)
		}
	}, true
	expect(t, "blocked meanwhile", call(t, u, "ada:staff", "PUT", contentOf(id), "x"), 401, "unauthenticated")
	if len(u.store.keys()) != 1 || u.objects(t) != 0 || !strings.Contains(u.log.String(), "until the next cleanup") {
		t.Errorf("%d files in the store, %d records, log %s", len(u.store.keys()), u.objects(t), u.log)
	}
}

// An upload can take an hour. What counts are the rights at its end.
func TestRightsAtTheEndOfAnUpload(t *testing.T) {
	u := newContent(t)
	account := newAccount(t, u, "build")
	token, value := newToken(t, u, account, "")
	expect(t, "role of the account", call(t, u, admin, "POST", "/api/v1/grants", `{"role":"submitter","user_id":"`+account+`"}`), 201, "")
	grant := text(call(t, u, admin, "POST", "/api/v1/grants", `{"role":"submitter","group":"local:everyone"}`), "id")
	refused := func(who, path string, status int, code string) {
		t.Helper()
		id := create(t, u, who, "a.pdf")
		u.store.complete = func() { expect(t, "revoke", call(t, u, admin, "DELETE", path, ""), 204, "") }
		expect(t, "without "+path, call(t, u, who, "PUT", contentOf(id), "x"), status, code)
		u.store.complete = nil
	}
	refused(value, services+"/"+account+"/tokens/"+token, 401, "unauthenticated")
	refused("zoe", "/api/v1/grants/"+grant, 403, "forbidden")
	var event string
	if err := u.db.QueryRow(t.Context(), `SELECT concat_ws(' ', e.action, e.result, s.filename, s.uploader = e.actor_id) FROM audit_events e JOIN submissions s ON s.id = e.submission_id
		WHERE e.result = 'refused' ORDER BY e.seq DESC LIMIT 1`).Scan(&event); err != nil || event != "submission.store refused a.pdf t" {
		t.Errorf("event of the refusal: %q, %v", event, err)
	}
	if len(u.store.keys()) != 0 || u.objects(t) != 0 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}
}

// The upload began while the token was valid, and that is enough. A new request with it is refused.
func TestTokenExpiresDuringAnUpload(t *testing.T) {
	u := newContent(t)
	account := newAccount(t, u, "build")
	_, token := newToken(t, u, account, "")
	expect(t, "role of the account", call(t, u, admin, "POST", "/api/v1/grants", `{"role":"submitter","user_id":"`+account+`"}`), 201, "")
	id := create(t, u, token, "a.pdf")
	u.store.complete = func() {
		dbtest.AsOwner(t, u.db, "UPDATE service_tokens SET expires_at = clock_timestamp()")
		expect(t, "a new request", call(t, u, token, "GET", "/api/v1/me", ""), 401, "unauthenticated")
	}
	expect(t, "upload", call(t, u, token, "PUT", contentOf(id), "x"), 200, "")
	if len(u.store.keys()) != 1 || u.objects(t) != 1 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}
}

// The client leaves after the last byte. The upload counts.
func TestUploadWithoutAReader(t *testing.T) {
	u := newContent(t)
	id := create(t, u, "ada:staff", "a.pdf")
	ctx, leave := context.WithCancel(t.Context())
	u.store.complete = leave
	r := httptest.NewRequestWithContext(ctx, "PUT", contentOf(id), strings.NewReader("x"))
	r.Header.Set("Authorization", "Bearer ada:staff")
	u.ServeHTTP(httptest.NewRecorder(), r)
	if a := call(t, u, "ada:staff", "GET", submissions+"/"+id, ""); a.body["state"] != "QUARANTINED" || len(u.store.keys()) != 1 {
		t.Errorf("after hanging up: %s, %d files", a.Body, len(u.store.keys()))
	}
}

// slow sends its parts one after the other, each when the test says so.
type slow struct {
	parts chan string
	begun chan struct{}
	once  sync.Once
}

func newSlow() *slow { return &slow{parts: make(chan string), begun: make(chan struct{})} }

func (s *slow) Read(p []byte) (int, error) {
	s.once.Do(func() { close(s.begun) })
	part, ok := <-s.parts
	if !ok {
		return 0, io.EOF
	}
	return copy(p, part), nil
}

// start begins an upload and returns how to end it.
func (u *uploads) start(t *testing.T, who, id string, length int64) (send func(string), end func() answer) {
	t.Helper()
	body, done := newSlow(), make(chan answer, 1)
	go func() {
		r := httptest.NewRequestWithContext(t.Context(), "PUT", contentOf(id), body)
		r.ContentLength = length
		r.Header.Set("Authorization", "Bearer "+who)
		w := httptest.NewRecorder()
		u.ServeHTTP(w, r)
		a := answer{ResponseRecorder: w}
		_ = json.Unmarshal(w.Body.Bytes(), &a.body)
		done <- a
	}()
	var early *answer
	select {
	case <-body.begun:
	case a := <-done:
		early = &a
	}
	send = func(part string) {
		if early != nil {
			return
		}
		select {
		case body.parts <- part:
		case a := <-done:
			early = &a
		}
	}
	return send, func() answer {
		close(body.parts)
		if early != nil {
			return *early
		}
		return <-done
	}
}

func TestSpaceForUploads(t *testing.T) {
	u := newContent(t)
	u.files.MaxUserBytes = 100
	ids := make([]string, 6)
	for i := range ids {
		ids[i] = create(t, u, "ada:staff", fmt.Sprint(i))
	}
	put := func(i, n int) answer {
		return call(t, u, "ada:staff", "PUT", contentOf(ids[i]), strings.Repeat("x", n))
	}
	reached := func(what string, a answer, used int) {
		t.Helper()
		expect(t, what, a, 409, "limit_reached")
		if got := fmt.Sprint(a.body["limit"]); got != fmt.Sprintf("map[max:100 name:quarantine_bytes used:%d]", used) {
			t.Errorf("%s: %s, want %d used", what, got, used)
		}
	}
	expect(t, "stored", put(0, 40), 200, "")
	send, end := u.start(t, "ada:staff", ids[1], 50) // announced, so all of it counts at once
	expect(t, "the same twice", put(1, 1), 409, "upload_in_progress")
	reached("announced bytes", put(2, 11), 90)
	expect(t, "the last ones", put(2, 10), 200, "")
	reached("full", put(3, 1), 100)
	other := create(t, u, "eve:staff", "e")
	expect(t, "somebody else", call(t, u, "eve:staff", "PUT", contentOf(other), strings.Repeat("x", 100)), 200, "")
	send(strings.Repeat("x", 50))
	expect(t, "announced", end(), 200, "")
	reached("full again", put(3, 1), 100)

	// Without a length, the bytes count when they arrive.
	if _, err := u.db.Exec(t.Context(), "UPDATE objects SET removed_at = now() WHERE bytes = 40"); err != nil {
		t.Fatal(err)
	}
	send, end = u.start(t, "ada:staff", ids[3], -1)
	send(strings.Repeat("x", 30))
	send("")
	reached("arrived bytes", put(4, 11), 90)
	send(strings.Repeat("x", 10))
	expect(t, "without a length", end(), 200, "")
	send, end = u.start(t, "ada:staff", ids[4], -1)
	send("x")
	reached("without a length", end(), 100)

	// What another upload has stored in the meantime counts for one that is still running.
	kim := []string{create(t, u, "kim:staff", "1"), create(t, u, "kim:staff", "2")}
	send, end = u.start(t, "kim:staff", kim[0], -1)
	expect(t, "meanwhile", call(t, u, "kim:staff", "PUT", contentOf(kim[1]), strings.Repeat("x", 60)), 200, "")
	send(strings.Repeat("x", 41))
	reached("together", end(), 60)

	// Failed uploads give their space back.
	if _, err := u.db.Exec(t.Context(), "UPDATE objects SET removed_at = now() WHERE bytes = 50"); err != nil {
		t.Fatal(err)
	}
	u.store.fail = errors.New("no")
	expect(t, "store", put(4, 50), 503, "unavailable")
	u.store.fail = nil
	expect(t, "after a failure", put(4, 50), 200, "")
}

func TestRunningUploads(t *testing.T) {
	u := newContent(t)
	u.files.MaxRunningPerUser, u.files.MaxRunning = 2, 3
	start := func(who string) func() answer {
		t.Helper()
		send, end := u.start(t, who, create(t, u, who, "a.pdf"), -1)
		send("x")
		return end
	}
	next := func(who string) answer { return call(t, u, who, "PUT", contentOf(create(t, u, who, "b.pdf")), "x") }
	one, two := start("ada:staff"), start("ada:staff")
	a := next("ada:staff")
	expect(t, "third of one user", a, 429, "limit_reached")
	if got := fmt.Sprint(a.body["limit"]); got != "map[max:2 name:running_uploads used:2]" {
		t.Errorf("limit: %s", got)
	}
	three := start("eve:staff")
	a = next("kim:staff")
	expect(t, "fourth of all", a, 503, "unavailable")
	if a.Header().Get("Retry-After") != "10" || !strings.Contains(u.log.String(), "maxRunning") {
		t.Errorf("Retry-After %q, log %s", a.Header().Get("Retry-After"), u.log)
	}
	expect(t, "one", one(), 200, "")
	expect(t, "after one has ended", next("kim:staff"), 200, "")
	expect(t, "for the first user too", next("ada:staff"), 200, "")
	expect(t, "two", two(), 200, "")
	expect(t, "three", three(), 200, "")
}

func TestSpaceOnTheDisk(t *testing.T) {
	u := newContent(t)
	free := int64(1000)
	u.files.Free, u.files.MinFreeBytes = func() (int64, error) { return free, nil }, 900
	one, two, three := create(t, u, "ada:staff", "1"), create(t, u, "ada:staff", "2"), create(t, u, "eve:staff", "3")
	send, end := u.start(t, "ada:staff", one, 60)
	send(strings.Repeat("x", 20))
	send("")
	free -= 20 // 40 are still to come
	put := func(id, who string, n int) answer {
		return call(t, u, who, "PUT", contentOf(id), strings.Repeat("x", n))
	}
	expect(t, "the reserve", put(three, "eve:staff", 41), 503, "storage_full")
	expect(t, "what is left", put(three, "eve:staff", 40), 200, "")
	send(strings.Repeat("x", 40))
	expect(t, "the first one", end(), 200, "")
	free = 900
	send, end = u.start(t, "ada:staff", two, -1)
	send("x")
	expect(t, "without a length", end(), 503, "storage_full")
	if !strings.Contains(u.log.String(), "minFreeBytes") {
		t.Errorf("log: %s", u.log)
	}

	u.files.Free, u.files.MaxTotalBytes = nil, 150 // 100 are stored
	expect(t, "all users", put(two, "ada:staff", 51), 503, "storage_full")
	four, five := create(t, u, "kim:staff", "4"), create(t, u, "eve:staff", "5")
	send, end = u.start(t, "kim:staff", four, -1)
	send(strings.Repeat("x", 10))
	send("")
	expect(t, "with a running one", put(two, "ada:staff", 41), 503, "storage_full")
	expect(t, "up to the limit", put(two, "ada:staff", 30), 200, "")
	send(strings.Repeat("x", 11)) // together with what was stored in the meantime
	expect(t, "the running one", end(), 503, "storage_full")
	expect(t, "what is left for others", put(five, "eve:staff", 20), 200, "")
}

func insertOld(t *testing.T, db *pgxpool.Pool, id, uploader, age, state string) {
	t.Helper()
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ($1, $2, '{}', 'f', '{central}', now() - $3::interval, $4, now() - $3::interval)`, id, uploader, age, state); err != nil {
		t.Fatal(err)
	}
}

func TestCleanQuarantine(t *testing.T) {
	u := newContent(t) // keeps finished ones for an hour
	ada := text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id")
	want := map[string]bool{}
	for name, tt := range map[string]struct {
		age   string
		state workflow.State
		kept  bool
	}{
		"released": {"61 minutes", workflow.Released, false}, "rejected": {"2 days", workflow.Rejected, false}, "cancelled": {"61 minutes", workflow.Cancelled, false},
		"fresh": {"59 minutes", workflow.Released, true}, "waiting": {"30 days", workflow.PendingRelease, true},
	} {
		key := storage.NewKey()
		insertOld(t, u.db, "sub_"+name, ada, tt.age, string(tt.state))
		if _, err := u.db.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1, $2, $3, 1, $4)", "obj_"+name, "sub_"+name, strings.Repeat("a", 64), key); err != nil {
			t.Fatal(err)
		}
		u.store.put(key, []byte("x"), time.Now().Add(-48*time.Hour))
		want[key] = tt.kept
	}
	orphan, young := storage.NewKey(), storage.NewKey()
	u.store.put(orphan, nil, time.Now().Add(-25*time.Hour))
	u.store.put(young, nil, time.Now().Add(-23*time.Hour))
	want[orphan], want[young] = false, true
	check := func() {
		t.Helper()
		keys := u.store.keys()
		for key, kept := range want {
			if slices.Contains(keys, key) != kept {
				t.Errorf("%s is there: %v, want %v", key, !kept, kept)
			}
		}
	}

	cleaned := 0
	u.files.Cleaned = func() { cleaned++ }
	u.store.noDelete = true
	if err := u.files.Clean(t.Context()); err == nil || cleaned != 0 {
		t.Errorf("without the store: %v, it counts %d times as cleaned", err, cleaned)
	}
	var marked int
	if err := u.db.QueryRow(t.Context(), "SELECT count(*) FROM objects WHERE removed_at IS NOT NULL").Scan(&marked); err != nil || marked != 3 { // so that nothing releases them again
		t.Errorf("%d marked as removed, %v, want 3", marked, err)
	}
	u.store.noDelete = false
	if _, err := u.db.Exec(t.Context(), "UPDATE objects SET removed_at = NULL"); err != nil {
		t.Fatal(err)
	}

	// In a database from a backup, all newer files have no record.
	if _, err := u.db.Exec(t.Context(), "UPDATE instance SET restored_at = now()"); err != nil {
		t.Fatal(err)
	}
	if err := u.files.Clean(t.Context()); !errors.Is(err, database.ErrRestoring) || len(u.store.keys()) != len(want) {
		t.Errorf("in restore mode: %v, %d files", err, len(u.store.keys()))
	}
	if err := u.db.QueryRow(t.Context(), "SELECT count(*) FROM objects WHERE removed_at IS NOT NULL").Scan(&marked); err != nil || marked != 0 {
		t.Errorf("in restore mode: %d marked as removed, %v", marked, err)
	}
	if _, err := u.db.Exec(t.Context(), "UPDATE instance SET restored_at = NULL"); err != nil {
		t.Fatal(err)
	}
	u.log.Reset()
	for range 2 {
		if err := u.files.Clean(t.Context()); err != nil {
			t.Error(err)
		}
		check()
	}
	if cleaned != 2 {
		t.Errorf("it counts %d times as cleaned, want 2", cleaned)
	}
	if age := time.Since(u.store.unfinished); age < 24*time.Hour || age > 25*time.Hour {
		t.Errorf("removed incomplete uploads older than %s, want a day", age)
	}
	if err := u.db.QueryRow(t.Context(), "SELECT count(*) FROM objects WHERE removed_at IS NOT NULL").Scan(&marked); err != nil || marked != 3 {
		t.Errorf("%d marked as removed, %v, want 3", marked, err)
	}
	if !strings.Contains(u.log.String(), "finished_submissions=3 malware=0 without_a_record=1") || strings.Count(u.log.String(), "quarantine cleaned") != 1 {
		t.Errorf("log: %s", u.log)
	}

	// Removed bytes that came back, for example with a backup, are removed again.
	back := ""
	if err := u.db.QueryRow(t.Context(), "SELECT storage_key FROM objects WHERE id = 'obj_released'").Scan(&back); err != nil {
		t.Fatal(err)
	}
	u.store.put(back, nil, time.Now().Add(-48*time.Hour))

	// That many files without a record mean another database.
	for range 101 {
		u.store.put(storage.NewKey(), nil, time.Now().Add(-48*time.Hour))
	}
	insertOld(t, u.db, "sub_later", ada, "2 hours", "RELEASED")
	key := storage.NewKey()
	if _, err := u.db.Exec(t.Context(), "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ('obj_later', 'sub_later', $1, 1, $2)", strings.Repeat("a", 64), key); err != nil {
		t.Fatal(err)
	}
	u.store.put(key, nil, time.Now())
	before := len(u.store.keys())
	if err := u.files.Clean(t.Context()); err == nil || !strings.Contains(err.Error(), "101 files") {
		t.Errorf("many without a record: %v", err)
	}
	if n := len(u.store.keys()); n != before-2 || slices.Contains(u.store.keys(), key) || slices.Contains(u.store.keys(), back) {
		t.Errorf("%d files, before %d: only the finished one and the one that came back go", n, before)
	}
}

// readSignal says when the server begins to read a file.
type readSignal struct {
	io.ReadCloser
	begun chan<- bool
}

func (s readSignal) Read(p []byte) (int, error) {
	select {
	case s.begun <- true:
	default:
	}
	return s.ReadCloser.Read(p)
}

// Over a real connection: a client that breaks off, one that takes too long, and one whose file is refused at once.
func TestUploadOverTheNetwork(t *testing.T) {
	u := newContent(t)
	reading := make(chan bool, 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = readSignal{r.Body, reading}
		u.plain.ServeHTTP(w, r)
	}))
	defer s.Close()
	ada := text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id")
	open := func(id string, length int) net.Conn {
		t.Helper()
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", s.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		body := fmt.Sprintf("Content-Length: %d\r\n\r\npart", length)
		if length < 0 {
			body = "Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n"
		}
		if _, err := fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ada:staff\r\n%s", contentOf(id), body); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	answered := func(what string, conn net.Conn, status int, code string) {
		t.Helper()
		defer func() { _ = conn.Close() }()
		r, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		defer func() { _ = r.Body.Close() }()
		if body, _ := io.ReadAll(r.Body); r.StatusCode != status || !strings.Contains(string(body), `"`+code+`"`) {
			t.Errorf("%s: %d %s, want %d %s", what, r.StatusCode, body, status, code)
		}
	}

	id := create(t, u, "ada:staff", "a.pdf")
	answered("too large", open(id, 1<<20+1), 413, "too_large") // it does not wait for the bytes

	conn := open(id, 100)
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	answered("broken off", conn, 400, "bad_request")

	insertOld(t, u.db, "sub_old", ada, "59 minutes 58 seconds", "RECEIVING")
	answered("an hour is over", open("sub_old", 100), 409, "state_conflict")
	if len(u.store.keys()) != 0 || u.objects(t) != 0 {
		t.Errorf("%d files in the store, %d records", len(u.store.keys()), u.objects(t))
	}
	answered("the next one", open(id, 4), 200, id)

	// The client is told at once, although it has not sent everything.
	before := restTimeout
	restTimeout = 100 * time.Millisecond
	defer func() { restTimeout = before }()

	// Cancelling ends an upload that waits for its client, and makes room for the next one.
	u.files.MaxRunningPerUser = 1
	cancelled := create(t, u, "ada:staff", "c.pdf")
	select {
	case <-reading: // from an upload before
	default:
	}
	conn = open(cancelled, 100)
	select {
	case <-reading:
	case <-time.After(20 * time.Second):
		t.Fatal("the upload does not begin")
	}
	expect(t, "while it is running", call(t, u, "ada:staff", "PUT", contentOf(cancelled), "x"), 409, "upload_in_progress")
	expect(t, "cancel", call(t, u, "ada:staff", "POST", submissions+"/"+cancelled+"/cancel", ""), 200, "")
	began := time.Now()
	answered("cancelled", conn, 409, "state_conflict")
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("the upload went on for %s", took)
	}
	expect(t, "the next one after it", call(t, u, "ada:staff", "PUT", contentOf(create(t, u, "ada:staff", "d.pdf")), ""), 200, "")

	answered("it has a file", open(id, 100), 409, "state_conflict")
	u.files.MaxUserBytes = 5 // 4 are stored
	answered("no space in the middle", open(create(t, u, "ada:staff", "b.pdf"), -1), 409, "limit_reached")
}

// The time limit also ends a request that shares its connection with others.
func TestUploadOverHTTP2(t *testing.T) {
	u := newContent(t)
	s := httptest.NewUnstartedServer(u.plain)
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	insertOld(t, u.db, "sub_old", text(call(t, u, "ada:staff", "GET", "/api/v1/me", ""), "id"), "59 minutes 58 seconds", "RECEIVING")
	body, part := io.Pipe()
	defer func() { _ = part.Close() }()
	go func() { _, _ = part.Write([]byte("part")) }() // and nothing after it
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, s.URL+contentOf("sub_old"), body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer ada:staff")
	a, err := s.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Body.Close() }()
	if got, _ := io.ReadAll(a.Body); a.ProtoMajor != 2 || a.StatusCode != http.StatusConflict || len(u.store.keys()) != 0 {
		t.Errorf("%s %d %s, %d files in the store", a.Proto, a.StatusCode, got, len(u.store.keys()))
	}
}

// A cancel hits the connection after the last byte. The next requests on it are of others, if there is a proxy.
func TestConnectionAfterACancel(t *testing.T) {
	u := newContent(t)
	s := httptest.NewServer(u.plain)
	defer s.Close()
	tr := &http.Transport{MaxConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	send := func(who, method, path, body string) int {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+who)
		a, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, a.Body)
		_ = a.Body.Close()
		return a.StatusCode
	}
	id := create(t, u, "ada:staff", "x")
	u.store.complete = func() {
		time.Sleep(20 * time.Millisecond)
		expect(t, "cancel", call(t, u.plain, "ada:staff", "POST", submissions+"/"+id+"/cancel", ""), 200, "")
		time.Sleep(20 * time.Millisecond)
	}
	if code := send("ada:staff", "PUT", contentOf(id), "x"); code != 409 {
		t.Errorf("the cancelled upload: %d", code)
	}
	for range 3 {
		if code := send("eve:staff", "GET", submissions, ""); code != 200 {
			t.Errorf("a request after it: %d", code)
		}
	}
}

// What is inside of a file stays as it is: the dates and permissions in an archive, and the data of a camera in a picture.
func TestFileIsNotChanged(t *testing.T) {
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	h := &zip.FileHeader{Name: "bin/run.sh", Comment: "a comment", Modified: time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)}
	h.SetMode(0o750)
	w, err := z.CreateHeader(h)
	if err == nil {
		_, err = w.Write([]byte("#!/bin/sh\r\n"))
	}
	if err := errors.Join(err, z.SetComment("of the archive"), z.Close()); err != nil {
		t.Fatal(err)
	}
	const camera = "Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x01\x01\x0f\x00\x02\x00\x00\x00\x04Cam\x00\x00\x00\x00\x00"
	picture := "\xff\xd8\xff\xe1" + string([]byte{0, byte(len(camera) + 2)}) + camera + "\xff\xd9"

	s := newScanning(t)
	for name, data := range map[string]string{"old.zip": archive.String(), "photo.jpg": picture, "text.txt": "\ufeffa\r\nb\n\x00\n\n"} {
		id, submission := s.publish(name, data, toStaff, "")
		if got := s.read("ada:staff", submission)["filename"]; got != name {
			t.Errorf("%s: the name is %v", name, got)
		}
		if a := call(t, s, "eve:staff", "GET", download(id), ""); a.Code != 200 || a.Body.String() != data {
			t.Errorf("%s: %d with %d bytes, the upload has %d", name, a.Code, a.Body.Len(), len(data))
		}
	}
}
