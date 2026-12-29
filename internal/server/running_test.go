package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/policy"
)

func newRunning() *running { return &running{of: map[string]*slots{}, wait: waitTime} }

func TestRunningRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRunning()
		take := func(ctx context.Context, user string) (*place, bool, error) {
			p := &place{running: r}
			waited, err := p.take(ctx, user)
			return p, waited, err
		}
		var held []*place
		for range maxUserRequests {
			p, waited, err := take(t.Context(), "ann")
			if waited || err != nil {
				t.Fatalf("below the limit: %v, %v", waited, err)
			}
			held = append(held, p)
		}
		if waited, err := held[0].take(t.Context(), "ann"); waited || err != nil {
			t.Errorf("the second call of a page: %v, %v", waited, err)
		}
		if _, waited, err := take(t.Context(), "eve"); waited || err != nil {
			t.Errorf("another user: %v, %v", waited, err)
		}

		begin := time.Now()
		if _, _, err := take(t.Context(), "ann"); err == nil || time.Since(begin) != waitTime {
			t.Errorf("no slot: %v after %v", err, time.Since(begin))
		}
		begin = time.Now()
		time.AfterFunc(time.Second, held[0].free)
		p, waited, err := take(t.Context(), "ann")
		if !waited || err != nil || time.Since(begin) != time.Second {
			t.Errorf("a slot after a second: %v, %v after %v", waited, err, time.Since(begin))
		}
		held[0] = p

		ctx, leave := context.WithCancel(t.Context())
		var all sync.WaitGroup
		for range maxUserWaiting {
			all.Go(func() {
				if _, _, err := take(ctx, "ann"); err == nil {
					t.Error("got a slot after the client has left")
				}
			})
		}
		synctest.Wait()
		begin = time.Now()
		if _, _, err := take(t.Context(), "ann"); err == nil || time.Since(begin) != 0 {
			t.Errorf("too many wait: %v after %v", err, time.Since(begin))
		}
		leave()
		all.Wait()
		if time.Since(begin) != 0 {
			t.Errorf("clients that have left waited for %v", time.Since(begin))
		}
		for _, p := range held {
			p.free()
			p.free() // does nothing
		}
		if len(r.of) != 1 { // eve
			t.Errorf("kept: %v", r.of)
		}
	})
}

// pages is a stand-in for the user interface: one request that calls the API several times.
func TestPlaceOfARequest(t *testing.T) {
	r := newRunning()
	r.wait = 50 * time.Millisecond
	a := &api{}
	var running, most atomic.Int64
	serve := func(own bool, hold <-chan struct{}) http.Handler {
		return withPlace(r, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			for range 3 {
				if _, err := a.takePlace(w, req, route{}, "ann"); err != nil {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
			}
			if own {
				_, _ = a.takePlace(w, req, route{ownLimit: true}, "ann")
			}
			most.Store(max(most.Load(), running.Add(1)))
			defer running.Add(-1)
			<-hold
			if req.URL.Path == "/panic" {
				panic(http.ErrAbortHandler)
			}
		}))
	}
	get := func(h http.Handler, path string) (w *httptest.ResponseRecorder) {
		w = httptest.NewRecorder()
		defer func() { _ = recover() }()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return w
	}
	hold := make(chan struct{})
	var all sync.WaitGroup
	for i := range maxUserRequests {
		all.Go(func() { get(serve(false, hold), []string{"/", "/panic"}[i%2]) })
	}
	for running.Load() < maxUserRequests {
		time.Sleep(time.Millisecond)
	}
	if w := get(serve(false, hold), "/"); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Errorf("one more: %d, retry after %q", w.Code, w.Header().Get("Retry-After"))
	}
	close(hold)
	all.Wait()

	hold = make(chan struct{})
	var refused atomic.Bool
	for range 2 * maxUserRequests { // one after another, because each of them needs a slot for a moment
		n := running.Load()
		all.Go(func() {
			if get(serve(true, hold), "/").Code == http.StatusTooManyRequests {
				refused.Store(true)
			}
		})
		for running.Load() == n && !refused.Load() {
			time.Sleep(time.Millisecond)
		}
	}
	close(hold)
	all.Wait()
	if refused.Load() {
		t.Error("requests with a limit of their own keep a slot")
	}
	if len(r.of) != 0 {
		t.Errorf("kept: %v", fmt.Sprint(r.of))
	}
}

// A request whose body has not arrived yet holds a place, but no connection to the database.
func TestRequestsAtTheSameTime(t *testing.T) {
	plain, db := newAPIThatWaits(t, 100*time.Millisecond)
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, operator) }); err != nil { // the upload needs one
		t.Fatal(err)
	}
	h := checkContract(t, plain)
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", `{"role":"submitter","group":"staff"}`), 201, "")
	id := text(call(t, h, "ann:staff", "POST", submissions, `{"filename":"a"}`), "id")
	account := newAccount(t, h, "build-server")
	_, first := newToken(t, h, account, "")
	_, second := newToken(t, h, account, "")
	expect(t, "grant", call(t, h, admin, "POST", "/api/v1/grants", fmt.Sprintf(`{"role":"submitter","user_id":%q}`, account)), 201, "")

	var all sync.WaitGroup
	hang := func(at http.Handler, token string) (end func()) {
		body, in := io.Pipe()
		all.Go(func() {
			r := httptest.NewRequestWithContext(t.Context(), "POST", submissions, body)
			r.Header.Set("Authorization", "Bearer "+token)
			at.ServeHTTP(httptest.NewRecorder(), r)
			_ = body.Close()
		})
		_, _ = in.Write([]byte("{")) // returns when it is read
		return func() { _ = in.Close() }
	}
	var ends []func()
	for i := range maxUserRequests {
		ends = append(ends, hang(plain, "ann:staff"), hang(plain, []string{first, second}[i%2]))
	}
	for who, token := range map[string]string{"the same user": "ann:staff", "another token of the account": first} {
		a := call(t, h, token, "GET", "/api/v1/me", "")
		expect(t, who, a, 429, "limit_reached")
		if got := fmt.Sprint(a.body["limit"], a.Header().Get("Retry-After")); got != "map[max:10 name:running_requests used:10]1" {
			t.Errorf("%s: %s", who, got)
		}
	}
	expect(t, "another user", call(t, h, "eve:staff", "GET", "/api/v1/me", ""), 200, "")
	expect(t, "an upload", call(t, h, "ann:staff", "PUT", contentOf(id), "abc", "Content-Type", "application/octet-stream"), 200, "")
	expect(t, "a download", call(t, h, "ann:staff", "GET", "/api/v1/releases/rel_none/content", ""), 404, "not_found")

	// The rights are read again after the wait. Nobody waits in vain on this server, however slow the computer is.
	patient := handlerThatWaits(db, time.Hour)
	filled := len(ends)
	for range maxUserRequests {
		ends = append(ends, hang(patient, "ann:staff"))
	}
	late := make(chan answer)
	go func() { late <- call(t, patient, "ann:staff", "GET", "/api/v1/me", "") }()
	found, _ := call(t, h, admin, "GET", "/api/v1/users?q=ann", "").items()[0].(map[string]any)
	time.Sleep(200 * time.Millisecond) // it waits for a place by now
	expect(t, "block", call(t, h, admin, "PATCH", "/api/v1/users/"+fmt.Sprint(found["id"]), `{"blocked":true}`), 200, "")
	ends[filled]()
	if a := <-late; a.Code == 200 || a.Code == 429 {
		t.Errorf("a user who was blocked while the request waited: %d %s", a.Code, a.Body)
	}
	for _, end := range ends {
		end()
	}
	all.Wait()
	expect(t, "all have finished", call(t, h, first, "GET", "/api/v1/me", ""), 200, "")
}

// A client that does not read its answer would keep a place and the whole answer.
func TestAnswerHasToBeTaken(t *testing.T) {
	h, _ := newAPIWithoutContract(t)
	for path, status := range map[string]int{"/api/v1/me": 200, "/api/v1/users?q=a": 400} {
		w := &deadlines{ResponseWriter: httptest.NewRecorder()}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+admin)
		h.ServeHTTP(w, r)
		if left := time.Until(w.last); left < 50*time.Second || left > time.Minute || w.ResponseWriter.(*httptest.ResponseRecorder).Code != status {
			t.Errorf("%s: %s to take the answer", path, left)
		}
	}
}

type broken struct{ N int }

func (b broken) MarshalJSON() ([]byte, error) {
	if b.N == 2 {
		return nil, errors.New("cannot be expressed")
	}
	return []byte(`"` + strings.Repeat("a", 100_000) + `"`), nil
}

// The status is sent before the items. After a mistake, the client must not take what it has for the whole list.
func TestListThatBreaksOff(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writePage(w, []broken{{1}, {2}, {3}}, 50, func(b broken) int { return b.N })
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Start()
	defer server.Close()
	res, err := server.Client().Get(server.URL) //nolint:noctx // the server is in this test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if got, err := io.ReadAll(res.Body); res.StatusCode != http.StatusOK || len(got) < 100_000 || err == nil {
		t.Errorf("status %d, %d bytes, %v", res.StatusCode, len(got), err)
	}
}
