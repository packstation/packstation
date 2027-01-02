package submission

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
	"github.com/packstation/packstation/internal/workflow"
)

var by = audit.Source{Actor: audit.Actor{Type: audit.Operator}, CorrelationID: "c"}

// withRoles gives roles to a user, and returns the user with the rights from them.
func withRoles(t *testing.T, db *pgxpool.Pool, id string, roles ...string) (u access.User) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) (err error) {
		if _, err := tx.Exec(t.Context(), "INSERT INTO grants (id, role, user_id) SELECT 'grt_' || $1 || role, role, $1 FROM unnest($2::text[]) role", id, roles); err != nil {
			return err
		}
		u, err = access.User{ID: id}.Refresh(t.Context(), tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return u
}

// receiving returns an empty store, a user and their open submission.
func receiving(t *testing.T) (*Submissions, access.User, string) {
	t.Helper()
	db := dbtest.New(t)
	store, err := filesystem.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return policy.Init(t.Context(), tx, by) }); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 'ada', 'Ada')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('sub_1', 'usr_1', '{}', 'f', '{central}', now(), 'RECEIVING', now())`); err != nil {
		t.Fatal(err)
	}
	return &Submissions{DB: db, Store: store, Log: slog.New(slog.DiscardHandler), MaxBytes: 100, MaxOpen: 10, MaxRunning: 50, MaxRunningPerUser: 10, MaxUserBytes: 100, Timeout: time.Hour}, withRoles(t, db, "usr_1", "submitter"), "sub_1"
}

func (m *Submissions) stay(t *testing.T) (files int) {
	t.Helper()
	for _, err := range m.Store.List(t.Context()) {
		if err != nil {
			t.Fatal(err)
		}
		files++
	}
	return files
}

// The answer of the database is lost. Only the database knows whether the file belongs to the submission.
func TestLostAnswerOfTheDatabase(t *testing.T) {
	m, user, id := receiving(t)
	lost := errors.New("lost")
	content := func() Content {
		return Content{Body: strings.NewReader("x"), Length: 1, Deadline: func(time.Time) {}}
	}
	_, err := m.Receive(t.Context(), user, id, content(), by, func(f func(pgx.Tx) error) error {
		return pgx.BeginFunc(t.Context(), m.DB, func(tx pgx.Tx) error { return errors.Join(f(tx), lost) })
	})
	if !errors.Is(err, lost) || m.stay(t) != 0 {
		t.Errorf("rolled back: %v, %d files", err, m.stay(t))
	}
	s, err := m.Receive(t.Context(), user, id, content(), by, func(f func(pgx.Tx) error) error {
		return errors.Join(pgx.BeginFunc(t.Context(), m.DB, f), lost)
	})
	if err != nil || s.State != "QUARANTINED" || m.stay(t) != 1 {
		t.Errorf("committed: %v, state %s, %d files", err, s.State, m.stay(t))
	}

	m, user, id = receiving(t)
	if _, err = m.Receive(t.Context(), user, id, content(), by, func(func(pgx.Tx) error) error { m.DB.Close(); return lost }); err == nil || m.stay(t) != 1 {
		t.Errorf("without a database: %v, %d files, the file must stay", err, m.stay(t))
	}
}

// A file is in the database before its upload ends. It must not count twice in that moment.
func TestStoredFileCountsOnce(t *testing.T) {
	m, user, id := receiving(t)
	content := Content{Body: strings.NewReader(strings.Repeat("x", 60)), Length: 60, Deadline: func(time.Time) {}}
	_, err := m.Receive(t.Context(), user, id, content, by, func(f func(pgx.Tx) error) error {
		if err := pgx.BeginFunc(t.Context(), m.DB, f); err != nil {
			return err
		}
		if _, err := m.begin(t.Context(), user.ID, "sub_2", 41, nil); err == nil {
			t.Error("101 of 100 bytes are accepted")
		}
		if _, err := m.begin(t.Context(), user.ID, "sub_3", 40, nil); err != nil {
			t.Errorf("100 of 100 bytes: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Error(err)
	}
}

func TestTooLargeWithoutALength(t *testing.T) {
	m, user, id := receiving(t)
	m.MaxUserBytes = 1000
	content := Content{Body: strings.NewReader(strings.Repeat("x", 101)), Length: -1, Deadline: func(time.Time) {}}
	if _, err := m.Receive(t.Context(), user, id, content, by, nil); !errors.Is(err, ErrTooLarge) || m.stay(t) != 0 {
		t.Errorf("%v, %d files", err, m.stay(t))
	}
}

// Another transaction holds the submission, so the database does not say in time whether the file was recorded.
func TestUnclearWhetherStored(t *testing.T) {
	before := checkTimeout
	checkTimeout = 200 * time.Millisecond
	defer func() { checkTimeout = before }()
	m, user, id := receiving(t)
	hold, err := m.DB.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := hold.Exec(t.Context(), "SELECT FROM submissions WHERE id = $1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	lost := errors.New("lost")
	content := Content{Body: strings.NewReader("x"), Length: 1, Deadline: func(time.Time) {}}
	if s, err := m.Receive(t.Context(), user, id, content, by, func(func(pgx.Tx) error) error { return lost }); !errors.Is(err, lost) || !errors.Is(err, ErrStore) || m.stay(t) != 1 {
		t.Errorf("%+v, %v, %d files: want the error, and the file stays", s, err, m.stay(t))
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
}

// lockObjects makes every query for the bytes in quarantine wait until unlock.
func lockObjects(t *testing.T, m *Submissions) (unlock func()) {
	t.Helper()
	url := strings.Replace(os.Getenv("PACKSTATION_TEST_DATABASE_URL"), "/postgres?", "/"+m.DB.Config().ConnConfig.Database+"?", 1)
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithoutCancel(t.Context())
	if _, err := conn.Exec(ctx, "BEGIN; LOCK TABLE objects"); err != nil {
		t.Fatal(err)
	}
	return func() { _ = conn.Close(ctx) }
}

// With a slow database, uploads are refused after one timeout, and not one after the other.
func TestBeginWithASlowDatabase(t *testing.T) {
	before := spaceTimeout
	spaceTimeout = 500 * time.Millisecond
	defer func() { spaceTimeout = before }()
	m, user, _ := receiving(t)
	defer lockObjects(t, m)()
	began := time.Now()
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			if _, err := m.begin(t.Context(), user.ID, fmt.Sprint("sub_", i), 1, nil); !errors.Is(err, ErrBusy) {
				t.Errorf("%d: %v", i, err)
			}
		})
	}
	all.Wait()
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("it took %s", took)
	}
}

// An upload that ends while the next one counts does not wait for the query, and it is not forgotten.
func TestEndWhileAnotherBegins(t *testing.T) {
	m, user, _ := receiving(t)
	stored, err := m.begin(t.Context(), user.ID, "sub_a", 40, nil)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := m.begin(t.Context(), user.ID, "sub_b", 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.begin(t.Context(), "usr_2", "sub_d", 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	unlock := lockObjects(t, m)
	next := make(chan error)
	go func() {
		_, err := m.begin(t.Context(), user.ID, "sub_c", 61, nil)
		next <- err
	}()
	for counting := false; !counting; time.Sleep(time.Millisecond) {
		m.space.mu.Lock()
		counting = m.space.query != nil
		m.space.mu.Unlock()
	}
	m.end(stored, true) // the query leaves out all three
	m.end(other, true)
	m.end(failed, false)
	unlock()
	full := (*LimitError)(nil)
	if err := <-next; !errors.As(err, &full) || full.Used != 40 {
		t.Errorf("61 bytes next to 40 of 100: %v", err)
	}
	if len(m.space.runs) != 0 || len(m.space.stored) != 0 {
		t.Errorf("left: %v, %v", m.space.runs, m.space.stored)
	}
}

// spinning returns the end of the data after a time that is exact, unlike that of a sleep.
type spinning struct{ time time.Duration }

func (s *spinning) Read([]byte) (int, error) {
	for began := time.Now(); time.Since(began) < s.time; {
		runtime.Gosched()
	}
	return 0, io.EOF
}

// The connection must not be touched after a read, because the request can be over. With HTTP/2 that would end the
// process. So the reads here end at the moment when the time for them is over.
func TestNoDeadlineAfterARead(t *testing.T) {
	before := silence
	silence = 100 * time.Microsecond
	defer func() { silence = before }()
	var during, late atomic.Int64
	for i := range 20000 {
		var over atomic.Bool
		in := &incoming{c: Content{Body: &spinning{silence + time.Duration(i%100)*time.Microsecond}, Deadline: func(time.Time) {
			if over.Load() {
				late.Add(1)
			} else {
				during.Add(1)
			}
		}}}
		_, _ = in.receive(nil)
		over.Store(true)
	}
	time.Sleep(20 * time.Millisecond)
	if during.Load() == 0 || late.Load() > 0 {
		t.Errorf("the deadline was set %d times during a read and %d times after it", during.Load(), late.Load())
	}
}

// A submission that is cancelled because it is late ends its upload too.
func TestCancelLateStopsTheUpload(t *testing.T) {
	m, user, _ := receiving(t)
	if _, err := m.DB.Exec(t.Context(), `INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('sub_late', 'usr_1', '{}', 'f', '{central}', now() - interval '61 minutes', 'RECEIVING', now())`); err != nil {
		t.Fatal(err)
	}
	stopped := 0
	for _, id := range []string{"sub_1", "sub_late"} {
		if _, err := m.begin(t.Context(), user.ID, id, 1, func() { stopped += len(id) }); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := m.CancelLate(t.Context()); n != 1 || err != nil || stopped != len("sub_late") {
		t.Errorf("cancelled %d, %v, stopped %d", n, err, stopped)
	}
}

// silent sends one part and then nothing until its deadline.
type silent struct {
	sent bool
	over chan struct{}
}

func (s *silent) Read(p []byte) (int, error) {
	if !s.sent {
		s.sent = true
		return copy(p, "part"), nil
	}
	<-s.over
	return 0, os.ErrDeadlineExceeded
}

func TestSilentClient(t *testing.T) {
	before := silence
	silence = 200 * time.Millisecond
	defer func() { silence = before }()
	m, user, id := receiving(t)
	change := func(f func(pgx.Tx) error) error { return pgx.BeginFunc(t.Context(), m.DB, f) }

	body := &silent{over: make(chan struct{})}
	_, err := m.Receive(t.Context(), user, id, Content{Body: body, Length: 50, Deadline: func(at time.Time) {
		if !at.IsZero() && !at.After(time.Now()) {
			close(body.over)
		}
	}}, by, change)
	if !errors.Is(err, ErrSilent) || m.stay(t) != 0 {
		t.Errorf("silent client: %v, %d files", err, m.stay(t))
	}

	// A slow client is not a silent one, and the store can take its time.
	r, w := io.Pipe()
	go func() {
		for range 4 {
			time.Sleep(100 * time.Millisecond)
			_, _ = w.Write([]byte("x"))
		}
		_ = w.Close()
	}()
	m.Store = slowly{m.Store}
	if _, err := m.Receive(t.Context(), user, id, Content{Body: r, Length: -1, Deadline: func(at time.Time) {
		if !at.IsZero() && !at.After(time.Now()) {
			_ = r.CloseWithError(os.ErrDeadlineExceeded)
		}
	}}, by, change); err != nil {
		t.Errorf("slow client: %v", err)
	}
}

type slowly struct{ storage.Store }

func (s slowly) Create(ctx context.Context, key string, r io.Reader) error {
	time.Sleep(250 * time.Millisecond)
	return s.Store.Create(ctx, key, readerFunc(func(p []byte) (int, error) {
		n, err := r.Read(p)
		time.Sleep(250 * time.Millisecond)
		return n, err
	}))
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// counted is how often the bytes in quarantine were counted. It is the tracer of a connection.
type counted struct{ atomic.Int64 }

func (c *counted) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM objects o JOIN") {
		c.Add(1)
	}
	return ctx
}
func (*counted) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (m *Submissions) running() int {
	m.space.mu.Lock()
	defer m.space.mu.Unlock()
	return len(m.space.runs)
}

// However many uploads begin, they wait for one query together. They count from the start, and can be cancelled.
func TestManyUploadsBegin(t *testing.T) {
	m, user, _ := receiving(t)
	m.MaxUserBytes, m.MaxRunning = 5, 21
	var queries counted
	config := m.DB.Config()
	config.ConnConfig.Tracer = &queries
	db, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m.DB = db
	unlock := lockObjects(t, m)
	var all sync.WaitGroup
	var full atomic.Int64
	for i := range 20 {
		all.Go(func() {
			owner := fmt.Sprint("usr_", i)
			if i < 10 {
				owner = user.ID
			}
			_, err := m.begin(t.Context(), owner, fmt.Sprint("sub_", i), 1, nil)
			if limit := (*LimitError)(nil); errors.As(err, &limit) && limit.Name == "quarantine_bytes" && i < 10 {
				full.Add(1)
			} else if err != nil {
				t.Errorf("%d: %v", i, err)
			}
		})
	}
	for m.running() < 20 {
		time.Sleep(time.Millisecond)
	}
	began := time.Now()
	limit := (*LimitError)(nil)
	if _, err := m.begin(t.Context(), user.ID, "sub_more", 1, nil); !errors.As(err, &limit) || limit.Name != "running_uploads" {
		t.Errorf("an eleventh of one user: %v", err)
	}
	if _, err := m.begin(t.Context(), "usr_99", "sub_19", 1, nil); !errors.Is(err, ErrRunning) {
		t.Errorf("a second one for the same submission: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancelled := make(chan error)
	go func() {
		_, err := m.begin(ctx, "usr_99", "sub_99", 1, cancel)
		cancelled <- err
	}()
	for m.running() < 21 {
		time.Sleep(time.Millisecond)
	}
	if _, err := m.begin(t.Context(), "usr_98", "sub_98", 1, nil); !errors.Is(err, ErrBusy) {
		t.Errorf("more than all can run: %v", err)
	}
	m.Stop("sub_99")
	if err := <-cancelled; !errors.Is(err, context.Canceled) || m.running() != 20 {
		t.Errorf("cancelled: %v, %d are counted", err, m.running())
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the answers that need no query took %s", took)
	}
	unlock()
	all.Wait()
	if n := queries.Load(); n != 1 {
		t.Errorf("%d queries, want 1", n)
	}
	if full.Load() != 5 || m.running() != 15 {
		t.Errorf("%d of 10 were refused, want 5; %d run, want 15", full.Load(), m.running())
	}
}

// An upload that is stored, but whose record is still kept for the query, takes no place of another one.
func TestStoredUploadTakesNoPlace(t *testing.T) {
	m, user, _ := receiving(t)
	m.MaxRunning, m.MaxRunningPerUser = 2, 2
	stored, err := m.begin(t.Context(), user.ID, "sub_a", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	unlock := lockObjects(t, m)
	answers := make(chan error)
	begin := func(id string) { _, err := m.begin(t.Context(), user.ID, id, 1, nil); answers <- err }
	go begin("sub_b")
	for m.running() < 2 {
		time.Sleep(time.Millisecond)
	}
	m.end(stored, true)
	go begin("sub_c")
	for m.running() < 3 {
		time.Sleep(time.Millisecond)
	}
	unlock()
	for range 2 {
		if err := <-answers; err != nil {
			t.Error(err)
		}
	}
}

// hanging is a store that does not answer after it has read some bytes.
type hanging struct {
	storage.Store
	read  int64
	begun chan struct{} // closed when it has read them, can be nil
}

func (h hanging) Create(ctx context.Context, _ string, r io.Reader) error {
	_, _ = io.CopyN(io.Discard, r, h.read)
	if h.begun != nil {
		close(h.begun)
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestCancelDuringTheQueryOrTheStore(t *testing.T) {
	m, user, id := receiving(t)
	content := func() Content {
		return Content{Body: strings.NewReader("xx"), Length: 2, Deadline: func(time.Time) {}}
	}
	receive := func() chan error {
		done := make(chan error)
		go func() {
			_, err := m.Receive(t.Context(), user, id, content(), by, nil)
			done <- err
		}()
		for m.running() < 1 {
			time.Sleep(time.Millisecond)
		}
		return done
	}
	stop := func(what string, done chan error, least time.Duration) {
		t.Helper()
		began := time.Now()
		m.Stop(id)
		if err := <-done; !errors.Is(err, workflow.ErrNotAllowed) || time.Since(began) < least || time.Since(began) > least+time.Second || m.running() != 0 || m.stay(t) != 0 {
			t.Errorf("%s: %v after %s, %d run, %d files", what, err, time.Since(began), m.running(), m.stay(t))
		}
	}
	unlock := lockObjects(t, m)
	stop("during the query", receive(), 0)
	unlock()
	good := m.Store
	begun := make(chan struct{})
	m.Store = hanging{good, 1, begun}
	done := receive()
	<-begun
	finish := cancelTime
	cancelTime = 300 * time.Millisecond
	defer func() { cancelTime = finish }()
	stop("while the store hangs", done, cancelTime)

	// Without a cancel, the store has a time limit of its own. The time of the client does not count for it.
	before := storeTimeout
	storeTimeout = 200 * time.Millisecond
	defer func() { storeTimeout = before }()
	for _, read := range []int64{0, 1} {
		m.Store = hanging{good, read, nil}
		began := time.Now()
		if err := <-receive(); !errors.Is(err, ErrStore) || time.Since(began) > 2*time.Second {
			t.Errorf("a store that hangs after %d bytes: %v after %s", read, err, time.Since(began))
		}
	}
	m.Store = good
	slow, wait := content(), true
	slow.Body = readerFunc(func(p []byte) (int, error) {
		if wait {
			wait = false
			time.Sleep(2 * storeTimeout)
			return copy(p, "xx"), nil
		}
		return 0, io.EOF
	})
	if _, err := m.Receive(t.Context(), user, id, slow, by, func(f func(pgx.Tx) error) error { return pgx.BeginFunc(t.Context(), m.DB, f) }); err != nil {
		t.Errorf("a slow client: %v", err)
	}
}

// The time for the last change is over. That is not a mistake in Packstation, so the client can try again.
func TestChangeTakesTooLong(t *testing.T) {
	m, user, id := receiving(t)
	content := Content{Body: strings.NewReader("x"), Length: 1, Deadline: func(time.Time) {}}
	_, err := m.Receive(t.Context(), user, id, content, by, func(func(pgx.Tx) error) error { return fmt.Errorf("commit: %w", context.DeadlineExceeded) })
	if !errors.Is(err, ErrStore) || m.stay(t) != 0 {
		t.Errorf("%v, %d files", err, m.stay(t))
	}
}

// The limit for all users counts what others have in quarantine, also if they upload nothing now.
func TestStoredBytesOfOthersCount(t *testing.T) {
	m, user, _ := receiving(t)
	m.MaxTotalBytes = 8
	if _, err := m.DB.Exec(t.Context(), `INSERT INTO users (id, issuer, subject, name) VALUES ('usr_2', 'i', 'bob', 'Bob');
		INSERT INTO submissions (id, uploader, uploader_groups, filename, requested_destinations, created_at, state, state_changed_at)
		VALUES ('sub_2', 'usr_2', '{}', 'f', '{central}', now(), 'RECEIVING', now())`); err != nil {
		t.Fatal(err)
	}
	content := Content{Body: strings.NewReader("12345"), Length: 5, Deadline: func(time.Time) {}}
	if _, err := m.Receive(t.Context(), withRoles(t, m.DB, "usr_2", "submitter"), "sub_2", content, by, func(f func(pgx.Tx) error) error { return pgx.BeginFunc(t.Context(), m.DB, f) }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.begin(t.Context(), user.ID, "sub_1", 4, nil); !errors.Is(err, ErrFull) {
		t.Errorf("one byte more than is left: %v", err)
	}
	if _, err := m.begin(t.Context(), user.ID, "sub_1", 3, nil); err != nil {
		t.Errorf("exactly what is left: %v", err)
	}
}

// remote is a store on another server. It finishes a request also if the client breaks it off.
type remote struct {
	storage.Store
	sent chan struct{}
}

func (s remote) Create(ctx context.Context, key string, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.sent <- struct{}{}
	late := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		late <- s.Store.Create(context.WithoutCancel(ctx), key, strings.NewReader(string(data)))
	}()
	select {
	case err := <-late:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestCancelLeavesNoFile(t *testing.T) {
	m, user, id := receiving(t)
	s := remote{m.Store, make(chan struct{})}
	m.Store = s
	done := make(chan error)
	go func() {
		content := Content{Body: strings.NewReader("x"), Length: 1, Deadline: func(time.Time) {}}
		_, err := m.Receive(t.Context(), user, id, content, by, func(func(pgx.Tx) error) error { return workflow.ErrNotAllowed }) // as the database says after a cancel
		done <- err
	}()
	<-s.sent
	m.Stop(id)
	if err := <-done; !errors.Is(err, workflow.ErrNotAllowed) || m.running() != 0 {
		t.Errorf("%v, %d run", err, m.running())
	}
	time.Sleep(200 * time.Millisecond)
	if n := m.stay(t); n != 0 {
		t.Errorf("%d files stay", n)
	}
}

// A cancel between the query and the store: the store gets nothing.
func TestCancelBeforeTheStore(t *testing.T) {
	in := &incoming{c: Content{Deadline: func(time.Time) {}}, stop: func() {}}
	in.cancel()
	if in.startStoring() {
		t.Error("the store begins after a cancel")
	}
}
