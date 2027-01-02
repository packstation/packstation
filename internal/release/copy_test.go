package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/database/dbtest"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/restore"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
	"github.com/packstation/packstation/internal/workflow"
)

const automatic = `
scanners: {clamav: {maxSignatureAge: 48h, maxResultAge: 72h, suspicious: review, unknown: review}}
rules: [{name: fast, to: {groups: [research], destinations: [central]}, action: release}]
default: review
expireAfter: 24h
`

const data = "The bytes that were uploaded."

var system = audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: "c"}

type env struct {
	*testing.T
	*Releases
	from, to string // the directories of the stores
}

func setup(t *testing.T, cfg queue.Config) env {
	t.Helper()
	db := dbtest.New(t)
	cfg.MaxScanTime = time.Hour
	e := env{t, &Releases{DB: db, Queue: queue.New(db, cfg), Log: slog.New(slog.DiscardHandler)}, t.TempDir(), t.TempDir()}
	e.Quarantine, e.Store = open(t, e.from), open(t, e.to)
	e.exec("INSERT INTO sources (issuer, prefix, claim) VALUES ('i', '', '')")
	e.exec("INSERT INTO users (id, issuer, subject, name) VALUES ('usr_1', 'i', 's', 'Ada')")
	e.exec("INSERT INTO components (id, kind, name, scanners, created_at) VALUES ('cmp_1', 'worker', 'worker-1', '{clamav}', now())")
	e.exec("INSERT INTO policy_versions (version, document) VALUES (1, $1)", automatic)
	return e
}

func open(t *testing.T, dir string) storage.Store {
	t.Helper()
	s, err := filesystem.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e env) exec(sql string, args ...any) {
	e.Helper()
	if _, err := e.DB.Exec(e.Context(), sql, args...); err != nil {
		e.Fatalf("%s: %v", sql, err)
	}
}

func (e env) value(sql string, args ...any) (v string) {
	e.Helper()
	if err := e.DB.QueryRow(e.Context(), "SELECT coalesce(("+sql+")::text, '')", args...).Scan(&v); err != nil {
		e.Fatalf("%s: %v", sql, err)
	}
	return v
}

// file adds a clean file that the policy releases, so its copy is waiting. It returns its key in quarantine too.
func (e env) file() (submission, key string) {
	e.Helper()
	ctx := e.Context()
	key = storage.NewKey()
	if err := e.Quarantine.Create(ctx, key, strings.NewReader(data)); err != nil {
		e.Fatal(err)
	}
	sum := sha256.Sum256([]byte(data))
	digest := hex.EncodeToString(sum[:])
	err := pgx.BeginFunc(ctx, e.DB, func(tx pgx.Tx) (err error) {
		submission, err = workflow.Create(ctx, tx, workflow.Submission{
			Source:         audit.Source{Actor: audit.Actor{Type: audit.User, ID: "usr_1", Name: "Ada", Source: "i"}, CorrelationID: "c"},
			UploaderGroups: []string{"staff"}, Filename: "a.zip", Audience: &workflow.Audience{Groups: []string{"research"}}, Destinations: []string{"central"},
		})
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO objects (id, submission_id, digest, bytes, storage_key) VALUES ($1, $1, $2, $3, $4)", submission, digest, len(data), key); err != nil {
			return err
		}
		if err := queue.AddScans(ctx, tx, submission, []string{"clamav"}); err != nil {
			return err
		}
		return workflow.Move(ctx, tx, workflow.Step{Source: system, Submission: submission, To: workflow.Quarantined})
	})
	if err != nil {
		e.Fatal(err)
	}
	worker := audit.Source{Actor: audit.Actor{Type: audit.Worker, ID: "cmp_1", Name: "worker-1"}, CorrelationID: "scan"}
	j, err := e.Queue.TakeScan(ctx, []string{"clamav"}, worker)
	if err != nil {
		e.Fatal(err)
	}
	now := time.Now()
	if err := (&inspection.Inspections{DB: e.DB, Queue: e.Queue}).Submit(ctx, j.Hold, inspection.Report{Verdict: "CLEAN", Digest: digest, Bytes: int64(len(data)), AdapterVersion: "1", SignatureTime: &now}, worker); err != nil {
		e.Fatal(err)
	}
	if got := e.state(submission); got != "RELEASING" {
		e.Fatalf("after the scan: %s", got)
	}
	return submission, key
}

func (e env) state(submission string) string {
	e.Helper()
	return e.value("SELECT state FROM submissions WHERE id = $1", submission)
}

// attempt takes the next job and works on it.
func (m *Releases) attempt(ctx context.Context, holder string) (bool, error) {
	asked := time.Now()
	j, err := m.Queue.TakeRelease(ctx, holder)
	if err != nil {
		return false, err
	}
	return m.copy(ctx, j, asked), nil
}

func (e env) attempt(want bool) {
	e.Helper()
	if ok, err := e.Releases.attempt(e.Context(), "central-test"); err != nil || ok != want {
		e.Fatalf("the attempt returned %t, %v", ok, err)
	}
}

// expire ends the time of the jobs that nobody works on any more.
func (e env) expire() {
	e.Helper()
	e.exec("UPDATE jobs SET held_until = clock_timestamp() - interval '1 second' WHERE status = 'running'")
	if _, err := e.Queue.Expire(e.Context()); err != nil {
		e.Fatal(err)
	}
}

// files returns everything in the release store, finished or not.
func (e env) files() (all []string) {
	e.Helper()
	for _, dir := range []string{"objects", "partial"} {
		entries, err := os.ReadDir(filepath.Join(e.to, dir))
		if err != nil {
			e.Fatal(err)
		}
		for _, f := range entries {
			all = append(all, filepath.Join(e.to, dir, f.Name()))
		}
	}
	return all
}

// age makes everything in the release store older than any copy can take.
func (e env) age() { e.Helper(); e.ageTo(storage.OrphanAge + time.Hour) }

func (e env) ageTo(d time.Duration) {
	e.Helper()
	old := time.Now().Add(-d)
	for _, f := range e.files() {
		if err := os.Chtimes(f, old, old); err != nil {
			e.Fatal(err)
		}
	}
}

func (e env) clean() {
	e.Helper()
	if err := e.Clean(e.Context()); err != nil {
		e.Fatal(err)
	}
}

// released checks that a file was released exactly once, with the right bytes, and that the records agree.
func (e env) released(submission string) {
	e.Helper()
	if got := e.value("SELECT concat_ws(' ', s.state, count(r.id), (SELECT count(*) FROM audit_events WHERE submission_id = s.id AND action = 'release.create'), (SELECT string_agg(status, ' ') FROM jobs WHERE submission_id = s.id AND kind = 'release')) FROM submissions s LEFT JOIN releases r ON r.submission_id = s.id WHERE s.id = $1 GROUP BY s.id", submission); got != "RELEASED 1 1 finished" {
		e.Errorf("state, releases, events, jobs: %s", got)
		return
	}
	f, err := e.Store.Open(e.Context(), e.value("SELECT storage_key FROM releases WHERE submission_id = $1", submission))
	if err != nil {
		e.Error(err)
		return
	}
	defer f.Close() //nolint:errcheck // it was only read
	if got, err := io.ReadAll(f); err != nil || string(got) != data {
		e.Errorf("released bytes: %q, %v", got, err)
	}
}

const (
	crashAt   = "PACKSTATION_TEST_CRASH_AT"
	crashed   = 7
	untilWait = time.Minute // on a busy machine
)

func TestMain(m *testing.M) {
	if os.Getenv(crashAt) != "" {
		os.Exit(copyAndCrash())
	}
	os.Exit(m.Run())
}

// crash ends the process at the n-th step, without any cleanup.
type crash struct{ n atomic.Int64 }

func (c *crash) step() {
	if c.n.Add(-1) == 0 {
		os.Exit(crashed)
	}
}

func (c *crash) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.step()
	return ctx
}
func (c *crash) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) { c.step() }

// crashStore crashes before and after each call, and in the middle of the data.
type crashStore struct {
	storage.Store
	*crash
}

func (s crashStore) Create(ctx context.Context, key string, r io.Reader) error {
	s.step()
	defer s.step()
	return s.Store.Create(ctx, key, crashReader{r, nil, s.crash})
}

func (s crashStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	s.step()
	f, err := s.Store.Open(ctx, key)
	if err != nil {
		return nil, err
	}
	return crashReader{f, f, s.crash}, nil
}

type crashReader struct {
	io.Reader
	io.Closer
	*crash
}

func (r crashReader) Read(p []byte) (int, error) {
	r.step()
	return r.Reader.Read(p[:min(len(p), len(data)/2)])
}

// copyAndCrash is the server process of TestCrash.
func copyAndCrash() int {
	c := &crash{}
	cfg, err := pgxpool.ParseConfig(os.Getenv("PACKSTATION_TEST_CRASH_DATABASE"))
	if err != nil {
		return 1
	}
	cfg.ConnConfig.Tracer = c
	db, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		return 1
	}
	from, err1 := filesystem.New(os.Getenv("PACKSTATION_TEST_CRASH_FROM"))
	to, err2 := filesystem.New(os.Getenv("PACKSTATION_TEST_CRASH_TO"))
	if errors.Join(err1, err2, db.Ping(context.Background())) != nil {
		return 1
	}
	var at int64
	if _, err := fmt.Sscan(os.Getenv(crashAt), &at); err != nil {
		return 1
	}
	c.n.Store(at)
	m := &Releases{DB: db, Queue: queue.New(db, queue.Config{Hold: time.Minute, Attempts: 5}), Quarantine: crashStore{from, c}, Store: crashStore{to, c}, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	if ok, err := m.attempt(context.Background(), "central-crash"); !ok || err != nil {
		fmt.Fprintln(os.Stderr, "the attempt failed:", err)
		return 1
	}
	return 0
}

// The process ends at every step of a copy, one after the other. What the next process finds has to be complete or to have
// no effect: exactly one release, and no file without a record for good.
func TestCrash(t *testing.T) {
	if os.Getenv("PACKSTATION_TEST_DATABASE_URL") == "" {
		t.Skip(dbtest.ErrNoServer)
	}
	const groups = 4
	var steps, between, without atomic.Int64
	t.Run("at", func(t *testing.T) {
		for first := range groups {
			t.Run(fmt.Sprintf("every %dth step from %d", groups, first+1), func(t *testing.T) {
				t.Parallel()
				e := setup(t, queue.Config{Hold: time.Minute, Attempts: 5})
				for at := first + 1; ; at += groups {
					submission, _ := e.file()
					cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // this test itself
					cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", crashAt, at), "PACKSTATION_TEST_CRASH_DATABASE="+e.DB.Config().ConnString(), "PACKSTATION_TEST_CRASH_FROM="+e.from, "PACKSTATION_TEST_CRASH_TO="+e.to)
					out, err := cmd.CombinedOutput()
					code := cmd.ProcessState.ExitCode()
					if code == 0 {
						e.released(submission)
						return
					}
					if code != crashed {
						t.Fatalf("step %d: %v: %s", at, err, out)
					}
					steps.Add(1)
					files := len(e.files())
					if e.state(submission) == "RELEASED" {
						e.released(submission)
					} else {
						if n := e.value("SELECT count(*) FROM releases WHERE submission_id = $1", submission); n != "0" || e.state(submission) != "RELEASING" {
							t.Fatalf("step %d: %s releases, state %s", at, n, e.state(submission))
						}
						between.Add(1)
						if files > 0 {
							without.Add(1)
						}
						// The database can take a while to notice the end of the process. Until then, its locks hide the job,
						// and its commit can still arrive.
						e.wait("the next attempt", func() bool {
							e.expire()
							_, err := e.Releases.attempt(t.Context(), "central-next")
							if err != nil && !errors.Is(err, queue.ErrEmpty) {
								t.Fatal(err)
							}
							return e.state(submission) == "RELEASED"
						})
						e.released(submission)
					}
					// The new file of the crash is too young to go: a copy could still be running.
					e.clean()
					if n := len(e.files()); n < files {
						t.Errorf("step %d: a new file was removed", at)
					}
					e.age()
					e.clean()
					if n := len(e.files()); n != 1 {
						t.Errorf("step %d: %d files are left for one release", at, n)
					}
					e.released(submission)
					// Start again with an empty store.
					if err := e.Store.Delete(t.Context(), e.value("SELECT storage_key FROM releases WHERE submission_id = $1", submission)); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	})
	t.Logf("%d steps, %d before the release, %d of them left a file behind", steps.Load(), between.Load(), without.Load())
	if !t.Failed() && (between.Load() < 15 || without.Load() < 5 || steps.Load() == between.Load()) {
		t.Error("the crashes do not cover the copy")
	}
}

// faulty changes what a store does.
type faulty struct {
	storage.Store
	create func(ctx context.Context, key string, r io.Reader) error
	open   func(r io.Reader) io.Reader
	check  func() error
}

func (f *faulty) Create(ctx context.Context, key string, r io.Reader) error {
	if f.create != nil {
		return f.create(ctx, key, r)
	}
	return f.Store.Create(ctx, key, r)
}

func (f *faulty) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	r, err := f.Store.Open(ctx, key)
	if err != nil || f.open == nil {
		return r, err
	}
	return struct {
		io.Reader
		io.Closer
	}{f.open(r), r}, nil
}

func (f *faulty) Check(ctx context.Context) error {
	if f.check != nil {
		return f.check()
	}
	return f.Store.Check(ctx)
}

func TestOnlyTheScannedBytesAreReleased(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	instead := func(s string) func(io.Reader) io.Reader {
		return func(io.Reader) io.Reader { return strings.NewReader(s) }
	}
	flipped := "t" + data[1:]
	for name, tt := range map[string]struct {
		from, to func(io.Reader) io.Reader
		missing  bool
		message  string
	}{
		"changed in quarantine":     {from: instead(flipped), message: "The stored file is not the one that was uploaded."},
		"shorter":                   {from: instead(data[:len(data)-1]), message: "The stored file is not the one that was uploaded."},
		"empty":                     {from: instead(""), message: "The stored file is not the one that was uploaded."},
		"longer":                    {from: instead(data + "!"), message: "The stored file is not the one that was uploaded."},
		"much longer":               {from: instead(data + strings.Repeat("!", 1<<20)), message: "The stored file is not the one that was uploaded."},
		"changed in the copy":       {to: instead(flipped), message: "The stored file is not the one that was uploaded."},
		"the copy is shorter":       {to: instead(data[:5]), message: "The stored file is not the one that was uploaded."},
		"the read ends with errors": {from: func(r io.Reader) io.Reader { return io.MultiReader(io.LimitReader(r, 5), broken{}) }, message: "The storage has failed."},
		"missing":                   {missing: true, message: "The file is missing."},
	} {
		t.Run(name, func(t *testing.T) {
			m := *e.Releases
			stored := false
			create := func(ctx context.Context, key string, r io.Reader) error {
				err := e.Store.Create(ctx, key, r)
				stored = err == nil
				return err
			}
			m.Quarantine, m.Store = &faulty{Store: e.Quarantine, open: tt.from}, &faulty{Store: e.Store, open: tt.to, create: create}
			e := env{t, &m, e.from, e.to}
			submission, key := e.file()
			if tt.missing {
				if err := e.Quarantine.Delete(t.Context(), key); err != nil {
					t.Fatal(err)
				}
			}
			e.attempt(false)
			if got := e.value("SELECT concat_ws(' ', state, (SELECT count(*) FROM releases)) FROM submissions WHERE id = $1", submission); got != "RELEASE_FAILED 0" {
				t.Errorf("state and releases: %s", got)
			}
			if got := e.value("SELECT error FROM jobs WHERE submission_id = $1 AND kind = 'release'", submission); got != tt.message {
				t.Errorf("message: %s", got)
			}
			if stored != (tt.to != nil) {
				t.Errorf("wrong bytes from quarantine are in the release store: %t", stored)
			}
			if left := e.files(); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// lossy is a connection that breaks at the commit of a release.
type lossy struct {
	net.Conn
	arrives bool // whether the database still gets the commit
	armed   *atomic.Bool
	seen    atomic.Bool
	lost    atomic.Bool // the driver reads and writes at the same time
}

func (l *lossy) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("INSERT INTO releases")) && l.armed.CompareAndSwap(true, false) {
		l.seen.Store(true)
	}
	if l.seen.Load() && bytes.Contains(p, []byte("commit")) {
		l.lost.Store(true) // before the database can answer
		if l.arrives {
			return l.Conn.Write(p)
		}
		return 0, io.ErrClosedPipe
	}
	return l.Conn.Write(p)
}

func (l *lossy) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	if l.lost.Load() {
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestTheConnectionBreaksAtTheCommit(t *testing.T) {
	for _, arrives := range []bool{true, false} {
		t.Run(fmt.Sprintf("commit arrives: %t", arrives), func(t *testing.T) {
			e := setup(t, queue.Config{Hold: time.Minute, Attempts: 2})
			submission, _ := e.file()
			cfg := e.DB.Config()
			var armed atomic.Bool
			armed.Store(true)
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := dial(ctx, network, addr)
				return &lossy{Conn: c, arrives: arrives, armed: &armed}, err
			}
			db, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m := *e.Releases
			m.DB = db
			ok, err := m.attempt(t.Context(), "central-test")
			if err != nil || ok != arrives || armed.Load() {
				t.Fatalf("attempt: %t, %v, armed: %t", ok, err, armed.Load())
			}
			if !arrives {
				if n := len(e.files()); n != 0 || e.state(submission) != "RELEASING" {
					t.Fatalf("%d files, state %s", n, e.state(submission))
				}
				e.attempt(true)
			}
			e.released(submission)
		})
	}
}

// cut ends the connection as soon as the commit of a release is sent. The database still gets the commit, and nothing
// that cancels it.
type cut struct {
	net.Conn
	armed *atomic.Bool
	seen  atomic.Bool
}

func (c *cut) Write(p []byte) (int, error) {
	const cancelRequest = 80877102 // in the PostgreSQL protocol, after the length
	if len(p) >= 8 && binary.BigEndian.Uint32(p[4:]) == cancelRequest {
		return 0, errors.New("connection refused")
	}
	if bytes.Contains(p, []byte("INSERT INTO releases")) && c.armed.CompareAndSwap(true, false) {
		c.seen.Store(true)
	}
	n, err := c.Conn.Write(p)
	if c.seen.Load() && bytes.Contains(p, []byte("commit")) {
		_ = c.Close()
	}
	return n, err
}

// The answer to the commit is lost while the database still works on it. The copy must stay until that is over, also if
// the database cannot be asked.
func TestUnclearCommit(t *testing.T) {
	for _, away := range []bool{false, true} {
		t.Run(fmt.Sprintf("database away: %t", away), func(t *testing.T) {
			e := setup(t, queue.Config{Hold: time.Minute, Attempts: 2})
			submission, _ := e.file()
			dbtest.AsOwner(t, e.DB, `CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NULL; END $$;
				CREATE CONSTRAINT TRIGGER slow AFTER INSERT ON releases DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow()`)
			cfg := e.DB.Config()
			var armed atomic.Bool
			armed.Store(true)
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if away && !armed.Load() {
					return nil, errors.New("connection refused")
				}
				c, err := dial(ctx, network, addr)
				return &cut{Conn: c, armed: &armed}, err
			}
			db, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m := *e.Releases
			m.DB = db
			if ok, err := m.attempt(t.Context(), "central-test"); err != nil || ok == away || armed.Load() {
				t.Fatalf("the attempt returned %t, %v, armed: %t", ok, err, armed.Load())
			}
			e.wait("the commit", func() bool { return e.state(submission) == "RELEASED" })
			e.released(submission)
		})
	}
}

// background runs the copies as the server does, until stop is called.
func (e env) background(m *Releases) (stop func()) {
	ctx, cancel := context.WithCancel(e.Context())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	return func() { cancel(); <-done }
}

func (e env) wait(what string, is func() bool) {
	e.Helper()
	for end := time.Now().Add(untilWait); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			e.Fatalf("still not: %s", what)
		}
	}
}

// In an outage only the files that are being copied lose an attempt, and all of them are released after it.
func TestOutageOfTheReleaseStore(t *testing.T) {
	// Without a pause, a file that has just failed can be taken again before the failure is noticed.
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 2, Pause: time.Second})
	var files []string
	for range 3 * parallel {
		f, _ := e.file()
		files = append(files, f)
	}
	var out atomic.Bool
	out.Store(true)
	var checks atomic.Int64
	failure := func() error {
		if out.Load() {
			return errors.New("connection refused")
		}
		return nil
	}
	m := *e.Releases
	m.Store = &faulty{Store: e.Store, check: func() error { checks.Add(1); return failure() }, create: func(ctx context.Context, key string, r io.Reader) error {
		if err := failure(); err != nil {
			return err
		}
		return e.Store.Create(ctx, key, r)
	}}
	stop := e.background(&m)
	defer stop()
	e.wait("three checks", func() bool { return checks.Load() >= 3 })
	if used := e.value("SELECT sum(attempts) FROM jobs WHERE kind = 'release'"); used > "4" || len(used) > 1 {
		t.Errorf("%s attempts during the outage, want at most %d", used, parallel)
	}
	out.Store(false)
	e.wait("all released", func() bool { return e.value("SELECT count(*) FROM releases") == fmt.Sprint(len(files)) })
	for _, f := range files {
		e.released(f)
	}
}

// Two servers share the work, and each file is copied by one of them.
func TestTwoServers(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	var files []string
	for range 20 {
		f, _ := e.file()
		files = append(files, f)
	}
	stop1, stop2 := e.background(e.Releases), e.background(e.Releases)
	e.wait("all released", func() bool { return e.value("SELECT count(*) FROM releases") == fmt.Sprint(len(files)) })
	stop1()
	stop2()
	for _, f := range files {
		e.released(f)
	}
	if n := len(e.files()); n != len(files) {
		t.Errorf("%d files for %d releases", n, len(files))
	}
}

// blocking returns a store whose copies wait until ctx ends or release is closed.
func blocking(s storage.Store) (b *faulty, started chan struct{}, release chan struct{}) {
	started, release = make(chan struct{}, 10), make(chan struct{})
	return &faulty{Store: s, create: func(ctx context.Context, key string, r io.Reader) error {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return s.Create(ctx, key, r)
		}
	}}, started, release
}

func TestTheServerStopsDuringACopy(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	submission, _ := e.file()
	m := *e.Releases
	store, started, _ := blocking(e.Store)
	m.Store = store
	stop := e.background(&m)
	<-started
	begin := time.Now()
	stop()
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("the stop took %s", took)
	}
	if e.state(submission) != "RELEASING" || len(e.files()) != 0 {
		t.Errorf("state %s, files %v", e.state(submission), e.files())
	}
	if job := e.value("SELECT concat_ws(' ', status, attempts - returned) FROM jobs WHERE kind = 'release'"); job != "waiting 0" {
		t.Errorf("job and attempts that count: %s", job)
	}
	e.attempt(true) // at once
	e.released(submission)
}

func TestTheHoldOfACopy(t *testing.T) {
	const hold = 600 * time.Millisecond
	t.Run("is extended", func(t *testing.T) {
		e := setup(t, queue.Config{Hold: hold, Attempts: 1})
		submission, _ := e.file()
		store, started, release := blocking(e.Store)
		m := *e.Releases
		m.Store = store
		var work sync.WaitGroup
		work.Go(func() { _, _ = m.attempt(t.Context(), "central-test") })
		<-started
		begin := time.Now()
		for range 5 { // longer than the hold
			time.Sleep(hold / 2)
			if n, err := e.Queue.Expire(t.Context()); n != 0 || err != nil {
				skipIfClockSet(t, begin)
				t.Errorf("%d jobs expired, %v", n, err)
			}
		}
		close(release)
		work.Wait()
		if e.state(submission) != "RELEASED" {
			skipIfClockSet(t, begin)
		}
		e.released(submission)
	})
	t.Run("is lost", func(t *testing.T) {
		e := setup(t, queue.Config{Hold: time.Minute, Attempts: 3})
		submission, _ := e.file()
		store, started, _ := blocking(e.Store)
		m := *e.Releases
		const long = 6 * time.Second // to see that the copy does not go on until the end of it
		m.Store, m.Queue = store, queue.New(e.DB, queue.Config{Hold: long, Attempts: 3})
		begin := time.Now()
		var log bytes.Buffer
		m.Log = slog.New(slog.NewTextHandler(&log, nil))
		var ok bool
		done := make(chan struct{})
		go func() { defer close(done); ok, _ = m.attempt(t.Context(), "central-slow") }()
		<-started
		e.expire()
		e.attempt(true) // by another server
		select {
		case <-done: // the first one has noticed it, when it wanted to extend the job
			if took := time.Since(begin); took > long*3/4 {
				t.Errorf("the copy went on for %s without the job", took)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the copy goes on without the job")
		}
		// It is not a failure of the storage, so the next copy does not have to wait either.
		if !ok || strings.Contains(log.String(), "level=ERROR") || !strings.Contains(log.String(), "was given up") {
			t.Errorf("the attempt returned %t, log %s", ok, log.String())
		}
		e.released(submission)
		if n := len(e.files()); n != 1 {
			t.Errorf("%d files", n)
		}
	})
}

// The time of the database and that of the server are not the same. The job is extended as often as with the same time.
func TestWrongClock(t *testing.T) {
	const hold = 900 * time.Millisecond
	for _, wrong := range []string{"-10 minutes", "10 minutes"} {
		t.Run(wrong, func(t *testing.T) {
			e := setup(t, queue.Config{Hold: hold, Attempts: 1})
			submission, _ := e.file()
			e.exec("UPDATE jobs SET run_after = now() - interval '1 hour'")
			dbtest.AsOwner(t, e.DB, `CREATE SCHEMA fake; GRANT USAGE ON SCHEMA fake TO PUBLIC;
				CREATE FUNCTION fake.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS $$ SELECT pg_catalog.clock_timestamp() + interval '`+wrong+`' $$`)
			cfg := e.DB.Config()
			cfg.ConnConfig.RuntimeParams["search_path"] = "fake, public, pg_catalog"
			count := &extensions{}
			cfg.ConnConfig.Tracer = count
			db, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m := *e.Releases
			m.DB, m.Queue = db, queue.New(db, queue.Config{Hold: hold, Attempts: 1})
			m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
				time.Sleep(3 * hold)
				return errors.Join(ctx.Err(), e.Store.Create(ctx, key, r))
			}}
			begin := time.Now()
			ok, err := m.attempt(t.Context(), "central-test")
			if e.state(submission) != "RELEASED" {
				skipIfClockSet(t, begin)
			}
			if !ok || err != nil {
				t.Fatalf("the attempt returned %t, %v", ok, err)
			}
			e.released(submission)
			if n := count.n.Load(); n < 3 || n > 12 {
				t.Errorf("the job was extended %d times in 3 holds", n)
			}
		})
	}
}

// skipIfClockSet is for a failed test with a short hold. If the clock of the computer moved forward by more than the hold,
// as it does in some virtual machines, the job was lost and the copy was right to stop.
func skipIfClockSet(t *testing.T, since time.Time) {
	t.Helper()
	now := time.Now()
	if set := now.Round(0).Sub(since.Round(0)) - now.Sub(since); set.Abs() > 200*time.Millisecond {
		t.Skipf("the clock was set by %s during the test", set)
	}
}

type extensions struct{ n atomic.Int64 }

func (x *extensions) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "UPDATE jobs SET held_until") {
		x.n.Add(1)
	}
	return ctx
}
func (*extensions) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// One extension that fails changes nothing. If all of them fail, the copy stops when somebody else could have the job.
func TestFailedExtensions(t *testing.T) {
	const hold = 1500 * time.Millisecond
	for name, failing := range map[string]string{"the first one": "nextval('extensions') = 1", "all": "nextval('extensions') > 0"} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, queue.Config{Hold: hold, Attempts: 2})
			submission, _ := e.file()
			dbtest.AsOwner(t, e.DB, `CREATE SEQUENCE extensions; GRANT USAGE ON SEQUENCE extensions TO PUBLIC;
				CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF `+failing+` THEN RAISE 'refused'; END IF; RETURN NEW; END $$;
				CREATE TRIGGER refuse BEFORE UPDATE OF held_until ON jobs FOR EACH ROW WHEN (OLD.status = 'running') EXECUTE FUNCTION refuse()`)
			var begin time.Time
			var stopped time.Duration
			m := *e.Releases
			m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
				begin = time.Now()
				select {
				case <-ctx.Done():
					stopped = time.Since(begin)
					return ctx.Err()
				case <-time.After(3 * hold):
					return e.Store.Create(ctx, key, r)
				}
			}}
			if _, err := m.attempt(t.Context(), "central-test"); err != nil {
				t.Fatal(err)
			}
			if name == "all" {
				if stopped == 0 || stopped > 2*hold || len(e.files()) != 0 || e.state(submission) != "RELEASING" {
					t.Errorf("stopped after %s, state %s, files %v", stopped, e.state(submission), e.files())
				}
				return
			}
			if stopped != 0 {
				skipIfClockSet(t, begin)
				t.Fatalf("the copy stopped after %s", stopped)
			}
			e.released(submission)
		})
	}
}

// The answer to an extension is late, and after it the database does not answer. The time of the job counts from when the
// extension was asked for, because somebody else can have the job after that.
func TestSlowExtension(t *testing.T) {
	const hold = 3 * time.Second
	e := setup(t, queue.Config{Hold: hold, Attempts: 2})
	submission, _ := e.file()
	dbtest.AsOwner(t, e.DB, `CREATE SEQUENCE extensions; GRANT USAGE ON SEQUENCE extensions TO PUBLIC;
		CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN CASE nextval('extensions') WHEN 1 THEN NULL; WHEN 2 THEN PERFORM pg_sleep(1.5); ELSE RAISE 'refused'; END CASE; RETURN NULL; END $$;
		CREATE TRIGGER slow BEFORE UPDATE OF held_until ON jobs FOR EACH STATEMENT EXECUTE FUNCTION slow()`) // the first one takes the job
	var stopped time.Time
	m := *e.Releases
	m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, _ string, _ io.Reader) error {
		<-ctx.Done()
		stopped = time.Now()
		return ctx.Err()
	}}
	begin := time.Now()
	if _, err := m.attempt(t.Context(), "central-test"); err != nil {
		t.Fatal(err)
	}
	// Asked for after a third of the first hold, so the job ends one hold later. From the answer, it would be 1.5 s more.
	if took := stopped.Sub(begin); took < hold || took > hold/3+hold+750*time.Millisecond || e.state(submission) != "RELEASING" {
		skipIfClockSet(t, begin)
		t.Errorf("the copy stopped after %s, state %s", took, e.state(submission))
	}
}

// Both the old and the new holder have a complete copy. Only the one that holds the job records it.
func TestOnlyTheHolderRecords(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 3})
	submission, _ := e.file()
	m := *e.Releases
	m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
		err := e.Store.Create(ctx, key, r)
		e.expire()
		if _, err := e.Queue.TakeRelease(ctx, "central-other"); err != nil { // and it is still copying
			t.Error(err)
		}
		return err
	}}
	if _, err := m.attempt(t.Context(), "central-slow"); err != nil {
		t.Fatal(err)
	}
	if e.state(submission) != "RELEASING" || len(e.files()) != 0 {
		t.Errorf("state %s, %d files", e.state(submission), len(e.files()))
	}
}

// In a database from a backup, every file that was released later has no record. There can be many.
func TestCleanInRestoreMode(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	lost := func() {
		t.Helper()
		for range 101 {
			if err := e.Store.Create(t.Context(), storage.NewKey(), strings.NewReader("newer")); err != nil {
				t.Fatal(err)
			}
		}
		e.age() // to 25 hours
	}
	lost()
	e.exec("UPDATE instance SET restored_at = clock_timestamp()")
	if err := e.Clean(t.Context()); !errors.Is(err, database.ErrRestoring) || len(e.files()) != 101 {
		t.Errorf("in restore mode: %v, %d files", err, len(e.files()))
	}
	finished := func(ago string) { e.exec("UPDATE instance SET finished_at = clock_timestamp() - $1::interval", ago) }
	var log bytes.Buffer
	e.Log = slog.New(slog.NewTextHandler(&log, nil))
	finished("23 hours")
	e.file()
	e.attempt(true) // this one has a record
	for range 2 {
		log.Reset()
		e.clean()
		if n := len(e.files()); n != 102 {
			t.Errorf("on the first day after it: %d files, want 102", n)
		}
		if got := log.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, `store="the release store" files=101 deleted_from=`) {
			t.Errorf("log: %s", got)
		}
	}
	e.exec("UPDATE releases SET status = 'revoked', status_changed_at = now() - interval '1 year'")
	e.clean()
	if err := e.Store.Create(t.Context(), e.value("SELECT storage_key FROM releases"), strings.NewReader(data)); err != nil { // from a backup of the storage
		t.Fatal(err)
	}
	e.age()
	log.Reset()
	if e.clean(); len(e.files()) != 102 || !strings.Contains(log.String(), "files=101 ") {
		t.Errorf("bytes that came back: %d files, log: %s", len(e.files()), &log)
	}
	log.Reset()
	refused := func(what string) {
		t.Helper()
		if err := e.Clean(t.Context()); err == nil || !strings.Contains(err.Error(), "101 files in the release store have no record") || len(e.files()) != 101 {
			t.Errorf("%s: %v, %d files", what, err, len(e.files()))
		}
	}
	finished("8 days")
	e.ageTo(9 * 24 * time.Hour)
	refused("a week after it")
	finished("24 hours 30 minutes")
	e.clean()
	if n := len(e.files()); n != 0 {
		t.Errorf("after a day: %d files", n)
	}
	if strings.Contains(log.String(), "level=WARN") {
		t.Errorf("log after a day: %s", &log)
	}

	finished("26 hours") // these are newer than the restore, so they do not come from it
	lost()
	refused("lost after the restore")
}

// The database is restored while a file is copied. The copy does not complete the release, also not after restore mode.
func TestRestoreDuringACopy(t *testing.T) {
	for _, finished := range []bool{false, true} {
		t.Run(fmt.Sprintf("restore mode is over: %t", finished), func(t *testing.T) {
			e := setup(t, queue.Config{Hold: time.Minute, Attempts: 3})
			submission, _ := e.file()
			m := *e.Releases
			m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
				err := e.Store.Create(ctx, key, r)
				if err := pgx.BeginFunc(ctx, e.DB, func(tx pgx.Tx) error {
					_, err := restore.Begin(ctx, tx, audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"})
					return err
				}); err != nil {
					t.Error(err)
				}
				if finished {
					e.exec("UPDATE instance SET finished_at = clock_timestamp()")
				}
				return err
			}}
			if _, err := m.attempt(t.Context(), "central-test"); err != nil {
				t.Fatal(err)
			}
			got := e.value("SELECT concat_ws(' ', s.state, j.status, (SELECT count(*) FROM releases), s.state_reason) FROM submissions s JOIN jobs j ON j.submission_id = s.id AND j.kind = 'release' WHERE s.id = $1", submission)
			if got != "RELEASE_FAILED failed 0 The database was restored." || len(e.files()) != 0 {
				t.Errorf("%s, %d files", got, len(e.files()))
			}
		})
	}
}

// A release was requested when restore mode began, so its job is still there. It is copied after the mode, and that costs
// it no attempt.
func TestRestoreModeDuringACopy(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	submission, _ := e.file()
	m := *e.Releases
	m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
		err := e.Store.Create(ctx, key, r)
		e.exec("UPDATE instance SET restored_at = clock_timestamp()")
		return err
	}}
	if ok, err := m.attempt(t.Context(), "central-test"); !ok || err != nil { // the stores work
		t.Fatalf("the attempt returned %t, %v", ok, err)
	}
	got := e.value("SELECT concat_ws(' ', s.state, j.status, j.attempts - j.returned, (SELECT count(*) FROM releases)) FROM submissions s JOIN jobs j ON j.submission_id = s.id AND j.kind = 'release' WHERE s.id = $1", submission)
	if got != "RELEASING waiting 0 0" || len(e.files()) != 0 {
		t.Errorf("in restore mode: %s, %d files", got, len(e.files()))
	}
	e.exec("UPDATE instance SET finished_at = clock_timestamp()")
	e.attempt(true)
	e.released(submission)
}

func TestExpiryDuringACopy(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 5})
	submission, _ := e.file()
	m := *e.Releases
	m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
		err := e.Store.Create(ctx, key, r)
		dbtest.AsOwner(t, e.DB, "UPDATE authorizations SET expires_at = clock_timestamp()")
		return err
	}}
	if ok, err := m.attempt(t.Context(), "central-test"); !ok || err != nil { // the stores work
		t.Fatalf("the attempt returned %t, %v", ok, err)
	}
	got := e.value("SELECT concat_ws(' ', s.state, j.status, j.attempts, s.state_reason) FROM submissions s JOIN jobs j ON j.submission_id = s.id AND j.kind = 'release' WHERE s.id = $1", submission)
	if got != "RELEASE_FAILED failed 1 The release expired before the file was copied." || len(e.files()) != 0 || e.value("SELECT count(*) FROM releases") != "0" {
		t.Errorf("%s, files %v", got, e.files())
	}
}

// The clock of a store can say that a file is old while it is still copied.
func TestCleanDuringACopy(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	submission, _ := e.file()
	m := *e.Releases
	clean := onEOF(func() {
		if len(e.files()) != 1 {
			t.Errorf("files during the copy: %v", e.files())
		}
		e.age()
		e.clean()
	})
	m.Store = &faulty{Store: e.Store, create: func(ctx context.Context, key string, r io.Reader) error {
		return e.Store.Create(ctx, key, io.MultiReader(r, clean)) // not complete yet
	}, open: func(r io.Reader) io.Reader { return io.MultiReader(r, clean) }}
	if ok, err := m.attempt(t.Context(), "central-test"); !ok || err != nil {
		t.Fatalf("the attempt returned %t, %v", ok, err)
	}
	e.released(submission)
}

type onEOF func()

func (f onEOF) Read([]byte) (int, error) { f(); return 0, io.EOF }

func TestClean(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	cleaned := 0
	e.Cleaned = func() { cleaned++ }
	submission, _ := e.file()
	e.attempt(true)
	for range 2 {
		if err := e.Store.Create(t.Context(), storage.NewKey(), strings.NewReader("lost")); err != nil {
			t.Fatal(err)
		}
	}
	e.clean()
	if n := len(e.files()); n != 3 {
		t.Fatalf("%d files, want 3: new ones stay", n)
	}
	e.age()
	e.clean()
	if n := len(e.files()); n != 1 {
		t.Errorf("%d files, want 1", n)
	}
	e.released(submission)

	// So many that the database is probably the wrong one.
	for range 101 {
		if err := e.Store.Create(t.Context(), storage.NewKey(), strings.NewReader("lost")); err != nil {
			t.Fatal(err)
		}
	}
	e.age()
	if err := e.Clean(t.Context()); err == nil || !strings.Contains(err.Error(), "101 files in the release store have no record") {
		t.Errorf("error: %v", err)
	}
	if n := len(e.files()); n != 102 || cleaned != 2 {
		t.Errorf("%d files, want 102. It counts %d times as cleaned, want 2", n, cleaned)
	}
}

func (e env) revoke(submission string) error {
	return pgx.BeginFunc(e.Context(), e.DB, func(tx pgx.Tx) error {
		id, _, err := Find(e.Context(), tx, submission)
		if err != nil {
			return ErrInactive // nothing is released yet
		}
		return Revoke(e.Context(), tx, id, "Wrong file", audit.Source{Actor: audit.Actor{Type: audit.Operator, Name: "root"}, CorrelationID: "c"})
	})
}

// ends sets when the release of a submission ends.
func (e env) ends(submission string, after time.Duration) {
	e.Helper()
	used := e.value("SELECT authorization_id FROM releases WHERE submission_id = $1", submission)
	if used == "" {
		e.Fatal("there is no release yet")
	}
	dbtest.AsOwner(e.T, e.DB, "UPDATE authorizations SET expires_at = clock_timestamp() + make_interval(secs => $2) WHERE id = $1", used, after.Seconds())
}

// The release and the list of its recipients have copies of the end of its authorization. Nothing can make them different.
func TestTheEndIsTheSameEverywhere(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	submission, _ := e.file()
	e.attempt(true)
	e.released(submission)
	const same = `SELECT concat_ws(' ', count(DISTINCT r.id), count(*) > 0) FROM releases r JOIN authorizations a ON a.id = r.authorization_id AND a.expires_at = r.expires_at
		JOIN release_recipients c ON c.release_id = r.id AND c.ends_at = r.expires_at`
	if got := e.value(same); got != "1 t" {
		t.Errorf("a new release has another end than its authorization: %s", got)
	}
	dbtest.AsOwner(t, e.DB, `DO $$ BEGIN
		UPDATE releases SET expires_at = expires_at + interval '1 day';
		RAISE 'the release got another end';
	EXCEPTION WHEN foreign_key_violation THEN END $$`)
	e.ends(submission, time.Hour)
	if got := e.value(same); got != "1 t" {
		t.Errorf("a copy has kept the old end: %s", got)
	}
}

func TestTheEndOfARelease(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	e.KeepEnded = time.Hour
	is := func(submission, want string) {
		e.Helper()
		if got := e.value("SELECT concat_ws(' ', s.state, r.status, coalesce(s.state_reason, '-')) FROM submissions s JOIN releases r ON r.submission_id = s.id WHERE s.id = $1", submission); got != want {
			e.Errorf("state: %s, want %s", got, want)
		}
	}
	revoked, _ := e.file()
	if err := e.revoke(revoked); !errors.Is(err, ErrInactive) || e.state(revoked) != "RELEASING" {
		t.Errorf("before the release: %v, %s", err, e.state(revoked))
	}
	e.attempt(true)
	expired, _ := e.file()
	e.attempt(true)
	e.ends(expired, 0)
	later, _ := e.file()
	e.attempt(true)
	e.ends(later, time.Hour)
	never, _ := e.file()
	e.attempt(true)

	if err := e.revoke(revoked); err != nil {
		t.Fatal(err)
	}
	if err := e.revoke(revoked); !errors.Is(err, ErrInactive) {
		t.Errorf("twice: %v", err)
	}
	if err := e.revoke(expired); !errors.Is(err, ErrInactive) { // it is not recorded yet
		t.Errorf("after the time has ended: %v", err)
	}
	is(expired, "RELEASED active -")
	for _, want := range []int{1, 0} {
		if n, err := e.Expire(t.Context()); n != want || err != nil {
			t.Errorf("%d expired, %v, want %d", n, err, want)
		}
	}
	is(revoked, "REVOKED revoked Wrong file")
	is(expired, "EXPIRED expired -")
	is(later, "RELEASED active -")
	is(never, "RELEASED active -")
	if got := e.value("SELECT string_agg(concat_ws(' ', actor_type, action, old_state, new_state, release_id IS NOT NULL), ', ' ORDER BY seq) FROM audit_events WHERE action IN ('release.revoke', 'release.expire')"); got != "operator release.revoke RELEASED REVOKED t, system release.expire RELEASED EXPIRED t" {
		t.Errorf("events: %s", got)
	}

	// The bytes go after some time, and the records stay.
	removed := func(want string) {
		e.Helper()
		e.clean()
		if got := e.value("SELECT string_agg(s.id, ' ' ORDER BY s.created_at) FROM submissions s JOIN releases r ON r.submission_id = s.id WHERE r.removed_at IS NOT NULL"); got != want || len(e.files()) != 4-len(strings.Fields(want)) {
			e.Errorf("removed: %s, %d files are left, want %s", got, len(e.files()), want)
		}
	}
	removed("")
	e.exec("UPDATE releases SET status_changed_at = now() - interval '59 minutes' WHERE status <> 'active'")
	removed("")
	e.exec("UPDATE releases SET status_changed_at = now() - interval '61 minutes'")
	removed(revoked + " " + expired)
	e.released(later)
	e.released(never)

	// Bytes that come back with a backup of the storage are removed again.
	if err := e.Store.Create(t.Context(), e.value("SELECT storage_key FROM releases WHERE submission_id = $1", revoked), strings.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	e.age()
	removed(revoked + " " + expired)
	e.released(later)
}

func TestExpireEndsAll(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	for range 2 {
		submission, _ := e.file()
		e.attempt(true)
		e.ends(submission, 0)
	}
	if n, err := e.Expire(t.Context()); n != 2 || err != nil {
		t.Errorf("%d expired, %v", n, err)
	}
	if n := e.value("SELECT count(*) FROM audit_events WHERE action = 'release.expire'"); n != "2" {
		t.Errorf("%s events", n)
	}
}

// A paused release is not over: its bytes stay, however long it waits. It can be revoked, and it ends at its time.
func TestTheEndOfAPausedRelease(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	e.KeepEnded = time.Hour
	waits, _ := e.file()
	e.attempt(true)
	revoked, _ := e.file()
	e.attempt(true)
	expired, _ := e.file()
	e.attempt(true)
	e.exec("UPDATE releases SET status = 'paused', status_changed_at = now() - interval '30 days'")
	e.age()
	e.clean()
	if n := len(e.files()); n != 3 {
		t.Fatalf("%d files, want 3", n)
	}
	if err := e.revoke(revoked); err != nil {
		t.Error(err)
	}
	e.ends(expired, 0)
	if n, err := e.Expire(t.Context()); n != 1 || err != nil {
		t.Errorf("%d expired, %v", n, err)
	}
	const all = "SELECT string_agg(r.status || ' ' || s.state, ', ' ORDER BY s.created_at) FROM releases r JOIN submissions s ON s.id = r.submission_id"
	if got := e.value(all); got != "paused RELEASED, revoked REVOKED, expired EXPIRED" {
		t.Errorf("after it: %s", got)
	}
	e.exec("UPDATE releases SET status_changed_at = now() - interval '30 days'")
	e.clean()
	if n := len(e.files()); n != 1 || e.value("SELECT submission_id FROM releases WHERE removed_at IS NULL") != waits {
		t.Errorf("%d files, want only the paused one", n)
	}
}

// A revoke and the end of the time at the same moment: one of them is recorded.
func TestRevokeWhileItExpires(t *testing.T) {
	e := setup(t, queue.Config{Hold: time.Minute, Attempts: 1})
	for i := range 10 {
		dbtest.AsOwner(t, e.DB, "DELETE FROM refused_contents") // all rounds have the same content, and a rule has to release it
		submission, _ := e.file()
		e.attempt(true)
		e.ends(submission, 25*time.Millisecond)
		var both sync.WaitGroup
		var err1, err2 error
		stop := time.Now().Add(time.Second)
		both.Go(func() {
			time.Sleep(time.Duration(i) * 5 * time.Millisecond) // the first ones revoke before the end, the last ones after it
			for err1 = ErrInactive; err1 != nil && time.Now().Before(stop); time.Sleep(time.Millisecond) {
				if err1 = e.revoke(submission); err1 != nil && !errors.Is(err1, ErrInactive) {
					return
				}
			}
		})
		both.Go(func() {
			for err2 == nil && e.state(submission) == "RELEASED" && time.Now().Before(stop) {
				_, err2 = e.Expire(e.Context())
			}
		})
		both.Wait()
		got := e.value("SELECT concat_ws(' ', s.state, r.status, (SELECT count(*) FROM audit_events WHERE submission_id = s.id AND new_state IN ('REVOKED', 'EXPIRED'))) FROM submissions s JOIN releases r ON r.submission_id = s.id WHERE s.id = $1", submission)
		if err2 != nil || err1 == nil && got != "REVOKED revoked 1" || err1 != nil && (!errors.Is(err1, ErrInactive) || got != "EXPIRED expired 1") {
			t.Errorf("%s, revoke: %v, expire: %v", got, err1, err2)
		}
	}
}
