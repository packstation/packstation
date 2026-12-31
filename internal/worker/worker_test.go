package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/packstation/packstation/internal/link"
	"github.com/packstation/packstation/internal/scanner"
)

// fake is Central Packstation and the scanner in one. Each function can be replaced.
type fake struct {
	checks  atomic.Int32
	check   func() error
	seconds int64 // for a scan
	mu      sync.Mutex
	jobs    []job
	content []byte
	calls   []string // without the ones that extend a job or got none
	asked   int      // with a scanner that works
	resting int      // questions with one that does not work
	extends int
	said    string // about the scanner, in the last question for a job
	tests   int

	get      func(ctx context.Context) (io.ReadCloser, error)
	read     func() (io.ReadCloser, error)
	name     string // of the scanner, if it is not clamav
	careless bool   // it gives jobs to a scanner that does not work
	undated  bool   // the scanner does not say how old its signatures are
	version  func() error
	number   atomic.Int32 // of the signatures, on top of 28210
	test     func() error
	own      atomic.Bool // the scanner has its own tests
	harmless atomic.Bool // it does not find malware
	scan     func(ctx context.Context, file io.Reader) (scanner.Result, error)
	answer   func(what string) error // of extend, result and failure
}

var signatures = time.Date(2026, 12, 13, 6, 26, 32, 0, time.UTC)

func (f *fake) Call(ctx context.Context, method, path string, in, out any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "/internal/v1/jobs" {
		body, _ := json.Marshal(in)
		f.said = string(body)
		works := strings.Contains(f.said, `"works":true`)
		if works {
			f.asked++
		} else {
			f.resting++
		}
		if method != http.MethodPost || !strings.Contains(f.said, `"name":"`+f.Name()+`"`) {
			f.calls = append(f.calls, "asks for "+f.said)
		}
		if len(f.jobs) > 0 && (works || f.careless) {
			*out.(*job) = f.jobs[0]
			f.jobs = f.jobs[1:]
		}
		return nil
	}
	what := path[strings.LastIndex(path, "/")+1:]
	if out, ok := out.(*struct {
		Until time.Time `json:"held_until"`
	}); ok {
		out.Until = time.Now().Add(3 * time.Second)
		f.extends++
	} else {
		body, _ := json.Marshal(in)
		f.calls = append(f.calls, strings.TrimPrefix(path, "/internal/v1/jobs/")+" "+string(body))
	}
	if f.answer != nil {
		return f.answer(what)
	}
	return nil
}

func (f *fake) Get(ctx context.Context, _ string) (io.ReadCloser, error) {
	if f.get != nil {
		return f.get(ctx)
	}
	if f.read != nil {
		return f.read()
	}
	return io.NopCloser(bytes.NewReader(f.content)), nil
}

func (f *fake) Name() string { return cmp.Or(f.name, "clamav") }

func (f *fake) Version(context.Context) (scanner.Version, error) {
	v := scanner.Version{Engine: "1.5.5", Signatures: strconv.Itoa(28210 + int(f.number.Load())), SignatureTime: signatures}
	if f.undated {
		v.SignatureTime = time.Time{}
	}
	if f.version != nil {
		if err := f.version(); err != nil {
			return scanner.Version{}, err
		}
	}
	return v, nil
}

func (f *fake) Check(context.Context) (scanner.Tested, error) {
	f.checks.Add(1)
	if f.check != nil {
		return f.shown(), f.check()
	}
	return f.shown(), nil
}

func (f *fake) shown() scanner.Tested {
	return scanner.Tested{Own: f.own.Load(), Malware: !f.harmless.Load()}
}

func (f *fake) Test(context.Context) (scanner.Tested, error) {
	f.mu.Lock()
	f.tests++
	f.mu.Unlock()
	if f.test != nil {
		return f.shown(), f.test()
	}
	return f.shown(), nil
}

func (f *fake) Scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error) {
	if size != int64(len(f.content)) {
		return scanner.Result{}, fmt.Errorf("the size is %d", size)
	}
	if f.scan != nil {
		return f.scan(ctx, file)
	}
	if _, err := io.Copy(io.Discard, file); err != nil {
		return scanner.Result{}, &scanner.InputError{Err: err}
	}
	return scanner.Result{Verdict: scanner.Clean}, nil
}

func (f *fake) count() (asked, tests, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked, f.tests, len(f.calls)
}

func (f *fake) addJob(id string, until time.Duration) {
	sum := sha256.Sum256(f.content)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs = append(f.jobs, job{ID: id, Attempt: 2, Digest: hex.EncodeToString(sum[:]), Bytes: int64(len(f.content)), Until: time.Now().Add(until), Seconds: cmp.Or(f.seconds, 60)})
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// start runs a worker until stop, or the end of the test.
func start(t *testing.T, f *fake, change func(*Worker)) (log *buffer, stop func()) {
	t.Helper()
	log = &buffer{}
	w := &Worker{Central: f, Engine: f, Parallel: 1, Version: "v1", Log: slog.New(slog.NewTextHandler(log, nil))}
	if change != nil {
		change(w)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { w.Run(ctx) })
	stop = func() { cancel(); running.Wait() }
	t.Cleanup(stop)
	return log, stop
}

func fast(t *testing.T) {
	t.Helper()
	p, mp, tp, an, a, c := pause, maxPause, testPause, answer, again, contact
	pause, maxPause, testPause = 5*time.Millisecond, 40*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { pause, maxPause, testPause, answer, again, contact = p, mp, tp, an, a, c })
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s did not happen", what)
		}
	}
}

func refused(status int, code string) error {
	return &link.Error{Status: status, Code: code, Message: "No.", CorrelationID: "C1"}
}

// one runs a worker that gets one job, and returns what it reports.
func one(t *testing.T, f *fake, change func(*Worker)) (call, log string) {
	t.Helper()
	if f.content == nil {
		f.content = []byte("a file")
	}
	f.addJob("job_1", time.Hour)
	l, stop := start(t, f, change)
	until(t, "a report", func() bool { _, _, n := f.count(); return n > 0 })
	stop()
	if len(f.calls) != 1 {
		t.Errorf("it reports %q", f.calls)
	}
	return f.calls[0], l.String()
}

// malware returns findings with these names.
func malware(names ...string) (all []scanner.Finding) {
	for _, n := range names {
		all = append(all, scanner.Finding{Type: scanner.Malware, Name: n})
	}
	return all
}

func TestResults(t *testing.T) {
	fast(t)
	content := []byte("a file")
	sum := sha256.Sum256(content)
	common := `"adapter_version":"v1","bytes":6,%s"digest":"` + hex.EncodeToString(sum[:]) + `","engine_version":"1.5.5",%s"signature_time":"2026-12-13T06:26:32Z","signature_version":"28210","verdict":"%s"}`
	for name, tt := range map[string]struct {
		result scanner.Result
		want   string
	}{
		"clean":     {scanner.Result{Verdict: "CLEAN"}, fmt.Sprintf(common, "", "", "CLEAN")},
		"virus":     {scanner.Result{Verdict: "MALICIOUS", Findings: malware("Eicar")}, fmt.Sprintf(common, "", `"findings":[{"code":"Eicar"}],`, "MALICIOUS")},
		"long name": {scanner.Result{Verdict: "MALICIOUS", Findings: malware(strings.Repeat("a", 201))}, fmt.Sprintf(common, "", `"findings":[{"code":"`+strings.Repeat("a", 200)+`"}],`, "MALICIOUS")},
		"umlauts":   {scanner.Result{Verdict: "MALICIOUS", Findings: malware(strings.Repeat("\u00e4", 201))}, fmt.Sprintf(common, "", `"findings":[{"code":"`+strings.Repeat("\u00e4", 200)+`"}],`, "MALICIOUS")},
		"gap":       {scanner.Result{Verdict: "UNKNOWN", Findings: malware("X"), Gaps: []string{"Encrypted content"}}, fmt.Sprintf(common, `"coverage_gaps":["Encrypted content"],`, `"findings":[{"code":"X"}],`, "UNKNOWN")},
		"types": {scanner.Result{Verdict: "SUSPICIOUS", Findings: append([]scanner.Finding{{Type: "export-control", Name: "Project list"}}, malware("X")...)},
			fmt.Sprintf(common, "", `"findings":[{"code":"Project list","type":"export-control"},{"code":"X"}],`, "SUSPICIOUS")},
		"unsupported": {scanner.Result{Verdict: "UNSUPPORTED", Gaps: []string{"Windows installer"}}, fmt.Sprintf(common, `"coverage_gaps":["Windows installer"],`, "", "UNSUPPORTED")},
		"only gap":    {scanner.Result{Verdict: "UNKNOWN", Gaps: []string{"Content above 2 GB"}}, fmt.Sprintf(common, `"coverage_gaps":["Content above 2 GB"],`, "", "UNKNOWN")},
		"several":     {scanner.Result{Verdict: "UNKNOWN", Findings: malware("B", "A"), Gaps: []string{"Second", "First"}}, fmt.Sprintf(common, `"coverage_gaps":["Second","First"],`, `"findings":[{"code":"B"},{"code":"A"}],`, "UNKNOWN")},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{content: content, scan: func(_ context.Context, file io.Reader) (scanner.Result, error) {
				_, _ = io.CopyN(io.Discard, file, 1) // the worker has to read the rest itself
				return tt.result, nil
			}}
			if call, log := one(t, f, nil); call != "job_1/attempts/2/result {"+tt.want || !strings.Contains(log, `msg="file scanned"`) {
				t.Errorf("got  %s\nwant %s\n%s", call, tt.want, log)
			}
		})
	}
}

func TestNoSignatureTime(t *testing.T) {
	fast(t)
	call, log := one(t, &fake{undated: true}, nil)
	if !strings.HasPrefix(call, "job_1/attempts/2/result ") || strings.Contains(call+log, "signature_time") || !strings.Contains(call, `"signature_version":"28210"`) {
		t.Errorf("it reports %s and logs %s", call, log)
	}
}

func TestTheNameOfTheEngine(t *testing.T) {
	fast(t)
	// Central Packstation of this test also reports a question for another scanner.
	if call, _ := one(t, &fake{name: "other"}, nil); !strings.HasPrefix(call, "job_1/attempts/2/result ") {
		t.Errorf("it reports %s", call)
	}
}

func TestFailures(t *testing.T) {
	fast(t)
	private := errors.New("dial tcp 10.1.2.3:3310: secret")
	fails := func(err error) *fake {
		return &fake{scan: func(context.Context, io.Reader) (scanner.Result, error) { return scanner.Result{}, err }}
	}
	other := func(content string) *fake {
		return &fake{content: []byte("a file"), read: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(content)), nil }}
	}
	for name, tt := range map[string]struct {
		f       *fake
		message string
		tests   bool // the scanner is tested again
		pause   bool // for all jobs
	}{
		"scanner":        {fails(private), "The scanner reported an error. The log of the worker has the details.", true, true},
		"its time limit": {fails(&scanner.TimeError{Err: private}), "The scan took too long.", false, false},
		"no scan in time": {&fake{scan: func(ctx context.Context, file io.Reader) (scanner.Result, error) {
			_, _ = io.Copy(io.Discard, file)
			<-ctx.Done()
			return scanner.Result{}, fmt.Errorf("clamav: %w", context.Cause(ctx))
		}, seconds: 1}, "The scan took too long.", false, false},
		"no answer in time": {&fake{seconds: 1, get: func(ctx context.Context) (io.ReadCloser, error) { <-ctx.Done(); return nil, ctx.Err() }}, "The file did not reach the scanner in time.", false, true},
		"no file in time":   {&fake{seconds: 1, get: func(ctx context.Context) (io.ReadCloser, error) { return io.NopCloser(&endless{ctx, "a fil"}), nil }}, "The file did not reach the scanner in time.", false, true},
		"no file":           {&fake{read: func() (io.ReadCloser, error) { return nil, private }}, "The worker could not read the file.", false, true},
		"connection lost":   {&fake{read: func() (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(private)), nil }}, "The worker could not read the file.", false, true},
		"lost after an answer": {&fake{read: func() (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(private)), nil }, scan: func(context.Context, io.Reader) (scanner.Result, error) {
			return scanner.Result{Verdict: "CLEAN"}, nil
		}}, "The worker could not read the file.", false, true},
		"other content": {other("a FILE"), "The worker did not receive the file as it was uploaded.", false, false},
		"cut off":       {other("a fil"), "The worker did not receive the file as it was uploaded.", false, false},
		"longer":        {other("a file."), "The worker did not receive the file as it was uploaded.", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			var worker *Worker
			call, log := one(t, tt.f, func(w *Worker) {
				worker = w
			})
			if call != `job_1/attempts/2/failure {"message":"`+tt.message+`"}` {
				t.Errorf("it reports %s", call)
			}
			if (worker.pause > 0) != tt.pause {
				t.Errorf("the pause is %v", worker.pause)
			}
			if !strings.Contains(log, "level=ERROR") || !strings.Contains(log, "job_id=job_1") {
				t.Errorf("the log has %s", log)
			}
		})
		t.Run(name+", next", func(t *testing.T) { // it goes on with the next job
			f := tt.f
			f.calls, f.tests, f.read = nil, 0, nil
			f.addJob("job_1", time.Hour)
			_, stop := start(t, f, nil)
			until(t, "another question", func() bool { asked, _, n := f.count(); return n > 0 && asked > 3 })
			stop()
			if again := f.tests > 1; again != tt.tests {
				t.Errorf("tested %d times", f.tests)
			}
		})
	}
}

// endless sends its content and then nothing, until ctx ends.
type endless struct {
	ctx     context.Context // of the request
	content string
}

func (e *endless) Read(p []byte) (int, error) {
	if e.content == "" {
		<-e.ctx.Done()
		return 0, e.ctx.Err()
	}
	n := copy(p, e.content)
	e.content = e.content[n:]
	return n, nil
}

// The worker counts the seconds itself, and has to be done before Central Packstation gives the job to another one.
func TestTimeForAScan(t *testing.T) {
	for seconds, want := range map[int64]time.Duration{1: 900 * time.Millisecond, 300: 270 * time.Second, 600: 9 * time.Minute, 1800: 29 * time.Minute, 7200: 119 * time.Minute} {
		if got := (job{Seconds: seconds}).time(); got != want {
			t.Errorf("%d seconds: %v, not %v", seconds, got, want)
		}
	}
	fast(t)
	// The log says how long the scanner had to wait for the file.
	_, log := one(t, &fake{seconds: 1, scan: func(ctx context.Context, file io.Reader) (scanner.Result, error) {
		time.Sleep(300 * time.Millisecond)
		_, _ = io.Copy(io.Discard, file)
		<-ctx.Done()
		return scanner.Result{}, context.Cause(ctx)
	}}, nil)
	if !regexp.MustCompile(`it had the whole file after [3-8]\d\dms of 900ms`).MatchString(log) {
		t.Errorf("the log has %s", log)
	}
}

// Another version of Central Packstation does not say how long a scan can take. This is not the fault of the file.
func TestNoTimeForAScan(t *testing.T) {
	fast(t)
	for _, seconds := range []int64{0, -1} {
		f := &fake{content: []byte("a file")}
		f.addJob("job_1", time.Hour)
		f.jobs[0].Seconds = seconds
		var worker *Worker
		log, stop := start(t, f, func(w *Worker) { worker = w })
		until(t, "a report", func() bool { _, _, n := f.count(); return n > 0 })
		stop()
		if len(f.calls) != 1 || f.calls[0] != "job_1/attempts/2/return null" || !strings.Contains(log.String(), "different versions") || worker.pause == 0 {
			t.Errorf("%d seconds: it reports %q, the pause is %v, and the log has %s", seconds, f.calls, worker.pause, log)
		}
	}
}

// Without a scanner, a worker says so and gets no job: Central Packstation knows that the worker itself is there.
func TestNoJobsWithoutAScanner(t *testing.T) {
	fast(t)
	var broken, wrong atomic.Bool
	broken.Store(true)
	wrong.Store(true)
	f := &fake{content: []byte("a file")}
	f.version = func() error {
		if broken.Load() {
			return errors.New("connection refused")
		}
		return nil
	}
	f.test = func() error {
		if wrong.Load() {
			return errors.New("set AlertEncrypted to yes")
		}
		return nil
	}
	says := func(what string) func() bool {
		return func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.said == `{"scanners":[{`+what+`}]}`
		}
	}
	const dated = `"name":"clamav","signature_time":"2026-12-13T06:26:32Z",`
	f.addJob("job_1", time.Hour)
	log, stop := start(t, f, func(w *Worker) { w.Parallel = 3 })
	until(t, "a question without a scanner", says(`"name":"clamav","works":false`))
	if _, tests, n := f.count(); tests != 0 || n != 0 {
		t.Errorf("without a scanner: %d tests, %d scans", tests, n)
	}
	broken.Store(false)
	until(t, "a question with wrong settings", says(dated+`"works":false`))
	time.Sleep(120 * time.Millisecond)
	if _, tests, n := f.count(); tests < 1 || tests > 4 || n != 0 {
		t.Errorf("with wrong settings: %d tests, %d scans", tests, n)
	}
	wrong.Store(false)
	until(t, "a scan", func() bool { _, _, n := f.count(); return n == 1 })
	until(t, "a question with a scanner", says(`"finds_malware":true,`+dated+`"works":true`))
	_, before, _ := f.count()
	broken.Store(true)
	until(t, "a question after the scanner has gone", says(`"name":"clamav","works":false`))
	broken.Store(false)
	until(t, "another test", func() bool { _, tests, _ := f.count(); return tests == before+1 })
	stop()
	if n := strings.Count(log.String(), "takes no jobs\" error=\"connection refused"); n != 2 {
		t.Errorf("%d lines about the connection in %s", n, log)
	}
	if strings.Count(log.String(), "takes no jobs\" error=\"set AlertEncrypted to yes") != 1 || !strings.Contains(log.String(), "msg=solved") {
		t.Errorf("the log has %s", log)
	}
}

// Central Packstation learns from each test and each check whether the scanner finds malware. Without a scanner that works, it is
// told nothing, and keeps the last answer.
func TestFindsMalware(t *testing.T) {
	fast(t)
	again = 30 * time.Millisecond
	f := &fake{}
	var broken atomic.Bool
	fails := func() error {
		if broken.Load() {
			return errors.New("the last rule is missing")
		}
		return nil
	}
	f.check, f.test = fails, fails
	f.own.Store(true)
	f.harmless.Store(true)
	says := func(what string) func() bool {
		return func() bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			if works := strings.Contains(f.said, `"works":true`); works != strings.Contains(f.said, "finds_malware") {
				t.Errorf("it says %s", f.said)
			}
			return strings.Contains(f.said, what)
		}
	}
	log, stop := start(t, f, nil)
	until(t, "a no", says(`"finds_malware":false`))
	f.harmless.Store(false)
	until(t, "a yes, after a check", says(`"finds_malware":true`))
	f.harmless.Store(true)
	until(t, "a no, after a check", says(`"finds_malware":false`))
	broken.Store(true)
	until(t, "no answer", says(`"works":false`))
	stop()
	if !strings.Contains(log.String(), `tests="its own" finds_malware=false`) {
		t.Errorf("the log has %s", log)
	}
}

// A scanner can lose its rules while it runs, and still has the same version.
func TestCheckEveryHour(t *testing.T) {
	fast(t)
	if again != time.Hour {
		t.Errorf("it is checked every %v", again)
	}
	again = 30 * time.Millisecond
	f := &fake{content: []byte("a file")}
	var broken atomic.Bool
	fails := func() error {
		if broken.Load() {
			return errors.New("the last rule is missing")
		}
		return nil
	}
	f.check, f.test = fails, fails
	log, stop := start(t, f, nil)
	until(t, "three checks", func() bool { return f.checks.Load() >= 3 })
	if asked, tests, _ := f.count(); tests != 1 || asked < 8 {
		t.Errorf("%d tests, %d questions", tests, asked)
	}
	broken.Store(true)
	works := func(want string) func() bool {
		return func() bool { f.mu.Lock(); defer f.mu.Unlock(); return strings.Contains(f.said, `"works":`+want) }
	}
	until(t, "a question without a scanner", works("false"))
	f.addJob("job_1", time.Hour)
	until(t, "a full test", func() bool { _, tests, _ := f.count(); return tests > 1 })
	checks := f.checks.Load()
	time.Sleep(60 * time.Millisecond)
	if _, _, n := f.count(); n != 0 || f.checks.Load() != checks {
		t.Errorf("without its rules: %d scans, %d more checks", n, f.checks.Load()-checks)
	}
	broken.Store(false)
	until(t, "a scan", func() bool { _, _, n := f.count(); return n == 1 })
	stop()
	if n := strings.Count(log.String(), "takes no jobs\" error=\"the last rule is missing"); n != 1 {
		t.Errorf("%d lines in %s", n, log)
	}
}

// The same without a running worker, so nothing here depends on how long something takes.
func TestReady(t *testing.T) {
	var broken error
	fails := func() error { return broken }
	f := &fake{check: fails, test: fails}
	w := &Worker{Engine: f, Log: slog.New(slog.DiscardHandler)}
	step := func(what string, want error, checks, tests int) {
		t.Helper()
		_, _, err := w.ready(t.Context())
		if _, n, _ := f.count(); !errors.Is(err, want) || int(f.checks.Load()) != checks || n != tests {
			t.Errorf("%s: %v with %d checks and %d tests, want %v with %d and %d", what, err, f.checks.Load(), n, want, checks, tests)
		}
	}
	step("the start", nil, 0, 1)
	step("soon after it", nil, 0, 1)
	w.checked = time.Now().Add(-again)
	step("an hour later", nil, 1, 1)
	step("soon after the check", nil, 1, 1)
	w.checked, broken = time.Now().Add(-again), errors.New("the last rule is missing")
	step("a check that fails", broken, 2, 1)
	was := broken
	broken = nil
	step("soon after that", was, 2, 1)
	w.nextTest = time.Now()
	step("the full test", nil, 2, 2)
	step("it works again", nil, 2, 2)
}

// The scanner goes on with a file that it has received, so the worker takes no other job until it has an answer.
func TestLostJob(t *testing.T) {
	fast(t)
	extended, answer := make(chan bool, 10), make(chan bool)
	f := &fake{content: []byte("a file"), scan: func(ctx context.Context, file io.Reader) (scanner.Result, error) {
		_, _ = io.Copy(io.Discard, file)
		select {
		case <-answer:
			return scanner.Result{Verdict: "CLEAN"}, nil
		case <-ctx.Done():
			return scanner.Result{}, ctx.Err()
		}
	}, answer: func(string) error { extended <- true; return refused(409, "not_held") }}
	f.addJob("job_1", 0)
	log, stop := start(t, f, nil)
	<-extended
	asked, _, _ := f.count()
	time.Sleep(1200 * time.Millisecond)
	if now, _, _ := f.count(); now != asked {
		t.Error("it takes another job while the scanner is busy")
	}
	if n := len(extended); n != 0 {
		t.Errorf("it says %d times in a second that it is still there, not once a minute", n)
	}
	close(answer)
	until(t, "the next question", func() bool { now, _, _ := f.count(); return now > asked })
	stop()
	if len(f.calls) != 0 || strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("it reports %q and logs %s", f.calls, log)
	}
}

// Meanwhile, Central Packstation has to know that the worker is there: its own limit for the silence is short.
func TestInContactAfterALostJob(t *testing.T) {
	for name, answer := range map[string]error{"not held": refused(409, "not_held"), "no connection": errors.New("connection lost")} {
		t.Run(name, func(t *testing.T) {
			fast(t)
			contact = 10 * time.Millisecond
			var lost atomic.Bool
			f := &fake{content: []byte("a file")}
			f.answer = func(what string) error {
				if what == "extend" && lost.Swap(true) {
					return answer
				}
				return refused(409, "not_held")
			}
			extends := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.extends }
			f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
				_, _ = io.Copy(io.Discard, file)
				until(t, "contact during the scan", func() bool { return extends() >= 5 })
				return scanner.Result{Verdict: "CLEAN"}, nil
			}
			f.addJob("job_1", 0)
			log, stop := start(t, f, nil)
			until(t, "the next question", func() bool { asked, _, _ := f.count(); return asked > 1 })
			after := extends()
			time.Sleep(5 * contact)
			if extends() != after {
				t.Error("it extends the job after the scan has ended")
			}
			stop()
			if len(f.calls) != 0 || f.resting != 0 || strings.Contains(log.String(), "level=ERROR") || strings.Count(log.String(), "the job has ended without this worker") != 1 {
				t.Errorf("it reports %q, says %d times that the scanner does not work, and logs %s", f.calls, f.resting, log)
			}
		})
	}
}

// A worker that takes no jobs for long says so. Its scanner does not count as ready meanwhile.
func TestInContactWithoutWork(t *testing.T) {
	resting := func(f *fake) int { f.mu.Lock(); defer f.mu.Unlock(); return f.resting }
	for name, prepare := range map[string]func(t *testing.T, f *fake){
		"test": func(t *testing.T, f *fake) {
			f.test = func() error {
				until(t, "contact", func() bool { return resting(f) >= 3 })
				return nil
			}
		},
		"check": func(t *testing.T, f *fake) {
			again = 20 * time.Millisecond
			var once atomic.Bool
			f.check = func() error {
				if !once.Swap(true) {
					until(t, "contact", func() bool { return resting(f) >= 3 })
				}
				return nil
			}
		},
		"pause": func(t *testing.T, f *fake) {
			pause, maxPause = 200*time.Millisecond, 200*time.Millisecond
			var once atomic.Bool
			f.read = func() (io.ReadCloser, error) {
				if !once.Swap(true) {
					return nil, refused(503, "unavailable")
				}
				if n := resting(f); n < 3 {
					t.Errorf("it said %d times during the pause that it is there", n)
				}
				return io.NopCloser(bytes.NewReader(f.content)), nil
			}
			f.addJob("job_0", time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fast(t)
			contact = 10 * time.Millisecond
			f := &fake{content: []byte("a file")}
			prepare(t, f)
			log, stop := start(t, f, nil)
			until(t, "the end of it", func() bool { asked, _, _ := f.count(); return asked > 0 && resting(f) >= 3 })
			f.addJob("job_1", time.Hour)
			until(t, "a scan", func() bool { return strings.Contains(log.String(), "file scanned") })
			until(t, "a question", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return strings.Contains(f.said, `"works":true`) })
			stop()
			if !strings.Contains(f.said, `"signature_time":"2026-12-13T06:26:32Z"`) {
				t.Errorf("it says %s", f.said)
			}
		})
	}
}

// What it says meanwhile has the time of the signatures, or the page would lose it.
func TestTell(t *testing.T) {
	f := &fake{careless: true}
	var log buffer
	w := &Worker{Central: f, Engine: f, Log: slog.New(slog.NewTextHandler(&log, nil))}
	w.tell(t.Context(), signatures)
	if want := `{"scanners":[{"name":"clamav","signature_time":"2026-12-13T06:26:32Z","works":false}]}`; f.said != want || log.String() != "" {
		t.Errorf("it says %s and logs %s", f.said, &log)
	}
	f.addJob("job_1", time.Hour)
	w.tell(t.Context(), signatures)
	if !strings.Contains(log.String(), "level=ERROR") || !strings.Contains(log.String(), "job_1") || len(f.calls) != 0 {
		t.Errorf("with a job: it reports %q and logs %s", f.calls, &log)
	}
}

// A scanner that loads its signatures does not answer. That is no fault, and it must not look like one.
func TestALateAnswer(t *testing.T) {
	fast(t)
	contact = 5 * time.Millisecond
	f := &fake{}
	var late atomic.Bool
	waits, end := make(chan bool), make(chan bool)
	f.version = func() error {
		if late.CompareAndSwap(true, false) {
			close(waits)
			<-end
		}
		return nil
	}
	var worker *Worker
	log, stop := start(t, f, func(w *Worker) { worker = w })
	answers := sync.OnceFunc(func() { close(end) })
	t.Cleanup(answers) // or a failure would wait for the worker
	until(t, "a question with a scanner", func() bool { asked, _, _ := f.count(); return asked > 0 })
	late.Store(true)
	<-waits
	f.mu.Lock()
	before := f.resting
	f.mu.Unlock()
	until(t, "contact", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.resting >= before+3 })
	f.mu.Lock()
	if want := `{"scanners":[{"name":"clamav","signature_time":"2026-12-13T06:26:32Z","works":false}]}`; f.said != want {
		t.Errorf("it says %s", f.said)
	}
	f.mu.Unlock()
	if !worker.state.Load().works {
		t.Error("the metric says that the scanner does not work")
	}
	answers()
	asked, tests, _ := f.count()
	until(t, "the next question", func() bool { n, _, _ := f.count(); return n > asked })
	stop()
	if _, n, _ := f.count(); n != tests || strings.Contains(log.String(), "takes no jobs") {
		t.Errorf("%d more tests, and the log has %s", n-tests, log)
	}
}

// timed records how long the scanner can take for its version.
type timed struct {
	*fake
	left chan time.Duration
}

func (e timed) Version(ctx context.Context) (scanner.Version, error) {
	end, _ := ctx.Deadline()
	select {
	case e.left <- time.Until(end):
	default:
	}
	return e.fake.Version(ctx)
}

func TestTimeForAnAnswer(t *testing.T) {
	fast(t)
	left := make(chan time.Duration, 1)
	_, stop := start(t, &fake{}, func(w *Worker) { w.Engine = timed{w.Engine.(*fake), left} })
	defer stop()
	if d := <-left; d > answer || d < answer-10*time.Second {
		t.Errorf("the scanner has %s", d)
	}
}

// A worker that hangs must not look as if it were there.
func TestNoContactWhileItHangs(t *testing.T) {
	fast(t)
	contact, answer = 5*time.Millisecond, 20*time.Millisecond
	hangs, end := make(chan bool), make(chan bool)
	var once atomic.Bool
	f := &fake{}
	f.version = func() error {
		if !once.Swap(true) {
			close(hangs)
			<-end
		}
		return nil
	}
	_, stop := start(t, f, nil)
	<-hangs
	time.Sleep(2 * answer)
	requests := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.asked + f.resting }
	before := requests()
	time.Sleep(10 * contact)
	if n := requests() - before; n != 0 {
		t.Errorf("%d requests", n)
	}
	close(end)
	until(t, "the next question", func() bool { asked, _, _ := f.count(); return asked > 0 })
	stop()
}

// A file that the scanner does not have yet is not sent to the end.
func TestLostJobWhileReading(t *testing.T) {
	fast(t)
	f := &fake{content: []byte("a file"), answer: func(string) error { return refused(409, "not_held") }}
	f.get = func(ctx context.Context) (io.ReadCloser, error) { return waiting{ctx}, nil }
	f.addJob("job_1", 0)
	log, stop := start(t, f, nil)
	until(t, "the next question", func() bool { asked, _, _ := f.count(); return asked > 1 })
	stop()
	if len(f.calls) != 0 || strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("it reports %q and logs %s", f.calls, log)
	}
}

// waiting is a file of which nothing arrives.
type waiting struct{ ctx context.Context }

func (w waiting) Read([]byte) (int, error) { <-w.ctx.Done(); return 0, w.ctx.Err() }
func (waiting) Close() error               { return nil }

// When one file ends the scanner, the scans of all other files end as well.
func TestInterruptedScan(t *testing.T) {
	for name, sent := range map[string]bool{"null": false, `{"scanner_stopped":true}`: true} {
		t.Run(name, func(t *testing.T) { interrupted(t, sent, name) })
	}
}

func interrupted(t *testing.T, sent bool, body string) {
	fast(t)
	f := &fake{content: []byte("a file")}
	f.scan = func(context.Context, io.Reader) (scanner.Result, error) {
		return scanner.Result{}, &scanner.ConnectionError{Err: errors.New("the answer is not complete"), Sent: sent}
	}
	f.addJob("job_1", time.Hour)
	var worker *Worker
	log, stop := start(t, f, func(w *Worker) { worker = w })
	until(t, "another test", func() bool { _, tests, _ := f.count(); return tests == 2 })
	stop()
	if len(f.calls) != 1 || f.calls[0] != "job_1/attempts/2/return "+body || !strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("it reports %q and logs %s", f.calls, log)
	}
	if worker.pause != 0 {
		t.Errorf("the pause is %v", worker.pause)
	}
}

// The storage and the scanner can be broken for hours. This must not cost all files their attempts.
func TestLongerPauses(t *testing.T) {
	w := &Worker{}
	for i, want := range []time.Duration{5, 10, 20, 40, 80, 160, 300, 300} {
		w.slower()
		w.slower() // of a second job
		if left := time.Until(w.resume).Round(time.Second); w.pause != want*time.Second || left != w.pause {
			t.Errorf("failure %d: %v, %v left", i+1, w.pause, left)
		}
		w.resume = time.Now()
	}
	w.works()
	if w.slower(); w.pause != 5*time.Second {
		t.Errorf("after a success: %v", w.pause)
	}
}

func TestAllJobsWait(t *testing.T) {
	fast(t)
	maxPause = 200 * time.Millisecond
	var tries atomic.Int32
	var broken atomic.Bool
	broken.Store(true)
	f := &fake{content: []byte("a file")}
	f.read = func() (io.ReadCloser, error) {
		if tries.Add(1); broken.Load() {
			return nil, refused(503, "unavailable")
		}
		return io.NopCloser(bytes.NewReader(f.content)), nil
	}
	for i := range 100 {
		f.addJob(fmt.Sprintf("job_%d", i), time.Hour)
	}
	var worker *Worker
	_, stop := start(t, f, func(w *Worker) { w.Parallel, worker = 2, w })
	time.Sleep(500 * time.Millisecond)
	if n := tries.Load(); n < 6 || n > 18 { // two jobs, then the pauses 5, 10, 20, 40, 80, 160 and 200
		t.Errorf("%d jobs have failed", n)
	}
	broken.Store(false)
	until(t, "the other jobs", func() bool { return tries.Load() == 100 })
	stop()
	if worker.pause != 0 {
		t.Errorf("the pause is still %v", worker.pause)
	}
}

func TestOtherSignatures(t *testing.T) {
	fast(t)
	testPause = 200 * time.Millisecond
	f := &fake{content: []byte("a file")}
	var tests []time.Time // read after the worker has ended
	f.test = func() error { tests = append(tests, time.Now()); return nil }
	var scanned time.Time
	f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
		scanned = time.Now()
		_, _ = io.Copy(io.Discard, file)
		return scanner.Result{Verdict: "CLEAN"}, nil
	}
	log, stop := start(t, f, nil)
	until(t, "the first test", func() bool { _, tests, _ := f.count(); return tests == 1 })
	f.number.Add(1)
	until(t, "the pause", func() bool { return strings.Contains(log.String(), errWait.Error()) })
	f.addJob("job_1", time.Hour)
	until(t, "a scan", func() bool { _, _, n := f.count(); return n == 1 })
	stop()
	if len(tests) != 2 || tests[1].Sub(tests[0]) < testPause || scanned.Before(tests[1]) {
		t.Errorf("the tests were at %v, the scan at %v", tests, scanned)
	}
	if !strings.Contains(f.calls[0], `"signature_version":"28211"`) {
		t.Errorf("it reports %q", f.calls)
	}
}

func TestExtendsTheJob(t *testing.T) {
	fast(t)
	extended := make(chan bool, 10)
	f := &fake{content: []byte("a file")}
	f.answer = func(what string) error {
		if what == "extend" {
			extended <- true
			if len(extended) <= 2 {
				return errors.New("connection lost") // it tries again
			}
		}
		return nil
	}
	f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
		for len(extended) < 3 {
			time.Sleep(time.Millisecond)
		}
		_, _ = io.Copy(io.Discard, file)
		return scanner.Result{Verdict: "CLEAN"}, nil
	}
	f.addJob("job_1", 3*time.Second)
	log, stop := start(t, f, nil)
	until(t, "a result", func() bool { _, _, n := f.count(); return n == 1 })
	stop()
	if !strings.Contains(f.calls[0], "/result ") {
		t.Errorf("it reports %q", f.calls)
	}
	if n := strings.Count(log.String(), `msg="cannot extend the job"`); n != 1 {
		t.Errorf("the same problem is %d times in the log", n)
	}
}

func TestSendsTheResultAgain(t *testing.T) {
	fast(t)
	for name, tt := range map[string]struct {
		answers []error
		want    []string // the endpoints
		failed  bool
	}{
		"network":       {[]error{errors.New("connection lost"), refused(503, "unavailable"), refused(429, "too_many_attempts"), nil}, []string{"result", "result", "result", "result"}, false},
		"stored before": {[]error{errors.New("connection lost"), refused(409, "not_held")}, []string{"result", "result"}, false},
		"refused":       {[]error{refused(400, "invalid"), nil}, []string{"result", "failure"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{content: []byte("a file")}
			n := 0
			f.answer = func(string) error { n++; return tt.answers[n-1] }
			f.addJob("job_1", time.Hour)
			log, stop := start(t, f, nil)
			until(t, "the last answer", func() bool { _, _, n := f.count(); return n == len(tt.answers) })
			asked, _, _ := f.count()
			until(t, "the next question", func() bool { now, _, _ := f.count(); return now > asked })
			stop()
			var got []string
			for _, c := range f.calls {
				path, _, _ := strings.Cut(c, " ")
				got = append(got, path[strings.LastIndex(path, "/")+1:])
			}
			if !slices.Equal(got, tt.want) || strings.Contains(log.String(), "level=ERROR") != tt.failed {
				t.Errorf("it sends %q and logs %s", got, log)
			}
		})
	}
}

// Central Packstation has the result, so there is nothing to give back.
func TestStopAfterTheResult(t *testing.T) {
	fast(t)
	f := &fake{content: []byte("a file")}
	ctx, cancel := context.WithCancel(t.Context())
	f.answer = func(string) error { cancel(); return nil }
	f.addJob("job_1", time.Hour)
	w := &Worker{Central: f, Engine: f, Parallel: 1, Log: slog.New(slog.DiscardHandler)}
	w.Run(ctx)
	if len(f.calls) != 1 || !strings.Contains(f.calls[0], "/result ") {
		t.Errorf("it reports %q", f.calls)
	}
}

func TestStopDuringAScan(t *testing.T) {
	fast(t)
	scanning := make(chan bool, 1)
	f := &fake{content: []byte("a file"), scan: func(ctx context.Context, _ io.Reader) (scanner.Result, error) {
		scanning <- true
		<-ctx.Done()
		return scanner.Result{}, ctx.Err()
	}}
	f.addJob("job_1", time.Hour)
	log, stop := start(t, f, nil)
	<-scanning
	stop()
	if len(f.calls) != 1 || !strings.Contains(f.calls[0], "job_1/attempts/2/return null") || strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("it reports %q and logs %s", f.calls, log)
	}
}

func TestParallel(t *testing.T) {
	fast(t)
	var running, most atomic.Int32
	all := make(chan bool)
	f := &fake{content: []byte("a file")}
	f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
		n := running.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		<-all
		running.Add(-1)
		_, _ = io.Copy(io.Discard, file)
		return scanner.Result{Verdict: "CLEAN"}, nil
	}
	for i := range 6 {
		f.addJob(fmt.Sprintf("job_%d", i), time.Hour)
	}
	_, stop := start(t, f, func(w *Worker) { w.Parallel = 3 })
	until(t, "three scans", func() bool { return running.Load() == 3 })
	time.Sleep(20 * time.Millisecond)
	close(all)
	until(t, "all results", func() bool { _, _, n := f.count(); return n == 6 })
	stop()
	if most.Load() != 3 || f.tests != 1 {
		t.Errorf("%d at the same time, %d tests", most.Load(), f.tests)
	}
}

func TestTrouble(t *testing.T) {
	var log bytes.Buffer
	l := slog.New(slog.NewTextHandler(&log, nil))
	lines := func() int { defer log.Reset(); return strings.Count(log.String(), "\n") }
	tr := trouble{}
	for i, tt := range []struct {
		err  error
		want int
	}{
		{nil, 0}, {refused(403, "not_registered"), 1}, {&link.Error{Code: "not_registered", CorrelationID: "C2"}, 0}, {refused(403, "certificate_replaced"), 1}, {errors.New("x"), 1}, {nil, 1}, {nil, 0}, {errors.New("x"), 1},
		{errors.New("read tcp 10.0.0.2:41234->10.0.0.3:3310: connection reset"), 1}, {errors.New("read tcp 10.0.0.2:41236->10.0.0.3:3310: connection reset"), 0}, {errors.New("x"), 1},
	} {
		if tr.report(l, "problem", tt.err); lines() != tt.want {
			t.Errorf("step %d: not %d lines", i, tt.want)
		}
	}
	tr.logged = tr.logged.Add(-61 * time.Minute)
	if tr.report(l, "problem", errors.New("x")); lines() != 1 {
		t.Error("it is not repeated after an hour")
	}
}
