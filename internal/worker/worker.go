// Package worker takes scans from Central Packstation, has a scanner look at the files, and reports what it says.
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/packstation/packstation/internal/link"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/scanner"
)

var (
	pause     = 5 * time.Second // before the next question, if there was no work or something failed
	maxPause  = 5 * time.Minute // while everything fails
	testPause = time.Minute     // from one test of the scanner to the next. A test costs as much as a large file.
	contact   = time.Minute     // from one request to the next while this worker takes no job. Central Packstation notices a longer silence.
	answer    = 2 * time.Minute // for the version of the scanner. ClamAV does not answer while it loads signatures, and that took 40 seconds on a busy computer.
	again     = time.Hour       // from one check of a scanner that works to the next. A check costs almost nothing.
)

// Central is Central Packstation.
type Central interface {
	Call(ctx context.Context, method, path string, in, out any) error
	Get(ctx context.Context, path string) (io.ReadCloser, error)
}

// Engine is the scanner.
type Engine interface {
	Name() string // the worker is registered for it
	Version(ctx context.Context) (scanner.Version, error)
	Test(ctx context.Context) (scanner.Tested, error)
	Check(ctx context.Context) (scanner.Tested, error) // the part of Test that is quick
	Scan(ctx context.Context, file io.Reader, size int64) (scanner.Result, error)
}

// Worker scans files.
type Worker struct {
	Central  Central
	Engine   Engine
	Parallel int    // how many files at the same time
	Version  string // of this program
	Log      *slog.Logger

	mu       sync.Mutex
	tested   string         // the versions of the scanner and its signatures in the last successful test
	shown    scanner.Tested // by the last successful test or check
	nextTest time.Time
	checked  time.Time
	testErr  error
	pause    time.Duration // after failures that are not about one file. It is for all jobs.
	resume   time.Time

	engine, central trouble

	state atomic.Pointer[engineState] // without mu, which is held while the scanner is tested. Nil before the first question.
	scans metrics.Counter
	times metrics.Histogram
}

// engineState is what the scanner has said last.
type engineState struct {
	works   bool
	malware bool      // it finds malware. Only known if it works.
	since   time.Time // of the signatures. Zero: it does not say.
}

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	var running sync.WaitGroup
	for range w.Parallel {
		running.Go(func() {
			for ctx.Err() == nil {
				if !w.next(ctx) {
					sleep(ctx, pause)
				}
				w.rest(ctx)
			}
		})
	}
	running.Wait()
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// rest waits until the pause after failures has ended.
func (w *Worker) rest(ctx context.Context) {
	for ctx.Err() == nil {
		w.mu.Lock()
		left := time.Until(w.resume)
		w.mu.Unlock()
		if left <= 0 {
			return
		}
		if left > contact {
			w.tell(ctx, w.state.Load().since)
		}
		sleep(ctx, min(left, contact))
	}
}

// tell lets Central Packstation know that this worker is there but takes no jobs now. An error changes nothing: the next
// question for a job has it too, and logs it.
func (w *Worker) tell(ctx context.Context, signatures time.Time) {
	if j, err := w.ask(ctx, engineState{since: signatures}); err == nil && j.ID != "" {
		w.Log.Error("Central Packstation gave a job to a scanner that is not ready", "job_id", j.ID)
	}
}

// ask asks for a job. The ID is empty if there is none.
func (w *Worker) ask(ctx context.Context, state engineState) (j job, err error) {
	said := map[string]any{"name": w.Engine.Name(), "works": state.works}
	if !state.since.IsZero() {
		said["signature_time"] = state.since
	}
	if state.works { // else Central Packstation keeps the last answer
		said["finds_malware"] = state.malware
	}
	err = w.Central.Call(ctx, http.MethodPost, "/internal/v1/jobs", map[string]any{"scanners": []any{said}}, &j)
	return j, err
}

type job struct {
	ID      string    `json:"job_id"`
	Attempt int       `json:"attempt"`
	Digest  string    `json:"digest"`
	Bytes   int64     `json:"bytes"`
	Until   time.Time `json:"held_until"`
	Seconds int64     `json:"seconds_left"` // for the whole attempt. Not a time, because the clocks can differ.
}

// time is how long the scan can take. It leaves enough to report the reason before the job is lost.
func (j job) time() time.Duration {
	all := time.Duration(j.Seconds) * time.Second
	return all - min(all/10, time.Minute)
}

// next does one job. It returns false if there was none.
func (w *Worker) next(ctx context.Context) bool {
	version, malware, err := w.ready(ctx)
	if ctx.Err() != nil {
		return false
	}
	w.engine.report(w.Log, "the scanner does not work, so this worker takes no jobs", err)
	// Ask in any case: Central Packstation gives no job to a scanner that is not ready, and knows that this worker is there.
	j, err := w.ask(ctx, engineState{err == nil, malware, version.SignatureTime})
	if ctx.Err() != nil {
		return false
	}
	if w.central.report(w.Log, "cannot get jobs from Central Packstation", err); err != nil || j.ID == "" {
		return false
	}
	w.do(ctx, j, version)
	return true
}

// ready says what the scanner works with. It is tested first after a start, with other signatures, and each time it
// could not be reached or had an error. Then it is checked once an hour, and tested again if that fails.
func (w *Worker) ready(ctx context.Context) (version scanner.Version, malware bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { w.state.Store(&engineState{err == nil, malware, version.SignatureTime}) }()
	var last time.Time
	if s := w.state.Load(); s != nil {
		last = s.since
	}
	asking, end := context.WithTimeout(ctx, answer) // it also ends what this worker says meanwhile: one that hangs must not look as if it were there
	defer end()
	err = w.while(asking, last, func(ctx context.Context) (err error) {
		version, err = w.Engine.Version(ctx)
		return err
	})
	if err != nil {
		w.tested, w.testErr = "", nil
		return version, false, err
	}
	test := func(run func(context.Context) (scanner.Tested, error)) func(context.Context) error {
		return func(ctx context.Context) error {
			shown, err := run(ctx)
			if err == nil {
				w.shown = shown
			}
			return err
		}
	}
	versions := version.Engine + "/" + version.Signatures
	if w.tested == versions && time.Since(w.checked) < again {
		return version, w.shown.Malware, nil
	}
	if w.tested == versions {
		w.checked = time.Now()
		if w.testErr = w.while(ctx, version.SignatureTime, test(w.Engine.Check)); w.testErr != nil {
			w.tested, w.nextTest = "", time.Now().Add(testPause)
		}
		return version, w.shown.Malware, w.testErr
	}
	if time.Now().Before(w.nextTest) {
		if w.testErr != nil {
			return version, w.shown.Malware, w.testErr
		}
		return version, false, errWait
	}
	w.testErr = w.while(ctx, version.SignatureTime, test(w.Engine.Test))
	w.nextTest = time.Now().Add(testPause)
	if w.testErr != nil {
		return version, w.shown.Malware, w.testErr
	}
	w.tested, w.checked = versions, time.Now()
	log := w.Log.With("version", version.Engine, "signatures", version.Signatures, "tests", map[bool]string{true: "its own", false: "EICAR"}[w.shown.Own], "finds_malware", w.shown.Malware)
	if !version.SignatureTime.IsZero() {
		log = log.With("signature_time", version.SignatureTime)
	}
	log.Info("the scanner works")
	return version, w.shown.Malware, nil
}

// while runs a question to the scanner, which can take minutes, and says meanwhile that this worker is there.
func (w *Worker) while(ctx context.Context, signatures time.Time, run func(context.Context) error) error {
	running, end := context.WithCancel(ctx)
	var telling sync.WaitGroup
	defer telling.Wait() // else it could arrive after the next question, and the scanner would count as not ready during a whole scan
	defer end()
	telling.Go(func() {
		for {
			if sleep(running, contact); running.Err() != nil {
				return
			}
			w.tell(ctx, signatures)
		}
	})
	return run(ctx)
}

func (w *Worker) testAgain() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tested = ""
}

// slower makes all jobs wait, longer each time until one is successful.
func (w *Worker) slower() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Now().Before(w.resume) {
		return // the same problem, seen by another job
	}
	w.pause = min(max(2*w.pause, pause), maxPause)
	w.resume = time.Now().Add(w.pause)
}

func (w *Worker) works() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pause = 0
}

var (
	errWait    = errors.New("it must be tested again, and the last test was less than a minute ago")
	errLost    = errors.New("this worker does not hold the job any more")
	errTime    = errors.New("the scanner has not answered in time: its own limit should have ended the scan")
	errContent = errors.New("the content is not that of the file")
	errReceive = errors.New("the file did not reach the scanner in time")
	errVersion = errors.New("Central Packstation does not say how long the scan can take: it and this worker have different versions")
)

func (w *Worker) do(ctx context.Context, j job, version scanner.Version) {
	log := w.Log.With("job_id", j.ID, "attempt", j.Attempt, "bytes", j.Bytes)
	path := fmt.Sprintf("/internal/v1/jobs/%s/attempts/%d", j.ID, j.Attempt)
	start := time.Now()
	stopping := ctx
	working, done := context.WithCancel(ctx)
	ctx, end := context.WithCancelCause(working) // ends when the job is lost
	var extending sync.WaitGroup
	defer extending.Wait()
	defer done()
	extending.Go(func() { w.extend(working, path, j.Until, log, end) })

	result, err := w.scan(stopping, ctx, path, j)
	took := time.Since(start)
	if err == nil {
		err = w.send(ctx, path, j, version, result, log)
	}
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	var broken *scanner.ConnectionError
	var slow *scanner.TimeError
	switch {
	case err == nil:
		w.works()
		w.scans.Add(metrics.Labels("scanner", w.Engine.Name(), "verdict", result.Verdict), 1)
		w.times.Observe(took.Seconds())
		log.Info("file scanned", "verdict", result.Verdict, "finding", strings.Join(result.Names(), ", "), "seconds", int(time.Since(start).Seconds()))
	case errors.Is(err, errLost) || hasCode(err, "not_held"):
		log.Info("the job has ended without this worker, for example because the file was cancelled")
	case errors.Is(err, errVersion):
		log.Error("no scan", "error", err)
		w.slower()
		w.end(ctx, path+"/return", nil, log)
	case stopping.Err() != nil:
		// Otherwise the file waits until Central Packstation notices that this worker is gone.
		w.end(ctx, path+"/return", nil, log)
	case errors.As(err, &broken):
		// Another file can be the reason: when it ends the daemon, all scans end. Until the daemon is back, this worker
		// takes no jobs.
		log.Error("scan interrupted", "error", err)
		var body any
		if broken.Sent {
			body = map[string]bool{"scanner_stopped": true}
		}
		w.end(ctx, path+"/return", body, log)
	default:
		if !errors.As(err, &slow) && !errors.Is(err, errTime) && !errors.Is(err, errContent) {
			w.slower()
		}
		log.Error("scan failed", "error", err)
		w.end(ctx, path+"/failure", map[string]string{"message": message(err)}, log)
	}
}

// end says that there is no result, also when ctx has ended.
func (w *Worker) end(ctx context.Context, path string, body any, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := w.Central.Call(ctx, http.MethodPost, path, body, nil); err != nil && !hasCode(err, "not_held") {
		log.Warn("cannot tell Central Packstation that the scan has ended", "error", err)
	}
}

func hasCode(err error, code string) bool {
	e := (*link.Error)(nil)
	return errors.As(err, &e) && e.Code == code
}

// message is for the owner of the file. It contains nothing about this network.
func message(err error) string {
	var (
		input *scanner.InputError
		slow  *scanner.TimeError
	)
	switch {
	case errors.As(err, &slow), errors.Is(err, errTime):
		return "The scan took too long."
	case errors.Is(err, errReceive):
		return "The file did not reach the scanner in time."
	case errors.As(err, &input):
		return "The worker could not read the file."
	case errors.Is(err, errContent):
		return "The worker did not receive the file as it was uploaded."
	}
	return "The scanner reported an error. The log of the worker has the details."
}

// extend keeps the job until ctx ends. If it is lost, the scanner can still be busy with the file for long. So this goes on
// then, only to stay in contact.
func (w *Worker) extend(ctx context.Context, path string, until time.Time, log *slog.Logger, end context.CancelCauseFunc) {
	var central trouble
	lost := false
	for {
		wait := contact // not longer, in case the clocks are not the same
		if !lost {
			wait = min(max(time.Until(until)/3, time.Second), contact)
		}
		sleep(ctx, wait)
		if ctx.Err() != nil {
			return
		}
		var answer struct {
			Until time.Time `json:"held_until"`
		}
		err := w.Central.Call(ctx, http.MethodPost, path+"/extend", nil, &answer)
		switch {
		case ctx.Err() != nil:
			return
		case lost:
			continue
		case hasCode(err, "not_held"):
			end(errLost)
			lost = true
			continue
		case err == nil:
			until = answer.Until
		}
		central.report(log, "cannot extend the job", err)
	}
}

// scan reads the file only as long as holding lasts. The scanner has more time: once it has the file, it goes on without
// us, and the next scan has to wait for it.
func (w *Worker) scan(ctx, holding context.Context, path string, j job) (scanner.Result, error) {
	if j.Seconds <= 0 {
		return scanner.Result{}, errVersion
	}
	limit, start := j.time(), time.Now()
	ctx, cancel := context.WithTimeoutCause(ctx, limit, errTime)
	defer cancel()
	reading, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(holding, stop)()
	content, err := w.Central.Get(reading, path+"/file")
	if err != nil && errors.Is(context.Cause(ctx), errTime) {
		return scanner.Result{}, fmt.Errorf("%w: no answer after %v", errReceive, limit)
	}
	if err != nil {
		return scanner.Result{}, &scanner.InputError{Err: err}
	}
	defer content.Close() //nolint:errcheck // it was only read
	hash, size := sha256.New(), counter{want: j.Bytes}
	file := io.TeeReader(content, io.MultiWriter(hash, &size))
	result, err := w.Engine.Scan(ctx, file, j.Bytes)
	input, slow := (*scanner.InputError)(nil), (*scanner.TimeError)(nil)
	if err == nil {
		// The scanner can have an answer before the end of the file.
		if _, err = io.Copy(io.Discard, file); err != nil {
			err = &scanner.InputError{Err: err}
		}
	} else if !errors.As(err, &input) && !errors.As(err, &slow) && ctx.Err() == nil {
		w.testAgain() // for example, its disk can be full, and then no other file can be scanned either
	}
	switch {
	case errors.Is(context.Cause(ctx), errTime) && size.n < j.Bytes:
		return scanner.Result{}, fmt.Errorf("%w: %d of %d bytes after %v", errReceive, size.n, j.Bytes, limit)
	case errors.Is(context.Cause(ctx), errTime):
		return scanner.Result{}, fmt.Errorf("%w (it had the whole file after %v of %v)", errTime, size.at.Sub(start).Round(time.Millisecond), limit)
	case ctx.Err() != nil:
		return scanner.Result{}, context.Cause(ctx)
	case err != nil:
		return scanner.Result{}, err
	case hex.EncodeToString(hash.Sum(nil)) != j.Digest || size.n != j.Bytes:
		return scanner.Result{}, errContent
	}
	return result, nil
}

// counter counts what the scanner gets, and knows when it had all of it.
type counter struct {
	n, want int64
	at      time.Time
}

func (c *counter) Write(p []byte) (int, error) {
	if c.n += int64(len(p)); c.n >= c.want && c.at.IsZero() {
		c.at = time.Now()
	}
	return len(p), nil
}

const maxName = 200

// send tries until Central Packstation has answered: the scan can have taken long.
func (w *Worker) send(ctx context.Context, path string, j job, version scanner.Version, r scanner.Result, log *slog.Logger) error {
	body := map[string]any{
		"verdict": r.Verdict, "digest": j.Digest, "bytes": j.Bytes, "adapter_version": w.Version,
		"engine_version": version.Engine, "signature_version": version.Signatures,
	}
	if !version.SignatureTime.IsZero() {
		body["signature_time"] = version.SignatureTime
	}
	if len(r.Findings) > 0 {
		findings := make([]map[string]string, len(r.Findings))
		for i, f := range r.Findings {
			if c := []rune(f.Name); len(c) > maxName {
				f.Name = string(c[:maxName])
			}
			findings[i] = map[string]string{"code": f.Name}
			if f.Type != scanner.Malware { // without a type it is malware, also for a Central Packstation that knows no other
				findings[i]["type"] = f.Type
			}
		}
		body["findings"] = findings
	}
	if len(r.Gaps) > 0 {
		body["coverage_gaps"] = r.Gaps
	}
	for {
		err := w.Central.Call(ctx, http.MethodPost, path+"/result", body, nil)
		answer := (*link.Error)(nil)
		if err == nil || ctx.Err() != nil || errors.As(err, &answer) && answer.Status < 500 && answer.Status != http.StatusTooManyRequests {
			return err
		}
		log.Warn("cannot send the result, trying again", "error", err)
		sleep(ctx, pause)
	}
}

// Metrics puts the values of this worker on a page.
func (w *Worker) Metrics(p *metrics.Page) {
	name := metrics.Labels("scanner", w.Engine.Name())
	state := w.state.Load()
	if state != nil {
		up := metrics.Sample{Labels: name}
		if state.works {
			up.Value = 1
		}
		p.Gauge("packstation_scanner_up", "Whether the scanner works. Without it, the worker takes no jobs.", up)
	}
	if state != nil && !state.since.IsZero() {
		p.Gauge("packstation_signature_age_seconds", "Age of the signatures.", metrics.Sample{Labels: name, Value: metrics.Seconds(time.Since(state.since))})
	}
	for _, verdict := range []string{scanner.Clean, scanner.Malicious, scanner.Suspicious, scanner.Unknown, scanner.Unsupported} {
		w.scans.Add(metrics.Labels("scanner", w.Engine.Name(), "verdict", verdict), 0)
	}
	p.Counter("packstation_scans_total", "Files that were scanned.", &w.scans)
	p.Histogram("packstation_scan_duration_seconds", "How long a scan takes, with the time to read the file.", &w.times, "scanner", w.Engine.Name())
}

var digits = regexp.MustCompile(`[0-9]+`)

// trouble logs a problem when it begins, once an hour while it lasts, and when it has ended.
type trouble struct {
	mu     sync.Mutex
	what   string
	logged time.Time
}

func (t *trouble) report(log *slog.Logger, text string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	what := ""
	if err != nil {
		what = err.Error()
	}
	if answer := (*link.Error)(nil); errors.As(err, &answer) {
		what = answer.Code // the rest is different each time
	}
	what = digits.ReplaceAllString(what, "") // as are the port of this side and the numbers of requests
	switch {
	case what == "" && t.what != "":
		log.Info("solved", "problem", text)
	case what != "" && (what != t.what || time.Since(t.logged) > time.Hour):
		log.Error(text, "error", err)
		t.logged = time.Now()
	}
	t.what = what
}
