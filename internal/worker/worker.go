// Package worker takes scans from the main instance, has a scanner look at the files, and reports what it says.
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
	"sync"
	"time"

	"github.com/podcd/packstation/internal/clamav"
	"github.com/podcd/packstation/internal/link"
)

// Scanner is the name that the worker is registered for.
const Scanner = "clamav"

var (
	pause     = 5 * time.Second // before the next question, if there was no work or something failed
	testPause = time.Minute     // after a failed test of the scanner
)

// Main is the main instance.
type Main interface {
	Call(ctx context.Context, method, path string, in, out any) error
	Get(ctx context.Context, path string) (io.ReadCloser, error)
}

// Engine is the scanner.
type Engine interface {
	Version(ctx context.Context) (clamav.Version, error)
	Test(ctx context.Context) error
	Scan(ctx context.Context, file io.Reader, size int64) (clamav.Result, error)
}

// Worker scans files.
type Worker struct {
	Main     Main
	Engine   Engine
	Parallel int           // how many files at the same time
	ScanTime time.Duration // for one file
	Version  string        // of this program
	Log      *slog.Logger

	mu       sync.Mutex
	tested   bool
	nextTest time.Time
	testErr  error

	engine, main trouble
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

type job struct {
	ID      string    `json:"job_id"`
	Attempt int       `json:"attempt"`
	Digest  string    `json:"digest"`
	Bytes   int64     `json:"bytes"`
	Until   time.Time `json:"held_until"`
}

// next does one job. It returns false if there was none.
func (w *Worker) next(ctx context.Context) bool {
	version, err := w.ready(ctx)
	if ctx.Err() != nil {
		return false
	}
	// Without a scanner, do not even ask: the job would lose an attempt.
	if w.engine.report(w.Log, "the scanner does not work, so this worker takes no jobs", err); err != nil {
		return false
	}
	var j job
	err = w.Main.Call(ctx, http.MethodPost, "/internal/v1/jobs", map[string]any{"scanners": []string{Scanner}}, &j)
	if ctx.Err() != nil {
		return false
	}
	if w.main.report(w.Log, "cannot get jobs from the main instance", err); err != nil || j.ID == "" {
		return false
	}
	w.do(ctx, j, version)
	return true
}

// ready says what the scanner works with. After a start, and each time the scanner could not be reached, it is tested
// first.
func (w *Worker) ready(ctx context.Context) (clamav.Version, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	version, err := w.Engine.Version(ctx)
	if err != nil {
		w.tested, w.nextTest = false, time.Time{}
		return version, err
	}
	if w.tested {
		return version, nil
	}
	if time.Now().Before(w.nextTest) {
		return version, w.testErr
	}
	if w.testErr = w.Engine.Test(ctx); w.testErr != nil {
		w.nextTest = time.Now().Add(testPause)
		return version, w.testErr
	}
	w.tested = true
	w.Log.Info("the scanner works", "version", version.Engine, "signatures", version.Signatures, "signature_time", version.SignatureTime)
	return version, nil
}

func (w *Worker) testAgain() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tested = false
}

var (
	errLost    = errors.New("this worker does not hold the job any more")
	errTime    = errors.New("the scanner has not answered in time: its own limit should have ended the scan")
	errContent = errors.New("the content is not that of the file")
)

func (w *Worker) do(ctx context.Context, j job, version clamav.Version) {
	log := w.Log.With("job_id", j.ID, "attempt", j.Attempt, "bytes", j.Bytes)
	path := fmt.Sprintf("/internal/v1/jobs/%s/attempts/%d", j.ID, j.Attempt)
	start := time.Now()
	stopping := ctx
	ctx, end := context.WithCancelCause(ctx)
	var extending sync.WaitGroup
	defer extending.Wait()
	defer end(nil)
	extending.Go(func() { w.extend(ctx, path, j.Until, log, end) })

	result, err := w.scan(ctx, path, j)
	if err == nil {
		err = w.send(ctx, path, j, version, result, log)
	}
	if ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	switch {
	case err == nil:
		log.Info("file scanned", "verdict", result.Verdict, "finding", result.Finding, "seconds", int(time.Since(start).Seconds()))
	case errors.Is(err, errLost) || hasCode(err, "not_held"):
		log.Info("the job has ended without this worker, for example because the file was cancelled")
	case stopping.Err() != nil:
		// Otherwise the file waits until the main instance notices that this worker is gone.
		w.end(ctx, path+"/return", nil, log)
	default:
		log.Error("scan failed", "error", err)
		w.end(ctx, path+"/failure", map[string]string{"message": message(err)}, log)
	}
}

// end says that there is no result, also when ctx has ended.
func (w *Worker) end(ctx context.Context, path string, body any, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := w.Main.Call(ctx, http.MethodPost, path, body, nil); err != nil && !hasCode(err, "not_held") {
		log.Warn("cannot tell the main instance that the scan has ended", "error", err)
	}
}

func hasCode(err error, code string) bool {
	e := (*link.Error)(nil)
	return errors.As(err, &e) && e.Code == code
}

// message is for the owner of the file. It contains nothing about this network.
func message(err error) string {
	var input *clamav.InputError
	switch {
	case errors.Is(err, clamav.ErrStreamSize):
		return "ClamAV refused the file, because its setting StreamMaxLength is too low."
	case errors.Is(err, clamav.ErrScanTime), errors.Is(err, errTime):
		return "The scan took too long."
	case errors.As(err, &input):
		return "The worker could not read the file."
	case errors.Is(err, errContent):
		return "The worker did not receive the file as it was uploaded."
	}
	return "The scanner reported an error. The log of the worker has the details."
}

// extend keeps the job until ctx ends.
func (w *Worker) extend(ctx context.Context, path string, until time.Time, log *slog.Logger, end context.CancelCauseFunc) {
	for {
		// At least once a minute, in case the clocks are not the same.
		sleep(ctx, min(max(time.Until(until)/3, time.Second), time.Minute))
		if ctx.Err() != nil {
			return
		}
		var answer struct {
			Until time.Time `json:"held_until"`
		}
		err := w.Main.Call(ctx, http.MethodPost, path+"/extend", nil, &answer)
		switch {
		case ctx.Err() != nil:
			return
		case hasCode(err, "not_held"):
			end(errLost)
			return
		case err != nil:
			log.Warn("cannot extend the job", "error", err)
		default:
			until = answer.Until
		}
	}
}

func (w *Worker) scan(ctx context.Context, path string, j job) (clamav.Result, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, w.ScanTime, errTime)
	defer cancel()
	content, err := w.Main.Get(ctx, path+"/file")
	if err != nil {
		return clamav.Result{}, &clamav.InputError{Err: err}
	}
	defer content.Close() //nolint:errcheck // it was only read
	hash, size := sha256.New(), counter(0)
	file := io.TeeReader(content, io.MultiWriter(hash, &size))
	result, err := w.Engine.Scan(ctx, file, j.Bytes)
	input := (*clamav.InputError)(nil)
	if err == nil {
		// The scanner can have an answer before the end of the file.
		if _, err = io.Copy(io.Discard, file); err != nil {
			err = &clamav.InputError{Err: err}
		}
	} else if !errors.As(err, &input) && !errors.Is(err, clamav.ErrScanTime) && ctx.Err() == nil {
		w.testAgain() // for example, its disk can be full, and then no other file can be scanned either
	}
	switch {
	case ctx.Err() != nil:
		return clamav.Result{}, context.Cause(ctx)
	case err != nil:
		return clamav.Result{}, err
	case hex.EncodeToString(hash.Sum(nil)) != j.Digest || int64(size) != j.Bytes:
		return clamav.Result{}, errContent
	}
	return result, nil
}

type counter int64

func (c *counter) Write(p []byte) (int, error) { *c += counter(len(p)); return len(p), nil }

const maxName = 200

// send tries until the main instance has answered: the scan can have taken long.
func (w *Worker) send(ctx context.Context, path string, j job, version clamav.Version, r clamav.Result, log *slog.Logger) error {
	body := map[string]any{
		"verdict": r.Verdict, "digest": j.Digest, "bytes": j.Bytes, "adapter_version": w.Version,
		"engine_version": version.Engine, "signature_version": version.Signatures, "signature_time": version.SignatureTime,
	}
	if r.Finding != "" {
		body["findings"] = []map[string]string{{"code": r.Finding[:min(len(r.Finding), maxName)]}}
	}
	if r.Gap != "" {
		body["coverage_gaps"] = []string{r.Gap}
	}
	for {
		err := w.Main.Call(ctx, http.MethodPost, path+"/result", body, nil)
		answer := (*link.Error)(nil)
		if err == nil || ctx.Err() != nil || errors.As(err, &answer) && answer.Status < 500 && answer.Status != http.StatusTooManyRequests {
			return err
		}
		log.Warn("cannot send the result, trying again", "error", err)
		sleep(ctx, pause)
	}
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
