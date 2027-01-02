package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/inspection"
	"github.com/packstation/packstation/internal/policy"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/scanner"
	"github.com/packstation/packstation/internal/storage"
)

const (
	filePart     = 1 << 20
	maxDownloads = 16          // of one component at the same time: each one keeps a part and an open file
	partTimeout  = time.Minute // for one part of a file, so that a worker that stops reading does not keep the file open

	maxFindings    = 100
	maxFindingCode = 200
	maxFindingType = 50
	maxSummary     = 500
	maxVersion     = 100
	// clockSkew is how far signatures can be from the future: the scanner does not name the time zone of their date.
	clockSkew = 24 * time.Hour
)

// takeJob gives a worker the next scan, for its scanners that are ready.
func (a *internal) takeJob(w http.ResponseWriter, r *http.Request, p peer) error {
	var in struct {
		Scanners []struct {
			Name string `json:"name"`
			component.Said
		} `json:"scanners"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if len(in.Scanners) == 0 {
		return invalid(field{"scanners", "Name at least one scanner."})
	}
	said := map[string]component.Said{} // what is left out counts as not ready
	for _, s := range in.Scanners {
		said[s.Name] = s.Said
		if !slices.Contains(p.Scanners, s.Name) {
			if err := a.refuseComponent(r.Context(), p, audit.Event{Action: "job.take", Reason: "not registered for a scanner"}); err != nil {
				return err
			}
			return &problem{status: http.StatusForbidden, code: "forbidden", message: "This worker is not registered for one of the scanners."}
		}
	}
	if err := r.Context().Err(); err != nil {
		return err // the worker has gone, and a job for it would lose an attempt
	}
	ctx, cancel := a.working(r)
	defer cancel()
	if err := component.Say(ctx, a.DB, p.ID, said); err != nil {
		return err
	}
	rules, now, err := policy.Now(ctx, a.DB)
	if err != nil {
		return err
	}
	// An evaluation checks the age of the signatures again: this only prevents scans that would not count, and that would use
	// up the attempts of a file.
	var ready []string
	for name, s := range said {
		if rules.ScannerState(name, s.Works, s.Signatures, now) == policy.ScannerReady {
			ready = append(ready, name)
		}
	}
	j, err := a.jobs.TakeScan(ctx, ready, p.source)
	if errors.Is(err, queue.ErrEmpty) {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	if err != nil {
		return err
	}
	o, err := a.jobs.Object(ctx, j.Hold)
	if err != nil {
		return a.lost(r, p, err)
	}
	write(w, http.StatusOK, struct {
		ID      string    `json:"job_id"`
		Attempt int       `json:"attempt"`
		Scanner string    `json:"scanner"`
		Digest  string    `json:"digest"`
		Bytes   int64     `json:"bytes"`
		Until   time.Time `json:"held_until"`
		Seconds int64     `json:"seconds_left"`
	}{j.Job, j.Attempt, j.Scanner, o.Digest, o.Bytes, j.Until, int64(a.maxScanTime.Seconds())})
	return nil
}

// working is for changes that go on when the worker hangs up: ending them early costs the connection to the database.
func (a *internal) working(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), signInTimeout)
}

// hold is what the path says. The holder is always the component that asks.
func hold(r *http.Request, p peer) (queue.Hold, error) {
	n, err := strconv.ParseUint(r.PathValue("attempt"), 10, 31)
	if err != nil {
		return queue.Hold{}, &problem{status: http.StatusNotFound, code: "not_found", message: "There is nothing at this address."}
	}
	return queue.Hold{Job: r.PathValue("id"), Holder: p.ID, Attempt: int(n)}, nil
}

// lost answers a worker that does not hold the job. That is normal after an interruption, but it is also what a worker
// gets that tries the job of another one.
func (a *internal) lost(r *http.Request, p peer, err error) error {
	if !errors.Is(err, queue.ErrNotHeld) {
		return err
	}
	a.components.warn("a worker does not hold the job", "component_id", p.ID, "job_id", r.PathValue("id"), "attempt", r.PathValue("attempt"),
		"path", r.Pattern, "correlation_id", p.source.CorrelationID)
	return &problem{status: http.StatusConflict, code: "not_held", message: "This worker does not hold the job, or not any more."}
}

func (a *internal) extendJob(w http.ResponseWriter, r *http.Request, p peer) error {
	h, err := hold(r, p)
	if err != nil {
		return err
	}
	ctx, cancel := a.working(r)
	defer cancel()
	until, err := a.jobs.Extend(ctx, h)
	if err != nil {
		return a.lost(r, p, err)
	}
	write(w, http.StatusOK, map[string]time.Time{"held_until": until})
	return nil
}

func (a *internal) failJob(w http.ResponseWriter, r *http.Request, p peer) error {
	h, err := hold(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Message string `json:"message"`
	}
	if _, err := decode(w, r, &in); err != nil {
		return err
	}
	if in.Message == "" || !readable(in.Message, maxSummary) {
		return invalid(field{"message", fmt.Sprintf("Say what went wrong in 1 to %d characters.", maxSummary)})
	}
	ctx, cancel := a.working(r)
	defer cancel()
	final, err := a.jobs.Fail(ctx, h, in.Message, p.source)
	if err != nil {
		return a.lost(r, p, err)
	}
	a.Log.Warn("a scan failed", "component_id", p.ID, "job_id", h.Job, "attempt", h.Attempt, "last_attempt", final, "message", in.Message)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *internal) returnJob(w http.ResponseWriter, r *http.Request, p peer) error {
	h, err := hold(r, p)
	if err != nil {
		return err
	}
	var in struct {
		ScannerStopped bool `json:"scanner_stopped"`
	}
	if r.ContentLength != 0 {
		if _, err := decode(w, r, &in); err != nil {
			return err
		}
	}
	ctx, cancel := a.working(r)
	defer cancel()
	if in.ScannerStopped {
		submission, final, err := a.jobs.Stopped(ctx, h, p.source)
		if err != nil {
			return a.lost(r, p, err)
		}
		a.Log.Warn("the scanner stopped during a scan", "component_id", p.ID, "submission_id", submission, "job_id", h.Job, "attempt", h.Attempt, "last_attempt", final)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	if err := a.jobs.Return(ctx, h, p.source); err != nil {
		return a.lost(r, p, err)
	}
	a.Log.Info("a worker gave a scan back", "component_id", p.ID, "job_id", h.Job, "attempt", h.Attempt)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *internal) finishJob(w http.ResponseWriter, r *http.Request, p peer) error {
	h, err := hold(r, p)
	if err != nil {
		return err
	}
	var in struct {
		Verdict          string               `json:"verdict"`
		Findings         []inspection.Finding `json:"findings"`
		CoverageGaps     []string             `json:"coverage_gaps"`
		Digest           string               `json:"digest"`
		Bytes            int64                `json:"bytes"`
		AdapterVersion   string               `json:"adapter_version"`
		EngineVersion    string               `json:"engine_version"`
		SignatureVersion string               `json:"signature_version"`
		SignatureTime    *time.Time           `json:"signature_time"`
	}
	if _, err := decodeUpTo(256<<10, w, r, &in); err != nil {
		return err
	}
	for i := range in.Findings { // a worker from before there were other types does not send it
		in.Findings[i].Type = cmp.Or(in.Findings[i].Type, scanner.Malware)
	}
	report := inspection.Report(in)
	if wrong := wrongIn(report); len(wrong) > 0 {
		return invalid(wrong...)
	}
	ctx, cancel := a.working(r)
	defer cancel()
	err = a.inspections.Submit(ctx, h, report, p.source)
	if errors.Is(err, inspection.ErrOtherFile) {
		a.Log.Error("a worker sent a result about another file", "component_id", p.ID, "job_id", h.Job, "attempt", h.Attempt, "correlation_id", p.source.CorrelationID)
		return invalid(field{"digest", "This is not the file of the job. The attempt has failed."})
	}
	if err != nil {
		return a.lost(r, p, err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// verdicts are all results that a scan can have, and verdictNames is for messages.
var verdicts = []string{"CLEAN", "MALICIOUS", "SUSPICIOUS", "UNKNOWN", "UNSUPPORTED"}

const verdictNames = "CLEAN, MALICIOUS, SUSPICIOUS, UNKNOWN or UNSUPPORTED"

// wrongIn checks what a worker sends. It can come from a scanner that a file has taken over.
func wrongIn(r inspection.Report) (wrong []field) {
	no := func(is bool, name, message string) {
		if is {
			wrong = append(wrong, field{name, message})
		}
	}
	no(!slices.Contains(verdicts, r.Verdict), "verdict", "Must be "+verdictNames+".")
	no(len(r.Findings) > maxFindings, "findings", fmt.Sprintf("There can be at most %d.", maxFindings))
	no(slices.ContainsFunc(r.Findings, func(f inspection.Finding) bool {
		return f.Code == "" || !readable(f.Code, maxFindingCode) || !readable(f.Summary, maxSummary)
	}), "findings", fmt.Sprintf("Each one needs a code of 1 to %d characters, and a summary can have %d.", maxFindingCode, maxSummary))
	no(slices.ContainsFunc(r.Findings, func(f inspection.Finding) bool { return !readable(f.Type, maxFindingType) }), "findings", fmt.Sprintf("A type can have %d characters.", maxFindingType))
	no(len(r.CoverageGaps) > maxFindings || slices.ContainsFunc(r.CoverageGaps, func(g string) bool { return g == "" || !readable(g, maxFindingCode) }),
		"coverage_gaps", fmt.Sprintf("There can be at most %d, each with 1 to %d characters.", maxFindings, maxFindingCode))
	no(r.Verdict == "CLEAN" && len(r.Findings)+len(r.CoverageGaps) > 0, "verdict", "A file with findings or coverage gaps is not CLEAN.")
	no(r.Verdict == "UNSUPPORTED" && (len(r.Findings) > 0 || len(r.CoverageGaps) == 0), "verdict", "UNSUPPORTED needs a coverage gap and has no findings.")
	no(!sha256Pattern.MatchString(r.Digest), "digest", "Must be a SHA-256 with 64 hexadecimal digits in lower case.")
	no(r.Bytes < 0, "bytes", "Cannot be negative.")
	no(r.AdapterVersion == "" || !readable(r.AdapterVersion, maxVersion), "adapter_version", fmt.Sprintf("Must have 1 to %d characters.", maxVersion))
	no(!readable(r.EngineVersion, maxVersion), "engine_version", fmt.Sprintf("Can have %d characters.", maxVersion))
	no(!readable(r.SignatureVersion, maxVersion), "signature_version", fmt.Sprintf("Can have %d characters.", maxVersion))
	no(r.SignatureTime != nil && r.SignatureTime.After(time.Now().Add(clockSkew)), "signature_time", "Is in the future.")
	no(r.SignatureTime != nil && r.SignatureTime.UTC().Year() < 2000, "signature_time", "Is before the year 2000.") // no answer can contain a year below 0
	return wrong
}

func readable(s string, longest int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= longest && !slices.ContainsFunc([]rune(s), func(c rune) bool { return !unicode.IsPrint(c) })
}

// readFile sends the file of a job, once at a time, so that a worker cannot open any number of files. It checks the
// bytes on the way: the stored file could have changed since the upload.
func (a *internal) readFile(w http.ResponseWriter, r *http.Request, p peer) error {
	h, err := hold(r, p)
	if err != nil {
		return err
	}
	ctx, cancel := a.working(r)
	defer cancel()
	o, err := a.jobs.Object(ctx, h)
	if err != nil {
		return a.lost(r, p, err)
	}
	if _, running := a.running.LoadOrStore(h, nil); running {
		w.Header().Set("Retry-After", "1")
		return &problem{status: http.StatusTooManyRequests, code: "too_many_attempts", message: "This file is already being sent."}
	}
	defer a.running.Delete(h)
	// A worker can end a job and take the next one while its download goes on, so the limit is for all of them.
	if !a.downloads.start(p.ID) {
		w.Header().Set("Retry-After", "1")
		return &problem{status: http.StatusTooManyRequests, code: "too_many_attempts", message: fmt.Sprintf("This worker already reads %d files.", maxDownloads)}
	}
	defer a.downloads.end(p.ID)
	// After this time the worker has lost the job in any case.
	end := time.Now().Add(a.maxScanTime)
	reading, stop := context.WithDeadline(r.Context(), end)
	defer stop()
	about := []any{"storage_key", o.Key, "job_id", h.Job, "attempt", h.Attempt, "correlation_id", p.source.CorrelationID}

	file, err := a.store.Open(reading, o.Key)
	if errors.Is(err, storage.ErrNotFound) {
		if err := a.failFor(r, p, h, "The stored file is missing."); err != nil {
			return a.lost(r, p, err) // for example cancelled, and then the file can be gone
		}
		a.storage.write(slog.LevelError, "a file in quarantine is missing: check that its volume is mounted and that the storage settings are right", about...)
		return &problem{status: http.StatusConflict, code: "not_held", message: "The stored file is missing. The attempt has failed."}
	}
	if err != nil {
		a.storage.write(slog.LevelError, "cannot read a file in quarantine", append(about, "error", err)...)
		return unavailable()
	}
	defer file.Close() //nolint:errcheck // it was only read

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(o.Bytes, 10))
	sum := sha256.New()
	buf := make([]byte, filePart)
	checked := time.Now()
	for left := o.Bytes; ; {
		part := buf[:min(left, filePart)]
		_, err := io.ReadFull(stored{reading, file}, part)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			if reading.Err() == nil {
				a.storage.write(slog.LevelError, "cannot read a file in quarantine", append(about, "error", err)...)
			}
			panic(http.ErrAbortHandler) // the worker must not take what it has for the whole file
		}
		left -= int64(len(part))
		sum.Write(part)
		if err != nil || left == 0 && (hex.EncodeToString(sum.Sum(nil)) != o.Digest || more(file)) {
			// Before the last part goes out, so the worker never has all of it. A faulty storage or a proxy in front of
			// it can be the reason, so this does not reject the file.
			a.storage.write(slog.LevelError, "a file in quarantine is not the one that was uploaded: check the storage", about...)
			if err := a.failFor(r, p, h, "The stored file has changed."); err != nil && !errors.Is(err, queue.ErrNotHeld) {
				a.Log.Error("cannot end a scan", "job_id", h.Job, "error", err)
			}
			panic(http.ErrAbortHandler)
		}
		if left == 0 || time.Since(checked) >= a.checkEvery {
			a.mustHold(r, p, h)
			checked = time.Now()
		}
		_ = http.NewResponseController(w).SetWriteDeadline(earlier(time.Now().Add(partTimeout), end)) // fails only in tests without a connection
		if _, err := w.Write(part); err != nil || left == 0 {
			return nil //nolint:nilerr // the worker has the file, or it has gone
		}
	}
}

// failFor ends an attempt because of the storage. Its time starts now: the storage can have needed long.
func (a *internal) failFor(r *http.Request, p peer, h queue.Hold, message string) error {
	ctx, cancel := a.working(r)
	defer cancel()
	_, err := a.jobs.Fail(ctx, h, message, p.source)
	return err
}

// mustHold ends a download if the job was cancelled, has expired or is done, or if the worker was removed.
func (a *internal) mustHold(r *http.Request, p peer, h queue.Hold) {
	ctx, cancel := a.working(r)
	defer cancel()
	is, err := a.jobs.Held(ctx, h)
	if err == nil && is {
		return
	}
	if err != nil {
		a.components.warn("cannot check who holds a job, so its download ends", "component_id", p.ID, "job_id", h.Job, "error", err)
	} else {
		a.components.warn("a download ends, because the worker does not hold the job any more", "component_id", p.ID, "job_id", h.Job, "attempt", h.Attempt)
	}
	panic(http.ErrAbortHandler)
}

// stored reads a stored file. A lost connection to the storage also gives io.ErrUnexpectedEOF, and io.ReadFull gives
// that for a file that is too short. Only the second one is a changed file and fails the attempt.
type stored struct {
	ctx context.Context
	io.Reader
}

func (s stored) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := s.Reader.Read(p)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = fmt.Errorf("the connection to the storage was lost: %v", err) //nolint:errorlint // it must not match any more
	}
	return n, err
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// downloads counts the running downloads of each component.
type downloads struct {
	mu sync.Mutex
	of map[string]int
}

func (d *downloads) start(component string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.of == nil {
		d.of = map[string]int{}
	}
	if d.of[component] == maxDownloads {
		return false
	}
	d.of[component]++
	return true
}

func (d *downloads) end(component string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.of[component]--; d.of[component] == 0 {
		delete(d.of, component)
	}
}

func more(r io.Reader) bool {
	n, _ := io.ReadFull(r, make([]byte, 1))
	return n > 0
}
