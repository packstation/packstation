package server

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/clamav"
	"github.com/packstation/packstation/internal/scanner"
	scan "github.com/packstation/packstation/internal/worker"
)

// engine finds a virus in files that say so.
type engine struct{}

func (engine) Name() string { return "clamav" }

func (engine) Version(context.Context) (scanner.Version, error) {
	return scanner.Version{Engine: "1.5.5", Signatures: "28210", SignatureTime: time.Now()}, nil
}

func (engine) Test(context.Context) error { return nil }

func (engine) Check(context.Context) error { return nil }

func (engine) Scan(_ context.Context, file io.Reader, _ int64) (scanner.Result, error) {
	content, err := io.ReadAll(file)
	switch {
	case err != nil:
		return scanner.Result{}, &scanner.InputError{Err: err}
	case strings.HasPrefix(string(content), "virus"):
		return scanner.Result{Verdict: scanner.Malicious, Findings: []string{"Eicar-Test-Signature"}}, nil
	case strings.HasPrefix(string(content), "locked"):
		return scanner.Result{Verdict: scanner.Unknown, Findings: []string{"Heuristics.Encrypted.Zip"}, Gaps: []string{"Encrypted content"}}, nil
	case strings.HasPrefix(string(content), "broken"):
		return scanner.Result{}, clamav.ErrScanTime
	}
	return scanner.Result{Verdict: scanner.Clean}, nil
}

// The worker against the real port: every request and answer is also compared with the contract.
func TestWorkerOnThePort(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	files := map[string]string{ // content and the state it leads to
		"text": "PENDING_RELEASE", "virus": "REJECTED", "locked": "REJECTED",
		strings.Repeat("large ", 1<<20): "PENDING_RELEASE", "": "PENDING_RELEASE",
	}
	ids := map[string]string{}
	for content := range files {
		ids[content] = p.file([]byte(content), "clamav")
	}
	broken := p.file([]byte("broken"), "clamav")

	log := &lockedBuffer{}
	w := &scan.Worker{Central: p.mustOpen(t.TempDir(), token), Engine: engine{}, Parallel: 2, Version: "v1", Log: slog.New(slog.NewTextHandler(log, nil))}
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { w.Run(ctx) })
	defer running.Wait()
	defer cancel()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var open int
		if err := p.db.QueryRow(t.Context(), "SELECT count(*) FROM jobs WHERE status IN ('waiting', 'running')").Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d jobs are left: %s", open, log)
		}
	}
	for content, want := range files {
		p.state(ids[content], want)
	}
	p.state(broken, "INSPECTION_FAILED") // after three attempts
	var reason string
	if err := p.db.QueryRow(t.Context(), "SELECT error FROM jobs WHERE submission_id = $1", broken).Scan(&reason); err != nil || reason != "The scan took too long." {
		t.Errorf("%q, %v", reason, err)
	}
}
