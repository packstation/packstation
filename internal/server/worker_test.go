package server

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podcd/packstation/internal/clamav"
	scan "github.com/podcd/packstation/internal/worker"
)

// scanner finds a virus in files that say so.
type scanner struct{}

func (scanner) Version(context.Context) (clamav.Version, error) {
	return clamav.Version{Engine: "1.5.5", Signatures: "28210", SignatureTime: time.Now()}, nil
}

func (scanner) Test(context.Context) error { return nil }

func (scanner) Scan(_ context.Context, file io.Reader, _ int64) (clamav.Result, error) {
	content, err := io.ReadAll(file)
	switch {
	case err != nil:
		return clamav.Result{}, &clamav.InputError{Err: err}
	case strings.HasPrefix(string(content), "virus"):
		return clamav.Result{Verdict: clamav.Malicious, Finding: "Eicar-Test-Signature"}, nil
	case strings.HasPrefix(string(content), "locked"):
		return clamav.Result{Verdict: clamav.Unknown, Finding: "Heuristics.Encrypted.Zip", Gap: "Encrypted content"}, nil
	case strings.HasPrefix(string(content), "broken"):
		return clamav.Result{}, clamav.ErrScanTime
	}
	return clamav.Result{Verdict: clamav.Clean}, nil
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
	w := &scan.Worker{Main: p.mustOpen(t.TempDir(), token), Engine: scanner{}, Parallel: 2, ScanTime: time.Minute, Version: "v1", Log: slog.New(slog.NewTextHandler(log, nil))}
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
