package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/scanner"
	scan "github.com/packstation/packstation/internal/worker"
)

// engine finds a virus in files that say so.
type engine struct{}

func (engine) Name() string { return "clamav" }

func (engine) Version(context.Context) (scanner.Version, error) {
	return scanner.Version{Engine: "1.5.5", Signatures: "28210", SignatureTime: time.Now()}, nil
}

func (engine) Test(context.Context) (scanner.Tested, error) {
	return scanner.Tested{Malware: true}, nil
}

func (engine) Check(context.Context) (scanner.Tested, error) {
	return scanner.Tested{Malware: true}, nil
}

func (engine) Scan(_ context.Context, file io.Reader, _ int64) (scanner.Result, error) {
	content, err := io.ReadAll(file)
	switch {
	case err != nil:
		return scanner.Result{}, &scanner.InputError{Err: err}
	case strings.HasPrefix(string(content), "virus"):
		return scanner.Result{Verdict: scanner.Malicious, Findings: []scanner.Finding{{Type: scanner.Malware, Name: "Eicar-Test-Signature"}}}, nil
	case strings.HasPrefix(string(content), "locked"):
		return scanner.Result{Verdict: scanner.Unknown, Findings: []scanner.Finding{{Type: scanner.Malware, Name: "Heuristics.Encrypted.Zip"}}, Gaps: []string{"Encrypted content"}}, nil
	case strings.HasPrefix(string(content), "marked"):
		return scanner.Result{Verdict: scanner.Suspicious, Findings: []scanner.Finding{{Type: "export-control", Name: "Project list"}}}, nil
	case strings.HasPrefix(string(content), "installer"):
		return scanner.Result{Verdict: scanner.Unsupported, Gaps: []string{"Windows installer"}}, nil
	case strings.HasPrefix(string(content), "broken"):
		return scanner.Result{}, &scanner.TimeError{Err: errors.New("the time is over")}
	}
	return scanner.Result{Verdict: scanner.Clean}, nil
}

// The worker against the real port: every request and answer is also compared with the contract.
func TestWorkerOnThePort(t *testing.T) {
	p := newPort(t)
	_, token := newWorker(t, p.public, "scan-1")
	files := map[string]string{ // content and the state it leads to
		"text": "PENDING_RELEASE", "virus": "REJECTED", "locked": "REJECTED", "marked": "REJECTED", "installer": "REJECTED",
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
	for content, want := range map[string]string{"virus": "MALICIOUS malware {}", "marked": "SUSPICIOUS export-control {}", "installer": `UNSUPPORTED {"Windows installer"}`} {
		var got string
		if err := p.db.QueryRow(t.Context(), "SELECT concat_ws(' ', e.verdict, e.findings->0->>'type', e.coverage_gaps) FROM evidence e JOIN jobs j ON j.id = e.job_id WHERE j.submission_id = $1", ids[content]).Scan(&got); err != nil || got != want {
			t.Errorf("%s: stored is %q, %v, want %q", content, got, err, want)
		}
	}
	p.state(broken, "INSPECTION_FAILED") // after three attempts
	var finds bool
	if err := p.db.QueryRow(t.Context(), "SELECT said->'clamav'->'finds_malware' = 'true' FROM components").Scan(&finds); err != nil || !finds {
		t.Errorf("finds malware: %v, %v", finds, err)
	}
	var reason string
	if err := p.db.QueryRow(t.Context(), "SELECT error FROM jobs WHERE submission_id = $1", broken).Scan(&reason); err != nil || reason != "The scan took too long." {
		t.Errorf("%q, %v", reason, err)
	}
}
