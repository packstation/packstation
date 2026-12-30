package worker

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/scanner"
)

func TestMetrics(t *testing.T) {
	fast(t)
	signatures := time.Now().Add(-time.Hour)
	var broken, undated atomic.Bool
	var verdict atomic.Value
	verdict.Store("CLEAN")
	f := &fake{content: []byte("a file")}
	f.scan = func(_ context.Context, file io.Reader) (scanner.Result, error) {
		_, _ = io.Copy(io.Discard, file)
		if verdict.Load() == "" {
			return scanner.Result{}, errors.New("engine error")
		}
		return scanner.Result{Verdict: verdict.Load().(string)}, nil
	}
	var w *Worker
	page := func() string { // a new handler each time, because one keeps its answer
		r := httptest.NewRecorder()
		metrics.Handler(func(_ context.Context, p *metrics.Page) { w.Metrics(p) }).ServeHTTP(r, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
		return r.Body.String()
	}
	want := func(when string, lines ...string) {
		t.Helper()
		got := page()
		for _, line := range lines {
			if there := strings.Contains(got, "\n"+strings.TrimPrefix(line, "no ")); there == strings.HasPrefix(line, "no ") {
				t.Errorf("%s: want %s in\n%s", when, line, got)
			}
		}
	}
	w = &Worker{Engine: f}
	want("before the start", `packstation_scans_total{scanner="clamav",verdict="CLEAN"} 0`, `packstation_scans_total{scanner="clamav",verdict="MALICIOUS"} 0`,
		`packstation_scans_total{scanner="clamav",verdict="SUSPICIOUS"} 0`, `packstation_scans_total{scanner="clamav",verdict="UNKNOWN"} 0`, `packstation_scans_total{scanner="clamav",verdict="UNSUPPORTED"} 0`,
		`packstation_scan_duration_seconds_count{scanner="clamav"} 0`, "no packstation_scanner_up", "no packstation_signature_age_seconds")

	_, stop := start(t, f, func(real *Worker) {
		real.Engine = dated{f, func() time.Time {
			if undated.Load() {
				return time.Time{}
			}
			return signatures
		}, &broken}
		w = real
	})
	until(t, "a test of the scanner", func() bool { asked, _, _ := f.count(); return asked > 0 })
	want("with a scanner", `packstation_scanner_up{scanner="clamav"} 1`, `packstation_signature_age_seconds{scanner="clamav"} 360`)

	for n, v := range []string{"CLEAN", "MALICIOUS", "CLEAN", ""} {
		verdict.Store(v)
		f.addJob("job", time.Hour)
		until(t, "a report", func() bool { _, _, calls := f.count(); return calls == n+1 })
	}
	until(t, "the last count", func() bool {
		return strings.Contains(page(), `packstation_scan_duration_seconds_count{scanner="clamav"} 3`)
	})
	want("after four scans", `packstation_scans_total{scanner="clamav",verdict="CLEAN"} 2`, `packstation_scans_total{scanner="clamav",verdict="MALICIOUS"} 1`,
		`packstation_scans_total{scanner="clamav",verdict="UNKNOWN"} 0`, `packstation_scan_duration_seconds_bucket{scanner="clamav",le="60"} 3`)

	undated.Store(true)
	until(t, "a version without a time", func() bool { return !strings.Contains(page(), "packstation_signature_age_seconds") })
	broken.Store(true)
	until(t, "a broken scanner", func() bool { return strings.Contains(page(), `packstation_scanner_up{scanner="clamav"} 0`) })
	stop()
}

// dated is the fake with another age of its signatures.
type dated struct {
	*fake
	time   func() time.Time
	broken *atomic.Bool
}

func (d dated) Version(ctx context.Context) (scanner.Version, error) {
	if d.broken.Load() {
		return scanner.Version{}, errors.New("connection refused")
	}
	v, err := d.fake.Version(ctx)
	v.SignatureTime = d.time()
	return v, err
}

// A scanner that does not answer must not hold up the metrics.
func TestMetricsWhileTheScannerHangs(t *testing.T) {
	fast(t)
	hangs, goOn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f := &fake{test: func() error { once.Do(func() { close(hangs) }); <-goOn; return errors.New("too late") }}
	var w *Worker
	_, stop := start(t, f, func(real *Worker) { w = real })
	<-hangs
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Metrics(&metrics.Page{})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the metrics wait for the scanner")
	}
	close(goOn)
	stop()
}
