package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestText(t *testing.T) {
	var scans Counter
	scans.Add(Labels("scanner", "b"), 0)
	scans.Add(Labels("scanner", "a"), 2)
	scans.Add(Labels("scanner", "a"), 1)
	var times Histogram
	for _, s := range []float64{0.5, 1, 30, 1201} {
		times.Observe(s)
	}
	var p Page
	p.Gauge("age_seconds", "How old it is.", Sample{Value: -1.5})
	p.Gauge("jobs", "Jobs.", Sample{Labels("kind", "scan", "scanner", "a\"\\\n"), 1e9}, Sample{Labels("kind", "release", "scanner", ""), 0})
	p.Gauge("nothing", "Not known.")
	p.Counter("scans_total", "Scans.", &scans)
	p.Counter("other_total", "None yet.", &Counter{})
	p.Histogram("scan_seconds", "Scan time.", &times, "scanner", "a")
	want := `# HELP age_seconds How old it is.
# TYPE age_seconds gauge
age_seconds -1.5
# HELP jobs Jobs.
# TYPE jobs gauge
jobs{kind="scan",scanner="a\"\\\n"} 1e+09
jobs{kind="release"} 0
# HELP scans_total Scans.
# TYPE scans_total counter
scans_total{scanner="a"} 3
scans_total{scanner="b"} 0
# HELP scan_seconds Scan time.
# TYPE scan_seconds histogram
scan_seconds_bucket{scanner="a",le="1"} 2
scan_seconds_bucket{scanner="a",le="10"} 2
scan_seconds_bucket{scanner="a",le="60"} 3
scan_seconds_bucket{scanner="a",le="300"} 3
scan_seconds_bucket{scanner="a",le="600"} 3
scan_seconds_bucket{scanner="a",le="1200"} 3
scan_seconds_bucket{scanner="a",le="+Inf"} 4
scan_seconds_sum{scanner="a"} 1232.5
scan_seconds_count{scanner="a"} 4
`
	if got := p.text.String(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func get(ctx context.Context, h http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, method, path, nil))
	return w
}

func TestOnlyMetrics(t *testing.T) {
	h := Handler(func(_ context.Context, p *Page) { p.Gauge("up", "Up.", Sample{Value: 1}) })
	w := get(t.Context(), h, "GET", "/metrics")
	if w.Code != http.StatusOK || !strings.HasSuffix(w.Body.String(), "\nup 1\n") || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	for _, r := range [][2]string{{"GET", "/"}, {"GET", "/metrics/x"}, {"GET", "/healthz"}, {"POST", "/metrics"}} {
		if w := get(t.Context(), h, r[0], r[1]); w.Code < 400 {
			t.Errorf("%s %s: %d", r[0], r[1], w.Code)
		}
	}
}

// However many ask, the values are read once in 10 seconds.
func TestReadOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reads := 0
		h := Handler(func(_ context.Context, p *Page) {
			reads++
			time.Sleep(time.Second)
			p.Gauge("reads", "Reads.", Sample{Value: float64(reads)})
		})
		for round, wait := range []time.Duration{0, 9 * time.Second, 1001 * time.Millisecond} {
			time.Sleep(wait)
			want := map[int]string{0: "reads 1\n", 1: "reads 1\n", 2: "reads 2\n"}[round]
			var all sync.WaitGroup
			for range 20 {
				all.Go(func() {
					if w := get(t.Context(), h, "GET", "/metrics"); !strings.HasSuffix(w.Body.String(), want) {
						t.Errorf("round %d: %s", round, w.Body)
					}
				})
			}
			all.Wait()
		}
	})
}

// A client that leaves must not make the values wrong for the next one, and a slow database must not keep everybody.
func TestTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ended error
		h := Handler(func(ctx context.Context, _ *Page) {
			<-ctx.Done()
			ended = ctx.Err()
		})
		gone, leave := context.WithTimeout(t.Context(), time.Second)
		defer leave()
		start := time.Now()
		get(gone, h, "GET", "/metrics")
		if d := time.Since(start); d != 5*time.Second || ended != context.DeadlineExceeded {
			t.Errorf("it ended after %v: %v", d, ended)
		}
	})
}
