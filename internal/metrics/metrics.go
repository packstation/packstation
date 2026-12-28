// Package metrics shows the state of a process in the text format of Prometheus.
//
// Names and labels contain only fixed words and the names of scanners. Whoever reads the metrics needs no role, so they
// must not say anything about users or files.
package metrics

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	keep      = 10 * time.Second // how long an answer is used again, so that many requests cost no more than one
	timeLimit = 5 * time.Second  // to read all values. Prometheus waits 10 seconds.
)

// Handler answers GET /metrics with what write puts on the page, and nothing else.
func Handler(write func(context.Context, *Page)) http.Handler {
	var (
		turn = make(chan struct{}, 1) // whoever is in it can use the next two
		last Page
		read time.Time
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		select {
		case turn <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		if read.IsZero() || time.Since(read) >= keep {
			// Others wait for this answer too, so it does not end with the request.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), timeLimit)
			last = Page{}
			write(ctx, &last)
			cancel()
			read = time.Now()
		}
		text := last.text.Bytes()
		<-turn
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(text) // an error means that the client has left
	})
	return mux
}

// Page is the answer to one request.
type Page struct{ text bytes.Buffer }

// Sample is one value of a metric.
type Sample struct {
	Labels string // from Labels, or empty
	Value  float64
}

var escape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Labels takes names and values in turns. One without a value is left out.
func Labels(pairs ...string) string {
	var all []string
	for pair := range slices.Chunk(pairs, 2) {
		if pair[1] != "" {
			all = append(all, pair[0]+`="`+escape.Replace(pair[1])+`"`)
		}
	}
	if len(all) == 0 {
		return ""
	}
	return "{" + strings.Join(all, ",") + "}"
}

func (p *Page) head(name, kind, help string) {
	fmt.Fprintf(&p.text, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

func (p *Page) line(name, labels string, value float64) {
	fmt.Fprintf(&p.text, "%s%s %s\n", name, labels, number(value))
}

func number(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// Gauge adds a metric that can go up and down. Without a sample, it is left out: the value is not known.
func (p *Page) Gauge(name, help string, samples ...Sample) {
	if len(samples) == 0 {
		return
	}
	p.head(name, "gauge", help)
	for _, s := range samples {
		p.line(name, s.Labels, s.Value)
	}
}

// Counter adds a metric that only goes up. It begins at 0 with each start of the process.
func (p *Page) Counter(name, help string, c *Counter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.counts) == 0 {
		return
	}
	p.head(name, "counter", help)
	for _, labels := range slices.Sorted(maps.Keys(c.counts)) {
		p.line(name, labels, float64(c.counts[labels]))
	}
}

// Histogram adds a metric that says how many times were up to each limit. All its lines have these labels.
func (p *Page) Histogram(name, help string, h *Histogram, labels ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p.head(name, "histogram", help)
	for i, limit := range limits {
		p.line(name+"_bucket", Labels(append(slices.Clone(labels), "le", number(limit))...), float64(h.counts[i]))
	}
	p.line(name+"_bucket", Labels(append(slices.Clone(labels), "le", "+Inf")...), float64(h.count))
	p.line(name+"_sum", Labels(labels...), h.sum)
	p.line(name+"_count", Labels(labels...), float64(h.count))
}

// Counter counts what has happened, by labels.
type Counter struct {
	mu     sync.Mutex
	counts map[string]int
}

// Add adds n. With 0, the line is there before anything has happened, so Prometheus sees the first time as an increase.
func (c *Counter) Add(labels string, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = map[string]int{}
	}
	c.counts[labels] += n
}

// limits fit the time of a scan: from a small file to the longest that a worker waits.
var limits = [...]float64{1, 10, 60, 300, 600, 1200}

// Histogram counts times in seconds.
type Histogram struct {
	mu     sync.Mutex
	counts [len(limits)]int // of the values up to each limit
	count  int
	sum    float64
}

// Observe adds a time.
func (h *Histogram) Observe(v float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.count++
	h.sum += v
	for i, limit := range limits {
		if v <= limit {
			h.counts[i]++
		}
	}
}
