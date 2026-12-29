package s3

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"
)

// HTTP_PROXY and HTTPS_PROXY are for other connections. Go reads them once, so this needs a process of its own.
func TestNoProxy(t *testing.T) {
	const child = "PACKSTATION_TEST_NO_PROXY"
	if os.Getenv(child) != "" {
		control, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://control.example.org/", nil) // the variable works
		if err != nil {
			t.Fatal(err)
		}
		if a, err := http.DefaultClient.Do(control); err == nil {
			_ = a.Body.Close()
		}
		for _, scheme := range []string{"http", "https"} {
			s, err := New(Config{Endpoint: scheme + "://s3.invalid", Bucket: "bucket", AccessKey: "a", SecretKey: "s"})
			if err != nil {
				t.Fatal(err)
			}
			// Without a proxy, the client looks for the server itself. There is none, so it tries until it is stopped.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			direct := false
			ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{DNSStart: func(i httptrace.DNSStartInfo) {
				direct = i.Host == "s3.invalid"
				cancel()
			}})
			if err := s.Check(ctx); err == nil || !direct {
				t.Errorf("%s: it has not looked for the server: %v", scheme, err)
			}
			cancel()
		}
		return
	}
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.Host)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	c := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNoProxy$") // #nosec G204 G702 -- this test
	c.Env = append(os.Environ(), child+"=1", "HTTP_PROXY="+proxy.URL, "HTTPS_PROXY="+proxy.URL, "NO_PROXY=")
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if !slices.Equal(seen, []string{"GET control.example.org"}) {
		t.Errorf("the proxy has seen %q", seen)
	}
}
