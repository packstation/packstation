package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// buffer is a log that can be read while the gate writes to it.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func listen(t *testing.T, address string) net.Listener {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// serve calls handle for each connection.
func serve(l net.Listener, handle func(*net.TCPConn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close() //nolint:errcheck // a test
			handle(c.(*net.TCPConn))
		}()
	}
}

// start runs a gate and returns its address, its log, and what ends it.
func start(t *testing.T, target string) (address string, log *buffer, stop func()) {
	t.Helper()
	l, log := listen(t, "127.0.0.1:0"), &buffer{}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- Run(ctx, l, target, slog.New(slog.NewTextHandler(log, nil))) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("the gate ends with %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the gate does not end")
		}
	})
	t.Cleanup(stop)
	return l.Addr().String(), log, stop
}

func dial(t *testing.T, address string) *net.TCPConn {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c.(*net.TCPConn)
}

// greeting returns what the other side sends before it closes the connection.
func greeting(t *testing.T, address string) string {
	t.Helper()
	got, _ := io.ReadAll(dial(t, address)) // the gate may reset the connection
	return string(got)
}

func says(text string) func(*net.TCPConn) {
	return func(c *net.TCPConn) { _, _ = io.WriteString(c, text) }
}

// The other side reads everything until the client closes for writing, and only then answers.
func TestLargeBodies(t *testing.T) {
	const size = 64 << 20
	sent := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{}).Read(sent)
	central := listen(t, "127.0.0.1:0")
	go serve(central, func(c *net.TCPConn) {
		got, err := io.ReadAll(c)
		if err != nil {
			t.Error(err)
		}
		sum := sha256.Sum256(got)
		_, _ = c.Write(append(sum[:], got...))
	})
	address, _, _ := start(t, central.Addr().String())
	c := dial(t, address)
	if _, err := c.Write(sent); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(sent)
	if !bytes.Equal(got, append(sum[:], sent...)) {
		t.Errorf("got %d bytes back, or others than the %d that were sent", len(got), size)
	}
}

// central answers and closes for writing first. What the client still sends arrives.
func TestCentralClosesFirst(t *testing.T) {
	central, got := listen(t, "127.0.0.1:0"), make(chan string, 1)
	go serve(central, func(c *net.TCPConn) {
		_, _ = io.WriteString(c, "bye")
		_ = c.CloseWrite()
		rest, _ := io.ReadAll(c)
		got <- string(rest)
	})
	address, _, _ := start(t, central.Addr().String())
	c := dial(t, address)
	if answer, err := io.ReadAll(c); err != nil || string(answer) != "bye" {
		t.Fatalf("got %q, %v", answer, err)
	}
	_, _ = io.WriteString(c, "the rest")
	_ = c.CloseWrite()
	select {
	case rest := <-got:
		if rest != "the rest" {
			t.Errorf("central got %q", rest)
		}
	case <-time.After(5 * time.Second):
		t.Error("central got nothing")
	}
}

func TestCentralAway(t *testing.T) {
	central := listen(t, "127.0.0.1:0")
	target := central.Addr().String()
	_ = central.Close()
	address, log, _ := start(t, target)
	for round := range 2 {
		for range 3 {
			if got := greeting(t, address); got != "" {
				t.Errorf("without central, the client gets %q", got)
			}
		}
		if n := strings.Count(log.String(), "refused"); n != round+1 {
			t.Errorf("%d lines about central after it went away %d times:\n%s", n, round+1, log)
		}
		central = listen(t, target)
		go serve(central, says("central"))
		for range 2 {
			if got := greeting(t, address); got != "central" {
				t.Errorf("central is back, and the client gets %q", got)
			}
		}
		if n := strings.Count(log.String(), "reachable again"); n != round+1 {
			t.Errorf("%d lines that central is back after %d times:\n%s", n, round+1, log)
		}
		_ = central.Close()
	}
}

// The name is looked up for each connection.
func TestCentralMoves(t *testing.T) {
	first, second := listen(t, "127.0.0.1:0"), listen(t, "127.0.0.2:0")
	go serve(first, says("first"))
	go serve(second, says("second"))
	var now atomic.Pointer[string]
	original := dialTarget
	t.Cleanup(func() { dialTarget = original })
	dialTarget = func(ctx context.Context, target string) (net.Conn, error) {
		if target != "central.test:9443" {
			t.Errorf("the gate connects to %s", target)
		}
		return original(ctx, *now.Load())
	}
	address, _, stop := start(t, "central.test:9443")
	for want, l := range map[string]net.Listener{"first": first, "second": second} {
		a := l.Addr().String()
		now.Store(&a)
		if got := greeting(t, address); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	stop() // before dialTarget changes back
}

func TestLimit(t *testing.T) {
	central := listen(t, "127.0.0.1:0")
	var open, most atomic.Int32
	go serve(central, func(c *net.TCPConn) {
		n := open.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		_, _ = io.WriteString(c, "x")
		_, _ = io.Copy(io.Discard, c)
		open.Add(-1)
	})
	address, _, _ := start(t, central.Addr().String())
	served := func(c net.Conn, wait time.Duration) bool {
		_ = c.SetReadDeadline(time.Now().Add(wait))
		_, err := io.ReadFull(c, make([]byte, 1))
		return err == nil
	}
	var clients []*net.TCPConn
	for range MaxConnections {
		c := dial(t, address)
		if !served(c, 10*time.Second) {
			t.Fatalf("connection %d is not served", len(clients)+1)
		}
		clients = append(clients, c)
	}
	late := dial(t, address)
	if served(late, 300*time.Millisecond) {
		t.Error("one connection too many is served")
	}
	_ = clients[0].Close()
	if !served(late, 10*time.Second) {
		t.Error("the next connection is not served after one has ended")
	}
	if n := most.Load(); n != MaxConnections {
		t.Errorf("central had %d connections at once", n)
	}
}

func TestStopWithOpenConnections(t *testing.T) {
	central := listen(t, "127.0.0.1:0")
	go serve(central, func(c *net.TCPConn) {
		_, _ = io.WriteString(c, "x")
		_, _ = io.Copy(io.Discard, c)
	})
	address, _, stop := start(t, central.Addr().String())
	c := dial(t, address)
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("the connection is still open")
	}
}
