// Package gate passes the connections of a worker on to Central Packstation, and to nothing else. TLS stays between the two:
// the gate has no key, and cannot read what it passes on.
package gate

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

// MaxConnections is how many connections are open at once. The next one waits.
const MaxConnections = 64

const connectTimeout = 10 * time.Second

// dialTarget looks the name up again for each connection. Without another setting, Go turns TCP keepalive on, here and for
// the connections that a listener accepts.
var dialTarget = func(ctx context.Context, target string) (net.Conn, error) {
	return (&net.Dialer{Timeout: connectTimeout}).DialContext(ctx, "tcp", target)
}

// Run connects each client of l to target, a host and a port, until ctx ends.
func Run(ctx context.Context, l net.Listener, target string, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	var open sync.WaitGroup
	defer open.Wait()
	defer cancel()
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	g := &gate{target: target, log: log}
	free := make(chan struct{}, MaxConnections)
	for {
		select {
		case free <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		client, err := l.Accept()
		if ctx.Err() != nil {
			if err == nil {
				_ = client.Close()
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("accept a connection: %w", err)
		}
		open.Go(func() {
			defer func() { <-free }()
			g.pass(ctx, client)
		})
	}
}

type gate struct {
	target string
	log    *slog.Logger

	mu   sync.Mutex
	away bool
}

// pass connects client to the target, and returns when both directions have ended.
func (g *gate) pass(ctx context.Context, client net.Conn) {
	defer client.Close() //nolint:errcheck // nothing is left to do
	central, err := dialTarget(ctx, g.target)
	if ctx.Err() == nil {
		g.report(err)
	}
	if err != nil {
		return
	}
	defer central.Close() //nolint:errcheck // nothing is left to do
	closeBoth := func() { _, _ = client.Close(), central.Close() }
	defer context.AfterFunc(ctx, closeBoth)()
	var both sync.WaitGroup
	for _, d := range []struct{ from, to net.Conn }{{client, central}, {central, client}} {
		both.Go(func() {
			// One side can close for writing and still wait for an answer.
			if _, err := io.Copy(d.to, d.from); err != nil || closeWrite(d.to) != nil {
				closeBoth()
			}
		})
	}
	both.Wait()
}

func closeWrite(c net.Conn) error { return c.(*net.TCPConn).CloseWrite() }

// report logs that Central Packstation is away or back, and not each connection.
func (g *gate) report(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case err != nil && !g.away:
		g.log.Error("Central Packstation is not reachable", "error", err)
	case err == nil && g.away:
		g.log.Info("Central Packstation is reachable again")
	}
	g.away = err != nil
}
