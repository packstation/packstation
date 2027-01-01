package cli

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"sync/atomic"
	"time"
)

const (
	publicPause = time.Hour
	publicRetry = time.Minute // the first time. A reverse proxy can start after Packstation.
	publicLimit = 5 * time.Second
)

// publicCertificate knows when the certificate at ui.publicUrl ends. It can be the one of a reverse proxy, so it is read from a
// connection.
type publicCertificate struct {
	address, host string
	end           atomic.Pointer[time.Time]
}

// newPublicCertificate returns nil if the address has no HTTPS.
func newPublicCertificate(address string) *publicCertificate {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil
	}
	return &publicCertificate{address: net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "443")), host: u.Hostname()}
}

// End returns zero if it is not known.
func (c *publicCertificate) End() time.Time {
	if end := c.end.Load(); end != nil {
		return *end
	}
	return time.Time{}
}

// watch reads the certificate once an hour, until ctx ends. Without an answer, the first attempts come sooner.
func (c *publicCertificate) watch(ctx context.Context, log *slog.Logger) {
	c.watchWith(ctx, log, c.read)
}

func (c *publicCertificate) watchWith(ctx context.Context, log *slog.Logger, read func(context.Context) (time.Time, error)) {
	known, retry := true, publicRetry
	for {
		end, err := read(ctx)
		if ctx.Err() != nil {
			return
		}
		pause := publicPause
		if err != nil {
			c.end.Store(nil)
			if known { // not each time
				log.Info("cannot read the public certificate for the statistics", "address", c.address, "error", err)
			}
			pause = retry
			retry = min(2*retry, publicPause)
		} else {
			c.end.Store(&end)
			retry = publicRetry
		}
		known = err == nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// read only makes the TLS handshake. It sends no request and uses nothing but the date, so the certificate does not have to be a
// trusted one.
func (c *publicCertificate) read(ctx context.Context) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, publicLimit)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: c.host, InsecureSkipVerify: true}} //nolint:gosec // see above
	conn, err := d.DialContext(ctx, "tcp", c.address)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close() //nolint:errcheck // nothing was sent
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return time.Time{}, errors.New("the server has sent no certificate")
	}
	return state.PeerCertificates[0].NotAfter, nil
}
