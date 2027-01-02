package directory_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/packstation/packstation/internal/directory"
)

const domain = "dc.example.test"

// names starts a name server that knows only domain, and uses it until the end of the test. The first questions get no answer.
func names(t *testing.T, lost int32, addresses ...string) {
	t.Helper()
	l, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var questions atomic.Int32
	go func() {
		defer close(done)
		for b := make([]byte, 1500); ; {
			n, from, err := l.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if questions.Add(1) <= lost || m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			m.Response, m.Additionals = true, nil
			if q := m.Questions[0]; q.Type == dnsmessage.TypeA && q.Name.String() == domain+"." {
				for _, a := range addresses {
					m.Answers = append(m.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(a).As4()},
					})
				}
			}
			if answer, err := m.Pack(); err == nil {
				_, _ = l.WriteTo(answer, from)
			}
		}
	}()
	before, direct := net.DefaultResolver, net.Dialer{Resolver: new(net.Resolver)} // A lookup can run longer than its test, and must not read the default one.
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return direct.DialContext(ctx, "udp", l.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = before; _ = l.Close(); <-done })
}

// named returns a server whose address has the name domain.
func named(t *testing.T) (s *server, port string) {
	t.Helper()
	s = serve(t, "ldaps", domain)
	port = s.address[strings.LastIndex(s.address, ":")+1:]
	s.address = "ldaps://" + domain + ":" + port
	return s, port
}

// full listens on an address that answers no new connection, like a server that is down.
func full(t *testing.T, address string) string {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	raw, err := l.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) { err = syscall.Listen(int(fd), 0) }); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	c, err := new(net.Dialer).DialContext(t.Context(), "tcp", l.Addr().String()) // the only one that has a place
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return l.Addr().String()
}

func TestALostAnswerOfTheNameServer(t *testing.T) {
	directory.SetConnectTimeout(t, time.Second)
	s, _ := named(t)
	names(t, 1, "127.0.0.1")
	if _, err := open(t, nil, s).Find(t.Context(), "jane"); err != nil {
		t.Error(err)
	}
}

// The start and packstation grant ask all servers, and have the time of three.
func TestTwoOfThreeServersAreDown(t *testing.T) {
	directory.SetConnectTimeout(t, time.Second)
	s, _ := named(t)
	names(t, 0, "127.0.0.1")
	d := open(t, func(c *directory.Settings) {
		c.Addresses = []string{"ldaps://" + full(t, "127.0.0.1:0"), "ldaps://" + full(t, "127.0.0.1:0"), s.address}
	}, s)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if found, silent, err := d.Identities(ctx); err != nil || len(found) != 1 || len(silent) != 2 {
		t.Error(found, silent, err)
	}
}

// The name of a domain often has the addresses of all domain controllers. One that is down must not use up the time of the others.
func TestANameWithSeveralAddresses(t *testing.T) {
	s, port := named(t)
	full(t, "127.0.0.2:"+port)
	names(t, 0, "127.0.0.2", "127.0.0.1")
	if _, err := open(t, nil, s).Find(t.Context(), "jane"); err != nil {
		t.Error(err)
	}
}
