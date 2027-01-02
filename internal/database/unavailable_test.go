package database

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnavailable(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"conn eof", fmt.Errorf("query: %w", &connError{io.ErrUnexpectedEOF}), true},
		{"conn reset", fmt.Errorf("query: %w", &connError{reset}), true},
		{"connect", fmt.Errorf("open: %w", &pgconn.ConnectError{Config: &pgconn.Config{}}), true},
		{"closed", fmt.Errorf("exec: %w", pgconn.ErrConnClosed), true},
		{"deadline", fmt.Errorf("acquire: %w", context.DeadlineExceeded), true},
		{"pg 57P01", fmt.Errorf("query: %w", &pgconn.PgError{Code: "57P01"}), true},
		{"pg 57014", fmt.Errorf("query: %w", &pgconn.PgError{Code: "57014"}), true},
		{"pg 53300", fmt.Errorf("query: %w", &pgconn.PgError{Code: "53300"}), true},
		{"pg 08006", fmt.Errorf("query: %w", &pgconn.PgError{Code: "08006"}), true},
		{"nil", nil, false},
		{"eof", io.EOF, false},
		{"unexpected eof", io.ErrUnexpectedEOF, false},
		{"net reset", reset, false},
		{"canceled", context.Canceled, false},
		{"wrapped cancel", fmt.Errorf("query: %w", context.Canceled), false},
		{"pg 23505", &pgconn.PgError{Code: "23505"}, false},
		{"pg 42501", &pgconn.PgError{Code: "42501"}, false},
		{"other", errors.New("x"), false},
	} {
		if got := Unavailable(tt.err); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestMarkedConn(t *testing.T) {
	// Plain connection: EOF and write failure are marked; a deadline timeout is left unwrapped.
	c, s := net.Pipe()
	mc := markedConn{c}
	go func() {
		_, _ = s.Write([]byte("hi"))
		_ = s.Close()
	}()
	buf := make([]byte, 8)
	n, err := mc.Read(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("first read: got %q, %v", buf[:n], err)
	}
	if _, err := mc.Read(buf); !Unavailable(err) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("after close: got %v, want marked unexpected EOF", err)
	}
	if _, err := mc.Write([]byte("x")); !Unavailable(err) {
		t.Errorf("write after close: got %v, want unavailable", err)
	}
	_ = mc.Close()

	c2, s2 := net.Pipe()
	defer func() { _ = c2.Close(); _ = s2.Close() }()
	mc2 := markedConn{c2}
	if err := mc2.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = mc2.Read(buf)
	var netErr net.Error
	var broken *connError
	if !errors.As(err, &netErr) || !netErr.Timeout() || errors.As(err, &broken) {
		t.Errorf("timeout: got %v, want unwrapped net.Error timeout", err)
	}

	// Below TLS: abrupt close survives crypto/tls, a read timeout keeps the session alive,
	// and an orderly close_notify stays a bare io.EOF.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"db"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	serverCfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	clientCfg := &tls.Config{ServerName: "db", RootCAs: roots, MinVersion: tls.VersionTLS12}

	tlsPair := func() (client, server *tls.Conn, rawServer net.Conn) {
		t.Helper()
		rc, rs := net.Pipe()
		client = tls.Client(markedConn{rc}, clientCfg)
		server = tls.Server(rs, serverCfg)
		done := make(chan error, 1)
		go func() { done <- server.HandshakeContext(t.Context()) }()
		if err := client.HandshakeContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rc.Close(); _ = rs.Close() })
		return client, server, rs
	}

	client, server, raw := tlsPair()
	if err := client.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(buf); !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("tls timeout: got %v", err)
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = server.Write([]byte("ok")) }()
	n, err = client.Read(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("tls read after timeout: got %q, %v", buf[:n], err)
	}
	_ = raw.Close()
	if _, err := client.Read(buf); !Unavailable(err) {
		t.Errorf("tls read after abrupt close: got %v, want unavailable", err)
	}

	client2, _, raw2 := tlsPair()
	_ = raw2.Close()
	if _, err := client2.Write([]byte("x")); !Unavailable(err) {
		t.Errorf("tls write after abrupt close: got %v, want unavailable", err)
	}

	client3, server3, _ := tlsPair()
	closed := make(chan struct{})
	go func() {
		_ = server3.Close()
		close(closed)
	}()
	if _, err := client3.Read(buf); !errors.Is(err, io.EOF) || Unavailable(err) {
		t.Errorf("tls orderly close: got %v, want bare io.EOF", err)
	}
	<-closed
}
