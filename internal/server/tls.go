package server

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// certificateInterval is how often the files are read again at most.
const certificateInterval = 10 * time.Second

// certificate is the certificate of the server. New files are used without a restart.
type certificate struct {
	certFile, keyFile string
	log               *slog.Logger
	interval          time.Duration

	mu      sync.Mutex
	current *tls.Certificate
	files   []byte // what was read last, usable or not
	checked time.Time
}

// TLS returns the settings for the public port. It fails if the files cannot be used.
func TLS(certFile, keyFile string, log *slog.Logger) (*tls.Config, error) {
	c := &certificate{certFile: certFile, keyFile: keyFile, log: log, interval: certificateInterval}
	if err := c.read(); err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	return c.config(), nil
}

func (c *certificate) config() *tls.Config {
	// Users bring their own clients, so TLS 1.2 is still accepted. The key exchange is the default of Go: it includes
	// X25519MLKEM768, which protects recorded traffic from later quantum computers.
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get}
}

// get is called for every new connection.
func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.checked) >= c.interval {
		if err := c.read(); err != nil {
			c.log.Error("cannot use the new TLS certificate, the old one stays in use", "error", err)
		}
	}
	return c.current, nil
}

// read needs the lock, except at the start. It compares the contents, because a renewed certificate can also be
// another file behind the same link. Files that are still the same are no news, and no error either.
func (c *certificate) read() error {
	c.checked = time.Now()
	cert, err := os.ReadFile(c.certFile)
	if err != nil {
		return c.failed(err)
	}
	key, err := os.ReadFile(c.keyFile)
	if err != nil {
		return c.failed(err)
	}
	files := bytes.Join([][]byte{cert, key}, []byte{0})
	if bytes.Equal(files, c.files) {
		return nil
	}
	c.files = files
	pair, err := tls.X509KeyPair(cert, key) // it also checks that they belong together
	if err != nil {
		return err
	}
	c.current = &pair
	c.log.Info("TLS certificate loaded", "names", pair.Leaf.DNSNames, "expires", pair.Leaf.NotAfter)
	if time.Now().After(pair.Leaf.NotAfter) {
		c.log.Warn("the TLS certificate has expired", "expired", pair.Leaf.NotAfter)
	}
	return nil
}

// failed reports an error once, until it is another one.
func (c *certificate) failed(err error) error {
	text := []byte(err.Error())
	if bytes.Equal(text, c.files) {
		return nil
	}
	c.files = text
	return err
}
