package pki

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Check finds out whether certificates from this CA work. The CA can have limits for the ones below it, for example for
// names, and Go applies them on the other side of a connection. So this makes a certificate for each side, and checks it with
// the settings of the other one, as a connection does.
func (ca *CA) Check(now time.Time) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	worker, err := ca.Issue(Identity{ID: "check"}, key.PublicKey(), now)
	if err != nil {
		return err
	}
	central, err := ca.issueCentral(now)
	if err != nil {
		return err
	}
	clock := func() time.Time { return now }
	client, server := ClientTLS(ca.Certificate, nil, clock), ca.ServerTLS(clock, slog.New(slog.DiscardHandler))
	if _, err := central.Leaf.Verify(x509.VerifyOptions{
		DNSName: client.ServerName, Roots: client.RootCAs, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("the certificate of Central Packstation is refused: %w", err)
	}
	if _, err := worker.Verify(x509.VerifyOptions{
		Roots: server.ClientCAs, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("the certificate of a worker is refused: %w", err)
	}
	return nil
}

// ErrNoCertificate means that the other side has not shown a certificate.
var ErrNoCertificate = errors.New("no client certificate")

// base has what both sides demand. Certificates are checked by Go, and by strict.
func base(now func() time.Time) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"h2", "http/1.1"},
		Time:             now,
		VerifyConnection: strict,
	}
}

// strict refuses certificates with another kind of key. Go accepts every kind that the CA has signed.
func strict(s tls.ConnectionState) error {
	if len(s.PeerCertificates) > 0 && !isMLDSA65(s.PeerCertificates[0].PublicKey) {
		return ErrKey
	}
	return nil
}

// ServerTLS returns the settings of the internal port. A client without a certificate can connect, because a component
// that joins has none yet: use Component for every other request. The certificate of Central Packstation is only in
// memory, and is replaced in time.
func (ca *CA) ServerTLS(now func() time.Time, log *slog.Logger) *tls.Config {
	own := &centralCertificate{ca: ca, now: now, log: log, issue: ca.issueCentral}
	c := base(now)
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return own.get() }
	c.ClientAuth = tls.VerifyClientCertIfGiven
	c.ClientCAs = x509.NewCertPool()
	c.ClientCAs.AddCert(ca.Certificate)
	c.SessionTicketsDisabled = true // every connection shows its certificate
	return c
}

// logEvery is how often a failed renewal is logged. It would otherwise be in the log for every connection.
const logEvery = time.Hour

type centralCertificate struct {
	ca    *CA
	now   func() time.Time
	log   *slog.Logger
	issue func(now time.Time) (*tls.Certificate, error) // for tests

	mu     sync.Mutex
	cert   *tls.Certificate
	retry  time.Time // not before, after a failed renewal
	logged time.Time
}

func (m *centralCertificate) get() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	valid := m.cert != nil && now.Before(m.cert.Leaf.NotAfter) && !now.Before(m.cert.Leaf.NotBefore) // a clock can be set back
	if valid && (now.Before(m.cert.Leaf.NotAfter.Add(-RenewBefore)) || now.Before(m.retry) ||
		m.cert.Leaf.NotAfter.Equal(m.ca.Certificate.NotAfter)) { // a new one would not last longer
		return m.cert, nil
	}
	cert, err := m.issue(now)
	if err != nil {
		if now.Sub(m.logged) >= logEvery {
			m.log.Error("cannot renew the certificate of the internal port", "error", err)
			m.logged = now
		}
		if !valid {
			return nil, err
		}
		m.retry = now.Add(time.Minute)
		return m.cert, nil
	}
	m.cert = cert
	return cert, nil
}

func (ca *CA) issueCentral(now time.Time) (*tls.Certificate, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	leaf, err := ca.issue(pkix.Name{CommonName: CentralName}, []string{CentralName}, x509.ExtKeyUsageServerAuth, key.Public(), now)
	if err != nil {
		return nil, err
	}
	// The CA is sent too, for components that know only its fingerprint.
	return &tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.Certificate.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// Component returns what the certificate of a client says. Call it for every request: a connection can stay open after
// the certificate has expired. Whether the component is still registered is for the caller to check.
func Component(s *tls.ConnectionState, now time.Time) (Identity, *x509.Certificate, error) {
	if s == nil || len(s.VerifiedChains) == 0 {
		return Identity{}, nil, ErrNoCertificate
	}
	cert := s.VerifiedChains[0][0]
	if now.After(cert.NotAfter) {
		return Identity{}, nil, errors.New("the client certificate has expired")
	}
	i, err := identity(cert)
	return i, cert, err
}

// ClientTLS returns the settings of a component. certificate is asked for each new connection, so that a renewed one is
// used without a restart.
func ClientTLS(ca *x509.Certificate, certificate func() (*tls.Certificate, error), now func() time.Time) *tls.Config {
	c := base(now)
	c.ServerName = CentralName
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(ca)
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate() }
	return c
}

// JoinTLS returns the settings of a component that knows only the fingerprint of the CA. The connection fails before
// anything is sent if Central Packstation has another one. The CA is then the last of the PeerCertificates.
func JoinTLS(fingerprint [sha256.Size]byte, now func() time.Time) *tls.Config {
	c := base(now)
	c.ServerName = CentralName
	c.InsecureSkipVerify = true //nolint:gosec // VerifyConnection checks the same, with the CA from the fingerprint
	c.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) != 2 || Fingerprint(s.PeerCertificates[1]) != fingerprint {
			return errors.New("the certificate of Central Packstation is from another CA than the join token")
		}
		roots := x509.NewCertPool()
		roots.AddCert(s.PeerCertificates[1])
		if _, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName: CentralName, Roots: roots, CurrentTime: now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return err
		}
		return strict(s)
	}
	return c
}
