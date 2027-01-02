package pki

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// A company can sign the CA. Packstation keeps the key and the name, so the company gets a certificate request and returns a
// certificate. No component has to join again.

// MinLifetime is the shortest time that a CA should last. Near its end, each component renews its certificate every hour.
const MinLifetime = 60 * 24 * time.Hour

// Signed says whether somebody else has signed the CA, so not Packstation.
func (ca *CA) Signed() bool { return ca.Certificate.CheckSignatureFrom(ca.Certificate) != nil }

// Request returns a certificate request for the CA as PEM. It asks for the limits that Packstation can live with: with the
// key, nobody can then create certificates for other names, or another CA.
func (ca *CA) Request() ([]byte, error) {
	_, all4, _ := net.ParseCIDR("0.0.0.0/0")
	_, all6, _ := net.ParseCIDR("::/0")
	// A certificate has the same extensions, and Go writes them only there.
	limits, err := sign(&x509.Certificate{
		NotAfter: ca.Certificate.NotAfter, KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{CentralName}, ExcludedIPRanges: []*net.IPNet{all4, all6},
	}, nil, ca.key.Public(), ca.key)
	if err != nil {
		return nil, err
	}
	wanted := []asn1.ObjectIdentifier{{2, 5, 29, 15}, {2, 5, 29, 19}, {2, 5, 29, 30}, {2, 5, 29, 37}} // use, CA, names, kind of client
	extensions := slices.DeleteFunc(limits.Extensions, func(e pkix.Extension) bool { return !slices.ContainsFunc(wanted, e.Id.Equal) })
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{RawSubject: ca.Certificate.RawSubject, ExtraExtensions: extensions}, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ShortError means that a certificate ends too soon.
type ShortError struct{ End time.Time }

func (e *ShortError) Error() string {
	return fmt.Sprintf("the certificate ends on %s, but it has to be valid for at least %d days", e.End.UTC().Format(time.DateOnly), int(MinLifetime.Hours()/24))
}

// With returns the CA with the certificate in content, which is the answer to Request. It can have others too, such as the
// ones above it. With a *ShortError, it returns the CA anyway.
func (ca *CA) With(content []byte, now time.Time) (*CA, error) {
	all, unread, err := certificatesIn(content)
	if err != nil {
		return nil, err
	}
	var cert *x509.Certificate
	for _, c := range all {
		if Key(c) == Key(ca.Certificate) && (cert == nil || c.NotAfter.After(cert.NotAfter)) {
			cert = c
		}
	}
	switch {
	case cert == nil && unread != nil:
		return nil, fmt.Errorf("no certificate in the file is for the key in ca.pem, but there is one that Packstation cannot read: %w", unread)
	case cert == nil:
		return nil, errors.New("no certificate in the file is for the key in ca.pem: sign the request from packstation ca request")
	case !cert.IsCA:
		return nil, errors.New("the certificate is not for a CA: it has to be signed as an intermediate CA")
	case !Same(cert, ca.Certificate):
		return nil, fmt.Errorf("the certificate has the name %q, but the name in the request is %q. It has to be the same byte for byte, also in its encoding. Otherwise, all workers would have to join again",
			cert.Subject, ca.Certificate.Subject)
	}
	next := &CA{Certificate: cert, key: ca.key}
	if err := next.Check(now); err != nil {
		return nil, fmt.Errorf("the certificate does not work for workers: %w", err)
	}
	if cert.NotAfter.Before(now.Add(MinLifetime)) {
		return next, &ShortError{cert.NotAfter}
	}
	return next, nil
}

// certificatesIn returns all certificates that Go can read. Some old roots are not among them, and nothing depends on those.
// unread has the reason for the first one.
func certificatesIn(content []byte) (all []*x509.Certificate, unread, err error) {
	if cert, err := x509.ParseCertificate(content); err == nil {
		return []*x509.Certificate{cert}, nil, nil // DER
	}
	number := 0
	for block, rest := pem.Decode(content); block != nil; block, rest = pem.Decode(rest) {
		switch {
		case strings.Contains(block.Type, "PRIVATE KEY"):
			return nil, nil, errors.New("the file contains a private key. Packstation keeps its own key, so it only needs the certificate")
		case block.Type == "CERTIFICATE":
			number++
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				all = append(all, cert)
			} else if unread == nil {
				unread = fmt.Errorf("certificate %d: %w", number, err)
			}
		}
	}
	if number == 0 {
		return nil, nil, errors.New("the file contains no certificate in PEM or DER. To convert a PKCS #7 file (.p7b), run: openssl pkcs7 -print_certs -in FILE -out ca.crt")
	}
	return all, unread, nil
}

// Renewed returns the CA with a new certificate that Packstation signs. Key and name stay, so it is no help after a theft.
func (ca *CA) Renewed(now, end time.Time) (*CA, error) {
	cert, err := selfSigned(ca.Certificate.RawSubject, ca.key, now, end)
	if err != nil {
		return nil, err
	}
	return &CA{Certificate: cert, key: ca.key}, nil
}

// Save replaces the file with the CA.
func (ca *CA) Save(path string) error { return ca.write(path, os.Rename) }
