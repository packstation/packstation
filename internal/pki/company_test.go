package pki

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func inPEM(certs ...*x509.Certificate) (content []byte) {
	for _, c := range certs {
		content = append(content, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return content
}

func TestRequest(t *testing.T) {
	ca := newCA(t)
	content, err := ca.Request()
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(content)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) > 0 {
		t.Fatalf("not one request: %s", content)
	}
	r, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckSignature(); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(r.RawSubject, ca.Certificate.RawSubject) || !bytes.Equal(r.RawSubjectPublicKeyInfo, ca.Certificate.RawSubjectPublicKeyInfo) {
		t.Error("the request is for another name or another key")
	}
	// A company that copies all extensions gets a CA that works, and that can do nothing else.
	next := ca.signedBy(t, func(c *x509.Certificate) {
		*c = x509.Certificate{SerialNumber: c.SerialNumber, RawSubject: r.RawSubject, NotBefore: c.NotBefore, NotAfter: c.NotAfter, ExtraExtensions: r.Extensions}
	})
	if err := next.Check(start); err != nil {
		t.Errorf("the limits in the request don't fit: %v", err)
	}
	c := next.Certificate
	if !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign || !c.PermittedDNSDomainsCritical || !slices.Equal(c.PermittedDNSDomains, []string{CentralName}) ||
		len(c.ExcludedIPRanges) != 2 || !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}) {
		t.Errorf("limits: %+v", c)
	}
	for name, template := range map[string]*x509.Certificate{
		"another name": {DNSNames: []string{"intranet.example.org"}},
		"an address":   {IPAddresses: []net.IP{net.IPv4(10, 0, 0, 1)}},
	} {
		template.NotBefore, template.NotAfter = start.Add(-time.Hour), start.Add(time.Hour)
		leaf, err := sign(template, c, newKey(t, ca.key.PublicKey().Parameters()).Public(), ca.key)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(c)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: start}); err == nil {
			t.Errorf("the CA can issue a certificate for %s", name)
		}
	}
}

func TestSignedCA(t *testing.T) {
	ca, other := newCA(t), newCA(t)
	good := ca.signedBy(t, func(*x509.Certificate) {})
	longer := ca.signedBy(t, func(c *x509.Certificate) { c.NotAfter = c.NotAfter.AddDate(1, 0, 0) })
	if ca.Signed() || !good.Signed() {
		t.Error("cannot tell who signed the CA")
	}
	// Go reads no certificate with a negative serial number, as some old roots have. The tests need nothing else from it.
	old := &x509.Certificate{Raw: bytes.Replace(good.Certificate.Raw, []byte{2, 1, 2, 2, 1, 2}, []byte{2, 1, 2, 2, 1, 0xff}, 1)}
	if _, err := x509.ParseCertificate(old.Raw); err == nil {
		t.Fatal("Go reads the certificate that it should not read")
	}
	for name, test := range map[string]struct {
		content []byte
		want    *CA
	}{
		"with one above that Go cannot read": {inPEM(good.Certificate, old), good},
		"after one that Go cannot read":      {inPEM(old, good.Certificate), good},
		"PEM":                                {inPEM(good.Certificate), good},
		"DER":                                {good.Certificate.Raw, good},
		"with text around":                   {append([]byte("Subject: a\n"), inPEM(good.Certificate)...), good},
		"with the ones above":                {inPEM(good.Certificate, other.Certificate), good},
		"with those first":                   {inPEM(other.Certificate, good.Certificate), good},
		"with the one before":                {inPEM(longer.Certificate, good.Certificate), longer},
		"with the one after":                 {inPEM(good.Certificate, longer.Certificate), longer},
		"in the lines of Windows":            {bytes.ReplaceAll(inPEM(good.Certificate), []byte("\n"), []byte("\r\n")), good},
		"the one from Packstation":           {inPEM(ca.Certificate), ca},
	} {
		next, err := ca.With(test.content, start)
		if err != nil || !next.Certificate.Equal(test.want.Certificate) || !next.key.Equal(ca.key) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The same text in another encoding is another name.
	utf8, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("Packstation internal CA")}}}})
	if err != nil {
		t.Fatal(err)
	}
	leaf := ca.client(t, worker, start)
	signed := func(change func(*x509.Certificate)) []byte { return inPEM(ca.signedBy(t, change).Certificate) }
	for name, test := range map[string]struct {
		content []byte
		want    string
	}{
		"empty":                 {nil, "no certificate in PEM or DER"},
		"unreadable":            {inPEM(other.Certificate, old, old), "cannot read: certificate 2: x509: negative serial number"},
		"PKCS #7":               {pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: []byte("x")}), "openssl pkcs7"},
		"broken":                {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), "x509"},
		"with a private key":    {append(inPEM(good.Certificate), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("secret")})...), "contains a private key"},
		"of another CA":         {inPEM(other.Certificate), "no certificate in the file is for the key"},
		"of a worker":           {inPEM(leaf.Leaf), "no certificate in the file is for the key"},
		"not for a CA":          {signed(func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false }), "not for a CA"},
		"another name":          {signed(func(c *x509.Certificate) { c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "corp"} }), `has the name "CN=corp"`},
		"another encoding":      {signed(func(c *x509.Certificate) { c.RawSubject = utf8 }), "byte for byte"},
		"limits that don't fit": {signed(func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"corp"} }), "does not work for workers"},
		"expired":               {signed(func(c *x509.Certificate) { c.NotAfter = start.Add(-time.Second) }), "expired"},
	} {
		next, err := ca.With(test.content, start)
		if next != nil || err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v, want %q", name, err, test.want)
		}
	}

	for left, short := range map[time.Duration]bool{MinLifetime - time.Second: true, MinLifetime: false} {
		end := start.Add(left)
		next, err := ca.With(signed(func(c *x509.Certificate) { c.NotAfter = end }), start)
		tooShort := (*ShortError)(nil)
		if next == nil || errors.As(err, &tooShort) != short || !short && err != nil || short && (!tooShort.End.Equal(end) || !strings.Contains(err.Error(), "at least 60 days")) {
			t.Errorf("%v: %v", left, err)
		}
	}
}

// A component that has joined goes on with the CA as it was, and with the renewed one.
func TestRenewedCA(t *testing.T) {
	ca := newCA(t)
	later := start.AddDate(9, 0, 0)
	end := later.AddDate(1, 0, 0)
	cert := ca.client(t, worker, later)
	next, err := ca.signedBy(t, func(*x509.Certificate) {}).Renewed(later, end)
	if err != nil {
		t.Fatal(err)
	}
	if !Same(ca.Certificate, next.Certificate) || next.Signed() || !next.Certificate.NotAfter.Equal(end) || next.Check(later) != nil {
		t.Errorf("renewed: %v until %v", next.Certificate.Subject, next.Certificate.NotAfter)
	}
	named := ca.signedBy(t, func(c *x509.Certificate) {
		c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "from another release"}
	})
	if again, err := named.Renewed(later, end); err != nil || !Same(named.Certificate, again.Certificate) {
		t.Errorf("the name has changed: %v", err)
	}
	address := port(t, next.ServerTLS(at(later), silent), at(later))
	for name, c := range map[string]*CA{"old": ca, "new": next} {
		if got, err := ask(t, address, ClientTLS(c.Certificate, showing(cert), at(later))); err != nil || !strings.HasPrefix(got, "cmp_1") {
			t.Errorf("with the %s certificate of the CA: %q, %v", name, got, err)
		}
	}
	path := filepath.Join(t.TempDir(), File)
	if err := ca.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := next.Save(path); err != nil {
		t.Fatal(err)
	}
	if loaded, err := Load(path); err != nil || !loaded.Certificate.Equal(next.Certificate) || !loaded.key.Equal(ca.key) {
		t.Errorf("stored: %v", err)
	}
}
