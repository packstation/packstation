// Package pki has the private CA of Central Packstation, the certificates of its workers and Substations, and the TLS settings
// between them. Every key is ML-DSA-65, and the only key exchange is X25519MLKEM768. There is no fallback.
package pki

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// File is the name of the file with the CA.
	File = "ca.pem"

	// CentralName is in the certificate of every Central Packstation. Components check it instead of an address.
	CentralName = "packstation-central"

	// Lifetime of a certificate. It is renewed once RenewBefore is left.
	Lifetime    = 30 * 24 * time.Hour
	RenewBefore = 10 * 24 * time.Hour

	// DefaultCALifetime is 10 years without the leap days.
	DefaultCALifetime = 87600 * time.Hour
	// skew is how far the clock of the other side can be behind.
	skew = 5 * time.Minute
	// maxRequest is far above a certificate request with an ML-DSA-65 key, which has about 5 KB.
	maxRequest = 16 << 10
)

// ErrKey means that a key is not ML-DSA-65.
var ErrKey = errors.New("the key is not ML-DSA-65")

// CA issues the certificates.
type CA struct {
	Certificate *x509.Certificate
	key         *mldsa.PrivateKey
}

// Create makes a new CA with the default lifetime and writes it to path. It never replaces a file: the error is then
// fs.ErrExist.
func Create(path string, now time.Time) (*CA, error) {
	return CreateUntil(path, now, End(now, DefaultCALifetime))
}

// CreateUntil is like Create, for a CA that ends at another time.
func CreateUntil(path string, now, end time.Time) (*CA, error) {
	return create(path, now, end, os.Link) // a rename would replace a file that is there
}

// Replace is like CreateUntil, but it replaces the file.
func Replace(path string, now, end time.Time) (*CA, error) { return create(path, now, end, os.Rename) }

func create(path string, now, end time.Time, place func(from, to string) error) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	cert, err := selfSigned(nil, key, now, end)
	if err != nil {
		return nil, err
	}
	ca := &CA{Certificate: cert, key: key}
	return ca, ca.write(path, place)
}

// selfSigned makes the certificate of a CA. A new one has no name yet.
func selfSigned(name []byte, key *mldsa.PrivateKey, now, end time.Time) (*x509.Certificate, error) {
	return sign(&x509.Certificate{
		RawSubject: name, Subject: pkix.Name{CommonName: "Packstation internal CA"},
		NotBefore: now.Add(-skew), NotAfter: end,
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
	}, nil, key.Public(), key)
}

func (ca *CA) write(path string, place func(from, to string) error) error {
	private, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		return err
	}
	// Both are in one file, so a key never meets the certificate of another CA.
	content := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate.Raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...)
	return writePrivate(path, content, place)
}

// End returns when a CA that is created now ends. A certificate has no fractions of a second.
func End(now time.Time, lifetime time.Duration) time.Time {
	return now.Add(lifetime).Truncate(time.Second)
}

// Load reads a CA that Create has written.
func Load(path string) (*CA, error) {
	content, err := ReadPrivate(path)
	if err != nil {
		return nil, err
	}
	ca, err := parse(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ca, nil
}

func parse(content []byte) (*CA, error) {
	certBlock, rest := pem.Decode(content)
	keyBlock, rest := pem.Decode(rest)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("the file must contain one certificate and its private key")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	private, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("the private key cannot be read") // the reason could contain a part of the key
	}
	key, ok := private.(*mldsa.PrivateKey)
	if !ok || !isMLDSA65(key.Public()) {
		return nil, ErrKey
	}
	if !key.PublicKey().Equal(cert.PublicKey) {
		return nil, errors.New("the private key does not belong to the certificate")
	}
	if !cert.IsCA {
		return nil, errors.New("the certificate is not for a CA")
	}
	return &CA{Certificate: cert, key: key}, nil
}

// Same says whether two certificates are for the same CA: a certificate that was issued with one of them also fits the
// other. A CA keeps its key and its name when its certificate is renewed. The bytes of the name count, not its text.
func Same(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

// Key is the fingerprint of the key of a CA. It stays the same when the certificate of the CA is renewed.
func Key(ca *x509.Certificate) [sha256.Size]byte { return sha256.Sum256(ca.RawSubjectPublicKeyInfo) }

// ParseRequest returns the key of a certificate request. Everything else in it is ignored, because Central Packstation
// decides what a certificate says.
func ParseRequest(der []byte) (*mldsa.PublicKey, error) {
	if len(der) > maxRequest {
		return nil, errors.New("the certificate request is too large")
	}
	r, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if !isMLDSA65(r.PublicKey) {
		return nil, ErrKey
	}
	if err := r.CheckSignature(); err != nil { // the sender has the private key
		return nil, err
	}
	return r.PublicKey.(*mldsa.PublicKey), nil
}

// Identity is what a certificate says about a component.
type Identity struct {
	ID string // of the registration
	// Number counts the certificates of the registration, so of two certificates the newer one has the higher number.
	// The time of issue would not do, because a clock can go back.
	Number int64
	// Join is the number of the certificate from the last join. The ones before it have ended.
	Join int64
}

func (i Identity) name() pkix.Name {
	return pkix.Name{CommonName: i.ID, SerialNumber: fmt.Sprintf("%d.%d", i.Join, i.Number)}
}

func identity(cert *x509.Certificate) (Identity, error) {
	i := Identity{ID: cert.Subject.CommonName}
	join, number, _ := strings.Cut(cert.Subject.SerialNumber, ".")
	var err1, err2 error
	i.Join, err1 = strconv.ParseInt(join, 10, 64)
	i.Number, err2 = strconv.ParseInt(number, 10, 64)
	if err1 != nil || err2 != nil || i.ID == "" {
		return Identity{}, errors.New("the certificate does not name a component")
	}
	return i, nil
}

// Issue makes a certificate for a component. It works only for the client side of a connection.
func (ca *CA) Issue(i Identity, key *mldsa.PublicKey, now time.Time) (*x509.Certificate, error) {
	return ca.issue(i.name(), nil, x509.ExtKeyUsageClientAuth, key, now)
}

func (ca *CA) issue(name pkix.Name, dns []string, use x509.ExtKeyUsage, key crypto.PublicKey, now time.Time) (*x509.Certificate, error) {
	if !isMLDSA65(key) {
		return nil, ErrKey
	}
	end := now.Add(Lifetime)
	if end.After(ca.Certificate.NotAfter) {
		end = ca.Certificate.NotAfter
	}
	if !now.Before(end) {
		return nil, fmt.Errorf("the CA expired at %s", ca.Certificate.NotAfter.Format(time.RFC3339))
	}
	return sign(&x509.Certificate{
		Subject: name, DNSNames: dns,
		NotBefore: now.Add(-skew), NotAfter: end,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}, BasicConstraintsValid: true,
	}, ca.Certificate, key, ca.key)
}

// sign makes a certificate with a random serial number. Without a parent, it signs itself.
func sign(template, parent *x509.Certificate, public crypto.PublicKey, by *mldsa.PrivateKey) (*x509.Certificate, error) {
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, by)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Fingerprint identifies a certificate.
func Fingerprint(cert *x509.Certificate) [sha256.Size]byte { return sha256.Sum256(cert.Raw) }

func isMLDSA65(key crypto.PublicKey) bool {
	k, ok := key.(*mldsa.PublicKey)
	return ok && k.Parameters() == mldsa.MLDSA65()
}

// ReadPrivate reads a file with a private key. It refuses one that other users can read.
func ReadPrivate(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the path is from the configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: other users can read or change the file, run: chmod 600 %s", path, path)
	}
	return io.ReadAll(f)
}

// ReplacePrivate writes a file that only this user can read, and waits until it is on the disk. After a crash, the path
// has the old content or the new one.
func ReplacePrivate(path string, content []byte) error { return writePrivate(path, content, os.Rename) }

// CreatePrivate is like ReplacePrivate, but it never replaces a file: the error is then fs.ErrExist.
func CreatePrivate(path string, content []byte) error { return writePrivate(path, content, os.Link) }

// CheckUser refuses if the file belongs to another user than one that is written now. That user could not read the new one.
// A file that is missing or that this user can't read is fine: a new one repairs that. Two files are compared, because some
// network drives have one owner for all files.
func CheckUser(path string) error {
	old, err := os.Open(path) //nolint:gosec // from the settings
	if err != nil {
		return nil //nolint:nilerr // reading or writing it shows the reason
	}
	there, err := old.Stat()
	if err = errors.Join(err, old.Close()); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	written, err := f.Stat()
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if before, now := owner(there), owner(written); before != now {
		return fmt.Errorf("%s belongs to the user %s, but this command runs as %s. Packstation could not read the new file. Run the command as %s", path, before, now, before)
	}
	return nil
}

// owner is the ID of a user, with the name if this computer knows it.
func owner(info fs.FileInfo) string {
	id := strconv.FormatUint(uint64(info.Sys().(*syscall.Stat_t).Uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return id + " (" + u.Username + ")"
	}
	return id
}

func writePrivate(path string, content []byte, place func(from, to string) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-*") // mode 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(content)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := place(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // as above
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
