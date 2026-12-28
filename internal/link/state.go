package link

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/packstation/packstation/internal/pki"
)

// File is the name of the file with the certificate and its key.
const File = "component.json"

// state is what a component keeps on its disk. All of it is in one file, so a key never meets another certificate.
type state struct {
	ID       string   `json:"component_id"`
	Name     string   `json:"name"`
	Scanners []string `json:"scanners"`
	// Token is the SHA-256 of the join token that was used. A token can stay in the settings after that.
	Token       []byte `json:"join_token_sha256"`
	CA          []byte `json:"ca"`          // DER
	Certificate []byte `json:"certificate"` // DER
	Key         []byte `json:"key"`         // PKCS #8

	ca   *x509.Certificate
	cert *tls.Certificate
}

func load(path string) (*state, error) {
	content, err := pki.ReadPrivate(path)
	if err != nil {
		return nil, err
	}
	s := &state{}
	if err := json.Unmarshal(content, s); err != nil {
		return nil, damaged(path, errors.New("this is not JSON")) // the reason could contain a part of the key
	}
	if err := s.parse(); err != nil {
		return nil, damaged(path, err)
	}
	return s, nil
}

func damaged(path string, reason error) error {
	return fmt.Errorf("%s is damaged (%w): delete the file and set a new join token", path, reason)
}

func (s *state) save(path string) error {
	content, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return pki.ReplacePrivate(path, content)
}

// parse checks that the CA, the certificate and the key belong together.
func (s *state) parse() (err error) {
	if s.ca, err = x509.ParseCertificate(s.CA); err != nil {
		return fmt.Errorf("the CA: %w", err)
	}
	leaf, err := x509.ParseCertificate(s.Certificate)
	if err != nil {
		return fmt.Errorf("the certificate: %w", err)
	}
	private, err := x509.ParsePKCS8PrivateKey(s.Key)
	if err != nil {
		return errors.New("the private key cannot be read")
	}
	key, ok := private.(*mldsa.PrivateKey)
	if !ok || !key.PublicKey().Equal(leaf.PublicKey) {
		return errors.New("the private key does not belong to the certificate")
	}
	if err := leaf.CheckSignatureFrom(s.ca); err != nil {
		return fmt.Errorf("the certificate is not from the CA: %w", err)
	}
	s.cert = &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	return nil
}

func hashOf(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}
