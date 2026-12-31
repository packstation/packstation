package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/storage/s3"
)

// docs/reverse-proxy.md describes SSL_CERT_DIR for an identity provider and an S3 server with a certificate of a private CA.
// Go reads it once, so each case is a process of its own.
func TestPrivateCA(t *testing.T) {
	t.Parallel()
	const child = "PACKSTATION_TEST_PRIVATE_CA"
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // for the refused connections
	server.StartTLS()
	defer server.Close()

	if want := os.Getenv(child); want != "" {
		store, err := s3.New(s3.Config{Endpoint: server.URL, Bucket: "quarantine", AccessKey: "key", SecretKey: "secret"})
		if err != nil {
			t.Fatal(err)
		}
		for name, err := range map[string]error{
			"identity provider": auth.New(auth.Config{Issuer: server.URL}).Connect(t.Context()),
			"S3 server":         store.Check(t.Context()),
		} {
			// The server has only 404 for a client that trusts it.
			if refused := errors.As(err, new(x509.UnknownAuthorityError)); err == nil || refused != (want == "refused") {
				t.Errorf("%s: %v, want it %s", name, err, want)
			}
		}
		return
	}

	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}) // the same in each process
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	for want, certs := range map[string]string{"trusted": dir, "refused": t.TempDir()} {
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPrivateCA$", "-test.v") //nolint:gosec // this test again
			cmd.Env = append(os.Environ(), child+"="+want, "SSL_CERT_DIR="+certs)
			if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestPrivateCA") {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}
