package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/pki"
)

// checkTrial refuses init --trial for an installation that other people use.
func checkTrial(cfg config.Config) error {
	switch u, err := url.Parse(cfg.UI.PublicURL); {
	case err != nil || u.Hostname() != "localhost":
		return errors.New("--trial is only for a trial on this computer: the host of ui.publicUrl has to be localhost")
	case len(cfg.Providers()) > 0:
		return errors.New("--trial is only for a trial without an identity provider: remove auth.oidc")
	case cfg.TLS.CertFile == "" || cfg.TLS.KeyFile == "":
		return errors.New("--trial: set tls.certFile and tls.keyFile, the certificate is created there")
	}
	return nil
}

// trialCertificate creates a certificate for localhost that is signed by its own key. It never replaces a file.
func trialCertificate(files config.TLS, now time.Time) error {
	_, noCert := os.Stat(files.CertFile)
	_, noKey := os.Stat(files.KeyFile)
	switch {
	case noCert == nil && noKey == nil:
		return nil
	case !errors.Is(noCert, fs.ErrNotExist) || !errors.Is(noKey, fs.ErrNotExist):
		return fmt.Errorf("--trial needs both %s and %s, or neither: %w", files.CertFile, files.KeyFile, errors.Join(noCert, noKey))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "Packstation trial"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := pki.CreatePrivate(files.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})); err != nil {
		return fmt.Errorf("tls.keyFile: %w", err)
	}
	if err := pki.CreatePrivate(files.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})); err != nil {
		return fmt.Errorf("tls.certFile: %w", err)
	}
	return nil
}

// trialAgain is for each further start of a trial. It returns a new setup code if the admin has not used the first one, and
// changes nothing else. there is false at the first start.
func trialAgain(ctx context.Context, tx pgx.Tx, name string, by audit.Source) (there bool, code string, err error) {
	admins, err := access.Admins(ctx, tx)
	if err != nil || len(admins) == 0 {
		return false, "", err
	}
	user, err := access.FindLocalUser(ctx, tx, name)
	if errors.Is(err, access.ErrNoLocalUser) {
		return true, "", nil
	}
	if err != nil {
		return true, "", err
	}
	if u, err := access.ReadLocalUser(ctx, tx, user); err != nil || u.State == "ready" {
		return true, "", err
	}
	_, code, err = access.NewSetupCode(ctx, tx, user, by)
	return true, code, err
}

// ownUploadsRole is the name of the custom role with which the admin of a trial can release their own uploads.
const ownUploadsRole = "Release own uploads"

// allowOwnUploads gives this role to the admin of a trial: there is nobody else who could release their files. It creates the role,
// or uses the one of an earlier start if an admin has not changed what it allows.
func allowOwnUploads(ctx context.Context, tx pgx.Tx, user string, by audit.Source) error {
	if err := access.LockGrants(ctx, tx); err != nil {
		return err
	}
	var permissions []access.Permission
	for _, r := range access.DefaultRoles() {
		if r.ID == "releaser" {
			permissions = append(slices.Clone(r.Permissions), access.SubmissionsReleaseOwn)
		}
	}
	slices.Sort(permissions)
	all, err := access.CustomRoles(ctx, tx)
	if err != nil {
		return err
	}
	var role access.Role
	if i := slices.IndexFunc(all, func(r access.Role) bool { return strings.EqualFold(r.Name, ownUploadsRole) }); i < 0 {
		role, err = access.AddRole(ctx, tx, access.NewRole{Name: ownUploadsRole, Description: "For the trial: one person uploads and releases files.", Permissions: permissions}, by)
		if err != nil {
			return err
		}
	} else if role = all[i]; !slices.Equal(slices.Sorted(slices.Values(role.Permissions)), permissions) {
		return fmt.Errorf("--trial: there already is a role %q with other permissions, run init without --trial", role.Name)
	}
	_, err = access.AddGrant(ctx, tx, access.NewGrant{Role: role.ID, UserID: user}, by)
	return err
}
