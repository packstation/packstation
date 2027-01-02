package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/pki"
)

// caFile says where the CA is, and how long a new certificate for it lasts.
type caFile struct {
	path     string
	lifetime time.Duration
}

const discardSigned = "discard-signed"

// caCommand is for the commands that read ca.pem. Each runs in one transaction, and its output is printed after
// that. If the transaction fails after the file was written, nothing is recorded and the command can run again.
func caCommand(cmd *cobra.Command, run func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (out string, err error)) *cobra.Command {
	return hostCommand(cmd, func(ctx context.Context, cmd *cobra.Command, cfg config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if cfg.KeysDir == "" {
			return errors.New("keysDir is not set")
		}
		var out string
		if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
			out, err = run(ctx, tx, caFile{filepath.Join(cfg.KeysDir, pki.File), cfg.Internal.CALifetime}, by)
			return err
		}); err != nil {
			return err
		}
		_, err := io.WriteString(cmd.OutOrStdout(), out)
		return err
	})
}

// caChange is for the commands that replace ca.pem, one at a time.
func caChange(cmd *cobra.Command, run func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (out string, err error)) *cobra.Command {
	return caCommand(cmd, func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (string, error) {
		if err := component.LockCA(ctx, tx); err != nil {
			return "", err
		}
		if err := pki.CheckUser(file.path); err != nil {
			return "", fmt.Errorf("keysDir: %w", err)
		}
		return run(ctx, tx, file, by)
	})
}

func newCARequestCommand() *cobra.Command {
	return caCommand(&cobra.Command{
		Use:   "request",
		Short: "print a certificate request for the CA, so that your company can sign it",
		Long:  "Print a certificate request (CSR) for the CA for workers. Sign it as an intermediate CA in your PKI, and import the certificate with packstation ca import.\nThe private key stays in ca.pem. The request changes nothing, so you can run it again.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (string, error) {
		ca, err := pki.Load(file.path)
		if err != nil {
			return "", fmt.Errorf("keysDir: %w", err)
		}
		request, err := ca.Request()
		if err != nil {
			return "", err
		}
		if err := audit.Record(ctx, tx, audit.Event{Source: by, Action: "ca.request", Result: audit.OK}); err != nil {
			return "", err
		}
		return string(request), nil
	})
}

func newCAImportCommand() *cobra.Command {
	var short bool
	var content []byte
	cmd := caChange(&cobra.Command{
		Use:   "import FILE",
		Short: "use the certificate that your company signed for the CA",
		Long:  "Use a certificate for the CA for workers that your company signed, see packstation ca request. FILE is in PEM or DER, and - reads from standard input. It can contain the whole chain.\nWorkers don't have to join again. Restart packstation serve afterwards.\nRun it as the user that runs Packstation, who has to be able to read ca.pem.",
		Args:  cobra.ExactArgs(1),
	}, func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (string, error) {
		ca, err := pki.Load(file.path)
		if err != nil {
			return "", fmt.Errorf("keysDir: %w", err)
		}
		next, err := ca.With(content, time.Now())
		if tooShort := (*pki.ShortError)(nil); errors.As(err, &tooShort) {
			if !short {
				return "", fmt.Errorf("%w. The current one ends on %s. To import it anyway, add --allow-short", err, ca.Certificate.NotAfter.UTC().Format(time.DateOnly))
			}
		} else if err != nil {
			return "", err
		}
		return useCA(ctx, tx, file.path, "ca.import", ca, next, by)
	})
	replace := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) (err error) {
		if content, err = readInput(cmd, args[0]); err != nil { // before the lock: it can take a while until somebody has typed it
			return err
		}
		return replace(cmd, args)
	}
	cmd.Flags().BoolVar(&short, "allow-short", false, "import a certificate that is valid for less than 60 days")
	return cmd
}

// readInput reads a file, or standard input for -.
func readInput(cmd *cobra.Command, name string) ([]byte, error) {
	in := cmd.InOrStdin()
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // the operator names the file
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	return io.ReadAll(io.LimitReader(in, 1<<20))
}

func newCARenewCommand() *cobra.Command {
	var discard bool
	cmd := caChange(&cobra.Command{
		Use:   "renew",
		Short: "extend the CA for workers",
		Long:  "Create a new certificate for the CA for workers with the same key, so that the CA ends later. Workers don't have to join again, unless the CA has already expired. Restart packstation serve afterwards.\nThis doesn't help if ca.pem was stolen, because the key stays the same. Use packstation ca replace then.\nRun it as the user that runs Packstation, who has to be able to read ca.pem.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (string, error) {
		ca, err := pki.Load(file.path)
		if err != nil {
			return "", fmt.Errorf("keysDir: %w", err)
		}
		if ca.Signed() && !discard {
			return "", fmt.Errorf("the CA is signed by %q: renew it with packstation ca request and packstation ca import. To go back to a CA that only Packstation signs, run: packstation ca renew --%s", ca.Certificate.Issuer, discardSigned)
		}
		now := time.Now()
		next, err := ca.Renewed(now, pki.End(now, file.lifetime))
		if err != nil {
			return "", err
		}
		return useCA(ctx, tx, file.path, "ca.renew", ca, next, by)
	})
	cmd.Flags().BoolVar(&discard, discardSigned, false, "replace the certificate that your company signed")
	return cmd
}

// useCA replaces the certificate of the CA. It returns what to do next.
func useCA(ctx context.Context, tx pgx.Tx, path, action string, before, next *pki.CA, by audit.Source) (string, error) {
	tokens, err := component.RenewCA(ctx, tx, action, next.Certificate.NotAfter, by)
	if err != nil {
		return "", err
	}
	var names []string // of the workers that have to join again
	if expired := !time.Now().Before(before.Certificate.NotAfter); expired {
		if names, err = component.Names(ctx, tx); err != nil {
			return "", err
		}
	}
	if err := next.Save(path); err != nil {
		return "", fmt.Errorf("keysDir: %w", err)
	}
	day := func(ca *pki.CA) string { return ca.Certificate.NotAfter.UTC().Format(time.DateOnly) }
	out := fmt.Sprintf("stored the new certificate of the CA: %s\nissued by: %s\nend before: %s\nend now: %s\n", path, next.Certificate.Issuer, day(before), day(next)) +
		"Restart packstation serve now. Until then, it uses the old certificate. Then back up ca.pem.\n"
	if tokens > 0 {
		out += fmt.Sprintf("Join tokens that stopped working: %d. After the restart, create new ones for workers that have not joined yet.\n", tokens)
	}
	if len(names) > 0 {
		out += fmt.Sprintf("The CA had already expired, and with it the certificates of all workers. After the restart, create a new join token for each worker: %s\n", strings.Join(names, ", "))
	}
	return out, nil
}

func newCAReplaceCommand() *cobra.Command {
	var discard bool
	cmd := caChange(&cobra.Command{
		Use:   "replace",
		Short: "replace the CA for workers with a new one",
		Long:  "Create a new CA for workers, for example because its key was stolen or lost.\nAll certificates and join tokens stop working: restart packstation serve, and let every worker join again.\nRun it as the user that runs Packstation, who has to be able to read the file.",
		Args:  cobra.NoArgs,
	}, func(ctx context.Context, tx pgx.Tx, file caFile, by audit.Source) (string, error) {
		// Without a file that can be read, there is nothing to protect.
		if ca, err := pki.Load(file.path); err == nil && ca.Signed() && !discard {
			return "", fmt.Errorf("the CA is signed by %q, and the new one would not be. If the key was stolen, run: packstation ca replace --%s", ca.Certificate.Issuer, discardSigned)
		}
		now := time.Now()
		end := pki.End(now, file.lifetime)
		names, err := component.ReplaceCA(ctx, tx, end, by)
		if err != nil {
			return "", err
		}
		if _, err = pki.Replace(file.path, now, end); err != nil {
			return "", fmt.Errorf("keysDir: %w", err)
		}
		out := fmt.Sprintf("created a new internal CA: %s\nRestart packstation serve now. Until then, it uses the old CA.\n", file.path)
		if len(names) > 0 {
			out += fmt.Sprintf("Then create a new join token for each worker: %s\n", strings.Join(names, ", "))
		}
		return out, nil
	})
	cmd.Flags().BoolVar(&discard, discardSigned, false, "replace a CA that your company signed")
	return cmd
}
