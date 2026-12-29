// Package cli implements the packstation commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=...".
var Version = "dev"

// Main runs a command and returns a process exit code.
func Main(args []string) int {
	// The first signal starts a clean shutdown. After that the default action applies again, so a second one
	// ends the process at once.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop)

	root := newRootCommand()
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		return 1
	}
	return 0
}

func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "packstation",
		Short:         "Secure file gateway: quarantine, inspect, approve, release",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.AddCommand(newServeCommand(), newWorkerCommand(), newGateCommand(), newMigrateCommand(), newInitCommand(), newCACommand(), newGrantCommand(), newSetupCodeCommand(), newBlockCommand(true), newBlockCommand(false), newMoveSignInCommand(), newRevokeCommand(), newRestoredCommand(), newRetrySearchAccountCommand(), newVersionCommand())
	return root
}

func newServeCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "run Central Packstation",
		Long:  "Run Central Packstation. Logs go to stderr and audit events, as lines of JSON, to stdout.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(path, os.LookupEnv)
			if err != nil {
				return err
			}
			return serve(cmd.Context(), cfg, cmd.OutOrStdout(), newLogger(cmd.ErrOrStderr(), cfg.Log))
		},
	}
	configFlag(cmd, &path)
	return cmd
}

func newMigrateCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "create or update the database schema",
		Long:  "Create or update the database schema, and give the user of database.url its rights. Run it before the first start and after every update.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(path, os.LookupEnv)
			if err != nil {
				return err
			}
			if cfg.Database.URL == "" || cfg.Database.MigrationURL == "" {
				return errors.New("database.url and database.migrationUrl must be set")
			}
			for name, url := range map[string]string{"database.url": cfg.Database.URL, "database.migrationUrl": cfg.Database.MigrationURL} {
				if _, err := database.Secure(url); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
			from, to, err := database.Migrate(cmd.Context(), cfg.Database.MigrationURL, cfg.Database.URL)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "schema version %d, was %d\n", to, from)
			return nil
		},
	}
	configFlag(cmd, &path)
	return cmd
}

func configFlag(cmd *cobra.Command, path *string) {
	cmd.Flags().StringVarP(path, "config", "c", os.Getenv("PACKSTATION_CONFIG"), "configuration file (default: $PACKSTATION_CONFIG)")
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "packstation %s (%s)\n", Version, runtime.Version())
		},
	}
}

func newLogger(w io.Writer, cfg config.Log) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.Level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
