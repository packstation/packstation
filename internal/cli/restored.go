package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/restore"
)

func newRestoredCommand() *cobra.Command {
	var moved bool
	cmd := hostCommandWith(database.OpenRestored, &cobra.Command{
		Use:   "restored",
		Short: "turn on restore mode after the database was restored from a backup",
		Long: `Turn on restore mode. Run it after you restored the database from a backup, before packstation serve starts.

A restored database is out of date: blocked users, revoked tokens and removed roles are active again. The command ends all sessions, join tokens and setup codes, and stops releases that were not complete. Then only admins can work, until one of them ends restore mode.

Use --moved after a dump and restore, or pg_upgrade, for a new server or a new version of PostgreSQL. Nothing is ended then. It is only safe if packstation serve was stopped before the dump, and has not run since.`,
		Args: cobra.NoArgs,
	}, func(ctx context.Context, cmd *cobra.Command, _ config.Config, db *pgxpool.Pool, by audit.Source, _ []string) error {
		if moved {
			err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { return restore.Moved(ctx, tx, by) })
			if errors.Is(err, restore.ErrNotMoved) {
				return errors.New("this database was not moved, nothing was changed")
			}
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Packstation uses the database at its new place")
			return nil
		}
		var r restore.Report
		if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) {
			r, err = restore.Begin(ctx, tx, by)
			return err
		}); err != nil {
			return err
		}
		showRestored(cmd.OutOrStdout(), r)
		return nil
	})
	cmd.Flags().BoolVar(&moved, "moved", false, "the database was moved and nothing is lost")
	return cmd
}

func showRestored(w io.Writer, r restore.Report) {
	since := "the beginning"
	if r.NewestEvent != nil {
		// A change that was not complete during the dump can have an earlier time than one that was.
		since = r.NewestEvent.Add(-time.Minute).UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(w, "restore mode is on\nended: %d sessions, %d join tokens, %d setup codes, %d unfinished releases\nlook at exported audit events since: %s\n", r.Sessions, r.JoinTokens, r.SetupCodes, r.Releases, since)
	if r.PolicyAfter != "" {
		fmt.Fprintf(w, "policy: %s is now %s\n", r.PolicyBefore, r.PolicyAfter)
	}
	fmt.Fprintf(w, "compliance form: %s is now %s\n", r.FormBefore, r.FormAfter)
	fmt.Fprintln(w, "These can sign in as admins. Block those who should not, with packstation block-user:")
	for _, admin := range r.Admins {
		fmt.Fprintf(w, "  %q\n", admin)
	}
	if len(r.Admins) == 0 {
		fmt.Fprintln(w, "  nobody, use packstation grant --role admin")
	}
}
