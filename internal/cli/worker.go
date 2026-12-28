package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"

	"github.com/spf13/cobra"

	"github.com/podcd/packstation/internal/clamav"
	"github.com/podcd/packstation/internal/config"
	"github.com/podcd/packstation/internal/link"
	"github.com/podcd/packstation/internal/worker"
)

func newWorkerCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "worker",
		Short: "scan files for a main instance",
		Long:  "Scan files for a main instance with ClamAV. Register the worker there first, and start this command with its join token.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(path, os.LookupEnv)
			if err != nil {
				return err
			}
			return work(cmd.Context(), cfg, newLogger(cmd.ErrOrStderr(), cfg.Log))
		},
	}
	configFlag(cmd, &path)
	return cmd
}

func work(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	if err := cfg.CheckWorker(); err != nil {
		return err
	}
	c := cfg.Worker
	engine, err := clamav.New(c.ClamAV)
	if err != nil {
		return fmt.Errorf("worker.clamav: %w", err)
	}
	starting, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	main, err := link.Open(starting, link.Options{URL: c.URL, Dir: c.Dir, Token: c.JoinToken, Log: log})
	if err != nil {
		return err
	}
	defer main.Close() //nolint:errcheck // the process ends
	if !slices.Contains(main.Scanners(), worker.Scanner) {
		return fmt.Errorf("the worker %s is not registered for the scanner %s: remove it and register it again", main.Name(), worker.Scanner)
	}
	log.Info("worker started", "name", main.Name(), "version", Version)
	var renewing sync.WaitGroup
	defer renewing.Wait()
	renewing.Go(func() { main.Run(ctx) })
	(&worker.Worker{Main: main, Engine: engine, Parallel: int(c.Parallel), ScanTime: c.MaxScanTime, Version: Version, Log: log}).Run(ctx)
	return nil
}
