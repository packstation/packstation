package cli

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/packstation/packstation/internal/clamav"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/link"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/server"
	"github.com/packstation/packstation/internal/worker"
)

func newWorkerCommand() *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use:   "worker",
		Short: "scan files for Central Packstation",
		Long:  "Scan files for Central Packstation with ClamAV. Register the worker there first, and start this command with its join token.",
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
	var measured net.Listener
	if cfg.Metrics.Listen != "" {
		if measured, err = (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Metrics.Listen); err != nil {
			return fmt.Errorf("metrics.listen: %w", err)
		}
		defer func() { _ = measured.Close() }() // if the start fails below
	}
	starting, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	central, err := link.Open(starting, link.Options{URL: c.URL, Dir: c.Dir, Token: c.JoinToken, Log: log})
	if err != nil {
		return err
	}
	defer central.Close() //nolint:errcheck // the process ends
	if !slices.Contains(central.Scanners(), engine.Name()) {
		return fmt.Errorf("the worker %s is not registered for the scanner %s: remove it and register it again", central.Name(), engine.Name())
	}
	log.Info("worker started", "name", central.Name(), "version", Version)
	var renewing sync.WaitGroup
	defer renewing.Wait()
	renewing.Go(func() { central.Run(ctx) })
	w := &worker.Worker{Central: central, Engine: engine, Parallel: int(c.Parallel), ScanTime: c.MaxScanTime, Version: Version, Log: log}
	if measured == nil {
		w.Run(ctx)
		return nil
	}
	log.Info("listening for metrics", "address", measured.Addr().String())
	show := func(_ context.Context, p *metrics.Page) {
		metrics.Certificates(p, map[string]time.Time{"worker": central.Expires()})
		w.Metrics(p)
	}
	return together(ctx,
		func(ctx context.Context) error { w.Run(ctx); return nil },
		func(ctx context.Context) error { return server.Run(ctx, measured, nil, metrics.Handler(show), log) })
}
