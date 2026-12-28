package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/podcd/packstation/internal/audit"
	"github.com/podcd/packstation/internal/auth"
	"github.com/podcd/packstation/internal/config"
	"github.com/podcd/packstation/internal/database"
	"github.com/podcd/packstation/internal/queue"
	"github.com/podcd/packstation/internal/server"
	"github.com/podcd/packstation/internal/session"
	"github.com/podcd/packstation/internal/storage"
	"github.com/podcd/packstation/internal/storage/filesystem"
	"github.com/podcd/packstation/internal/storage/s3"
	"github.com/podcd/packstation/internal/ui"
)

const startTimeout = 30 * time.Second

func serve(ctx context.Context, cfg config.Config, events io.Writer, log *slog.Logger) error {
	if err := cfg.CheckServe(); err != nil {
		return err
	}
	proxies, err := cfg.Proxies()
	if err != nil {
		return err
	}
	zone, err := time.LoadLocation(cfg.UI.TimeZone)
	if err != nil {
		return err
	}
	var secure *tls.Config
	if cfg.TLS.CertFile != "" {
		if secure, err = server.TLS(cfg.TLS.CertFile, cfg.TLS.KeyFile, log); err != nil {
			return err
		}
	}
	starting, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	db, err := database.Open(starting, cfg.Database.URL)
	if err != nil {
		return err
	}
	defer db.Close()
	quarantine, err := openStore(starting, "quarantine", cfg.Storage.Quarantine, log)
	if err != nil {
		return err
	}
	release, err := openStore(starting, "release", cfg.Storage.Release, log)
	if err != nil {
		return err
	}
	ready := func(ctx context.Context) error {
		return errors.Join(named("database", db.Ping(ctx)), named("quarantine", quarantine.Check(ctx)), named("release", release.Check(ctx)))
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	var background sync.WaitGroup
	defer background.Wait()
	backgroundCtx, stop := context.WithCancel(ctx)
	defer stop()
	background.Go(func() { audit.Export(backgroundCtx, db, events, log) })
	jobs := queue.New(db, queue.Config{Hold: cfg.Jobs.Hold, MaxScanTime: cfg.Jobs.MaxScanTime, Attempts: cfg.Jobs.Attempts, Pause: cfg.Jobs.Pause})
	background.Go(func() { jobs.Run(backgroundCtx, log) })

	tokens := auth.New(auth.Config{
		Issuer: cfg.Auth.OIDC.Issuer, Audiences: cfg.Auth.OIDC.APIAudiences,
		UserIDClaim: cfg.Auth.OIDC.UserIDClaim, GroupsClaim: cfg.Auth.OIDC.GroupsClaim, AllowHTTP: cfg.Auth.OIDC.AllowHTTP, Log: log,
	})
	go func() { // not needed to start, but a mistake in the configuration shows at once
		if err := tokens.Connect(ctx); err != nil && ctx.Err() == nil {
			log.Warn("nobody can sign in yet", "error", err)
		}
	}()

	if addr, ok := ln.Addr().(*net.TCPAddr); secure == nil && len(proxies) == 0 && (!ok || !addr.IP.IsLoopback()) {
		log.Warn("tokens and files are sent unencrypted: set tls.certFile and tls.keyFile, or trustedProxies if a reverse proxy has TLS")
	}
	log.Info("listening", "address", ln.Addr().String(), "tls", secure != nil, "version", Version)
	o := server.Options{DB: db, Tokens: tokens, Browsers: browsers(cfg, tokens, db, log), Ready: ready, Proxies: proxies, Log: log}
	if o.Browsers != nil {
		o.Pages = func(api http.Handler) http.Handler { return ui.Handler(api, ui.Options{Zone: zone, Log: log}) }
	}
	return server.Run(ctx, ln, secure, server.Handler(o), log)
}

// browsers returns the sign-in with a browser, or nil if it is not configured.
func browsers(cfg config.Config, tokens *auth.Verifier, db *pgxpool.Pool, log *slog.Logger) *server.Browsers {
	o := cfg.Auth.OIDC
	if o.ClientID == "" {
		return nil
	}
	provider := tokens.Browser(o.ClientID, o.ClientSecret, server.CallbackURL(cfg.UI.PublicURL), o.Scopes)
	return &server.Browsers{
		PublicURL: cfg.UI.PublicURL, Provider: provider,
		Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: cfg.Auth.Session.Idle, Max: cfg.Auth.Session.Max,
			Issuer: o.Issuer, Refresher: provider, Log: log,
		},
	}
}

func openStore(ctx context.Context, name string, cfg config.Store, log *slog.Logger) (storage.Store, error) {
	if cfg.Path != "" {
		s, err := filesystem.New(cfg.Path)
		return s, named(name, err)
	}
	s, err := s3.New(s3.Config{
		Endpoint: cfg.S3.Endpoint, Region: cfg.S3.Region, Bucket: cfg.S3.Bucket,
		AccessKey: cfg.S3.AccessKey, SecretKey: cfg.S3.SecretKey,
	})
	if err != nil {
		return nil, named(name, err)
	}
	if err := s.Check(ctx); err != nil {
		return nil, named(name, err)
	}
	switch versioned, err := s.Versioned(ctx); {
	case err != nil:
		log.Warn("cannot tell whether the bucket keeps old versions; if it does, deleted files stay in it", "store", name, "error", err)
	case versioned:
		return nil, named(name, errors.New("versioning is on in the bucket, so deleted files would stay in it: turn it off"))
	}
	return s, nil
}

func named(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}
