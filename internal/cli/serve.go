package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/queue"
	"github.com/packstation/packstation/internal/release"
	"github.com/packstation/packstation/internal/restore"
	"github.com/packstation/packstation/internal/server"
	"github.com/packstation/packstation/internal/session"
	"github.com/packstation/packstation/internal/storage"
	"github.com/packstation/packstation/internal/storage/filesystem"
	"github.com/packstation/packstation/internal/storage/s3"
	"github.com/packstation/packstation/internal/submission"
	"github.com/packstation/packstation/internal/ui"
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
	warning, err := database.Secure(cfg.Database.URL)
	if err != nil {
		return fmt.Errorf("database.url: %w", err)
	}
	if warning != "" {
		log.Warn(warning, "setting", "database.url")
	}
	if cfg.Database.MigrationURL != "" {
		log.Warn("the server can see the password of the database owner, who can change audit events: set it only for packstation migrate", "setting", "database.migrationUrl")
	}
	db, err := database.Open(starting, cfg.Database.URL)
	if err != nil {
		return err
	}
	defer db.Close()
	// Before the first job: which files can be released depends on it.
	providerUp, err := useProvider(starting, db, &cfg, log)
	if err != nil {
		return err
	}
	var ca *pki.CA
	if cfg.KeysDir != "" {
		if ca, err = pki.Load(filepath.Join(cfg.KeysDir, pki.File)); err != nil {
			return fmt.Errorf("keysDir: %w", err)
		}
	}
	quarantine, err := openStore(starting, "quarantine", cfg.Storage.Quarantine, log)
	if err != nil {
		return err
	}
	released, err := openStore(starting, "release", cfg.Storage.Release, log)
	if err != nil {
		return err
	}
	ready := func(ctx context.Context) error {
		return errors.Join(named("database", db.Ping(ctx)), named("quarantine", quarantine.Check(ctx)), named("release", released.Check(ctx)))
	}

	var lc net.ListenConfig
	listen := func() (net.Listener, error) { return lc.Listen(ctx, "tcp", cfg.Listen) }
	if path := cfg.Socket(); path != "" {
		listen = func() (net.Listener, error) { return listenOn(ctx, path) }
	}
	ln, err := listen()
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }() // if the start fails below
	var internal net.Listener
	if ca != nil {
		if internal, err = lc.Listen(ctx, "tcp", cfg.Internal.Listen); err != nil {
			return fmt.Errorf("internal.listen: %w", err)
		}
		defer func() { _ = internal.Close() }()
	}
	var measured net.Listener
	if cfg.Metrics.Listen != "" {
		if measured, err = lc.Listen(ctx, "tcp", cfg.Metrics.Listen); err != nil {
			return fmt.Errorf("metrics.listen: %w", err)
		}
		defer func() { _ = measured.Close() }()
	}
	var background sync.WaitGroup
	defer background.Wait()
	backgroundCtx, stop := context.WithCancel(ctx)
	defer stop()
	background.Go(func() { audit.Export(backgroundCtx, db, events, log) })
	values := &metrics.Main{
		DB: db, Stores: map[string]metrics.Check{"quarantine": quarantine.Check, "release": released.Check},
		Certificates: map[string]func() time.Time{}, Failed: &metrics.Counter{}, ProviderUp: providerUp, Log: log,
	}
	scans := queue.Config{
		Hold: cfg.Jobs.Hold, MaxScanTime: cfg.Jobs.MaxScanTime, Attempts: cfg.Jobs.Attempts, Pause: cfg.Jobs.Pause,
		Failed: func(kind, scanner string) { values.Failed.Add(metrics.Labels("kind", kind, "scanner", scanner), 1) },
	}
	jobs := queue.New(db, scans)

	u := cfg.Uploads
	submissions := &submission.Submissions{
		DB: db, Store: quarantine, Log: log, MaxBytes: u.MaxBytes, MaxOpen: u.MaxOpen, MaxRunning: u.MaxRunning, MaxRunningPerUser: u.MaxRunningPerUser,
		MaxUserBytes: u.MaxUserBytes, MaxTotalBytes: u.MaxTotalBytes, MinFreeBytes: u.MinFreeBytes, KeepFinished: u.KeepFinished, KeepWaiting: u.KeepWaiting,
	}
	if disk, ok := quarantine.(*filesystem.Store); ok {
		submissions.Free = disk.Free
	} else if u.MaxTotalBytes == 0 {
		log.Warn("uploads can fill the bucket: set uploads.maxTotalBytes, because its free space is not known", "store", "quarantine")
	}
	releases := &release.Releases{DB: db, Queue: jobs, Quarantine: quarantine, Store: released, KeepEnded: u.KeepFinished, Log: log}
	background.Go(func() {
		restore.Outside(backgroundCtx, db, log, func(ctx context.Context) {
			var all sync.WaitGroup
			all.Go(func() { jobs.Run(ctx, log) })
			all.Go(func() { submissions.Run(ctx) })
			all.Go(func() { releases.Run(ctx) })
			all.Wait()
		})
	})

	var key []byte
	if cfg.Auth.Local.Enabled {
		if key, err = local.ReadKey(cfg.Auth.Local.KeyFile); err != nil {
			return fmt.Errorf("auth.local.keyFile: %w", err)
		}
	}
	provider := auth.New(auth.Config{
		Issuer: cfg.Auth.OIDC.Issuer, Audiences: cfg.Auth.OIDC.APIAudiences,
		UserIDClaim: cfg.Auth.OIDC.UserIDClaim, GroupsClaim: cfg.Auth.OIDC.GroupsClaim, AllowHTTP: cfg.Auth.OIDC.AllowHTTP, Log: log,
	})
	tokens := auth.Verifiers{}
	if cfg.HasProvider() {
		tokens = auth.Verifiers{provider}
	}
	options := server.Options{DB: db, CA: ca, Tokens: tokens, Submissions: submissions, Releases: releases, Ready: ready, Proxies: proxies, Log: log}
	if options.Browsers = browsers(cfg, provider, db, log); key != nil {
		address, _ := url.Parse(cfg.UI.PublicURL) // it was checked
		if options.Local, err = local.New(db, options.Browsers.Sessions, key, address.Hostname(), nil); err != nil {
			return err
		}
		if err := options.Local.CheckKey(starting); err != nil {
			log.Error("local users cannot sign in", "error", err)
		}
	}
	go func() { // not needed to start, but a mistake in the configuration shows at once
		if !cfg.HasProvider() {
			return
		}
		if err := provider.Connect(ctx); err != nil && ctx.Err() == nil {
			log.Warn("nobody can sign in yet", "error", err)
		}
	}()

	if addr, ok := ln.Addr().(*net.TCPAddr); secure == nil && len(proxies) == 0 && ok && !addr.IP.IsLoopback() {
		log.Warn("tokens and files are sent unencrypted: set tls.certFile and tls.keyFile, or trustedProxies if a reverse proxy has TLS")
	}
	log.Info("listening", "address", ln.Addr().String(), "tls", secure != nil, "version", Version)
	if options.Browsers != nil {
		options.Pages = func(api http.Handler) http.Handler {
			return ui.Handler(api, ui.Options{Zone: zone, MaxBytes: u.MaxBytes, KeepFinished: u.KeepFinished, Workers: ca != nil, Log: log})
		}
	}
	ports := []func(context.Context) error{func(ctx context.Context) error { return server.Run(ctx, ln, secure, server.Handler(options), log) }}
	if ca != nil {
		reserved, err := database.Reserve(ctx, db, server.InternalConns)
		if err != nil {
			return err
		}
		defer reserved.Close()
		background.Go(func() { watchCA(backgroundCtx, ca, log) })
		log.Info("listening for workers", "address", internal.Addr().String())
		ports = append(ports, func(ctx context.Context) error {
			return server.Run(ctx, internal, ca.ServerTLS(time.Now, log), server.InternalHandler(server.InternalOptions{DB: reserved, CA: ca, Jobs: scans, Store: quarantine, Log: log}), log)
		})
		values.Certificates["ca"] = func() time.Time { return ca.Certificate.NotAfter }
	}
	if secure != nil {
		values.Certificates["tls"] = func() time.Time {
			current, _ := secure.GetCertificate(nil) // it never fails, and a renewed one is there at once
			return current.Leaf.NotAfter
		}
	}
	if measured != nil {
		log.Info("listening for metrics", "address", measured.Addr().String())
		ports = append(ports, func(ctx context.Context) error {
			return server.Run(ctx, measured, nil, metrics.Handler(values.Write), log)
		})
	}
	return together(ctx, ports...)
}

// listenOn opens a Unix socket. After a crash, the old one is still there.
func listenOn(ctx context.Context, path string) (net.Listener, error) {
	var d net.Dialer
	if conn, err := d.DialContext(ctx, "unix", path); err == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("listen: %s is in use", path)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().Type() == fs.ModeSocket {
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	// The proxy runs as another user, in the group of this one. Whoever connects can claim to be any client.
	if err := os.Chmod(path, 0o660); err != nil { // #nosec G302
		_ = ln.Close()
		return nil, fmt.Errorf("listen: %w", err)
	}
	return ln, nil
}

// together runs all until ctx ends, or one of them does: one port does not stay open without the others.
func together(ctx context.Context, all ...func(context.Context) error) error {
	ctx, end := context.WithCancel(ctx)
	defer end()
	errs := make([]error, len(all))
	var running sync.WaitGroup
	for i, run := range all {
		running.Go(func() {
			defer end()
			errs[i] = run(ctx)
		})
	}
	running.Wait()
	return errors.Join(errs...)
}

// watchCA says once an hour why no worker can connect any more. The server only logs a TLS error for each connection.
func watchCA(ctx context.Context, ca *pki.CA, log *slog.Logger) {
	for tick := time.NewTicker(time.Hour); ; {
		if end := ca.Certificate.NotAfter; !time.Now().Before(end) {
			log.Error("the internal CA has expired, so no worker can connect", "expired", end)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// useProvider records which identity provider is in use. If the database belongs to another one, cfg has none afterwards:
// everybody else can still work. up is nil if none is configured.
func useProvider(ctx context.Context, db *pgxpool.Pool, cfg *config.Config, log *slog.Logger) (up *bool, err error) {
	by := audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}
	if !cfg.HasProvider() {
		_, err := access.UseProviders(ctx, db, nil, by)
		return nil, err
	}
	refused, err := access.UseProviders(ctx, db, nil, by, access.Provider{Issuer: cfg.Auth.OIDC.Issuer, Claim: cfg.Auth.OIDC.UserIDClaim})
	if err != nil {
		return nil, err
	}
	err = refused[cfg.Auth.OIDC.Issuer]
	if other := (*access.SourceError)(nil); errors.As(err, &other) {
		log.Error("nobody can sign in with the identity provider, because this database was used with another issuer. Local users and service accounts still work. If it is the same provider with a new address, run packstation move-sign-in and restart the server. For another provider, add --new-users.",
			"setting", "auth.oidc.issuer", "expected", other.Expected, "configured", other.Configured)
		cfg.Auth.OIDC = config.OIDC{}
		return new(false), nil
	}
	return new(true), err
}

// browsers returns the sign-in with a browser, or nil if it is not configured.
func browsers(cfg config.Config, provider *auth.Verifier, db *pgxpool.Pool, log *slog.Logger) *server.Browsers {
	o := cfg.Auth.OIDC
	if o.ClientID == "" && !cfg.Auth.Local.Enabled {
		return nil
	}
	b := &server.Browsers{
		PublicURL: cfg.UI.PublicURL,
		Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: cfg.Auth.Session.Idle, Max: cfg.Auth.Session.Max,
			Local: cfg.Auth.Local.Enabled, Log: log,
		},
	}
	if o.ClientID != "" { // else sessions of the provider from an earlier configuration end
		browser := provider.Browser(o.ClientID, o.ClientSecret, server.CallbackURL(cfg.UI.PublicURL, ""), o.Scopes)
		b.Providers, b.Sessions.Refreshers = []server.Provider{{Browser: browser}}, map[string]session.Refresher{o.Issuer: browser}
	}
	return b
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
