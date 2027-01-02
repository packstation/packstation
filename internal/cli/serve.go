package cli

import (
	"cmp"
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
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/net/http/httpproxy"

	"github.com/packstation/packstation/internal/access"
	"github.com/packstation/packstation/internal/audit"
	"github.com/packstation/packstation/internal/auth"
	"github.com/packstation/packstation/internal/component"
	"github.com/packstation/packstation/internal/config"
	"github.com/packstation/packstation/internal/database"
	"github.com/packstation/packstation/internal/local"
	"github.com/packstation/packstation/internal/metrics"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/policy"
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

var startTimeout = 30 * time.Second // changed only in tests

func serve(ctx context.Context, cfg config.Config, events io.Writer, log *slog.Logger) error {
	if err := cfg.CheckServe(); err != nil {
		return err
	}
	limitMemory()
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
	if p := httpproxy.FromEnvironment().HTTPSProxy; cfg.Auth.Proxy != "" && p != "" && p != cfg.Auth.Proxy {
		log.Warn("HTTPS_PROXY is ignored, HTTPS_PROXY_FILE is set")
	}
	db, err := database.Open(starting, cfg.Database.URL)
	if err != nil {
		return err
	}
	defer db.Close()
	// Before the first job: which files can be released depends on it.
	var ldap *ldapDirectory
	var ldapID, ldapKnown string
	if cfg.Auth.LDAP != nil {
		if ldap, err = newDirectory(*cfg.Auth.LDAP, db, log); err != nil {
			return err
		}
		if ldapID, ldapKnown, err = ldap.identify(starting); err != nil {
			ldap.report(err)
		}
	}
	providers, providersUp, refused, err := useProviders(starting, db, cfg, ldap, ldapID, log)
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
	values := &metrics.Central{
		DB: db, Stores: map[string]metrics.Check{"quarantine": quarantine.Check, "release": released.Check},
		Certificates: map[string]func() time.Time{}, Failed: &metrics.Counter{}, Providers: providersUp, Log: log,
	}
	scans := queue.Config{
		Hold: 5 * time.Minute, MaxScanTime: cfg.Jobs.MaxScanTime, Attempts: cfg.Jobs.Attempts, Pause: 30 * time.Second, KeepAttempts: cfg.Jobs.KeepAttempts,
		Failed: func(kind, scanner string) { values.Failed.Add(metrics.Labels("kind", kind, "scanner", scanner), 1) },
	}
	jobs := queue.New(db, scans)

	u := cfg.Uploads
	submissions, releases := files(u)
	submissions.DB, submissions.Store, submissions.Log = db, quarantine, log
	releases.DB, releases.Queue, releases.Quarantine, releases.Store, releases.Log = db, jobs, quarantine, released, log
	submissions.Cleaned, releases.Cleaned = values.Cleaned("quarantine"), values.Cleaned("release")
	submissions.Received = func(bytes int64) { values.Transferred.Add(metrics.Labels("direction", "upload"), int(bytes)) }
	releases.Downloaded = func(bytes int64) { values.Transferred.Add(metrics.Labels("direction", "download"), int(bytes)) }
	downloads := &server.Downloads{}
	values.Uploads, values.Downloads = submissions.Running, downloads.Running
	values.Buckets = map[string]string{"quarantine": cfg.Storage.Quarantine.S3.Bucket, "release": cfg.Storage.Release.S3.Bucket}
	if public := newPublicCertificate(cfg.UI.PublicURL); public != nil {
		values.PublicHost, values.Certificates["public"] = public.host, public.End
		background.Go(func() { public.watch(backgroundCtx, log) })
	}
	if disk, ok := quarantine.(*filesystem.Store); ok {
		submissions.Free = disk.Free
	} else if u.MaxTotalBytes == 0 {
		log.Warn("uploads can fill the bucket: set uploads.maxTotalBytes, because its free space is not known", "store", "quarantine")
	}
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
		if path := cfg.Auth.Local.KeyFile; path != "" {
			if key, err = local.ReadKey(path); err != nil {
				return fmt.Errorf("auth.local.keyFile: %w", err)
			}
		} else if key, err = local.ReadKey(filepath.Join(cfg.KeysDir, local.KeyFile)); errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("keysDir: %w. Run packstation ca create, or restore the file from your backup", err)
		} else if err != nil {
			return fmt.Errorf("keysDir: %w", err)
		}
	}
	tokens := verifiers(providers, cfg.Auth.Proxy, log)
	options := server.Options{DB: db, CA: ca, Tokens: tokens, Submissions: submissions, Releases: releases, MaxScanTime: cfg.Jobs.MaxScanTime, Downloads: downloads, Values: values, Zone: zone, Ready: ready, Proxies: proxies, HSTSMaxAge: cfg.TLS.HSTSMaxAge, Log: log}
	options.SignInSources = signInSources(cfg, ldap, refused)
	if options.Browsers = browsers(cfg, providers, tokens, db, log); key != nil {
		address, _ := url.Parse(cfg.UI.PublicURL) // it was checked
		if options.Local, err = local.New(db, options.Browsers.Sessions, key, address.Hostname(), nil); err != nil {
			return err
		}
		if err := options.Local.CheckKey(starting); err != nil {
			log.Error("local users cannot sign in", "error", err)
		}
	}
	if ldap != nil {
		ldap.sessions = options.Browsers.Sessions
		ldap.sessions.Directory = ldap.sources.Has
		if id := cmp.Or(ldapID, ldapKnown); id != "" { // without an answer, the sessions of the last one stay
			if err := ldap.use(starting, id, ldapID != ""); err != nil {
				return err
			}
		}
		options.Directories, options.DirectoryUsers, options.DirectoryName = &ldap.sources, ldap.users.Load, ldap.Name
		values.Lookups, values.Outdated, values.Passwords = ldap.lookups, ldap.sources.Outdated, ldap.checks
		background.Go(func() {
			ldap.run(backgroundCtx, directoryPause, func(ctx context.Context, id string) error {
				_, _, _, err := useProviders(ctx, db, cfg, ldap, id, slog.New(slog.DiscardHandler)) // the others were logged at the start
				return err
			})
		})
	}
	for i, p := range providers { // not needed to start, but a mistake in the configuration shows at once
		go func() {
			if err := tokens[i].Connect(ctx); err != nil && ctx.Err() == nil {
				log.Warn("nobody can sign in with the identity provider yet", "provider", p.ID, "error", err)
			}
		}()
	}

	if addr, ok := ln.Addr().(*net.TCPAddr); secure == nil && len(proxies) == 0 && ok && !addr.IP.IsLoopback() {
		log.Warn("tokens and files are sent unencrypted: set tls.certFile and tls.keyFile, or trustedProxies if a reverse proxy has TLS")
	}
	log.Info("listening", "address", ln.Addr().String(), "tls", secure != nil, "version", Version)
	if options.Browsers != nil {
		names := map[string]string{}
		for _, p := range cfg.Providers() {
			names[p.Issuer] = p.Name
		}
		options.Pages = func(api http.Handler) http.Handler {
			o := ui.Options{Version: Version, Zone: zone, MaxBytes: u.MaxBytes, KeepFinished: u.KeepFinished, Workers: ca != nil, Providers: names, Log: log}
			if ldap != nil {
				o.DirectoryName, o.IsDirectory = ldap.Name, ldap.sources.Has
			}
			return ui.Handler(api, o)
		}
	}
	ports := []func(context.Context) error{func(ctx context.Context) error { return server.Run(ctx, ln, secure, server.Handler(options), log) }}
	if ca != nil {
		reserved, err := database.Reserve(ctx, db, server.InternalConns)
		if err != nil {
			return err
		}
		defer reserved.Close()
		background.Go(func() { watchCA(backgroundCtx, db, ca, log, time.After) })
		log.Info("listening for workers", "address", internal.Addr().String(), "ca_expires", ca.Certificate.NotAfter)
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

// files passes the settings of the files on. A lost one can delete files too early.
func files(u config.Uploads) (*submission.Submissions, *release.Releases) {
	return &submission.Submissions{
			MaxBytes: u.MaxBytes, MaxOpen: u.MaxOpen, MaxRunning: u.MaxRunning, MaxRunningPerUser: u.MaxRunningPerUser,
			MaxUserBytes: u.MaxUserBytes, MaxTotalBytes: u.MaxTotalBytes, MinFreeBytes: u.MinFreeBytes, Timeout: u.Timeout, KeepFinished: u.KeepFinished, KeepMalware: u.KeepMalware, KeepWaiting: u.KeepWaiting,
		},
		&release.Releases{KeepEnded: u.KeepFinished, KeepMalware: u.KeepMalware}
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

// firstLook is the time that workers have to connect after the start. After a restore, the database can be older than ca.pem.
// It then has another CA for a worker until the worker has connected.
const firstLook = 5 * time.Minute

// watchCA says once an hour why workers cannot connect. The server only logs a TLS error for each connection. Once a day, it
// says that the CA ends soon. after is time.After.
func watchCA(ctx context.Context, db component.Reader, ca *pki.CA, log *slog.Logger, after func(time.Duration) <-chan time.Time) {
	wait := firstLook
	for round := 0; ; round++ {
		reportCA(ca, time.Now(), round%24 == 0, log)
		if round > 0 {
			reportWorkers(ctx, db, ca, log)
		}
		select {
		case <-ctx.Done():
			return
		case <-after(wait):
		}
		wait = time.Hour
	}
}

// caEndsSoon is early, because a company can need weeks to sign the next certificate.
const caEndsSoon = 90 * 24 * time.Hour

func reportCA(ca *pki.CA, now time.Time, daily bool, log *slog.Logger) {
	end := ca.Certificate.NotAfter
	renew := "run packstation ca renew, and restart Packstation"
	if ca.Signed() {
		renew = "run packstation ca request, have it signed, run packstation ca import, and restart Packstation"
	}
	if err := ca.Check(now); !now.Before(end) {
		log.Error("the internal CA has expired, so no worker can connect: "+renew+". Every worker then needs a new join token", "expired", end)
	} else if err != nil {
		log.Error("the certificate of the internal CA does not work, so no worker can join, and others can stop: import a certificate that works, or restore ca.pem from your backup", "error", err)
	} else if left := end.Sub(now); daily && left < caEndsSoon {
		log.Warn("the internal CA ends soon. Before that, "+renew, "expires", end, "days_left", int(left.Hours()/24))
	}
}

func reportWorkers(ctx context.Context, db component.Reader, ca *pki.CA, log *slog.Logger) {
	switch names, err := component.OfAnotherCA(ctx, db, ca.Certificate); {
	case err != nil && ctx.Err() == nil:
		log.Error("cannot check which CA the workers have", "error", err)
	case len(names) > 0:
		log.Error("these workers cannot connect, because their certificate is from another CA than ca.pem: create a new join token for each of them. If ca.pem is the wrong one, restore it from your backup instead, but never one that was stolen", "workers", names)
	}
}

// useProviders records which identity providers are in use, and returns them. If one does not fit to the database, only its
// users cannot sign in. up has all of them by their ID, and refused has the reasons by issuer.
//
// ldap can be nil. ldapID is empty if it has not answered.
func useProviders(ctx context.Context, db *pgxpool.Pool, cfg config.Config, ldap *ldapDirectory, ldapID string, log *slog.Logger) (used []config.AdditionalProvider, up map[string]bool, refused map[string]error, err error) {
	inPolicy, err := policyGroups(ctx, db)
	if err != nil {
		return nil, nil, nil, err
	}
	all := configured(cfg)
	if ldap != nil {
		all = append(all, ldap.provider(ldapID))
	}
	refused, err = access.UseProviders(ctx, db, inPolicy, audit.Source{Actor: audit.Actor{Type: audit.System}, CorrelationID: rand.Text()}, all...)
	if err != nil {
		return nil, nil, nil, err
	}
	if replaced := (*access.ReplacedError)(nil); errors.As(refused[ldapID], &replaced) {
		ldap.log.Warn("the LDAP directory was replaced by another one. It takes over at its first sign-in. The users, groups and roles of the previous one don't apply to it. If it is a copy of the previous one, run packstation move-sign-in and restart the server.",
			"previous", replaced.Previous, "directory", ldapID)
	} else if err := refused[ldapID]; err != nil {
		return nil, nil, nil, fmt.Errorf("auth.ldap: %w", err)
	}
	up = map[string]bool{}
	for _, p := range cfg.Providers() {
		why := refused[p.Issuer]
		if up[p.ID] = why == nil; why == nil {
			used = append(used, p)
			continue
		}
		setting := "auth.oidc"
		if p.ID != config.DefaultProvider {
			setting = "auth.additionalProviders"
		}
		log := log.With("provider", p.ID)
		other, prefix := (*access.SourceError)(nil), (*access.PrefixError)(nil)
		switch {
		case errors.As(why, &other):
			log.Error("nobody can sign in with the identity provider, because this database was used with another issuer. Local users and service accounts still work. If it is the same provider with a new address, run packstation move-sign-in and restart the server. For another provider, add --new-users.",
				"setting", setting+".issuer", "expected", other.Expected, "configured", other.Configured)
		case errors.As(why, &prefix) && p.ID != config.DefaultProvider && prefix.Remembered == "":
			log.Error("nobody can sign in with the identity provider, because its groups have no prefix in this database, and only auth.oidc can be without one. Check the roles of groups without a prefix, because they apply to this provider. Then set it in auth.oidc, move the provider from there to auth.additionalProviders with its current groupPrefix, and restart the server.",
				"setting", setting+".groupPrefix", "expected", "", "configured", p.GroupPrefix)
		case errors.As(why, &prefix) && p.ID != config.DefaultProvider:
			log.Error("nobody can sign in with the identity provider, because its groups have another prefix in this database. If groupPrefix is not set, it comes from the id, so this also happens after a change of the id. Set groupPrefix to the expected one and restart the server.",
				"setting", setting+".groupPrefix", "expected", prefix.Remembered, "configured", p.GroupPrefix)
		case errors.As(why, &prefix):
			log.Error("nobody can sign in with the identity provider, because its groups have another prefix in this database. Set the expected one and restart the server.",
				"setting", setting+".groupPrefix", "expected", prefix.Remembered, "configured", p.GroupPrefix)
		default:
			log.Error("nobody can sign in with the identity provider, because Packstation already knows groups with its prefix, and they could have roles. Choose another prefix and restart the server.",
				"setting", setting+".groupPrefix", "configured", p.GroupPrefix, "error", why)
		}
	}
	return used, up, refused, nil
}

// configured returns the identity providers in the configuration.
func configured(cfg config.Config) (all []access.Provider) {
	for _, p := range cfg.Providers() {
		all = append(all, access.Provider{Issuer: p.Issuer, Name: shownName(p.OIDC), Claim: p.UserIDClaim, Prefix: p.GroupPrefix, Separate: p.WithoutEmail == config.Separate, Everyone: p.Everyone})
	}
	return all
}

// policyGroups returns the groups that the policy in force names.
func policyGroups(ctx context.Context, db policy.Reader) ([]string, error) {
	inForce, err := policy.Current(ctx, db)
	if errors.Is(err, policy.ErrNone) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	p, err := policy.Parse(inForce.Document)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	return p.Groups(), nil
}

// verifiers returns what checks the access tokens of each provider.
func verifiers(providers []config.AdditionalProvider, proxy string, log *slog.Logger) (all auth.Verifiers) {
	for _, p := range providers {
		all = append(all, auth.New(auth.Config{
			Issuer: p.Issuer, Audiences: p.APIAudiences, UserIDClaim: p.UserIDClaim, GroupsClaim: p.GroupsClaim, Prefix: p.GroupPrefix, AllowHTTP: p.AllowHTTP, Proxy: proxy, Log: log,
		}))
	}
	return all
}

// browsers returns the sign-in with a browser, or nil if it is not configured. tokens has the verifier of each provider.
// providers are those in use. If that is none of the configured ones, people still get a page that says so.
func browsers(cfg config.Config, providers []config.AdditionalProvider, tokens auth.Verifiers, db *pgxpool.Pool, log *slog.Logger) *server.Browsers {
	b := &server.Browsers{
		PublicURL: cfg.UI.PublicURL,
		Sessions: &session.Sessions{
			Store: session.Database{Pool: db}, Idle: cfg.Auth.Session.Idle, Max: cfg.Auth.Session.Max,
			Refreshers: map[string]session.Refresher{}, Local: cfg.Auth.Local.Enabled, Log: log,
		},
	}
	for i, p := range providers {
		if p.ClientID == "" { // sessions from an earlier configuration end
			continue
		}
		id := p.ID
		if id == config.DefaultProvider {
			id = "" // its address was there before the others
		}
		browser := tokens[i].Browser(p.ClientID, p.ClientSecret, server.CallbackURL(cfg.UI.PublicURL, id), p.Scopes)
		b.Providers = append(b.Providers, server.Provider{ID: id, Name: p.Title(), Browser: browser})
		b.Sessions.Refreshers[p.Issuer] = browser
	}
	configured := slices.ContainsFunc(cfg.Providers(), func(p config.AdditionalProvider) bool { return p.ClientID != "" })
	if !configured && !cfg.Auth.Local.Enabled && cfg.Auth.LDAP == nil {
		return nil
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
