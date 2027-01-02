// Package config loads and checks the configuration of an instance.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // for ui.timeZone: a container may have no time zones
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/packstation/packstation/internal/network"
	"github.com/packstation/packstation/internal/pki"
	"github.com/packstation/packstation/internal/yamlline"
)

// Config is the configuration file. Environment variables override single fields.
type Config struct {
	// Listen is the address of the public API, or unix:// and the path of a socket for a reverse proxy (PACKSTATION_LISTEN).
	Listen   string   `yaml:"listen"`
	TLS      TLS      `yaml:"tls"`
	Log      Log      `yaml:"log"`
	Database Database `yaml:"database"`
	Storage  Storage  `yaml:"storage"`
	Auth     Auth     `yaml:"auth"`
	// TrustedProxies are addresses or networks of reverse proxies. Their X-Forwarded-For says where a request came
	// from (PACKSTATION_TRUSTED_PROXIES).
	TrustedProxies []string `yaml:"trustedProxies"`
	Jobs           Jobs     `yaml:"jobs"`
	Uploads        Uploads  `yaml:"uploads"`
	// Internal is the port for workers. It needs KeysDir.
	Internal Internal `yaml:"internal"`
	// KeysDir is the directory for the private CA, which packstation init creates (PACKSTATION_KEYS_DIR).
	KeysDir string  `yaml:"keysDir"`
	UI      UI      `yaml:"ui"`
	Worker  Worker  `yaml:"worker"`
	Metrics Metrics `yaml:"metrics"`
}

// Metrics is the port for Prometheus, of Central Packstation and of a worker. It has no sign-in.
type Metrics struct {
	Listen string `yaml:"listen"` // empty: there is none (PACKSTATION_METRICS_LISTEN)
}

// Worker is only for packstation worker.
type Worker struct {
	URL       string    `yaml:"url"`       // of the internal port of Central Packstation (PACKSTATION_WORKER_URL)
	Dir       string    `yaml:"dir"`       // for the certificate (PACKSTATION_WORKER_DIR)
	JoinToken string    `yaml:"joinToken"` // needed once (PACKSTATION_WORKER_JOIN_TOKEN)
	Scanners  []Scanner `yaml:"scanners"`  // one, until a worker can have several (PACKSTATION_WORKER_SCANNERS)
	ClamAV    string    `yaml:"clamav"`    // was the address of clamd, and is only here for its error
	Parallel  int64     `yaml:"parallel"`  // files at the same time (PACKSTATION_WORKER_PARALLEL)
}

// Scanner is a scanner that somebody else wrote, see api/scanner.yaml.
type Scanner struct {
	Name string `yaml:"name"` // as registered and in the policy
	URL  string `yaml:"url"`
}

// UI is what people see in the browser.
type UI struct {
	// PublicURL is the address that people open, such as https://packstation.example.org (PACKSTATION_UI_PUBLIC_URL).
	PublicURL string `yaml:"publicUrl"`
	TimeZone  string `yaml:"timeZone"` // of times and dates on pages (PACKSTATION_UI_TIME_ZONE)
}

// Internal is the port for workers.
type Internal struct {
	Listen string `yaml:"listen"` // (PACKSTATION_INTERNAL_LISTEN)
	// CALifetime is for a CA that is created or renewed from now on (PACKSTATION_INTERNAL_CA_LIFETIME).
	CALifetime time.Duration `yaml:"caLifetime"`
}

// TLS is the certificate of the public API. Without it, the API is plain HTTP.
type TLS struct {
	CertFile string `yaml:"certFile"` // with the certificates of the issuers (PACKSTATION_TLS_CERT_FILE)
	KeyFile  string `yaml:"keyFile"`  // (PACKSTATION_TLS_KEY_FILE)
	// HSTSMaxAge is how long browsers use only HTTPS for this host name; nil: Packstation does not tell them, 0: they stop
	// (PACKSTATION_TLS_HSTS_MAX_AGE). It also counts if a reverse proxy has TLS.
	HSTSMaxAge *time.Duration `yaml:"hstsMaxAge"`
}

// Jobs says how long and how often scans and release copies are tried.
type Jobs struct {
	MaxScanTime time.Duration `yaml:"maxScanTime"` // for one attempt (PACKSTATION_JOBS_MAX_SCAN_TIME)
	Attempts    int           `yaml:"attempts"`    // (PACKSTATION_JOBS_ATTEMPTS)
	// KeepAttempts is how long the record of a scan attempt stays after its end (PACKSTATION_JOBS_KEEP_ATTEMPTS).
	KeepAttempts time.Duration `yaml:"keepAttempts"`
}

// Auth says who can sign in.
type Auth struct {
	OIDC OIDC `yaml:"oidc"` // can be left out with local users
	// AdditionalProviders are more identity providers beside OIDC. There are no variables for them.
	AdditionalProviders []AdditionalProvider `yaml:"additionalProviders"`
	// LDAP is an LDAP directory, or nil. There are no variables for it.
	LDAP *LDAP `yaml:"ldap"`

	// Proxy is the URL of the HTTP proxy for all identity providers, from HTTPS_PROXY_FILE. Without it, HTTPS_PROXY applies.
	Proxy string `yaml:"-"`

	Local   Local   `yaml:"local"`
	Session Session `yaml:"session"`
}

// LDAP is a directory whose users sign in with their password there.
type LDAP struct {
	Type          string   `yaml:"type"`      // ActiveDirectory or OtherDirectory. A wrong guess would skip the check for disabled users.
	Addresses     []string `yaml:"addresses"` // ldaps://, or ldap:// which always uses StartTLS. All are servers of the same directory.
	SearchAccount string   `yaml:"searchAccount"`
	// SearchPasswordFile is read again while the server runs, see Password.
	SearchPasswordFile string `yaml:"searchPasswordFile"`
	BaseDN             string `yaml:"baseDn"`

	Name              string `yaml:"name"`              // on the sign-in page
	UsernameAttribute string `yaml:"usernameAttribute"` // for the empty ones here and below, see directory.New
	EmailAttribute    string `yaml:"emailAttribute"`
	UserFilter        string `yaml:"userFilter"`
	GroupBaseDN       string `yaml:"groupBaseDn"`
	GroupFilter       string `yaml:"groupFilter"` // not for Active Directory, as the next one
	MemberAttribute   string `yaml:"memberAttribute"`
	Everyone          *bool  `yaml:"everyone"`     // as in OIDC
	WithoutEmail      string `yaml:"withoutEmail"` // as in OIDC

	FailedSignIns FailedSignIns `yaml:"failedSignIns"`
}

// FailedSignIns says how many wrong passwords of a user can reach the directory. Stricter rules of the directory count instead.
type FailedSignIns struct {
	Max        int           `yaml:"max"`
	ResetAfter time.Duration `yaml:"resetAfter"` // without another one
}

// The values of LDAP.Type.
const (
	ActiveDirectory = "activeDirectory"
	OtherDirectory  = "other"
)

// Local is for users who sign in with a password in Packstation.
type Local struct {
	Enabled bool `yaml:"enabled"` // (PACKSTATION_LOCAL_ENABLED)
	// KeyFile has 32 random bytes as base64. They encrypt the second factors in the database (PACKSTATION_LOCAL_KEY_FILE).
	// If it is empty, the key is in KeysDir, where packstation init creates it.
	KeyFile string `yaml:"keyFile"`
}

// Session says how long a browser stays signed in.
type Session struct {
	Idle time.Duration `yaml:"idle"` // without a request (PACKSTATION_SESSION_IDLE)
	Max  time.Duration `yaml:"max"`  // in total (PACKSTATION_SESSION_MAX)
}

// AdditionalProvider is an identity provider with an address of its own for the way back from it.
type AdditionalProvider struct {
	// ID is in the redirect URI. It is also the default for GroupPrefix, with a colon, and the database remembers that one.
	ID   string `yaml:"id"`
	OIDC `yaml:",inline"`
}

// OIDC is an identity provider.
type OIDC struct {
	Issuer string `yaml:"issuer"` // URL of the provider, exactly as its tokens name it (PACKSTATION_OIDC_ISSUER)
	// APIAudiences are the audiences to accept in access tokens (PACKSTATION_OIDC_API_AUDIENCES).
	APIAudiences []string `yaml:"apiAudiences"`
	UserIDClaim  string   `yaml:"userIdClaim"` // (PACKSTATION_OIDC_USER_ID_CLAIM)
	GroupsClaim  string   `yaml:"groupsClaim"` // (PACKSTATION_OIDC_GROUPS_CLAIM)
	// AllowHTTP permits an http:// issuer. Whoever can change the traffic can then sign in as anybody
	// (PACKSTATION_OIDC_ALLOW_HTTP).
	AllowHTTP bool `yaml:"allowHttp"`

	// ClientID is the application for sign-in with a browser. Without it, there is none (PACKSTATION_OIDC_CLIENT_ID).
	ClientID         string `yaml:"clientId"`
	ClientSecret     string `yaml:"clientSecret"`     // (PACKSTATION_OIDC_CLIENT_SECRET)
	ClientSecretFile string `yaml:"clientSecretFile"` // (PACKSTATION_OIDC_CLIENT_SECRET_FILE)
	// Scopes are requested when a person signs in (PACKSTATION_OIDC_SCOPES).
	Scopes []string `yaml:"scopes"`

	Name string `yaml:"name"` // on the sign-in page (PACKSTATION_OIDC_NAME)
	// GroupPrefix is in front of the names of its groups, such as partner: (PACKSTATION_OIDC_GROUP_PREFIX). Only auth.oidc can
	// have none: otherwise a role for a group without a prefix could apply to a group of an additional provider.
	GroupPrefix string `yaml:"groupPrefix"`
	// Everyone says whether its users are in local:everyone. It has to be set if there are several providers
	// (PACKSTATION_OIDC_EVERYONE).
	Everyone *bool `yaml:"everyone"`
	// WithoutEmail is empty, or "separate": its users without an email address have no other account
	// (PACKSTATION_OIDC_WITHOUT_EMAIL).
	WithoutEmail string `yaml:"withoutEmail"`
}

// Uploads limits what users can upload.
type Uploads struct {
	MaxBytes int64 `yaml:"maxBytes"` // of one file (PACKSTATION_UPLOADS_MAX_BYTES)
	// MaxOpen is how many submissions of one user can be on their way (PACKSTATION_UPLOADS_MAX_OPEN).
	MaxOpen           int64 `yaml:"maxOpen"`
	MaxRunning        int64 `yaml:"maxRunning"`        // uploads at the same time (PACKSTATION_UPLOADS_MAX_RUNNING)
	MaxRunningPerUser int64 `yaml:"maxRunningPerUser"` // (PACKSTATION_UPLOADS_MAX_RUNNING_PER_USER)
	MaxUserBytes      int64 `yaml:"maxUserBytes"`      // of one user in quarantine (PACKSTATION_UPLOADS_MAX_USER_BYTES)
	MaxTotalBytes     int64 `yaml:"maxTotalBytes"`     // of all users in quarantine; 0: no limit (PACKSTATION_UPLOADS_MAX_TOTAL_BYTES)
	MinFreeBytes      int64 `yaml:"minFreeBytes"`      // that uploads leave on the disk (PACKSTATION_UPLOADS_MIN_FREE_BYTES)
	// Timeout is how long after its creation the bytes of a submission have to be complete (PACKSTATION_UPLOADS_TIMEOUT).
	Timeout time.Duration `yaml:"timeout"`
	// KeepFinished is how long the bytes stay in quarantine after a submission has ended (PACKSTATION_UPLOADS_KEEP_FINISHED).
	KeepFinished time.Duration `yaml:"keepFinished"`
	// KeepMalware is the same for a file that was rejected because a scanner found malware; 0: until the next cleanup
	// (PACKSTATION_UPLOADS_KEEP_MALWARE).
	KeepMalware time.Duration `yaml:"keepMalware"`
	// KeepWaiting is how long a submission can wait for a scan or a person until it is cancelled; 0: for ever
	// (PACKSTATION_UPLOADS_KEEP_WAITING).
	KeepWaiting time.Duration `yaml:"keepWaiting"`
}

// maxFile is the largest file that the scanner can read.
const maxFile = 2_000_000_000

// Log configures the log output.
type Log struct {
	// Level is debug, info, warn or error (PACKSTATION_LOG_LEVEL).
	Level slog.Level `yaml:"level"`
	// Format is text or json (PACKSTATION_LOG_FORMAT).
	Format string `yaml:"format"`
}

// Database says how to reach PostgreSQL.
type Database struct {
	// URL is for the user the server runs with (PACKSTATION_DATABASE_URL).
	URL string `yaml:"url"`
	// MigrationURL is for the owner of the database. Only packstation migrate uses it (PACKSTATION_DATABASE_MIGRATION_URL).
	MigrationURL string `yaml:"migrationUrl"`
}

// Storage says where files are kept.
type Storage struct {
	// Quarantine holds files that are not released (PACKSTATION_QUARANTINE_...).
	Quarantine Store `yaml:"quarantine"`
	// Release holds the released copies (PACKSTATION_RELEASE_...).
	Release Store `yaml:"release"`
}

// Store is a directory or an S3 bucket.
type Store struct {
	// Path is an existing directory on a local disk (..._PATH).
	Path string `yaml:"path"`
	S3   S3     `yaml:"s3"`
}

// S3 is a bucket on an S3-compatible server.
type S3 struct {
	Endpoint  string `yaml:"endpoint"`  // URL of the server (..._S3_ENDPOINT)
	Region    string `yaml:"region"`    // (..._S3_REGION)
	Bucket    string `yaml:"bucket"`    // (..._S3_BUCKET)
	AccessKey string `yaml:"accessKey"` // (..._S3_ACCESS_KEY)
	SecretKey string `yaml:"secretKey"` // (..._S3_SECRET_KEY)
	// AllowHTTP permits an http:// endpoint, which sends files unencrypted (..._S3_ALLOW_HTTP).
	AllowHTTP bool `yaml:"allowHttp"`
}

// Load reads the file at path, applies the environment and checks the result. An empty path means defaults only.
func Load(path string, env func(string) (string, bool)) (Config, error) {
	// Loopback by default: without TLS, tokens and files would cross the network unencrypted.
	cfg := Config{
		Listen: "127.0.0.1:8080", Log: Log{Format: "text"},
		Auth: Auth{
			OIDC:    OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: defaultScopes()},
			Session: Session{Idle: time.Hour, Max: 12 * time.Hour},
		},
		Jobs:     Jobs{MaxScanTime: 45 * time.Minute, Attempts: 3, KeepAttempts: 30 * 24 * time.Hour},
		Uploads:  Uploads{MaxBytes: maxFile, MaxOpen: 100, MaxRunning: 50, MaxRunningPerUser: 10, MaxUserBytes: 20_000_000_000, MinFreeBytes: 5_000_000_000, Timeout: time.Hour, KeepFinished: 7 * 24 * time.Hour, KeepWaiting: 30 * 24 * time.Hour},
		UI:       UI{TimeZone: "UTC"},
		Worker:   Worker{Parallel: 1},
		Internal: Internal{CALifetime: pki.DefaultCALifetime},
	}
	if path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
		if err != nil {
			return Config{}, fmt.Errorf("read configuration: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // a misspelled setting is an error, not a silent default
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("%s: %w", path, yamlline.Correct(data, err))
		}
		if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("%s: there is more than one YAML document, put all settings into one and remove the other lines with ---", path)
		}
	}
	_, value := env("PACKSTATION_OIDC_CLIENT_SECRET")
	if _, file := env("PACKSTATION_OIDC_CLIENT_SECRET_FILE"); !value && !file {
		if err := cfg.Auth.OIDC.readSecret(); err != nil {
			return Config{}, fmt.Errorf("auth.oidc: %w", err)
		}
	}
	for i := range cfg.Auth.AdditionalProviders {
		if err := cfg.Auth.AdditionalProviders[i].complete(); err != nil {
			return Config{}, fmt.Errorf("auth.additionalProviders: %q: %w", cfg.Auth.AdditionalProviders[i].ID, err)
		}
	}
	if l := cfg.Auth.LDAP; l != nil {
		l.Name = cmp.Or(l.Name, "Directory")
		l.FailedSignIns.Max = cmp.Or(l.FailedSignIns.Max, 3)
		l.FailedSignIns.ResetAfter = cmp.Or(l.FailedSignIns.ResetAfter, time.Hour)
	}
	for name, field := range map[string]*string{
		"LISTEN":                   &cfg.Listen,
		"TLS_CERT_FILE":            &cfg.TLS.CertFile,
		"TLS_KEY_FILE":             &cfg.TLS.KeyFile,
		"LOG_FORMAT":               &cfg.Log.Format,
		"KEYS_DIR":                 &cfg.KeysDir,
		"INTERNAL_LISTEN":          &cfg.Internal.Listen,
		"METRICS_LISTEN":           &cfg.Metrics.Listen,
		"DATABASE_URL":             &cfg.Database.URL,
		"DATABASE_MIGRATION_URL":   &cfg.Database.MigrationURL,
		"OIDC_ISSUER":              &cfg.Auth.OIDC.Issuer,
		"OIDC_USER_ID_CLAIM":       &cfg.Auth.OIDC.UserIDClaim,
		"OIDC_GROUPS_CLAIM":        &cfg.Auth.OIDC.GroupsClaim,
		"OIDC_CLIENT_ID":           &cfg.Auth.OIDC.ClientID,
		"OIDC_CLIENT_SECRET":       &cfg.Auth.OIDC.ClientSecret,
		"OIDC_NAME":                &cfg.Auth.OIDC.Name,
		"OIDC_GROUP_PREFIX":        &cfg.Auth.OIDC.GroupPrefix,
		"OIDC_WITHOUT_EMAIL":       &cfg.Auth.OIDC.WithoutEmail,
		"LOCAL_KEY_FILE":           &cfg.Auth.Local.KeyFile,
		"UI_PUBLIC_URL":            &cfg.UI.PublicURL,
		"UI_TIME_ZONE":             &cfg.UI.TimeZone,
		"WORKER_URL":               &cfg.Worker.URL,
		"WORKER_DIR":               &cfg.Worker.Dir,
		"WORKER_JOIN_TOKEN":        &cfg.Worker.JoinToken,
		"WORKER_CLAMAV":            &cfg.Worker.ClamAV,
		"QUARANTINE_PATH":          &cfg.Storage.Quarantine.Path,
		"QUARANTINE_S3_ENDPOINT":   &cfg.Storage.Quarantine.S3.Endpoint,
		"QUARANTINE_S3_REGION":     &cfg.Storage.Quarantine.S3.Region,
		"QUARANTINE_S3_BUCKET":     &cfg.Storage.Quarantine.S3.Bucket,
		"QUARANTINE_S3_ACCESS_KEY": &cfg.Storage.Quarantine.S3.AccessKey,
		"QUARANTINE_S3_SECRET_KEY": &cfg.Storage.Quarantine.S3.SecretKey,
		"RELEASE_PATH":             &cfg.Storage.Release.Path,
		"RELEASE_S3_ENDPOINT":      &cfg.Storage.Release.S3.Endpoint,
		"RELEASE_S3_REGION":        &cfg.Storage.Release.S3.Region,
		"RELEASE_S3_BUCKET":        &cfg.Storage.Release.S3.Bucket,
		"RELEASE_S3_ACCESS_KEY":    &cfg.Storage.Release.S3.AccessKey,
		"RELEASE_S3_SECRET_KEY":    &cfg.Storage.Release.S3.SecretKey,
	} {
		if v, ok := env("PACKSTATION_" + name); ok {
			*field = v
		}
	}
	for name, field := range map[string]*string{
		"PACKSTATION_DATABASE_URL":             &cfg.Database.URL,
		"PACKSTATION_DATABASE_MIGRATION_URL":   &cfg.Database.MigrationURL,
		"PACKSTATION_OIDC_CLIENT_SECRET":       &cfg.Auth.OIDC.ClientSecret,
		"HTTPS_PROXY":                          &cfg.Auth.Proxy,
		"PACKSTATION_WORKER_JOIN_TOKEN":        &cfg.Worker.JoinToken,
		"PACKSTATION_QUARANTINE_S3_ACCESS_KEY": &cfg.Storage.Quarantine.S3.AccessKey,
		"PACKSTATION_QUARANTINE_S3_SECRET_KEY": &cfg.Storage.Quarantine.S3.SecretKey,
		"PACKSTATION_RELEASE_S3_ACCESS_KEY":    &cfg.Storage.Release.S3.AccessKey,
		"PACKSTATION_RELEASE_S3_SECRET_KEY":    &cfg.Storage.Release.S3.SecretKey,
	} {
		path, ok := env(name + "_FILE")
		if !ok {
			continue
		}
		if _, both := env(name); both && name != "HTTPS_PROXY" { // Podman passes that one of the shell to its containers
			return Config{}, fmt.Errorf("set %s or %s_FILE, not both", name, name)
		}
		v, err := secret(path)
		if err != nil {
			return Config{}, fmt.Errorf("%s_FILE: %w", name, err)
		}
		*field = v
	}
	for name, field := range map[string]*[]string{
		"PACKSTATION_OIDC_API_AUDIENCES": &cfg.Auth.OIDC.APIAudiences,
		"PACKSTATION_OIDC_SCOPES":        &cfg.Auth.OIDC.Scopes,
		"PACKSTATION_TRUSTED_PROXIES":    &cfg.TrustedProxies,
	} {
		if v, ok := env(name); ok {
			*field = list(v)
		}
	}
	for name, field := range map[string]*bool{
		"PACKSTATION_LOCAL_ENABLED":            &cfg.Auth.Local.Enabled,
		"PACKSTATION_OIDC_ALLOW_HTTP":          &cfg.Auth.OIDC.AllowHTTP,
		"PACKSTATION_QUARANTINE_S3_ALLOW_HTTP": &cfg.Storage.Quarantine.S3.AllowHTTP,
		"PACKSTATION_RELEASE_S3_ALLOW_HTTP":    &cfg.Storage.Release.S3.AllowHTTP,
	} {
		if v, ok := env(name); ok {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return Config{}, fmt.Errorf("%s: %q is not true or false", name, v)
			}
			*field = b
		}
	}
	if v, ok := env("PACKSTATION_OIDC_EVERYONE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("PACKSTATION_OIDC_EVERYONE: %q is not true or false", v)
		}
		cfg.Auth.OIDC.Everyone = &b
	}
	if _, ok := env("PACKSTATION_TLS_HSTS_MAX_AGE"); ok {
		cfg.TLS.HSTSMaxAge = new(time.Duration)
	}
	for name, field := range map[string]*time.Duration{
		"PACKSTATION_TLS_HSTS_MAX_AGE":      cfg.TLS.HSTSMaxAge,
		"PACKSTATION_INTERNAL_CA_LIFETIME":  &cfg.Internal.CALifetime,
		"PACKSTATION_JOBS_KEEP_ATTEMPTS":    &cfg.Jobs.KeepAttempts,
		"PACKSTATION_JOBS_MAX_SCAN_TIME":    &cfg.Jobs.MaxScanTime,
		"PACKSTATION_SESSION_IDLE":          &cfg.Auth.Session.Idle,
		"PACKSTATION_UPLOADS_KEEP_FINISHED": &cfg.Uploads.KeepFinished,
		"PACKSTATION_UPLOADS_KEEP_MALWARE":  &cfg.Uploads.KeepMalware,
		"PACKSTATION_UPLOADS_KEEP_WAITING":  &cfg.Uploads.KeepWaiting,
		"PACKSTATION_UPLOADS_TIMEOUT":       &cfg.Uploads.Timeout,
		"PACKSTATION_SESSION_MAX":           &cfg.Auth.Session.Max,
	} {
		if v, ok := env(name); ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				return Config{}, fmt.Errorf("%s: %q is not a time such as 5m", name, v)
			}
			*field = d
		}
	}
	if v, ok := env("PACKSTATION_WORKER_SCANNERS"); ok {
		cfg.Worker.Scanners = nil
		for _, entry := range list(v) {
			name, address, ok := strings.Cut(entry, "=")
			if !ok {
				return Config{}, fmt.Errorf("PACKSTATION_WORKER_SCANNERS: %q is not like acme=http://127.0.0.1:8000", entry)
			}
			cfg.Worker.Scanners = append(cfg.Worker.Scanners, Scanner{name, address})
		}
	}
	if v, ok := env("PACKSTATION_JOBS_ATTEMPTS"); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, fmt.Errorf("PACKSTATION_JOBS_ATTEMPTS: %q is not a number", v)
		}
		cfg.Jobs.Attempts = n
	}
	for name, field := range map[string]*int64{
		"PACKSTATION_UPLOADS_MAX_BYTES":            &cfg.Uploads.MaxBytes,
		"PACKSTATION_UPLOADS_MAX_OPEN":             &cfg.Uploads.MaxOpen,
		"PACKSTATION_UPLOADS_MAX_RUNNING":          &cfg.Uploads.MaxRunning,
		"PACKSTATION_UPLOADS_MAX_RUNNING_PER_USER": &cfg.Uploads.MaxRunningPerUser,
		"PACKSTATION_UPLOADS_MAX_USER_BYTES":       &cfg.Uploads.MaxUserBytes,
		"PACKSTATION_UPLOADS_MAX_TOTAL_BYTES":      &cfg.Uploads.MaxTotalBytes,
		"PACKSTATION_UPLOADS_MIN_FREE_BYTES":       &cfg.Uploads.MinFreeBytes,
		"PACKSTATION_WORKER_PARALLEL":              &cfg.Worker.Parallel,
	} {
		if v, ok := env(name); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Config{}, fmt.Errorf("%s: %q is not a number", name, v)
			}
			*field = n
		}
	}
	if v, ok := env("PACKSTATION_LOG_LEVEL"); ok {
		if err := cfg.Log.Level.UnmarshalText([]byte(v)); err != nil {
			return Config{}, fmt.Errorf("PACKSTATION_LOG_LEVEL: %w", err)
		}
	}
	return cfg, cfg.validate()
}

// list returns the values between the commas.
func list(v string) (all []string) {
	for part := range strings.SplitSeq(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			all = append(all, part)
		}
	}
	return all
}

func defaultScopes() []string { return []string{"openid", "profile", "email", "offline_access"} }

// complete adds the default values and the secret.
func (p *AdditionalProvider) complete() error {
	p.UserIDClaim, p.GroupsClaim, p.GroupPrefix = cmp.Or(p.UserIDClaim, "sub"), cmp.Or(p.GroupsClaim, "groups"), cmp.Or(p.GroupPrefix, p.ID+":")
	if p.Scopes == nil {
		p.Scopes = defaultScopes()
	}
	return p.readSecret()
}

func (p *OIDC) readSecret() error {
	if p.ClientSecretFile == "" {
		return nil
	}
	if p.ClientSecret != "" {
		return errors.New("set clientSecret or clientSecretFile, not both")
	}
	var err error
	if p.ClientSecret, err = secret(p.ClientSecretFile); err != nil {
		return fmt.Errorf("clientSecretFile: %w", err)
	}
	return nil
}

// secret reads a file with one secret. An error does not name the file: somebody can have set the secret itself.
func secret(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if cause := (*fs.PathError)(nil); errors.As(err, &cause) {
		err = cause.Err
	}
	if err != nil {
		return "", fmt.Errorf("cannot read the file: %w", err)
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if v == "" {
		return "", errors.New("the file is empty")
	}
	return v, nil
}

// Socket returns the path of the Unix socket to listen on, or "" for an address.
func (c Config) Socket() string {
	path, _ := strings.CutPrefix(c.Listen, "unix://")
	if path == c.Listen {
		return ""
	}
	return path
}

func (c Config) validate() error {
	if c.Internal.CALifetime < pki.MinLifetime {
		return fmt.Errorf("internal: caLifetime must be at least %dh", int(pki.MinLifetime.Hours()))
	}
	if strings.HasPrefix(c.Listen, "unix:") {
		if !filepath.IsAbs(c.Socket()) {
			return fmt.Errorf("listen: %q is not like unix:///run/packstation/http.sock", c.Listen)
		}
	} else if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.Metrics.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Metrics.Listen); err != nil {
			return fmt.Errorf("metrics.listen: %w", err)
		}
	}
	if c.Log.Format != "text" && c.Log.Format != "json" {
		return fmt.Errorf("log.format: %q is not text or json", c.Log.Format)
	}
	return nil
}

// CheckWorker checks the settings that only packstation worker needs.
func (c Config) CheckWorker() error {
	switch w := c.Worker; {
	case w.ClamAV != "":
		return errors.New("worker.clamav (PACKSTATION_WORKER_CLAMAV) is not supported: the worker needs scanner-clamav, not clamd. Set worker.scanners (PACKSTATION_WORKER_SCANNERS) to its address, such as clamav=http://clamav:8000")
	case w.URL == "" || w.Dir == "" || len(w.Scanners) == 0:
		return errors.New("worker: url, dir and scanners must be set")
	case len(w.Scanners) > 1:
		return errors.New("worker.scanners: a worker can only have one scanner: run one worker for each")
	case w.Scanners[0].Name == "" || w.Scanners[0].URL == "":
		return errors.New("worker.scanners: name and url must be set")
	case w.Parallel < 1 || w.Parallel > 8:
		return errors.New("worker.parallel must be from 1 to 8")
	}
	return nil
}

// CheckServe checks the settings that only packstation serve needs.
func (c Config) CheckServe() error {
	if c.Database.URL == "" {
		return errors.New("database.url is not set")
	}
	switch {
	case c.KeysDir == "" && c.Internal.Listen != "":
		return errors.New("internal.listen needs keysDir")
	case c.KeysDir != "" && c.Internal.Listen == "":
		return errors.New("keysDir needs internal.listen")
	case c.Internal.Listen != "":
		if _, _, err := net.SplitHostPort(c.Internal.Listen); err != nil {
			return fmt.Errorf("internal.listen: %w", err)
		}
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls: set certFile and keyFile, or neither")
	}
	if age := c.TLS.HSTSMaxAge; age != nil && (*age < 0 || *age%time.Second != 0) {
		return errors.New("tls: hstsMaxAge must be a number of seconds, minutes or hours, for example 24h, or 0s to turn it off in browsers")
	}
	if err := c.CheckProviders(); err != nil {
		return err
	}
	if err := c.UI.check(); err != nil {
		return fmt.Errorf("ui: %w", err)
	}
	if p := c.Auth.Proxy; p != "" {
		// Without the reason, because it can contain the password.
		if u, err := url.Parse(p); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("HTTPS_PROXY_FILE: want http://user:password@host:port, with special characters written as in a URL, for example %23 for #")
		}
	}
	if l := c.Auth.Local; l.Enabled && (l.KeyFile == "" && c.KeysDir == "" || c.UI.PublicURL == "") {
		return errors.New("auth.local: local users also need ui.publicUrl, and keysDir or auth.local.keyFile")
	} else if (l.Enabled || c.Auth.LDAP != nil) && c.TLS.CertFile == "" && len(c.TrustedProxies) == 0 && c.Socket() == "" {
		// Browsers use HTTPS, so there is a proxy. All users would have its address, and one could make all of them wait.
		if c.Auth.LDAP != nil {
			return errors.New("auth.ldap: set tls.certFile, or trustedProxies if a reverse proxy has TLS")
		}
		return errors.New("auth.local: local users need tls.certFile, or trustedProxies if a reverse proxy has TLS")
	}
	if s := c.Auth.Session; s.Idle < 5*time.Minute || s.Max < s.Idle {
		return errors.New("auth.session: idle must be at least 5m, and max at least as long as idle")
	}
	if _, err := c.Proxies(); err != nil {
		return err
	}
	if j := c.Jobs; j.MaxScanTime < 5*time.Minute || j.Attempts < 1 || j.Attempts > 10 {
		return errors.New("jobs: maxScanTime must be at least 5m, and attempts from 1 to 10")
	} else if j.KeepAttempts < 24*time.Hour {
		return errors.New("jobs.keepAttempts must be at least 24h")
	}
	if u := c.Uploads; u.MaxBytes < 1 || u.MaxBytes > maxFile || u.MaxOpen < 1 || u.MaxRunning < 1 || u.MaxRunningPerUser < 1 {
		return fmt.Errorf("uploads: maxBytes must be from 1 to %d, and maxOpen, maxRunning and maxRunningPerUser at least 1", maxFile)
	} else if u.MaxUserBytes < u.MaxBytes || u.MaxTotalBytes != 0 && u.MaxTotalBytes < u.MaxBytes || u.MinFreeBytes < 0 || u.KeepFinished < 0 || u.KeepMalware < 0 || u.KeepWaiting < 0 {
		return errors.New("uploads: maxUserBytes and maxTotalBytes must be at least maxBytes, or maxTotalBytes 0 for no limit; minFreeBytes, keepFinished, keepMalware and keepWaiting cannot be negative")
	} else if u.Timeout < 5*time.Minute || u.Timeout > 12*time.Hour { // well below storage.OrphanAge, or the cleanup deletes the bytes of an upload that is running
		return errors.New("uploads: timeout must be from 5m to 12h")
	}
	q, r := c.Storage.Quarantine, c.Storage.Release
	if err := q.check(); err != nil {
		return fmt.Errorf("storage.quarantine: %w", err)
	}
	if err := r.check(); err != nil {
		return fmt.Errorf("storage.release: %w", err)
	}
	// A released file and a quarantined one must never be mixed up.
	if q.Path != "" && r.Path != "" {
		for _, p := range [][2]string{{q.Path, r.Path}, {r.Path, q.Path}} {
			rel, err := filepath.Rel(realPath(p[0]), realPath(p[1]))
			if err != nil {
				return fmt.Errorf("storage: %w", err)
			}
			if filepath.IsLocal(rel) {
				return errors.New("storage: quarantine and release need separate directories")
			}
		}
	}
	if q.Path == "" && r.Path == "" && q.S3.Bucket == r.S3.Bucket && host(q.S3.Endpoint) == host(r.S3.Endpoint) {
		return errors.New("storage: quarantine and release need separate buckets")
	}
	return nil
}

func (u UI) check() error {
	if _, err := time.LoadLocation(u.TimeZone); err != nil || u.TimeZone == "" || u.TimeZone == "Local" {
		return fmt.Errorf("timeZone: %q is not a time zone such as Europe/Berlin", u.TimeZone)
	}
	if u.PublicURL == "" {
		return nil
	}
	// Only over HTTPS do browsers accept the session cookie.
	if !asBrowsersSendIt(u.PublicURL) {
		return fmt.Errorf("publicUrl: %q is not an address such as https://packstation.example.org or https://packstation.example.org:8443. "+
			"Use lower case, xn-- for umlauts, and no port 443, path or slash at the end", u.PublicURL)
	}
	return nil
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

// asBrowsersSendIt reports whether an https address looks exactly like the Origin header of a page there.
func asBrowsersSendIt(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + ip.String() + "]"
	} else if !hostName.MatchString(host) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 {
			return false
		}
		host += ":" + strconv.FormatUint(n, 10)
	}
	return address == "https://"+host
}

// Separate is the value of OIDC.WithoutEmail.
const Separate = "separate"

// DefaultProvider is the ID of the provider in auth.oidc.
const DefaultProvider = "default"

// Providers returns all identity providers. The first one is that of auth.oidc.
func (c Config) Providers() []AdditionalProvider {
	if c.Auth.OIDC.Issuer == "" {
		return nil
	}
	return append([]AdditionalProvider{{ID: DefaultProvider, OIDC: c.Auth.OIDC}}, c.Auth.AdditionalProviders...)
}

var (
	providerID  = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	groupPrefix = regexp.MustCompile(`^[a-z0-9-]{1,64}:$`)
	reserved    = []string{"local:", "service:", "ldap:"} // for the groups of Packstation and of the directory
)

// CheckProviders finds mistakes in the settings of the identity providers and of the directory. The ones about its entries are
// found by directory.New.
func (c Config) CheckProviders() error {
	more := c.Auth.AdditionalProviders
	o := c.Auth.OIDC
	ldap := c.Auth.LDAP
	if ldap != nil {
		if err := ldap.check(c.UI.PublicURL); err != nil {
			return fmt.Errorf("auth.ldap: %w", err)
		}
	}
	if len(more) == 0 && (c.Auth.Local.Enabled || ldap != nil) && o.Issuer == "" && len(o.APIAudiences) == 0 && o.ClientID == "" && o.ClientSecret == "" {
		return nil
	}
	if err := o.check(c.UI.PublicURL); err != nil {
		return fmt.Errorf("auth.oidc: %w", err)
	}
	const both = "everyone: with several providers, set for each one whether its users are in local:everyone"
	if (len(more) > 0 || ldap != nil) && o.Everyone == nil {
		return errors.New("auth.oidc: " + both)
	}
	if ldap != nil && ldap.Everyone == nil {
		return errors.New("auth.ldap: " + both)
	}
	ids := map[string]bool{DefaultProvider: true}
	issuers, names := map[string]bool{o.Issuer: true}, map[string]bool{}
	prefixes := map[string]string{o.GroupPrefix: "auth.oidc"} // and who has it
	if o.ClientID != "" || o.Name != "" {
		names[o.Title()] = true
	}
	if ldap != nil {
		if names[ldap.Name] {
			return fmt.Errorf("auth.ldap: name: use another name, the provider in auth.oidc is called %q too", ldap.Name)
		}
		names[ldap.Name] = true
	}
	for _, p := range more {
		err := p.check(c.UI.PublicURL)
		switch {
		case !providerID.MatchString(p.ID):
			err = errors.New("id: use 1 to 64 characters from a-z, 0-9 and hyphen")
		case p.ID == DefaultProvider:
			err = errors.New("id: this one stands for auth.oidc")
		case ids[p.ID]:
			err = errors.New("id: another provider has it too")
		case p.GroupPrefix == p.ID+":" && slices.Contains(reserved, p.GroupPrefix):
			err = fmt.Errorf("id: the groupPrefix %s would come from it, but is reserved for Packstation. Use another id, or set another groupPrefix", p.GroupPrefix)
		case err != nil:
		case issuers[p.Issuer]:
			err = errors.New("issuer: another provider has it too")
		case prefixes[p.GroupPrefix] != "":
			err = fmt.Errorf("groupPrefix: %s has %s too. If groupPrefix is not set, it is the id with a colon", prefixes[p.GroupPrefix], p.GroupPrefix)
		case p.Everyone == nil:
			err = errors.New(both)
		case names[p.Title()] && (p.ClientID != "" || p.Name != ""):
			err = fmt.Errorf("name: another provider is called %q too", p.Title())
		}
		if err != nil {
			return fmt.Errorf("auth.additionalProviders: %q: %w", p.ID, err)
		}
		ids[p.ID], issuers[p.Issuer], prefixes[p.GroupPrefix] = true, true, strconv.Quote(p.ID)
		if p.ClientID != "" || p.Name != "" {
			names[p.Title()] = true
		}
	}
	return nil
}

// Title returns the name on the sign-in page.
func (o OIDC) Title() string { return cmp.Or(o.Name, "single sign-on") }

// CheckIssuer reports an address that cannot be the one of an identity provider.
func CheckIssuer(s string) error {
	if u, err := url.Parse(s); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%q is not a URL such as https://sso.example.org", s)
	}
	return nil
}

func (o OIDC) check(publicURL string) error {
	if o.Issuer == "" || len(o.APIAudiences) == 0 || slices.Contains(o.APIAudiences, "") {
		return errors.New("set issuer and apiAudiences")
	}
	if o.UserIDClaim == "" || o.GroupsClaim == "" {
		return errors.New("userIdClaim and groupsClaim cannot be empty")
	}
	if err := CheckIssuer(o.Issuer); err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	if strings.HasPrefix(o.Issuer, "http:") && !o.AllowHTTP {
		return errors.New("issuer: the keys of the provider would arrive unprotected, use https:// or set allowHttp")
	}
	switch {
	case o.ClientID != "" && publicURL == "":
		return errors.New("clientId: sign-in with a browser also needs ui.publicUrl")
	case o.ClientID == "" && o.ClientSecret != "":
		return errors.New("clientSecret is set, but not clientId")
	case o.ClientID != "" && !slices.Contains(o.Scopes, "openid"):
		return errors.New("scopes must contain openid")
	case o.GroupPrefix != "" && !groupPrefix.MatchString(o.GroupPrefix):
		return fmt.Errorf("groupPrefix: %q is not like partner: with 1 to 64 characters from a-z, 0-9 and hyphen, and a colon at the end", o.GroupPrefix)
	case slices.Contains(reserved, o.GroupPrefix):
		return fmt.Errorf("groupPrefix: %s is reserved for Packstation", o.GroupPrefix)
	}
	return checkSource(o.Name, o.WithoutEmail)
}

func checkSource(name, withoutEmail string) error {
	if withoutEmail != "" && withoutEmail != Separate {
		return fmt.Errorf("withoutEmail: %q is not separate", withoutEmail)
	}
	if utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) || strings.TrimSpace(name) != name {
		return errors.New("name: use at most 64 characters, without a space at the start or the end")
	}
	return nil
}

func (l LDAP) check(publicURL string) error {
	switch {
	case l.Type != ActiveDirectory && l.Type != OtherDirectory:
		return fmt.Errorf("type: set %s or %s, not %q", ActiveDirectory, OtherDirectory, l.Type)
	case len(l.Addresses) == 0:
		return errors.New("set addresses, for example [ldaps://dc1.example.org]")
	case l.SearchAccount == "":
		return errors.New("set searchAccount to the DN of an account that can read users and groups. Active Directory also takes user@domain")
	case l.SearchPasswordFile == "":
		return errors.New("set searchPasswordFile to a file with the password of searchAccount")
	case l.BaseDN == "":
		return errors.New("set baseDn, for example dc=example,dc=org")
	case l.Type == ActiveDirectory && (l.GroupFilter != "" || l.MemberAttribute != ""):
		return errors.New("remove groupFilter and memberAttribute, they can't be used with Active Directory")
	case publicURL == "":
		return errors.New("set ui.publicUrl, users of a directory sign in with a browser")
	case l.FailedSignIns.Max < 1 || l.FailedSignIns.Max > 100:
		return errors.New("set failedSignIns.max from 1 to 100")
	case l.FailedSignIns.ResetAfter < time.Minute || l.FailedSignIns.ResetAfter > 24*time.Hour:
		return errors.New("set failedSignIns.resetAfter from 1m to 24h")
	}
	return checkSource(l.Name, l.WithoutEmail)
}

// Password reads the password of the search account.
func (l LDAP) Password() (string, error) {
	password, err := secret(l.SearchPasswordFile)
	if err != nil {
		return "", fmt.Errorf("auth.ldap.searchPasswordFile: %w", err)
	}
	return password, nil
}

// Proxies returns the trusted proxies as networks.
func (c Config) Proxies() ([]netip.Prefix, error) {
	var all []netip.Prefix
	for _, s := range c.TrustedProxies {
		p, err := network.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("trustedProxies: %q: %w", s, err)
		}
		all = append(all, p)
	}
	return all, nil
}

func (s Store) check() error {
	if s.Path != "" {
		if s.S3 != (S3{}) {
			return errors.New("set path or s3, not both")
		}
		if !filepath.IsAbs(s.Path) {
			return fmt.Errorf("path: %q is not absolute", s.Path)
		}
		return nil
	}
	if s.S3 == (S3{}) {
		return errors.New("set path or s3")
	}
	if s.S3.Endpoint == "" || s.S3.Bucket == "" || s.S3.AccessKey == "" || s.S3.SecretKey == "" {
		return errors.New("s3 needs endpoint, bucket, accessKey and secretKey")
	}
	if !strings.HasPrefix(strings.ToLower(s.S3.Endpoint), "https://") && !s.S3.AllowHTTP {
		return errors.New("s3.endpoint: files would be sent unencrypted, use https:// or set allowHttp")
	}
	return nil
}

// realPath follows links, so that two names of one directory are found. A path that does not exist stays as it is.
func realPath(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

func host(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
