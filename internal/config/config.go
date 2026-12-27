// Package config loads and checks the configuration of an instance.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the configuration file. Environment variables override single fields.
type Config struct {
	// Listen is the address of the public API (PACKSTATION_LISTEN).
	Listen   string   `yaml:"listen"`
	Log      Log      `yaml:"log"`
	Database Database `yaml:"database"`
	Storage  Storage  `yaml:"storage"`
}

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
	// Loopback by default: the API has no TLS of its own yet.
	cfg := Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}}
	if path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
		if err != nil {
			return Config{}, fmt.Errorf("read configuration: %w", err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // a misspelled setting is an error, not a silent default
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	for name, field := range map[string]*string{
		"LISTEN":                   &cfg.Listen,
		"LOG_FORMAT":               &cfg.Log.Format,
		"DATABASE_URL":             &cfg.Database.URL,
		"DATABASE_MIGRATION_URL":   &cfg.Database.MigrationURL,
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
	for name, field := range map[string]*bool{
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
	if v, ok := env("PACKSTATION_LOG_LEVEL"); ok {
		if err := cfg.Log.Level.UnmarshalText([]byte(v)); err != nil {
			return Config{}, fmt.Errorf("PACKSTATION_LOG_LEVEL: %w", err)
		}
	}
	return cfg, cfg.validate()
}

func (c Config) validate() error {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.Log.Format != "text" && c.Log.Format != "json" {
		return fmt.Errorf("log.format: %q is not text or json", c.Log.Format)
	}
	return nil
}

// CheckServe checks the settings that only packstation serve needs.
func (c Config) CheckServe() error {
	if c.Database.URL == "" {
		return errors.New("database.url is not set")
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
