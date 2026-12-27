// Package config loads and checks the configuration of an instance.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"

	"go.yaml.in/yaml/v3"
)

// Config is the configuration file. Environment variables override single fields.
type Config struct {
	// Listen is the address of the public API (PACKSTATION_LISTEN).
	Listen string `yaml:"listen"`
	Log    Log    `yaml:"log"`
}

// Log configures the log output.
type Log struct {
	// Level is debug, info, warn or error (PACKSTATION_LOG_LEVEL).
	Level slog.Level `yaml:"level"`
	// Format is text or json (PACKSTATION_LOG_FORMAT).
	Format string `yaml:"format"`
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
	if v, ok := env("PACKSTATION_LISTEN"); ok {
		cfg.Listen = v
	}
	if v, ok := env("PACKSTATION_LOG_LEVEL"); ok {
		if err := cfg.Log.Level.UnmarshalText([]byte(v)); err != nil {
			return Config{}, fmt.Errorf("PACKSTATION_LOG_LEVEL: %w", err)
		}
	}
	if v, ok := env("PACKSTATION_LOG_FORMAT"); ok {
		cfg.Log.Format = v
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
