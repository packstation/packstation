package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var jobs = Jobs{Hold: 5 * time.Minute, MaxScanTime: 30 * time.Minute, Attempts: 3, Pause: 30 * time.Second}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		env     map[string]string
		want    Config
		wantErr string
	}{
		{name: "defaults", want: Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC{UserIDClaim: "sub", GroupsClaim: "groups"}}, Jobs: jobs}},
		{
			name: "file",
			file: "listen: :9000\nlog:\n  level: debug\n  format: json\n",
			want: Config{Listen: ":9000", Log: Log{Level: slog.LevelDebug, Format: "json"}, Auth: Auth{OIDC{UserIDClaim: "sub", GroupsClaim: "groups"}}, Jobs: jobs},
		},
		{
			name: "environment wins over the file",
			file: "listen: :9000\ntls: {certFile: /c, keyFile: /k}\nlog:\n  level: debug\n",
			env:  map[string]string{"PACKSTATION_TLS_CERT_FILE": "/c2", "PACKSTATION_TLS_KEY_FILE": "/k2", "PACKSTATION_LISTEN": ":9001", "PACKSTATION_LOG_LEVEL": "warn", "PACKSTATION_LOG_FORMAT": "json"},
			want: Config{Listen: ":9001", TLS: TLS{CertFile: "/c2", KeyFile: "/k2"}, Log: Log{Level: slog.LevelWarn, Format: "json"}, Auth: Auth{OIDC{UserIDClaim: "sub", GroupsClaim: "groups"}}, Jobs: jobs},
		},
		{
			name: "database and storage",
			file: "database:\n  url: postgres://a@db/p\n  migrationUrl: postgres://b@db/p\nstorage:\n  quarantine:\n    path: /q\n  release:\n    s3:\n      endpoint: http://s3\n      bucket: r\n      allowHttp: true\n",
			env: map[string]string{
				"PACKSTATION_DATABASE_URL": "postgres://c@db/p", "PACKSTATION_RELEASE_S3_ACCESS_KEY": "k", "PACKSTATION_RELEASE_S3_SECRET_KEY": "s",
				"PACKSTATION_RELEASE_S3_ALLOW_HTTP": "false", "PACKSTATION_QUARANTINE_PATH": "/q2",
			},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC{UserIDClaim: "sub", GroupsClaim: "groups"}}, Jobs: jobs,
				Database: Database{URL: "postgres://c@db/p", MigrationURL: "postgres://b@db/p"},
				Storage: Storage{
					Quarantine: Store{Path: "/q2"},
					Release:    Store{S3: S3{Endpoint: "http://s3", Bucket: "r", AccessKey: "k", SecretKey: "s"}},
				},
			},
		},
		{
			name: "sign-in, proxies and jobs",
			file: "auth:\n  oidc:\n    issuer: https://sso\n    apiAudiences: [a]\n    groupsClaim: roles\ntrustedProxies: [10.0.0.1]\njobs: {hold: 2m, maxScanTime: 2h}\n",
			env:  map[string]string{"PACKSTATION_OIDC_API_AUDIENCES": "b, c,", "PACKSTATION_TRUSTED_PROXIES": "", "PACKSTATION_OIDC_ALLOW_HTTP": "true", "PACKSTATION_JOBS_HOLD": "1m", "PACKSTATION_JOBS_ATTEMPTS": "5"},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"},
				Auth: Auth{OIDC{Issuer: "https://sso", APIAudiences: []string{"b", "c"}, UserIDClaim: "sub", GroupsClaim: "roles", AllowHTTP: true}},
				Jobs: Jobs{Hold: time.Minute, MaxScanTime: 2 * time.Hour, Attempts: 5, Pause: 30 * time.Second},
			},
		},
		{name: "a time without a unit", env: map[string]string{"PACKSTATION_JOBS_HOLD": "60"}, wantErr: "PACKSTATION_JOBS_HOLD"},
		{name: "no number", env: map[string]string{"PACKSTATION_JOBS_ATTEMPTS": "x"}, wantErr: "PACKSTATION_JOBS_ATTEMPTS"},
		{name: "bad switch in the environment", env: map[string]string{"PACKSTATION_RELEASE_S3_ALLOW_HTTP": "maybe"}, wantErr: "PACKSTATION_RELEASE_S3_ALLOW_HTTP"},
		{name: "misspelled field", file: "lissten: :9000\n", wantErr: "lissten"},
		{name: "bad address", file: "listen: nonsense\n", wantErr: "listen"},
		{name: "bad level in the file", file: "log:\n  level: loud\n", wantErr: "loud"},
		{name: "bad level in the environment", env: map[string]string{"PACKSTATION_LOG_LEVEL": "loud"}, wantErr: "PACKSTATION_LOG_LEVEL"},
		{name: "bad format", file: "log:\n  format: xml\n", wantErr: "log.format"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := ""
			if tt.file != "" {
				path = filepath.Join(t.TempDir(), "packstation.yaml")
				if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load(path, func(k string) (string, bool) { v, ok := tt.env[k]; return v, ok })
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got error %v, want one that mentions %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestCheckServe(t *testing.T) {
	oidc := OIDC{Issuer: "https://sso", APIAudiences: []string{"packstation"}, UserIDClaim: "sub", GroupsClaim: "groups"}
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	bucket := func(endpoint, name string) Store {
		return Store{S3: S3{Endpoint: endpoint, Bucket: name, AccessKey: "k", SecretKey: "geheim"}}
	}
	plain := bucket("http://s3", "q")
	plain.S3.AllowHTTP = true
	both := bucket("https://s3", "q")
	both.Path = dir
	noKey := bucket("https://s3", "q")
	noKey.S3.SecretKey = ""

	for _, tt := range []struct {
		name                string
		quarantine, release Store
		wantErr             string
	}{
		{"two directories", Store{Path: dir + "/q"}, Store{Path: dir + "/r"}, ""},
		{"names that only start the same", Store{Path: dir + "/q"}, Store{Path: dir + "/q2"}, ""},
		{"two buckets", bucket("https://s3", "q"), bucket("https://s3", "r"), ""},
		{"the same name on two servers", bucket("https://s3-a", "q"), bucket("https://s3-b", "q"), ""},
		{"a directory and a bucket", Store{Path: dir}, bucket("https://s3", "r"), ""},
		{"http with the switch", plain, Store{Path: dir}, ""},

		{"no quarantine", Store{}, Store{Path: dir}, "storage.quarantine"},
		{"no release", Store{Path: dir}, Store{}, "storage.release"},
		{"directory and bucket for one store", both, Store{Path: dir}, "not both"},
		{"relative path", Store{Path: "q"}, Store{Path: dir}, "not absolute"},
		{"no secret key", noKey, Store{Path: dir}, "secretKey"},
		{"http", bucket("http://s3", "q"), Store{Path: dir}, "unencrypted"},
		{"no scheme", bucket("s3", "q"), Store{Path: dir}, "unencrypted"},
		{"the same directory", Store{Path: dir}, Store{Path: dir + "/."}, "separate directories"},
		{"the same directory through a link", Store{Path: dir}, Store{Path: link}, "separate directories"},
		{"release inside quarantine", Store{Path: dir}, Store{Path: dir + "/r"}, "separate directories"},
		{"quarantine inside release", Store{Path: dir + "/q"}, Store{Path: dir}, "separate directories"},
		{"the same bucket", bucket("https://s3", "q"), bucket("https://S3:443/", "q"), "separate buckets"},
	} {
		c := Config{Jobs: jobs, Auth: Auth{oidc}, Database: Database{URL: "postgres://a@db/p"}, Storage: Storage{Quarantine: tt.quarantine, Release: tt.release}}
		err := c.CheckServe()
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: the error shows the key: %v", tt.name, err)
		}
	}
	good := Config{
		Jobs: jobs,
		Auth: Auth{oidc}, Database: Database{URL: "postgres://a@db/p"},
		Storage: Storage{Quarantine: Store{Path: dir + "/q"}, Release: Store{Path: dir + "/r"}},
	}
	for name, change := range map[string]func(*Config){
		"no database":          func(c *Config) { c.Database.URL = "" },
		"no issuer":            func(c *Config) { c.Auth.OIDC.Issuer = "" },
		"issuer without https": func(c *Config) { c.Auth.OIDC.Issuer = "http://sso" },
		"issuer is no URL":     func(c *Config) { c.Auth.OIDC.Issuer = "sso.example.org" },
		"no audience":          func(c *Config) { c.Auth.OIDC.APIAudiences = nil },
		"an empty audience":    func(c *Config) { c.Auth.OIDC.APIAudiences = []string{"a", ""} },
		"no user ID claim":     func(c *Config) { c.Auth.OIDC.UserIDClaim = "" },
		"no hold":              func(c *Config) { c.Jobs.Hold = 0 },
		"hold beyond the scan": func(c *Config) { c.Jobs.Hold = c.Jobs.MaxScanTime + 1 },
		"no attempts":          func(c *Config) { c.Jobs.Attempts = 0 },
		"negative pause":       func(c *Config) { c.Jobs.Pause = -1 },
		"IPv4 and IPv6 mixed":  func(c *Config) { c.TrustedProxies = []string{"::ffff:0.0.0.0/90"} },
		"certificate, no key":  func(c *Config) { c.TLS.CertFile = "/c" },
		"key, no certificate":  func(c *Config) { c.TLS.KeyFile = "/k" },
		"proxy by name":        func(c *Config) { c.TrustedProxies = []string{"proxy.example.org"} },
	} {
		c := good
		change(&c)
		if err := c.CheckServe(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good.TLS = TLS{CertFile: "/c", KeyFile: "/k"}
	good.TrustedProxies = []string{"10.0.0.0/8", "192.168.1.5", "2001:db8::/32", "::ffff:10.1.0.0/112", "::ffff:10.2.0.1"}
	if err := good.CheckServe(); err != nil {
		t.Error(err)
	}
	got, err := good.Proxies()
	if want := "[10.0.0.0/8 192.168.1.5/32 2001:db8::/32 10.1.0.0/16 10.2.0.1/32]"; err != nil || fmt.Sprint(got) != want {
		t.Errorf("got %v, %v, want %s", got, err, want)
	}
}
