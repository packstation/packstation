package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	scopes   = []string{"openid", "profile", "email", "offline_access"}
	sessions = Session{Idle: time.Hour, Max: 12 * time.Hour}
)

var jobs = Jobs{MaxScanTime: 45 * time.Minute, Attempts: 3, KeepAttempts: 720 * time.Hour}
var uploads = Uploads{MaxBytes: 2_000_000_000, MaxOpen: 100, MaxRunning: 50, MaxRunningPerUser: 10, MaxUserBytes: 20_000_000_000, MinFreeBytes: 5_000_000_000, Timeout: time.Hour, KeepFinished: 168 * time.Hour, KeepWaiting: 720 * time.Hour}

var worker = Worker{Parallel: 1}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		env     map[string]string
		want    Config
		wantErr string
	}{
		{name: "defaults", want: Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker}},
		{
			name: "file",
			file: "listen: :9000\nlog:\n  level: debug\n  format: json\n",
			want: Config{Listen: ":9000", Log: Log{Level: slog.LevelDebug, Format: "json"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker},
		},
		{
			name: "environment wins over the file",
			file: "listen: :9000\ntls: {certFile: /c, keyFile: /k}\nlog:\n  level: debug\n",
			env:  map[string]string{"PACKSTATION_TLS_CERT_FILE": "/c2", "PACKSTATION_TLS_KEY_FILE": "/k2", "PACKSTATION_LISTEN": ":9001", "PACKSTATION_LOG_LEVEL": "warn", "PACKSTATION_LOG_FORMAT": "json"},
			want: Config{Listen: ":9001", TLS: TLS{CertFile: "/c2", KeyFile: "/k2"}, Log: Log{Level: slog.LevelWarn, Format: "json"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker},
		},
		{
			name: "HSTS",
			file: "tls: {hstsMaxAge: 24h}\n",
			want: Config{Listen: "127.0.0.1:8080", TLS: TLS{HSTSMaxAge: new(24 * time.Hour)}, Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker},
		},
		{
			name: "HSTS turned off with a variable",
			file: "tls: {hstsMaxAge: 24h}\n",
			env:  map[string]string{"PACKSTATION_TLS_HSTS_MAX_AGE": "0s"},
			want: Config{Listen: "127.0.0.1:8080", TLS: TLS{HSTSMaxAge: new(time.Duration(0))}, Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker},
		},
		{
			name: "database and storage",
			file: "database:\n  url: postgres://a@db/p\n  migrationUrl: postgres://b@db/p\nstorage:\n  quarantine:\n    path: /q\n  release:\n    s3:\n      endpoint: http://s3\n      bucket: r\n      allowHttp: true\n",
			env: map[string]string{
				"PACKSTATION_DATABASE_URL": "postgres://c@db/p", "PACKSTATION_RELEASE_S3_ACCESS_KEY": "k", "PACKSTATION_RELEASE_S3_SECRET_KEY": "s",
				"PACKSTATION_RELEASE_S3_ALLOW_HTTP": "false", "PACKSTATION_QUARANTINE_PATH": "/q2",
			},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker,
				Database: Database{URL: "postgres://c@db/p", MigrationURL: "postgres://b@db/p"},
				Storage: Storage{
					Quarantine: Store{Path: "/q2"},
					Release:    Store{S3: S3{Endpoint: "http://s3", Bucket: "r", AccessKey: "k", SecretKey: "s"}},
				},
			},
		},
		{
			name: "sign-in, proxies and jobs",
			file: "auth:\n  oidc:\n    issuer: https://sso\n    apiAudiences: [a]\n    groupsClaim: roles\n    clientId: ui\n  session: {idle: 10m, max: 9h}\nui: {publicUrl: \"https://p\"}\ntrustedProxies: [10.0.0.1]\njobs: {maxScanTime: 2h, attempts: 4}\nuploads: {maxOpen: 7, maxUserBytes: 1, maxTotalBytes: 8000, timeout: 2h, keepFinished: 1h, keepMalware: 2h, keepWaiting: 48h}\n",
			env:  map[string]string{"PACKSTATION_OIDC_API_AUDIENCES": "b, c,", "PACKSTATION_TRUSTED_PROXIES": "", "PACKSTATION_OIDC_ALLOW_HTTP": "true", "PACKSTATION_OIDC_CLIENT_SECRET": "s", "PACKSTATION_OIDC_SCOPES": "openid,groups", "PACKSTATION_SESSION_MAX": "8h", "PACKSTATION_UI_TIME_ZONE": "Europe/Berlin", "PACKSTATION_JOBS_ATTEMPTS": "5", "PACKSTATION_JOBS_KEEP_ATTEMPTS": "48h", "PACKSTATION_UPLOADS_MAX_BYTES": "5000", "PACKSTATION_UPLOADS_MAX_RUNNING": "8", "PACKSTATION_UPLOADS_MAX_RUNNING_PER_USER": "2", "PACKSTATION_UPLOADS_MAX_USER_BYTES": "6000", "PACKSTATION_UPLOADS_MAX_TOTAL_BYTES": "7000", "PACKSTATION_UPLOADS_MIN_FREE_BYTES": "0", "PACKSTATION_UPLOADS_TIMEOUT": "3h", "PACKSTATION_UPLOADS_KEEP_FINISHED": "30m", "PACKSTATION_UPLOADS_KEEP_MALWARE": "90m", "PACKSTATION_UPLOADS_KEEP_WAITING": "0"},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"},
				Auth:    Auth{OIDC: OIDC{Issuer: "https://sso", APIAudiences: []string{"b", "c"}, UserIDClaim: "sub", GroupsClaim: "roles", AllowHTTP: true, ClientID: "ui", ClientSecret: "s", Scopes: []string{"openid", "groups"}}, Session: Session{Idle: 10 * time.Minute, Max: 8 * time.Hour}},
				UI:      UI{PublicURL: "https://p", TimeZone: "Europe/Berlin"},
				Jobs:    Jobs{MaxScanTime: 2 * time.Hour, Attempts: 5, KeepAttempts: 48 * time.Hour},
				Worker:  worker,
				Uploads: Uploads{MaxBytes: 5000, MaxOpen: 7, MaxRunning: 8, MaxRunningPerUser: 2, MaxUserBytes: 6000, MaxTotalBytes: 7000, Timeout: 3 * time.Hour, KeepFinished: 30 * time.Minute, KeepMalware: 90 * time.Minute},
			},
		},
		{
			name: "worker",
			file: "worker: {url: \"https://a:9443\", dir: /d, joinToken: t, scanners: [{name: a, url: \"http://a:8000\"}], parallel: 3}\n",
			env:  map[string]string{"PACKSTATION_WORKER_URL": "https://b:9443", "PACKSTATION_WORKER_DIR": "/d2", "PACKSTATION_WORKER_JOIN_TOKEN": "t2", "PACKSTATION_WORKER_SCANNERS": "clamav=http://c:8000", "PACKSTATION_WORKER_PARALLEL": "4"},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"},
				Worker: Worker{URL: "https://b:9443", Dir: "/d2", JoinToken: "t2", Scanners: []Scanner{{"clamav", "http://c:8000"}}, Parallel: 4},
			},
		},
		{
			name: "worker with its own scanner",
			file: "worker: {scanners: [{name: a, url: \"http://a:8000\"}]}\n",
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"},
				Worker: Worker{Scanners: []Scanner{{"a", "http://a:8000"}}, Parallel: 1},
			},
		},
		{
			name: "worker with scanners in the environment",
			file: "worker: {scanners: [{name: old, url: \"http://old:8000\"}]}\n",
			env:  map[string]string{"PACKSTATION_WORKER_SCANNERS": "acme=http://acme:8000, b=http://b:8000,"},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"},
				Worker: Worker{Scanners: []Scanner{{"acme", "http://acme:8000"}, {"b", "http://b:8000"}}, Parallel: 1},
			},
		},
		{
			name: "metrics",
			file: "metrics: {listen: \"10.0.0.1:9090\"}\n",
			env:  map[string]string{"PACKSTATION_METRICS_LISTEN": "10.0.0.2:9090"},
			want: Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker, Metrics: Metrics{Listen: "10.0.0.2:9090"}},
		},
		{
			name: "internal port",
			file: "internal: {listen: \":9443\", caLifetime: 8760h}\n",
			env:  map[string]string{"PACKSTATION_INTERNAL_CA_LIFETIME": "1440h"},
			want: Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}, Auth: Auth{OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Session: sessions}, Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker, Internal: Internal{Listen: ":9443", CALifetime: 60 * 24 * time.Hour}},
		},
		{name: "a CA that ends too soon", file: "internal: {caLifetime: 1439h59m59s}\n", wantErr: "caLifetime must be at least 1440h"},
		{name: "metrics without a port", file: "metrics: {listen: localhost}\n", wantErr: "metrics.listen"},
		{name: "a time without a unit", env: map[string]string{"PACKSTATION_JOBS_MAX_SCAN_TIME": "60"}, wantErr: "PACKSTATION_JOBS_MAX_SCAN_TIME"},
		{name: "scanner without a name", env: map[string]string{"PACKSTATION_WORKER_SCANNERS": "http://acme:8000"}, wantErr: "PACKSTATION_WORKER_SCANNERS"},
		{name: "no number", env: map[string]string{"PACKSTATION_JOBS_ATTEMPTS": "x"}, wantErr: "PACKSTATION_JOBS_ATTEMPTS"},
		{name: "no number of bytes", env: map[string]string{"PACKSTATION_UPLOADS_MAX_BYTES": "2 GB"}, wantErr: "PACKSTATION_UPLOADS_MAX_BYTES"},
		{name: "bad switch in the environment", env: map[string]string{"PACKSTATION_RELEASE_S3_ALLOW_HTTP": "maybe"}, wantErr: "PACKSTATION_RELEASE_S3_ALLOW_HTTP"},
		{name: "misspelled field", file: "lissten: :9000\n", wantErr: "lissten"},
		{name: "socket without a path", file: "listen: unix://\n", wantErr: "listen"},
		{name: "socket with a relative path", file: "listen: unix:http.sock\n", wantErr: "listen"},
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
			if tt.want.Internal.CALifetime == 0 {
				tt.want.Internal.CALifetime = 87600 * time.Hour
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Only the first document would count, and nobody would notice that the settings of the others are missing.
func TestSeveralDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packstation.yaml")
	for name, tt := range map[string]struct {
		file string
		good bool
	}{
		"line at the start":           {"---\nlisten: :9000\n", true},
		"comment before the line":     {"# ours\n---\nlisten: :9000\n", true},
		"line at the end of the only": {"listen: :9000\n...\n", true},
		"second one with a setting":   {"listen: :9000\n---\nuploads: {maxOpen: 5}\n", false},
		"empty one at the end":        {"listen: :9000\n---\n", false},
		"empty one at the start":      {"---\n---\nlisten: :9000\n", false},
		"second one that is not YAML": {"listen: :9000\n---\n{\n", false},
	} {
		if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path, func(string) (string, bool) { return "", false })
		if tt.good && (err != nil || cfg.Listen != ":9000") {
			t.Errorf("%s: listen %q, %v", name, cfg.Listen, err)
		}
		if !tt.good && (err == nil || !strings.Contains(err.Error(), path+": there is more than one YAML document")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLineOfAMistake(t *testing.T) {
	path := filepath.Join(t.TempDir(), "packstation.yaml")
	if err := os.WriteFile(path, []byte("listen: :9000\nui:\n  timeZone: UTC\n publicUrl: https://packstation.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, func(string) (string, bool) { return "", false }); err == nil || err.Error() != path+": yaml: line 4: did not find expected key" {
		t.Errorf("%v", err)
	}
}

func TestClientSecretFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	one, two := write("one", "geheim-1\n"), write("two", "geheim-2\n")
	const name = "PACKSTATION_OIDC_CLIENT_SECRET"
	for what, tt := range map[string]struct {
		oidc      string
		env       map[string]string
		want, err string
	}{
		"from the file":              {"clientSecretFile: " + one, nil, "geheim-1", ""},
		"a variable comes first":     {"clientSecretFile: " + one, map[string]string{name: "geheim-3"}, "geheim-3", ""},
		"so does one with a file":    {"clientSecretFile: " + one, map[string]string{name + "_FILE": two}, "geheim-2", ""},
		"and the other is not read":  {"clientSecretFile: /not-there", map[string]string{name + "_FILE": two}, "geheim-2", ""},
		"missing":                    {"clientSecretFile: /not-there", nil, "", "auth.oidc: clientSecretFile"},
		"both":                       {"clientSecretFile: " + one + ", clientSecret: geheim-4", nil, "", "not both"},
		"the secret instead of file": {"clientSecretFile: geheim-5", nil, "", "auth.oidc: clientSecretFile"},
	} {
		cfg, err := Load(write("packstation.yaml", "auth: {oidc: {"+tt.oidc+"}}\n"), func(k string) (string, bool) { v, ok := tt.env[k]; return v, ok })
		if tt.err == "" && (err != nil || cfg.Auth.OIDC.ClientSecret != tt.want) {
			t.Errorf("%s: got %q, %v", what, cfg.Auth.OIDC.ClientSecret, err)
		} else if tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err) || strings.Contains(err.Error(), "geheim")) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestAdditionalProviders(t *testing.T) {
	dir := t.TempDir()
	secretFile, file := filepath.Join(dir, "secret"), filepath.Join(dir, "packstation.yaml")
	if err := os.WriteFile(secretFile, []byte("geheim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const first = "ui: {publicUrl: 'https://p.example.org'}\nauth:\n  oidc: {issuer: 'https://sso', apiAudiences: [a], name: Example Corp, everyone: true}\n"
	load := func(more string) (Config, error) {
		if err := os.WriteFile(file, []byte(first+more), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(file, func(string) (string, bool) { return "", false })
	}
	cfg, err := load("  additionalProviders:\n  - {id: partner, issuer: 'https://b', apiAudiences: [b], clientId: ui, everyone: false, clientSecretFile: '" + secretFile + "'}\n" +
		"  - {id: '2', issuer: 'https://c', apiAudiences: [c], groupPrefix: '', name: C, userIdClaim: oid, groupsClaim: roles, scopes: [openid], everyone: true, withoutEmail: separate}\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []AdditionalProvider{
		{ID: "default", OIDC: OIDC{Issuer: "https://sso", APIAudiences: []string{"a"}, UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes, Name: "Example Corp", Everyone: new(true)}},
		{ID: "partner", OIDC: OIDC{ClientSecretFile: secretFile, Issuer: "https://b", APIAudiences: []string{"b"}, UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes, GroupPrefix: "partner:", ClientID: "ui", ClientSecret: "geheim", Everyone: new(false)}},
		{ID: "2", OIDC: OIDC{Issuer: "https://c", APIAudiences: []string{"c"}, UserIDClaim: "oid", GroupsClaim: "roles", Scopes: []string{"openid"}, GroupPrefix: "2:", Name: "C", WithoutEmail: "separate", Everyone: new(true)}},
	}
	if got := cfg.Providers(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if err := cfg.CheckProviders(); err != nil {
		t.Error(err)
	}
	for entry, wants := range map[string]string{ //nolint:gosec // not a real secret
		"{id: b, isuer: 'https://b'}":                                         "isuer",
		"{id: b, clientSecretFile: /not-there}":                               `"b": clientSecretFile`,
		"{id: b, clientSecret: geheim, clientSecretFile: " + secretFile + "}": "not both",
	} {
		if _, err := load("  additionalProviders: [" + entry + "]\n"); err == nil || !strings.Contains(err.Error(), wants) || strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: %v", entry, err)
		}
	}
	for entries, wants := range map[string]string{
		"{id: local, ISSUER}":                                  `"local": id: the groupPrefix local: `,
		"{id: service, ISSUER}":                                `"service": id: the groupPrefix service: `,
		"{id: ldap, ISSUER, groupPrefix: ''}":                  `"ldap": id: the groupPrefix ldap: `,
		"{id: ldap, ISSUER, groupPrefix: 'corp:'}":             "",
		"{id: b, ISSUER}, {id: c, ISSUER2}":                    "",
		"{id: b, ISSUER, groupPrefix: 'c:'}, {id: c, ISSUER2}": `"c": groupPrefix: "b" has c: too`,
		"{id: c, ISSUER}, {id: b, ISSUER2, groupPrefix: 'c:'}": `"b": groupPrefix: "c" has c: too`,
		"{id: main, ISSUER}":                                   `"main": groupPrefix: auth.oidc has main: too`,
	} {
		entries = strings.NewReplacer("ISSUER2", "issuer: 'https://c', apiAudiences: [c], everyone: false", "ISSUER", "issuer: 'https://b', apiAudiences: [b], everyone: false").Replace(entries)
		c, err := load("  additionalProviders: [" + entries + "]\n")
		if err != nil {
			t.Fatal(err)
		}
		c.Auth.OIDC.GroupPrefix = "main:"
		if err := c.CheckProviders(); (err == nil) != (wants == "") || err != nil && !strings.Contains(err.Error(), wants) {
			t.Errorf("%s: %v", entries, err)
		}
	}
	for name, tt := range map[string]struct {
		change func(first, second *AdditionalProvider)
		want   string
	}{
		"no ID":                 {func(_, p *AdditionalProvider) { p.ID = "" }, `"": id: use`},
		"upper case":            {func(_, p *AdditionalProvider) { p.ID = "Partner" }, "id: use"},
		"a path":                {func(_, p *AdditionalProvider) { p.ID = "a/b" }, "id: use"},
		"ID of auth.oidc":       {func(_, p *AdditionalProvider) { p.ID = "default" }, "stands for auth.oidc"},
		"the same ID":           {func(o, p *AdditionalProvider) { p.ID = o.ID }, "id: another"},
		"the same issuer":       {func(o, p *AdditionalProvider) { p.Issuer = o.Issuer }, "issuer: another"},
		"issuer of auth.oidc":   {func(_, p *AdditionalProvider) { p.Issuer = "https://sso" }, "issuer: another"},
		"the same prefix":       {func(o, p *AdditionalProvider) { p.GroupPrefix = o.GroupPrefix }, `"2": groupPrefix: "partner" has partner: too`},
		"the same name":         {func(o, p *AdditionalProvider) { p.ClientID, p.Name = "ui", o.Title() }, `called "single sign-on" too`},
		"a name without pages":  {func(o, p *AdditionalProvider) { o.Name, p.Name = "C", "C"; o.ClientID, o.ClientSecret = "", "" }, `called "C" too`},
		"name of auth.oidc":     {func(_, p *AdditionalProvider) { p.Name = "Example Corp" }, `called "Example Corp" too`},
		"no issuer":             {func(_, p *AdditionalProvider) { p.Issuer = "" }, `"2": set issuer`},
		"no colon":              {func(_, p *AdditionalProvider) { p.GroupPrefix = "partner" }, "colon at the end"},
		"only a colon":          {func(_, p *AdditionalProvider) { p.GroupPrefix = ":" }, "colon at the end"},
		"two colons":            {func(_, p *AdditionalProvider) { p.GroupPrefix = "a:b:" }, "colon at the end"},
		"upper case prefix":     {func(_, p *AdditionalProvider) { p.GroupPrefix = "Partner:" }, "colon at the end"},
		"local":                 {func(_, p *AdditionalProvider) { p.GroupPrefix = "local:" }, "reserved"},
		"service":               {func(_, p *AdditionalProvider) { p.GroupPrefix = "service:" }, "reserved"},
		"ldap":                  {func(_, p *AdditionalProvider) { p.GroupPrefix = "ldap:" }, "reserved"},
		"unknown rule":          {func(_, p *AdditionalProvider) { p.WithoutEmail = "same" }, "withoutEmail"},
		"line in the name":      {func(_, p *AdditionalProvider) { p.Name = "a\nb" }, "name: use"},
		"long name":             {func(_, p *AdditionalProvider) { p.Name = strings.Repeat("a", 65) }, "name: use"},
		"everyone is not set":   {func(_, p *AdditionalProvider) { p.Everyone = nil }, `"2": everyone: with several`},
		"client without openid": {func(p, _ *AdditionalProvider) { p.Scopes = nil }, `"partner": scopes`},
	} {
		c := cfg
		c.Auth.AdditionalProviders = slices.Clone(cfg.Auth.AdditionalProviders)
		tt.change(&c.Auth.AdditionalProviders[0], &c.Auth.AdditionalProviders[1])
		if err := c.CheckProviders(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	alone := cfg
	alone.Auth.OIDC.Everyone = nil
	if err := alone.CheckProviders(); err == nil || !strings.Contains(err.Error(), "auth.oidc: everyone") {
		t.Errorf("everyone is not set for the first one: %v", err)
	}
	alone.Auth.OIDC, alone.Auth.Local.Enabled = OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, true
	if err := alone.CheckProviders(); err == nil || !strings.Contains(err.Error(), "auth.oidc") {
		t.Errorf("without the first one: %v", err)
	}
}

func TestLDAP(t *testing.T) {
	dir := t.TempDir()
	passwordFile, file := filepath.Join(dir, "password"), filepath.Join(dir, "packstation.yaml")
	if err := os.WriteFile(passwordFile, []byte("geheim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(settings string) (Config, error) {
		if err := os.WriteFile(file, []byte("ui: {publicUrl: 'https://p.example.org'}\nauth: {"+settings+"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(file, func(string) (string, bool) { return "", false })
	}
	needed := "type: activeDirectory, addresses: ['ldaps://dc1.example.org'], searchAccount: p@example.org, searchPasswordFile: '" + passwordFile + "', baseDn: 'dc=example,dc=org'"
	cfg, err := load("ldap: {" + needed + "}")
	if err != nil {
		t.Fatal(err)
	}
	want := LDAP{Type: "activeDirectory", Addresses: []string{"ldaps://dc1.example.org"}, SearchAccount: "p@example.org", SearchPasswordFile: passwordFile, BaseDN: "dc=example,dc=org", Name: "Directory", FailedSignIns: FailedSignIns{Max: 3, ResetAfter: time.Hour}}
	if got := *cfg.Auth.LDAP; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if err := cfg.CheckProviders(); err != nil {
		t.Errorf("only the directory: %v", err)
	}
	if got, err := cfg.Auth.LDAP.Password(); err != nil || got != "geheim" {
		t.Errorf("password: %q, %v", got, err)
	}
	if err := os.Remove(passwordFile); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Auth.LDAP.Password(); err == nil || !strings.Contains(err.Error(), "auth.ldap.searchPasswordFile: cannot read the file") {
		t.Errorf("no password file: %v", err)
	}
	other, err := load("ldap: {type: other, addresses: ['ldap://a', 'ldap://b'], searchAccount: 'cn=p,dc=example', searchPasswordFile: /p, baseDn: 'dc=example', name: Lab, usernameAttribute: cn, emailAttribute: email, userFilter: '(a=b)', groupBaseDn: 'ou=g,dc=example', groupFilter: '(c=d)', memberAttribute: uniqueMember, everyone: false, withoutEmail: separate, failedSignIns: {max: 1, resetAfter: 2h}}")
	if err != nil {
		t.Fatal(err)
	}
	want = LDAP{"other", []string{"ldap://a", "ldap://b"}, "cn=p,dc=example", "/p", "dc=example", "Lab", "cn", "email", "(a=b)", "ou=g,dc=example", "(c=d)", "uniqueMember", new(false), "separate", FailedSignIns{1, 2 * time.Hour}}
	if got := *other.Auth.LDAP; !reflect.DeepEqual(got, want) || other.CheckProviders() != nil {
		t.Errorf("got %+v, %v\nwant %+v", got, other.CheckProviders(), want)
	}
	if _, err := load("ldap: {" + needed + ", bindDn: x}"); err == nil || !strings.Contains(err.Error(), "bindDn") {
		t.Errorf("an unknown setting: %v", err)
	}

	oidc := func(name string) OIDC {
		return OIDC{Issuer: "https://sso", APIAudiences: []string{"a"}, UserIDClaim: "sub", GroupsClaim: "groups", Name: name, Everyone: new(true)}
	}
	for name, tt := range map[string]struct {
		change func(*Config, *LDAP)
		want   string // empty: no error
	}{
		"no type":                   {func(_ *Config, l *LDAP) { l.Type = "" }, `auth.ldap: type: set activeDirectory or other, not ""`},
		"type in lower case":        {func(_ *Config, l *LDAP) { l.Type = "activedirectory" }, "set activeDirectory or other"},
		"no addresses":              {func(_ *Config, l *LDAP) { l.Addresses = nil }, "set addresses"},
		"no account":                {func(_ *Config, l *LDAP) { l.SearchAccount = "" }, "set searchAccount"},
		"no password":               {func(_ *Config, l *LDAP) { l.SearchPasswordFile = "" }, "set searchPasswordFile"},
		"no base":                   {func(_ *Config, l *LDAP) { l.BaseDN = "" }, "set baseDn"},
		"group filter":              {func(_ *Config, l *LDAP) { l.GroupFilter = "(a=b)" }, "can't be used with Active Directory"},
		"member attribute":          {func(_ *Config, l *LDAP) { l.MemberAttribute = "member" }, "can't be used with Active Directory"},
		"no address of the pages":   {func(c *Config, _ *LDAP) { c.UI.PublicURL = "" }, "ui.publicUrl"},
		"no attempts":               {func(_ *Config, l *LDAP) { l.FailedSignIns.Max = -1 }, "failedSignIns.max"},
		"too many attempts":         {func(_ *Config, l *LDAP) { l.FailedSignIns.Max = 101 }, "failedSignIns.max"},
		"short time":                {func(_ *Config, l *LDAP) { l.FailedSignIns.ResetAfter = time.Second }, "failedSignIns.resetAfter"},
		"long time":                 {func(_ *Config, l *LDAP) { l.FailedSignIns.ResetAfter = 25 * time.Hour }, "failedSignIns.resetAfter"},
		"without email":             {func(_ *Config, l *LDAP) { l.WithoutEmail = "same" }, "auth.ldap: withoutEmail"},
		"line in the name":          {func(_ *Config, l *LDAP) { l.Name = "a\nb" }, "auth.ldap: name: use"},
		"with a provider":           {func(c *Config, l *LDAP) { c.Auth.OIDC, l.Everyone = oidc(""), new(false) }, ""},
		"everyone of the directory": {func(c *Config, _ *LDAP) { c.Auth.OIDC = oidc("") }, "auth.ldap: everyone"},
		"everyone of the provider":  {func(c *Config, l *LDAP) { c.Auth.OIDC, l.Everyone = oidc(""), new(false); c.Auth.OIDC.Everyone = nil }, "auth.oidc: everyone"},
		"name of the provider":      {func(c *Config, l *LDAP) { c.Auth.OIDC, l.Everyone = oidc("Directory"), new(false) }, `auth.ldap: name: use another name, the provider in auth.oidc is called "Directory" too`},
		"name of the other provider": {func(c *Config, l *LDAP) {
			c.Auth.OIDC, l.Everyone = oidc(""), new(false)
			c.Auth.AdditionalProviders = []AdditionalProvider{{ID: "b", OIDC: oidc("Directory")}}
			c.Auth.AdditionalProviders[0].Issuer, c.Auth.AdditionalProviders[0].GroupPrefix = "https://b", "b:"
		}, `called "Directory" too`},
		"half of a provider": {func(c *Config, _ *LDAP) { c.Auth.OIDC.ClientID = "ui" }, "auth.oidc: set issuer"},
	} {
		c, l := cfg, *cfg.Auth.LDAP
		c.Auth.LDAP = &l
		tt.change(&c, &l)
		if err := c.CheckProviders(); (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProxyAddress(t *testing.T) {
	check := func(proxy string) error {
		cfg, err := Load("", func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatal(err)
		}
		cfg.Auth.Proxy = proxy
		cfg.Database.URL, cfg.Auth.OIDC.Issuer, cfg.Auth.OIDC.APIAudiences = "postgres://db", "https://sso.example.org", []string{"packstation"}
		cfg.Storage.Quarantine.Path, cfg.Storage.Release.Path = "/q", "/r"
		return cfg.CheckServe()
	}
	for _, good := range []string{"", "http://proxy.example.org:3128", "http://proxy.example.org:3128/", "http://scan:a%23b%25@proxy.example.org:3128", "https://proxy.example.org"} {
		if err := check(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{
		"scan:geheim@proxy.example.org:3128", "http://scan:geheim#1@proxy.example.org:3128", "http://scan:geheim%@proxy.example.org:3128", "http://scan:geheim/1@proxy.example.org:3128",
		"http://scan:geheim@proxy.example.org:port", "socks5://scan:geheim@proxy.example.org:1080", "http://scan:geheim@:3128", "http://scan:geheim@proxy.example.org:3128/geheim", "http://scan:geheim?1@proxy.example.org:3128", "geheim",
	} {
		if err := check(bad); err == nil || !strings.HasPrefix(err.Error(), "HTTPS_PROXY_FILE: want ") || strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestSecretFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	env := map[string]string{}
	load := func(file string) (Config, error) {
		return Load(file, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	}
	fields := map[string]func(Config) string{
		"PACKSTATION_DATABASE_URL":             func(c Config) string { return c.Database.URL },
		"PACKSTATION_DATABASE_MIGRATION_URL":   func(c Config) string { return c.Database.MigrationURL },
		"PACKSTATION_OIDC_CLIENT_SECRET":       func(c Config) string { return c.Auth.OIDC.ClientSecret },
		"HTTPS_PROXY":                          func(c Config) string { return c.Auth.Proxy },
		"PACKSTATION_WORKER_JOIN_TOKEN":        func(c Config) string { return c.Worker.JoinToken },
		"PACKSTATION_QUARANTINE_S3_ACCESS_KEY": func(c Config) string { return c.Storage.Quarantine.S3.AccessKey },
		"PACKSTATION_QUARANTINE_S3_SECRET_KEY": func(c Config) string { return c.Storage.Quarantine.S3.SecretKey },
		"PACKSTATION_RELEASE_S3_ACCESS_KEY":    func(c Config) string { return c.Storage.Release.S3.AccessKey },
		"PACKSTATION_RELEASE_S3_SECRET_KEY":    func(c Config) string { return c.Storage.Release.S3.SecretKey },
	}
	for name := range fields {
		env[name+"_FILE"] = write(name, name+" \n") // a space can belong to a password
	}
	file := write("packstation.yaml", "database: {url: \"postgres://from-the-file\"}\n")
	cfg, err := load(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, field := range fields {
		if got := field(cfg); got != name+" " {
			t.Errorf("%s_FILE: got %q", name, got)
		}
	}

	// Podman passes HTTPS_PROXY of the shell to the container.
	env = map[string]string{"HTTPS_PROXY": "http://shell", "HTTPS_PROXY_FILE": write("proxy", "http://file\n")}
	if cfg, err := load(""); err != nil || cfg.Auth.Proxy != "http://file" {
		t.Errorf("HTTPS_PROXY and HTTPS_PROXY_FILE: got %q, %v", cfg.Auth.Proxy, err)
	}

	const name = "PACKSTATION_DATABASE_URL"
	for what, tt := range map[string]struct{ content, want string }{
		"no line end": {"a", "a"}, "from Windows": {"a\r\n", "a"}, "only one line end is removed": {"a\n\n", "a\n"},
	} {
		env = map[string]string{name + "_FILE": write("one", tt.content)}
		if cfg, err := load(""); err != nil || cfg.Database.URL != tt.want {
			t.Errorf("%s: got %q, %v", what, cfg.Database.URL, err)
		}
	}

	good := write("good", "geheim")
	for what, e := range map[string]map[string]string{
		"both":                       {name: "geheim", name + "_FILE": good},
		"both, one of them empty":    {name: "", name + "_FILE": good},
		"empty file":                 {name + "_FILE": write("empty", "")},
		"only a line end":            {name + "_FILE": write("line", "\n")},
		"missing file":               {name + "_FILE": filepath.Join(dir, "none")},
		"no file named":              {name + "_FILE": ""},
		"directory":                  {name + "_FILE": dir},
		"the secret instead of file": {name + "_FILE": "geheim"},
	} {
		env = e
		_, err := load("")
		if err == nil || !strings.Contains(err.Error(), name+"_FILE") || strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: got error %v, want one that names the variable and not the secret", what, err)
		}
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
		c := Config{Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker, Auth: Auth{OIDC: oidc, Session: sessions}, Database: Database{URL: "postgres://a@db/p"}, Storage: Storage{Quarantine: tt.quarantine, Release: tt.release}}
		err := c.CheckServe()
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: the error shows the key: %v", tt.name, err)
		}
	}
	proxy := []string{"10.0.0.1"}
	good := Config{
		Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC"}, Worker: worker,
		Auth: Auth{OIDC: oidc, Session: sessions}, Database: Database{URL: "postgres://a@db/p"},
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
		"no time for a scan":   func(c *Config) { c.Jobs.MaxScanTime = 5*time.Minute - 1 },
		"file too large":       func(c *Config) { c.Uploads.MaxBytes++ },
		"files of no size":     func(c *Config) { c.Uploads.MaxBytes = 0 },
		"nothing open":         func(c *Config) { c.Uploads.MaxOpen = 0 },
		"nothing runs":         func(c *Config) { c.Uploads.MaxRunning = 0 },
		"nothing of one user":  func(c *Config) { c.Uploads.MaxRunningPerUser = 0 },
		"a user, not one file": func(c *Config) { c.Uploads.MaxUserBytes = c.Uploads.MaxBytes - 1 },
		"all, not one file":    func(c *Config) { c.Uploads.MaxTotalBytes = c.Uploads.MaxBytes - 1 },
		"no negative reserve":  func(c *Config) { c.Uploads.MinFreeBytes = -1 },
		"no negative time":     func(c *Config) { c.Uploads.KeepFinished = -1 },
		"no negative malware":  func(c *Config) { c.Uploads.KeepMalware = -1 },
		"no negative wait":     func(c *Config) { c.Uploads.KeepWaiting = -1 },
		"no time to upload":    func(c *Config) { c.Uploads.Timeout = 5*time.Minute - 1 },
		"uploads for too long": func(c *Config) { c.Uploads.Timeout = 12*time.Hour + 1 },
		"no attempts":          func(c *Config) { c.Jobs.Attempts = 0 },
		"attempts kept a day":  func(c *Config) { c.Jobs.KeepAttempts = 24*time.Hour - 1 },
		"IPv4 and IPv6 mixed":  func(c *Config) { c.TrustedProxies = []string{"::ffff:0.0.0.0/90"} },
		"certificate, no key":  func(c *Config) { c.TLS.CertFile = "/c" },
		"key, no certificate":  func(c *Config) { c.TLS.KeyFile = "/k" },
		"HSTS below zero":      func(c *Config) { c.TLS.HSTSMaxAge = new(-time.Second) },
		"HSTS below a second":  func(c *Config) { c.TLS.HSTSMaxAge = new(500 * time.Millisecond) },
		"no time zone":         func(c *Config) { c.UI.TimeZone = "" },
		"unknown time zone":    func(c *Config) { c.UI.TimeZone = "Europe/Bonn" },
		"zone of the computer": func(c *Config) { c.UI.TimeZone = "Local" },
		"public URL with http": func(c *Config) { c.UI.PublicURL = "http://p.example.org" },
		"public URL with path": func(c *Config) { c.UI.PublicURL = "https://p.example.org/" },
		"client, no address":   func(c *Config) { c.Auth.OIDC.ClientID = "ui" },
		"secret, no client":    func(c *Config) { c.Auth.OIDC.ClientSecret = "geheim" },
		"no scope openid":      func(c *Config) { c.Auth.OIDC.ClientID, c.UI.PublicURL = "ui", "https://p.example.org" },
		"local without a key": func(c *Config) {
			c.Auth.Local.Enabled, c.UI.PublicURL, c.TrustedProxies = true, "https://p.example.org", proxy
		},
		"local, unknown proxy": func(c *Config) { c.Auth.Local, c.UI.PublicURL = Local{true, "/key"}, "https://p.example.org" },
		"local, no address":    func(c *Config) { c.Auth.Local, c.TrustedProxies = Local{true, "/key"}, proxy },
		"no way to sign in":    func(c *Config) { c.Auth.OIDC.Issuer, c.Auth.OIDC.APIAudiences = "", nil },
		"client, no provider": func(c *Config) {
			c.Auth.OIDC = OIDC{ClientID: "ui", Scopes: scopes}
			c.Auth.Local, c.UI.PublicURL, c.TrustedProxies = Local{true, "/key"}, "https://p.example.org", proxy
		},
		"idle for a minute":   func(c *Config) { c.Auth.Session.Idle = time.Minute },
		"idle beyond the end": func(c *Config) { c.Auth.Session.Idle = 13 * time.Hour },
		"proxy by name":       func(c *Config) { c.TrustedProxies = []string{"proxy.example.org"} },
		"workers, no CA":      func(c *Config) { c.Internal.Listen = ":9443" },
		"a CA, no workers":    func(c *Config) { c.KeysDir = "/k" },
		"address of workers":  func(c *Config) { c.KeysDir, c.Internal.Listen = "/k", "nonsense" },
	} {
		c := good
		change(&c)
		if err := c.CheckServe(); err == nil || strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	workers := good
	workers.KeysDir, workers.Internal.Listen = "/k", ":9443"
	if err := workers.CheckServe(); err != nil {
		t.Errorf("a port for workers: %v", err)
	}
	onlyLocal := good
	onlyLocal.Auth.OIDC, onlyLocal.Auth.Local, onlyLocal.UI.PublicURL = OIDC{UserIDClaim: "sub", GroupsClaim: "groups", Scopes: scopes}, Local{true, "/key"}, "https://p.example.org"
	withTLS := onlyLocal
	onlyLocal.TrustedProxies, withTLS.TLS = proxy, TLS{CertFile: "/c", KeyFile: "/k"}
	if err := errors.Join(onlyLocal.CheckServe(), withTLS.CheckServe()); err != nil {
		t.Errorf("without a provider: %v", err)
	}
	onlyLocal.Auth.Local.KeyFile, onlyLocal.KeysDir, onlyLocal.Internal.Listen = "", "/k", ":9443"
	if err := onlyLocal.CheckServe(); err != nil {
		t.Errorf("local users with the key in keysDir: %v", err)
	}
	good.TLS = TLS{CertFile: "/c", KeyFile: "/k"}
	good.UI.PublicURL, good.Auth.OIDC.ClientID, good.Auth.OIDC.ClientSecret, good.Auth.OIDC.Scopes = "https://p.example.org:8443", "ui", "s", scopes
	good.TrustedProxies = []string{"10.0.0.0/8", "192.168.1.5", "2001:db8::/32", "::ffff:10.1.0.0/112", "::ffff:10.2.0.1"}
	for _, limit := range []time.Duration{5 * time.Minute, time.Hour, 12 * time.Hour} {
		good.Uploads.Timeout = limit
		if err := good.CheckServe(); err != nil {
			t.Error(limit, err)
		}
	}
	got, err := good.Proxies()
	if want := "[10.0.0.0/8 192.168.1.5/32 2001:db8::/32 10.1.0.0/16 10.2.0.1/32]"; err != nil || fmt.Sprint(got) != want {
		t.Errorf("got %v, %v, want %s", got, err, want)
	}
}

// Browsers without Sec-Fetch-Site are recognized by their Origin header, so the address has to be the same.
func TestCheckServeWithADirectory(t *testing.T) {
	c := Config{
		Jobs: jobs, Uploads: uploads, UI: UI{TimeZone: "UTC", PublicURL: "https://p.example.org"}, Database: Database{URL: "postgres://a@db/p"},
		Auth: Auth{Session: sessions, OIDC: OIDC{UserIDClaim: "sub", GroupsClaim: "groups"}, LDAP: &LDAP{
			Type: OtherDirectory, Addresses: []string{"ldaps://a"}, SearchAccount: "cn=p", SearchPasswordFile: "/p", BaseDN: "dc=example", FailedSignIns: FailedSignIns{3, time.Hour},
		}},
		Storage: Storage{Quarantine: Store{Path: "/q"}, Release: Store{Path: "/r"}},
	}
	if err := c.CheckServe(); err == nil || !strings.Contains(err.Error(), "auth.ldap: set tls.certFile, or trustedProxies") {
		t.Errorf("without TLS: %v", err)
	}
	c.TrustedProxies = []string{"10.0.0.1"}
	if err := c.CheckServe(); err != nil {
		t.Errorf("behind a proxy: %v", err)
	}
	c.TrustedProxies, c.TLS = nil, TLS{CertFile: "/c", KeyFile: "/k"}
	if err := c.CheckServe(); err != nil {
		t.Errorf("with TLS: %v", err)
	}
}

func TestPublicURL(t *testing.T) {
	for address, want := range map[string]bool{
		"https://packstation.example.org": true, "https://p.example.org:8443": true, "https://p": true, "https://xn--mnchen-3ya.example": true, "https://10.0.0.5": true,
		"https://[2001:db8::1]:8443": true, "https://a_b.example.org": true,
		"https://Packstation.example.org": false, "HTTPS://p.example.org": false, "https://p.example.org:443": false, "https://:443": false, "https://:8443": false,
		"https://p.example.org:": false, "https://p.example.org:08443": false, "https://p.example.org:0": false, "https://p.example.org:70000": false,
		"https://m\u00fcnchen.example": false, "https://a;b": false, "https://a,b": false, "https://p.example.org.": false, "https://[2001:DB8::1]": false, "https://[2001:db8:0::1]": false,
		"https://ada@p.example.org": false, "https://p.example.org?": false, "https://p.example.org#": false, "https://": false, "p.example.org": false,
	} {
		err := UI{TimeZone: "UTC", PublicURL: address}.check()
		if (err == nil) != want {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestCheckWorker(t *testing.T) {
	good := Config{Worker: Worker{URL: "https://a", Dir: "/d", Scanners: []Scanner{{"clamav", "http://c:8000"}}, Parallel: 1}}
	if err := good.CheckWorker(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Worker){
		"worker: url": func(w *Worker) { w.URL = "" }, "worker: url, dir": func(w *Worker) { w.Dir = "" }, "worker: url, dir and scanners": func(w *Worker) { w.Scanners = nil },
		"worker.clamav (PACKSTATION_WORKER_CLAMAV) is not supported": func(w *Worker) { w.ClamAV, w.Scanners = "tcp://c:3310", nil },
		"worker.scanners: a worker can only have one":                func(w *Worker) { w.Scanners = []Scanner{{"a", "http://a:8000"}, {"b", "http://b:8000"}} },
		"worker.scanners: name":                                      func(w *Worker) { w.Scanners = []Scanner{{"", "http://s:8000"}} },
		"worker.scanners: name and url":                              func(w *Worker) { w.Scanners = []Scanner{{"acme", ""}} },
		"worker.parallel":                                            func(w *Worker) { w.Parallel = 0 }, "worker.parallel must be": func(w *Worker) { w.Parallel = 9 },
	} {
		c := good
		change(&c.Worker)
		if err := c.CheckWorker(); err == nil || !strings.HasPrefix(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
