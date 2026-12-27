package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		env     map[string]string
		want    Config
		wantErr string
	}{
		{name: "defaults", want: Config{Listen: "127.0.0.1:8080", Log: Log{Format: "text"}}},
		{
			name: "file",
			file: "listen: :9000\nlog:\n  level: debug\n  format: json\n",
			want: Config{Listen: ":9000", Log: Log{Level: slog.LevelDebug, Format: "json"}},
		},
		{
			name: "environment wins over the file",
			file: "listen: :9000\nlog:\n  level: debug\n",
			env:  map[string]string{"PACKSTATION_LISTEN": ":9001", "PACKSTATION_LOG_LEVEL": "warn", "PACKSTATION_LOG_FORMAT": "json"},
			want: Config{Listen: ":9001", Log: Log{Level: slog.LevelWarn, Format: "json"}},
		},
		{
			name: "database and storage",
			file: "database:\n  url: postgres://a@db/p\n  migrationUrl: postgres://b@db/p\nstorage:\n  quarantine:\n    path: /q\n  release:\n    s3:\n      endpoint: http://s3\n      bucket: r\n      allowHttp: true\n",
			env: map[string]string{
				"PACKSTATION_DATABASE_URL": "postgres://c@db/p", "PACKSTATION_RELEASE_S3_ACCESS_KEY": "k", "PACKSTATION_RELEASE_S3_SECRET_KEY": "s",
				"PACKSTATION_RELEASE_S3_ALLOW_HTTP": "false", "PACKSTATION_QUARANTINE_PATH": "/q2",
			},
			want: Config{
				Listen: "127.0.0.1:8080", Log: Log{Format: "text"},
				Database: Database{URL: "postgres://c@db/p", MigrationURL: "postgres://b@db/p"},
				Storage: Storage{
					Quarantine: Store{Path: "/q2"},
					Release:    Store{S3: S3{Endpoint: "http://s3", Bucket: "r", AccessKey: "k", SecretKey: "s"}},
				},
			},
		},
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
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestCheckServe(t *testing.T) {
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
		c := Config{Database: Database{URL: "postgres://a@db/p"}, Storage: Storage{Quarantine: tt.quarantine, Release: tt.release}}
		err := c.CheckServe()
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: got %v, want %q", tt.name, err, tt.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "geheim") {
			t.Errorf("%s: the error shows the key: %v", tt.name, err)
		}
	}
	if err := (Config{Storage: Storage{Quarantine: Store{Path: dir + "/q"}, Release: Store{Path: dir + "/r"}}}).CheckServe(); err == nil {
		t.Error("started without a database")
	}
}
