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
