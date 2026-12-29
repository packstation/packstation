package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "memory.max")
	for name, tt := range map[string]struct {
		file, env string
		want      int64 // 0: Go keeps its own setting
	}{
		"1 GB":              {"1073741824\n", "", 751619274},
		"no limit":          {"max\n", "", 0},
		"empty":             {"", "", 0},
		"not a number":      {"1g\n", "", 0},
		"zero":              {"0\n", "", 0},
		"negative":          {"-1\n", "", 0},
		"GOMEMLIMIT":        {"1073741824\n", "500MiB", 0},
		"GOMEMLIMIT is off": {"1073741824\n", "off", 0},
	} {
		if err := os.WriteFile(file, []byte(tt.file), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := memoryLimit(file, tt.env); got != tt.want {
			t.Errorf("%s: %d, want %d", name, got, tt.want)
		}
	}
	if got := memoryLimit(filepath.Join(t.TempDir(), "none"), ""); got != 0 {
		t.Errorf("no file: %d", got)
	}
}
