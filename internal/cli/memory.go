package cli

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// limitMemory tells Go how much memory the container may use. Without it, Go lets the memory grow to about twice of what
// is in use, and the container can be killed although there is enough.
func limitMemory() {
	if n := memoryLimit("/sys/fs/cgroup/memory.max", os.Getenv("GOMEMLIMIT")); n > 0 {
		debug.SetMemoryLimit(n)
	}
}

// memoryLimit returns 70 % of the limit in file, or 0 if there is none or if Go has a setting of its own. The rest is for
// what Go does not count: with many uploads, the network buffers of the kernel alone can take 300 MB.
func memoryLimit(file, setting string) int64 {
	if setting != "" {
		return 0
	}
	content, err := os.ReadFile(file) // #nosec G304 -- always the same one, except in a test
	if err != nil {
		return 0
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(content)), 10, 64)
	if err != nil || limit <= 0 { // "max" is no limit
		return 0
	}
	return limit / 10 * 7
}
