package xfer

import (
	"os"
	"strings"
)

// bootID identifies the running system, or is empty if that is unknown.
func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func sameBoot(a, b string) bool { return a == b }
