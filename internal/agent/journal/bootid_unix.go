//go:build !windows

package journal

import (
	"os"
	"strings"
)

func systemBootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}
