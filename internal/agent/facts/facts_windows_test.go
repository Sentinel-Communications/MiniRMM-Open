//go:build windows

package facts

import (
	"runtime"
	"strings"
	"testing"
)

// TestWindowsFacts: what a real Windows says makes sense, also to the
// 32-bit agent, whose system calls and structures differ.
func TestWindowsFacts(t *testing.T) {
	f := Collect("1.2.3")
	t.Logf("%+v", f)
	for what, ok := range map[string]bool{
		"name":         f.Hostname != "",
		"architecture": f.Arch == runtime.GOARCH,
		"system":       strings.HasPrefix(f.OSPretty, "Windows ") && strings.HasPrefix(f.OSVersion, "10.0.") && strings.HasPrefix(f.Kernel, f.OSVersion+"."),
		"machine ID":   len(f.MachineID) == 32,
		"SMBIOS UUID":  len(f.SMBIOSUUID) == 36,
		"addresses":    len(f.IPs) > 0 && len(f.MACs) > 0 && len(f.MACs[0]) == 17,
		"uptime":       f.UptimeSec > 0 && f.UptimeSec < 365*24*3600,
		"memory":       f.MemTotalKB > 1<<20 && f.MemAvailKB > 0 && f.MemAvailKB < f.MemTotalKB,
		"system disk":  f.DiskTotalKB > 10<<20 && f.DiskAvailKB > 0 && f.DiskAvailKB < f.DiskTotalKB,
		"disks":        len(f.Disks) > 0 && f.Disks[0].TotalKB > 0 && f.Disks[0].FS != "",
		"processors":   f.CPUs > 0,
		"services":     f.ServicesKnown,
	} {
		if !ok {
			t.Errorf("wrong: %s", what)
		}
	}
}
