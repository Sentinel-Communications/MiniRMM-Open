//go:build !windows

package facts

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Collect gathers facts. Fields that cannot be read are left empty; the
// function never fails.
func Collect(agentVersion string) api.Facts {
	f := api.Facts{
		AgentVersion: agentVersion,
		Arch:         runtime.GOARCH,
		Role:         api.RoleGuest,
	}
	f.Hostname, _ = os.Hostname()
	osr := ReadOSRelease("/etc/os-release")
	f.OSID, f.OSVersion, f.OSPretty = osr["ID"], osr["VERSION_ID"], osr["PRETTY_NAME"]
	f.Kernel = readTrim("/proc/sys/kernel/osrelease")
	f.MachineID = readTrim("/etc/machine-id")
	f.Virt, f.Container = detectVirt()
	if !f.Container {
		// Containers see the host's DMI data (if any); only VMs report it.
		f.SMBIOSUUID = strings.ToLower(readTrim("/sys/class/dmi/id/product_uuid"))
	}
	if IsPVEHost() {
		f.Role = api.RolePVENode
	}
	f.IPs, f.MACs = interfaces()
	f.UptimeSec = uptimeSec()
	if la := strings.Fields(readTrim("/proc/loadavg")); len(la) >= 3 {
		f.Load1, _ = strconv.ParseFloat(la[0], 64)
		f.Load5, _ = strconv.ParseFloat(la[1], 64)
		f.Load15, _ = strconv.ParseFloat(la[2], 64)
	}
	mem := ReadMeminfo("/proc/meminfo")
	f.MemTotalKB, f.MemAvailKB = mem["MemTotal"], mem["MemAvailable"]
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		f.DiskTotalKB = int64(st.Blocks) * int64(st.Bsize) / 1024
		f.DiskAvailKB = int64(st.Bavail) * int64(st.Bsize) / 1024
	}
	f.CPUs = runtime.NumCPU()
	f.Disks = disks()
	f.ServicesKnown, f.FailedServices = failedUnits()
	f.AgentTime = time.Now().UTC()
	return f
}

// disks reports every real filesystem.
func disks() []api.DiskUse {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	var out []api.DiskUse
	for _, m := range ParseMountinfo(string(b)) {
		var st syscall.Statfs_t
		if syscall.Statfs(m.Point, &st) != nil || st.Blocks == 0 {
			continue
		}
		out = append(out, api.DiskUse{Mount: m.Point, FS: m.FS,
			TotalKB: int64(st.Blocks) * int64(st.Bsize) / 1024, AvailKB: int64(st.Bavail) * int64(st.Bsize) / 1024})
	}
	return out
}

// failedUnits asks systemd for failed units; without systemd the agent
// can't tell.
func failedUnits() (known bool, units []string) {
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := command.New(ctx, "systemctl", "--failed", "--no-legend", "--plain", "--no-pager").Output()
	if command.OK(err) != nil {
		return false, nil
	}
	return true, ParseFailedUnits(string(out))
}

// IsPVEHost reports whether this machine is a Proxmox VE node: the cluster
// filesystem mount point and the pveversion tool are both present.
func IsPVEHost() bool {
	if fi, err := os.Stat("/etc/pve"); err != nil || !fi.IsDir() {
		return false
	}
	_, err := exec.LookPath("pveversion")
	return err == nil
}

// InContainer reports whether this agent runs inside a container, where
// the kernel belongs to the host.
func InContainer() bool {
	_, c := detectVirt()
	return c
}

// detectVirt prefers systemd-detect-virt and falls back to markers that
// also work on Alpine (no systemd).
func detectVirt() (virt string, container bool) {
	if p, err := exec.LookPath("systemd-detect-virt"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if out, err := command.New(ctx, p, "-c").Output(); err == nil {
			if v := strings.TrimSpace(string(out)); v != "" && v != "none" {
				return v, true
			}
		}
		if out, err := command.New(ctx, p, "-v").Output(); err == nil {
			return strings.TrimSpace(string(out)), false
		}
		return "none", false
	}
	// No systemd: LXC sets container= in PID 1's environment.
	if env, err := os.ReadFile("/proc/1/environ"); err == nil {
		for _, kv := range strings.Split(string(env), "\x00") {
			if v, ok := strings.CutPrefix(kv, "container="); ok && v != "" {
				return v, true
			}
		}
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman", true
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker", true
	}
	if v := strings.ToLower(readTrim("/sys/class/dmi/id/sys_vendor")); v != "" {
		switch {
		case strings.Contains(v, "qemu"):
			return "kvm", false
		case strings.Contains(v, "vmware"):
			return "vmware", false
		case strings.Contains(v, "microsoft"):
			return "microsoft", false
		}
	}
	return "", false
}

// uptimeSec reads /proc/uptime (in an LXC container, lxcfs gives the
// container's own uptime); 0 if unreadable.
func uptimeSec() int64 {
	if up := strings.Fields(readTrim("/proc/uptime")); len(up) > 0 {
		v, _ := strconv.ParseFloat(up[0], 64)
		return int64(v)
	}
	return 0
}
