//go:build !windows

package inventory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func hardware() api.Hardware {
	h := api.Hardware{Cores: runtime.NumCPU(), MemoryKB: facts.ReadMeminfo("/proc/meminfo")["MemTotal"]}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		h.CPU = cpuModel(string(b))
	}
	if facts.InContainer() {
		// /sys shows the host's firmware and disks.
		h.Model = "Container"
		return h
	}
	dmi := "/sys/class/dmi/id/"
	h.Vendor, h.Model, h.Serial = read(dmi+"sys_vendor"), read(dmi+"product_name"), facts.CleanSerial(read(dmi+"product_serial"))
	if v := read(dmi + "product_version"); v != "" && !strings.EqualFold(v, "none") && !strings.Contains(strings.ToLower(v), "o.e.m") && len(v) < 40 {
		h.Model += " " + v
	}
	h.BIOS = strings.TrimSpace(strings.Join([]string{read(dmi + "bios_vendor"), read(dmi + "bios_version"), read(dmi + "bios_date")}, " "))
	if h.Model == "" && h.Vendor == "" { // ARM boards
		h.Model = strings.TrimRight(read("/proc/device-tree/model"), "\x00")
		h.Serial = strings.TrimRight(read("/proc/device-tree/serial-number"), "\x00")
	}
	h.Disks = blockDisks("/sys/block")
	return h
}

// blockDisks lists whole disks, not partitions, loops, RAM disks or device
// mapper volumes.
func blockDisks(dir string) []api.HWDisk {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []api.HWDisk
	for _, e := range entries {
		n := e.Name()
		if hasPrefix(n, "loop", "ram", "zram", "dm-", "md", "sr", "fd", "zd", "nbd", "rbd") {
			continue
		}
		p := filepath.Join(dir, n)
		sectors, _ := strconv.ParseInt(read(filepath.Join(p, "size")), 10, 64)
		if sectors == 0 {
			continue
		}
		d := api.HWDisk{Name: n, Bytes: sectors * 512, Model: read(filepath.Join(p, "device", "model")), Serial: read(filepath.Join(p, "device", "serial"))}
		if d.Serial == "" {
			d.Serial = read(filepath.Join(p, "serial"))
		}
		out = append(out, d)
		if len(out) == 64 {
			break
		}
	}
	return out
}

func hasPrefix(s string, ps ...string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func software(ctx context.Context) (string, []api.Software, error) {
	run := func(name string, args ...string) (string, error) {
		out, err := command.New(ctx, name, args...).Output()
		return string(out), command.OK(err)
	}
	switch {
	case have("dpkg-query"):
		out, err := run("dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n")
		return "dpkg", ParseDpkg(out), err
	case have("rpm"):
		out, err := run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n")
		return "rpm", ParseRPM(out), err
	case have("apk"):
		out, err := run("apk", "info", "-v")
		return "apk", ParseApk(out), err
	}
	return "", nil, errors.New("no known package manager (dpkg, rpm, apk)")
}

func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
