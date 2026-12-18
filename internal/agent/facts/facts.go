// Package facts collects the health snapshot an agent sends at check-in.
// On Linux everything is read from /proc, /sys and /etc so it works the
// same on Debian, Ubuntu, RHEL-family and Alpine, in VMs and in containers
// (facts_unix.go); Windows reads the registry and Win32 (facts_windows.go).
package facts

import (
	"bufio"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

func interfaces() (ips, macs []string) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	seenMAC := map[string]bool{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		// Skip virtual plumbing on hypervisors (taps, veths, firewall bridges).
		if hasAnyPrefix(i.Name, "veth", "tap", "fwbr", "fwln", "fwpr", "docker", "br-") {
			continue
		}
		if m := i.HardwareAddr.String(); m != "" && !seenMAC[m] {
			seenMAC[m] = true
			macs = append(macs, m)
		}
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.IsLinkLocalUnicast() || n.IP.IsLoopback() {
				continue
			}
			ips = append(ips, n.IP.String())
		}
	}
	sort.Strings(macs)
	return ips, macs
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// ReadOSRelease parses an os-release file.
func ReadOSRelease(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `"'`)
		}
		out[k] = v
	}
	return out
}

// ReadMeminfo parses /proc/meminfo into KiB values.
func ReadMeminfo(path string) map[string]int64 {
	out := map[string]int64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fs := strings.Fields(v)
		if len(fs) == 0 {
			continue
		}
		n, err := strconv.ParseInt(fs[0], 10, 64)
		if err == nil {
			out[k] = n
		}
	}
	return out
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// BootTime is when the system (or container) last started, from its
// uptime; zero if unknown.
func BootTime() time.Time {
	up := uptimeSec()
	if up <= 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(up) * time.Second)
}
