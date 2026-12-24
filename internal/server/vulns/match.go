package vulns

import (
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/debver"
)

// Package is one installed package.
type Package struct {
	Name, Version         string
	Source, SourceVersion string
}

// Host is what is needed to check one host.
type Host struct {
	ID        string
	Release   string // see Codename
	Kernel    string // running release, 6.12.63+deb13-amd64
	Container bool   // the kernel is the host machine's
	Packages  []Package
}

// How a match can be ended.
const (
	StateFix     = "fix"     // an update has the fix
	StatePro     = "pro"     // the fix needs Ubuntu Pro
	StateRestart = "restart" // the fixed kernel is installed, not running
	StateNone    = "none"    // no fix yet
)

// Match is a vulnerability on a host.
type Match struct {
	Host    string
	CVE     string
	Source  string
	Version string // installed
	Fixed   string
	State   string
}

// Codename is the release's name in the feeds, or "" if they don't cover it.
func Codename(osID, version string) string {
	switch osID + " " + version {
	case "debian 11":
		return "bullseye"
	case "debian 12":
		return "bookworm"
	case "debian 13":
		return "trixie"
	case "ubuntu 22.04":
		return "jammy"
	case "ubuntu 24.04":
		return "noble"
	case "ubuntu 26.04":
		return "resolute"
	}
	return ""
}

// UbuntuRelease reports whether a codename is an Ubuntu one.
func UbuntuRelease(c string) bool { return c == "jammy" || c == "noble" || c == "resolute" }

type installed struct {
	host    string
	version string // the oldest installed; for a kernel, the running one
	newest  string // kernels: the newest installed
}

// Matcher compares entries with the hosts' packages.
type Matcher struct {
	pkgs, kernels map[[2]string][]installed // by release and source
	Matches       []Match
	seen          map[[3]string]bool
}

// NewMatcher indexes the hosts' packages.
func NewMatcher(hosts []Host) *Matcher {
	m := &Matcher{pkgs: map[[2]string][]installed{}, kernels: map[[2]string][]installed{}, seen: map[[3]string]bool{}}
	for _, h := range hosts {
		oldest, newestK := map[string]string{}, map[string]string{}
		runSource, runVersion := "", ""
		for _, p := range h.Packages {
			src, ver := p.Source, p.SourceVersion
			if src == "" {
				src = p.Name
			}
			if ver == "" {
				ver = p.Version
			}
			if name, ok := strings.CutPrefix(p.Name, "linux-image-"); ok {
				src = kernelSource(src)
				// The signed images' source has its own numbers.
				if v, ok := newestK[src]; !ok || debver.Compare(p.Version, v) > 0 {
					newestK[src] = p.Version
				}
				if strings.TrimPrefix(name, "unsigned-") == h.Kernel {
					runSource, runVersion = src, p.Version
				}
				continue
			}
			if v, ok := oldest[src]; !ok || debver.Compare(ver, v) < 0 {
				oldest[src] = ver
			}
		}
		for src, v := range oldest {
			k := [2]string{h.Release, src}
			m.pkgs[k] = append(m.pkgs[k], installed{host: h.ID, version: v})
		}
		if runSource != "" && !h.Container {
			k := [2]string{h.Release, runSource}
			m.kernels[k] = append(m.kernels[k], installed{host: h.ID, version: runVersion, newest: newestK[runSource]})
		}
	}
	return m
}

// kernelSource is the kernel's own source package: Debian's
// linux-signed-amd64 and Ubuntu's linux-signed-aws only sign it.
func kernelSource(src string) string {
	rest, ok := strings.CutPrefix(src, "linux-signed")
	if !ok {
		return src
	}
	switch rest {
	case "-amd64", "-arm64", "-i386", "-armhf", "-ppc64el", "-s390x", "-riscv64":
		return "linux"
	}
	return "linux" + rest
}

// Add compares one entry with every host and reports whether any has it.
func (m *Matcher) Add(e Entry) bool {
	idx := m.pkgs
	if e.Kernel {
		idx = m.kernels
	}
	found := false
	for _, p := range idx[[2]string{e.Release, e.Source}] {
		if e.Fixed != "" && debver.Compare(p.version, e.Fixed) >= 0 {
			continue
		}
		state := StateFix
		switch {
		case e.Fixed == "":
			state = StateNone
		case e.Kernel && debver.Compare(p.newest, e.Fixed) >= 0:
			state = StateRestart
		case e.Pro:
			state = StatePro
		}
		found = true
		k := [3]string{p.host, e.CVE, e.Source}
		if m.seen[k] {
			continue
		}
		m.seen[k] = true
		m.Matches = append(m.Matches, Match{Host: p.host, CVE: e.CVE, Source: e.Source, Version: p.version, Fixed: e.Fixed, State: state})
	}
	return found
}

// KernelCovered reports whether the feeds cover a host's running kernel.
func (m *Matcher) KernelCovered(h Host) bool {
	for k, l := range m.kernels {
		for _, p := range l {
			if k[0] == h.Release && p.host == h.ID {
				return true
			}
		}
	}
	return false
}
