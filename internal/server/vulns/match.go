package vulns

import (
	"slices"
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
	Tenant    int64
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

// group is every host with the same version of one source package. Hosts of
// a fleet are much alike: comparing and keeping matches per group instead
// of per host makes the check of a thousand hosts cost little more than
// that of ten.
type group struct {
	source  string
	version string // the oldest installed; for a kernel, the running one
	newest  string // kernels: the newest installed
	hosts   []int32
	tenants []int64 // theirs, each once
	hits    []hit
}

type hit struct{ cve, fixed, state string }

type groupKey struct {
	kernel                           bool
	release, source, version, newest string
}

// Matcher compares entries with the hosts' packages.
type Matcher struct {
	ids           []string // the hosts
	tenants       []int64  // theirs
	of            [][]*group
	groups        map[groupKey]*group
	pkgs, kernels map[[2]string][]*group // by release and source
}

// NewMatcher returns a matcher without hosts.
func NewMatcher() *Matcher {
	return &Matcher{groups: map[groupKey]*group{}, pkgs: map[[2]string][]*group{}, kernels: map[[2]string][]*group{}}
}

func (m *Matcher) join(k groupKey) {
	g := m.groups[k]
	if g == nil {
		g = &group{source: k.source, version: k.version, newest: k.newest}
		m.groups[k] = g
		idx := m.pkgs
		if k.kernel {
			idx = m.kernels
		}
		at := [2]string{k.release, k.source}
		idx[at] = append(idx[at], g)
	}
	host := len(m.ids) - 1
	g.hosts = append(g.hosts, int32(host))
	if t := m.tenants[host]; !slices.Contains(g.tenants, t) {
		g.tenants = append(g.tenants, t)
	}
	m.of[host] = append(m.of[host], g)
}

// AddHost adds a host with its packages.
func (m *Matcher) AddHost(h Host) {
	m.ids, m.tenants, m.of = append(m.ids, h.ID), append(m.tenants, h.Tenant), append(m.of, nil)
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
		m.join(groupKey{release: h.Release, source: src, version: v})
	}
	if runSource != "" && !h.Container {
		m.join(groupKey{kernel: true, release: h.Release, source: runSource, version: runVersion, newest: newestK[runSource]})
	}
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
	for _, g := range idx[[2]string{e.Release, e.Source}] {
		if e.Fixed != "" && debver.Compare(g.version, e.Fixed) >= 0 {
			continue
		}
		state := StateFix
		switch {
		case e.Fixed == "":
			state = StateNone
		case e.Kernel && debver.Compare(g.newest, e.Fixed) >= 0:
			state = StateRestart
		case e.Pro:
			state = StatePro
		}
		found = true
		if !slices.ContainsFunc(g.hits, func(h hit) bool { return h.cve == e.CVE }) {
			g.hits = append(g.hits, hit{cve: e.CVE, fixed: e.Fixed, state: state})
		}
	}
	return found
}

// Found calls f with every host and what was found on it.
func (m *Matcher) Found(f func(host string, found []Match) error) error {
	var out []Match
	for i, id := range m.ids {
		out = out[:0]
		for _, g := range m.of[i] {
			for _, h := range g.hits {
				out = append(out, Match{Host: id, CVE: h.cve, Source: g.source, Version: g.version, Fixed: h.fixed, State: h.state})
			}
		}
		if err := f(id, out); err != nil {
			return err
		}
	}
	return nil
}

// Spread says where a CVE was found: in which source packages, and on how
// many hosts, by state. A host counts once per state.
type Spread struct {
	Sources                 []string // sorted
	Hosts, Todo             int      // Todo: something can be done
	Fix, Restart, Pro, None int
}

// Spreads returns every CVE found, by tenant.
func (m *Matcher) Spreads() map[string]map[int64]*Spread {
	type at struct {
		g     *group
		state string
	}
	where := map[string][]at{}
	for _, g := range m.groups {
		for _, h := range g.hits {
			where[h.cve] = append(where[h.cve], at{g, h.state})
		}
	}
	out := make(map[string]map[int64]*Spread, len(where))
	states := make([]States, len(m.ids))
	var touched []int32
	for cve, l := range where {
		by := map[int64]*Spread{}
		for _, x := range l {
			for _, t := range x.g.tenants {
				if by[t] == nil {
					by[t] = &Spread{}
				}
				if s := by[t]; !slices.Contains(s.Sources, x.g.source) {
					s.Sources = append(s.Sources, x.g.source)
				}
			}
			for _, h := range x.g.hosts {
				if states[h] == 0 {
					touched = append(touched, h)
				}
				states[h] |= StateOf(x.state)
			}
		}
		for _, s := range by {
			slices.Sort(s.Sources)
		}
		for _, h := range touched {
			by[m.tenants[h]].Count(states[h], 1)
			states[h] = 0
		}
		touched = touched[:0]
		out[cve] = by
	}
	return out
}

// States are the states a CVE has on one host: more than one when it is in
// several packages.
type States uint8

// StateOf is the set with one state.
func StateOf(state string) States {
	switch state {
	case StateFix:
		return 1
	case StateRestart:
		return 2
	case StatePro:
		return 4
	}
	return 8
}

// Count adds n hosts with these states.
func (s *Spread) Count(st States, n int) {
	if st == 0 {
		return
	}
	s.Hosts += n
	if st&7 != 0 {
		s.Todo += n
	}
	for i, p := range []*int{&s.Fix, &s.Restart, &s.Pro, &s.None} {
		if st&(1<<i) != 0 {
			*p += n
		}
	}
}
