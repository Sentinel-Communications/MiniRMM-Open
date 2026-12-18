// Package relup moves a Debian or Ubuntu host to its next release
// (milestone 12): the precheck, the apt sources plan and rewrite, and the
// upgrade steps, which run in a transient systemd unit so they survive an
// agent restart.
package relup

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// DisabledMarker starts the comment that disables an entry.
const DisabledMarker = "# minirmm-release-upgrade: "

// Entry is one apt source: a one-line entry, or one deb822 stanza.
type Entry struct {
	File       string // path relative to the root, e.g. etc/apt/sources.list
	Deb822     bool
	Index      int // line number (one-line) or stanza number (deb822)
	Types      []string
	URIs       []string
	Suites     []string
	Components []string
}

// SourceFiles lists the apt source files under root.
func SourceFiles(root string) []string {
	var files []string
	if _, err := os.Stat(filepath.Join(root, "etc/apt/sources.list")); err == nil {
		files = append(files, "etc/apt/sources.list")
	}
	for _, pat := range []string{"*.list", "*.sources"} {
		m, _ := filepath.Glob(filepath.Join(root, "etc/apt/sources.list.d", pat))
		for _, f := range m {
			rel, _ := filepath.Rel(root, f)
			files = append(files, rel)
		}
	}
	sort.Strings(files[min(1, len(files)):]) // sources.list first
	return files
}

// ReadEntries parses every enabled source entry under root.
func ReadEntries(root string) ([]Entry, error) {
	var all []Entry
	for _, f := range SourceFiles(root) {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(f, ".sources") {
			for i, st := range parseStanzas(string(b)) {
				if e, ok := st.entry(f, i); ok {
					all = append(all, e)
				}
			}
			continue
		}
		for i, l := range strings.Split(string(b), "\n") {
			if e, ok := parseLine(l); ok {
				e.File, e.Index = f, i
				all = append(all, e)
			}
		}
	}
	return all, nil
}

// parseLine reads `deb [opts] uri suite comp...`.
func parseLine(l string) (Entry, bool) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return Entry{}, false
	}
	if i := strings.Index(l, "#"); i >= 0 {
		l = strings.TrimSpace(l[:i])
	}
	typ, rest, _ := strings.Cut(l, " ")
	if typ != "deb" && typ != "deb-src" {
		return Entry{}, false
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			return Entry{}, false
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	f := strings.Fields(rest)
	if len(f) < 2 {
		return Entry{}, false
	}
	return Entry{Types: []string{typ}, URIs: []string{f[0]}, Suites: []string{f[1]}, Components: f[2:]}, true
}

// --- deb822 ---

type field struct {
	name  string   // "" for comment lines
	lines []string // raw lines, continuation lines included
}

type stanza struct{ fields []field }

func parseStanzas(s string) []stanza {
	var out []stanza
	var cur *stanza
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			cur = nil
			continue
		}
		if cur == nil {
			out = append(out, stanza{})
			cur = &out[len(out)-1]
		}
		switch {
		case strings.HasPrefix(l, "#"):
			cur.fields = append(cur.fields, field{lines: []string{l}})
		case (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")) && len(cur.fields) > 0:
			last := &cur.fields[len(cur.fields)-1]
			last.lines = append(last.lines, l)
		default:
			name, _, _ := strings.Cut(l, ":")
			cur.fields = append(cur.fields, field{name: strings.TrimSpace(name), lines: []string{l}})
		}
	}
	return out
}

func (st stanza) get(name string) string {
	for _, f := range st.fields {
		if strings.EqualFold(f.name, name) {
			_, v, _ := strings.Cut(strings.Join(f.lines, "\n"), ":")
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (st *stanza) set(name, value string) {
	for i, f := range st.fields {
		if strings.EqualFold(f.name, name) {
			st.fields[i].lines = []string{f.name + ": " + value}
			return
		}
	}
	st.fields = append(st.fields, field{name: name, lines: []string{name + ": " + value}})
}

func (st stanza) entry(file string, i int) (Entry, bool) {
	if strings.EqualFold(st.get("Enabled"), "no") {
		return Entry{}, false
	}
	e := Entry{File: file, Deb822: true, Index: i, Types: strings.Fields(st.get("Types")), URIs: strings.Fields(st.get("URIs")),
		Suites: strings.Fields(st.get("Suites")), Components: strings.Fields(st.get("Components"))}
	if len(e.URIs) == 0 || len(e.Suites) == 0 {
		return Entry{}, false
	}
	return e, true
}

func (st stanza) String() string {
	var b strings.Builder
	for _, f := range st.fields {
		for _, l := range f.lines {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

// --- classification and plan ---

// officialSuffixes are the suites a distribution publishes for a codename.
var officialSuffixes = []string{"", "-updates", "-security", "-backports", "-backports-sloppy", "-proposed-updates", "-proposed", "/updates"}

func officialSuite(suite, codename string) bool {
	for _, s := range officialSuffixes {
		if suite == codename+s {
			return true
		}
	}
	return false
}

var officialComponents = map[string]map[string]bool{
	"debian": {"main": true, "contrib": true, "non-free": true, "non-free-firmware": true},
	"ubuntu": {"main": true, "restricted": true, "universe": true, "multiverse": true},
}

// Official says whether a source is the distribution's own archive (or a
// mirror of it): by host, or by an archive path with an official suite and
// only the distribution's own components.
func Official(distro, uri, suite, codename string, components []string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	path := strings.TrimRight(u.Path, "/")
	switch distro {
	case "debian":
		if host == "debian.org" || strings.HasSuffix(host, ".debian.org") {
			return true
		}
		return (strings.HasSuffix(path, "/debian") || strings.HasSuffix(path, "/debian-security")) && officialSuite(suite, codename) && ownComponents(distro, components)
	case "ubuntu":
		if host == "ubuntu.com" || strings.HasSuffix(host, ".ubuntu.com") {
			return true
		}
		return (strings.HasSuffix(path, "/ubuntu") || strings.HasSuffix(path, "/ubuntu-ports")) && officialSuite(suite, codename) && ownComponents(distro, components)
	}
	return false
}

func ownComponents(distro string, comps []string) bool {
	for _, c := range comps {
		if !officialComponents[distro][c] {
			return false
		}
	}
	return len(comps) > 0
}

// switchSuite replaces the codename in a suite ("bookworm-updates" →
// "trixie-updates", "stable/bookworm" stays unmatched); ok is false when
// the suite does not name the codename.
func switchSuite(suite, from, to string) (string, bool) {
	parts := strings.FieldsFunc(suite, func(r rune) bool { return r == '-' || r == '/' || r == '_' })
	found := false
	for _, p := range parts {
		if p == from {
			found = true
		}
	}
	if !found {
		return suite, false
	}
	var b strings.Builder
	word := ""
	flush := func() {
		if word == from {
			word = to
		}
		b.WriteString(word)
		word = ""
	}
	for _, r := range suite {
		if r == '-' || r == '/' || r == '_' {
			flush()
			b.WriteRune(r)
			continue
		}
		word += string(r)
	}
	flush()
	return b.String(), true
}

// HasSuite reports whether a repository publishes a suite (dists/<suite>/
// InRelease or Release exists). err means it could not be checked.
type HasSuite func(uri, suite string) (bool, error)

// Plan decides what happens to each source for a Debian upgrade. Ubuntu
// sources are listed only (do-release-upgrade handles them).
func Plan(entries []Entry, from, to api.Release, has HasSuite) []api.SourcePlan {
	var plans []api.SourcePlan
	for _, e := range entries {
		for _, uri := range e.URIs {
			for _, suite := range e.Suites {
				p := api.SourcePlan{File: "/" + e.File, URI: uri, Suite: suite, Official: Official(from.Distro, uri, suite, from.Codename, e.Components)}
				switch {
				case from.Distro == "ubuntu":
					p.Action = api.SourceUbuntu
					if !p.Official {
						p.Note = "third-party: do-release-upgrade disables it"
					}
				case p.Official:
					ns, ok := switchSuite(suite, from.Codename, to.Codename)
					if ok {
						p.Action, p.NewSuite = api.SourceSwitch, ns
					} else {
						p.Action, p.Note = api.SourceKeep, "official source without a codename in its suite"
					}
				case strings.HasSuffix(suite, "/"):
					p.Action, p.Note = api.SourceKeep, "flat repository"
				default:
					ns, ok := switchSuite(suite, from.Codename, to.Codename)
					if !ok {
						p.Action, p.Note = api.SourceKeep, "suite does not name a release"
						break
					}
					found, err := has(uri, ns)
					switch {
					case err != nil:
						p.Action, p.Note = api.SourceDisable, "could not check for "+ns+": "+err.Error()
					case found:
						p.Action, p.NewSuite = api.SourceSwitch, ns
					default:
						p.Action, p.Note = api.SourceDisable, "the repository publishes no "+ns+" yet"
					}
				}
				plans = append(plans, p)
			}
		}
	}
	return plans
}

func planFor(plans []api.SourcePlan, file, uri, suite string) (api.SourcePlan, bool) {
	for _, p := range plans {
		if p.File == "/"+file && p.URI == uri && p.Suite == suite {
			return p, true
		}
	}
	return api.SourcePlan{}, false
}

// Rewrite returns the new contents of every source file under root that
// the plan changes (path relative to root → content). Switches replace the
// suite; a disabled one-line entry is commented out; a deb822 stanza with
// any disabled suite gets Enabled: no. Upgrading from bullseye also adds
// non-free-firmware next to non-free, as Debian 12's release notes say.
func Rewrite(root string, plans []api.SourcePlan, from, to api.Release) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range SourceFiles(root) {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			return nil, err
		}
		var content string
		if strings.HasSuffix(f, ".sources") {
			content = rewriteDeb822(f, string(b), plans, from, to)
		} else {
			content = rewriteList(f, string(b), plans, from, to)
		}
		if content != string(b) {
			out[f] = content
		}
	}
	return out, nil
}

func addFirmware(comps []string, from api.Release) []string {
	if from.Distro != "debian" || from.Codename != "bullseye" {
		return comps
	}
	has := map[string]bool{}
	for _, c := range comps {
		has[c] = true
	}
	if has["non-free"] && !has["non-free-firmware"] {
		return append(append([]string{}, comps...), "non-free-firmware")
	}
	return comps
}

func rewriteList(file, content string, plans []api.SourcePlan, from, to api.Release) string {
	ls := strings.Split(content, "\n")
	for i, l := range ls {
		e, ok := parseLine(l)
		if !ok {
			continue
		}
		p, ok := planFor(plans, file, e.URIs[0], e.Suites[0])
		if !ok {
			continue
		}
		switch p.Action {
		case api.SourceDisable:
			ls[i] = DisabledMarker + "disabled for " + to.String() + " (" + p.Note + "): " + l
		case api.SourceSwitch:
			ls[i] = replaceLineSuite(l, e, p.NewSuite, from)
		}
	}
	return strings.Join(ls, "\n")
}

// replaceLineSuite swaps the suite field of a one-line entry, keeping the
// type, options and URI exactly as written.
func replaceLineSuite(l string, e Entry, newSuite string, from api.Release) string {
	lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
	body := strings.TrimSpace(l)
	comment := ""
	if i := strings.Index(body, "#"); i >= 0 {
		body, comment = strings.TrimSpace(body[:i]), " "+body[i:]
	}
	typ, rest, _ := strings.Cut(body, " ")
	rest = strings.TrimSpace(rest)
	opts := ""
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		opts, rest = rest[:end+1]+" ", strings.TrimSpace(rest[end+1:])
	}
	comps := addFirmware(e.Components, from)
	parts := append([]string{e.URIs[0], newSuite}, comps...)
	return lead + typ + " " + opts + strings.Join(parts, " ") + comment
}

func rewriteDeb822(file, content string, plans []api.SourcePlan, from, to api.Release) string {
	sts := parseStanzas(content)
	changed := false
	for i := range sts {
		e, ok := sts[i].entry(file, i)
		if !ok {
			continue
		}
		var suites []string
		disable, switched := false, false
		var why []string
		for _, uri := range e.URIs {
			suites = suites[:0]
			for _, s := range e.Suites {
				p, ok := planFor(plans, file, uri, s)
				switch {
				case !ok || p.Action == api.SourceKeep:
					suites = append(suites, s)
				case p.Action == api.SourceSwitch:
					suites, switched = append(suites, p.NewSuite), true
				default:
					disable = true
					why = append(why, p.Note)
					suites = append(suites, s)
				}
			}
		}
		switch {
		case disable:
			sts[i].fields = append([]field{{lines: []string{DisabledMarker + "disabled for " + to.String() + " (" + strings.Join(why, "; ") + ")"}}}, sts[i].fields...)
			sts[i].set("Enabled", "no")
			changed = true
		case switched:
			sts[i].set("Suites", strings.Join(suites, " "))
			if c := addFirmware(e.Components, from); len(c) != len(e.Components) {
				sts[i].set("Components", strings.Join(c, " "))
			}
			changed = true
		}
	}
	if !changed {
		return content
	}
	var parts []string
	for _, st := range sts {
		parts = append(parts, st.String())
	}
	return strings.Join(parts, "\n")
}

// Describe is one line per plan entry, for job output.
func Describe(plans []api.SourcePlan) []string {
	var out []string
	for _, p := range plans {
		kind := "third-party"
		if p.Official {
			kind = "official"
		}
		s := fmt.Sprintf("%s %s %s (%s, %s)", p.Action, p.URI, p.Suite, kind, p.File)
		if p.NewSuite != "" {
			s += " → " + p.NewSuite
		}
		if p.Note != "" {
			s += ": " + p.Note
		}
		out = append(out, s)
	}
	return out
}
