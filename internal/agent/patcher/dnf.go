package patcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Dnf is Fedora, RHEL and its rebuilds (Rocky, Alma), dnf 4 and dnf 5.
type Dnf struct {
	env  Env
	five bool
}

func (d *Dnf) Name() string {
	if d.five {
		return "dnf5"
	}
	return "dnf"
}

func isDnf5(versionOut string) bool {
	first := strings.TrimSpace(strings.SplitN(versionOut, "\n", 2)[0])
	return strings.Contains(versionOut, "dnf5") || strings.HasPrefix(first, "5.")
}

// Refresh updates the metadata cache. (dnf check-update would refresh
// expired metadata on its own; doing it here makes a scan job's "refresh"
// explicit and separates network errors from the scan.)
func (d *Dnf) Refresh(ctx context.Context) error {
	_, errb, code, err := d.env.Run(ctx, "dnf", "-q", "makecache")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("dnf makecache exited %d: %s", code, firstLines(string(errb), 10))
	}
	return nil
}

// Scan lists upgrades with check-update (exit 100: updates available),
// adds installed versions from rpm, and marks security updates from
// updateinfo.
func (d *Dnf) Scan(ctx context.Context) (Result, error) {
	out, errb, code, err := d.env.Run(ctx, "dnf", "-q", "check-update")
	if err != nil {
		return Result{}, fmt.Errorf("dnf check-update: %w", err)
	}
	if code != 0 && code != 100 {
		return Result{}, fmt.Errorf("dnf check-update exited %d: %s", code, firstLines(string(errb)+string(out), 15))
	}
	res := Result{Packages: ParseDnfCheckUpdate(out), SecurityKnown: true}
	if len(res.Packages) == 0 {
		return res, nil
	}

	if rout, _, rcode, rerr := d.env.Run(ctx, "rpm", "-qa", "--qf", `%{NAME}.%{ARCH}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n`); rerr == nil && rcode == 0 {
		inst := ParseRPMList(rout)
		for i := range res.Packages {
			p := &res.Packages[i]
			if v, ok := inst[p.Name+"."+p.Arch]; ok {
				p.Current = v
			} else {
				p.Action = api.ActionInstall
			}
		}
	}

	sout, _, scode, serr := d.env.Run(ctx, "dnf", "-q", "updateinfo", "list", "--security", "--updates")
	if serr == nil && scode != 0 {
		// Older dnf 4 without --updates.
		sout, _, scode, serr = d.env.Run(ctx, "dnf", "-q", "updateinfo", "list", "--security")
	}
	if serr != nil || scode != 0 {
		res.SecurityKnown = false
	} else {
		sec := ParseDnfSecurity(sout)
		for i := range res.Packages {
			p := &res.Packages[i]
			if sec[p.Name+"."+p.Arch] || sec[p.Name+".noarch"] {
				p.Security = true
			}
		}
	}
	return res, nil
}

// ParseDnfCheckUpdate reads `dnf check-update`: "name.arch version repo",
// where a long name can push the rest onto the next line. It stops at the
// "Obsoleting Packages" section.
func ParseDnfCheckUpdate(out []byte) []api.PackageUpdate {
	var pkgs []api.PackageUpdate
	var pending []string
	for _, l := range lines(out) {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "Obsoleting Packages") {
			break
		}
		if t == "" || strings.HasPrefix(t, "Last metadata expiration") || strings.HasPrefix(t, "Security:") {
			continue
		}
		f := strings.Fields(t)
		switch {
		case len(f) == 1 && len(pending) == 0 && nevraArch.MatchString(f[0]):
			pending = f // a long name.arch; version and repo follow on the next line
			continue
		case len(f) == 2 && len(pending) == 1:
			pending = append(pending, f...)
		case len(f) == 3:
			pending = f
		default:
			pending = nil // not a package line
			continue
		}
		na, ver, repo := pending[0], pending[1], pending[2]
		pending = nil
		i := strings.LastIndexByte(na, '.')
		if i <= 0 {
			continue
		}
		pkgs = append(pkgs, api.PackageUpdate{Name: na[:i], Arch: na[i+1:], Available: ver, Repo: repo, Action: api.ActionUpgrade})
	}
	return pkgs
}

// ParseRPMList reads "name.arch\tepoch:version-release"; an epoch of
// "(none)" is dropped.
func ParseRPMList(out []byte) map[string]string {
	m := map[string]string{}
	for _, l := range lines(out) {
		na, v, ok := strings.Cut(strings.TrimSpace(l), "\t")
		if !ok {
			continue
		}
		v = strings.TrimPrefix(v, "(none):")
		v = strings.TrimPrefix(v, "0:")
		m[na] = v
	}
	return m
}

var nevraArch = regexp.MustCompile(`\.(x86_64|aarch64|noarch|i686|ppc64le|s390x|armv7hl|src)$`)

// ParseDnfSecurity reads `dnf updateinfo list --security` (dnf 4:
// "ADVISORY TYPE NEVRA"; dnf 5: "Name Type Severity NEVRA Issued") and
// returns the set of "name.arch" it mentions.
func ParseDnfSecurity(out []byte) map[string]bool {
	m := map[string]bool{}
	for _, l := range lines(out) {
		for _, f := range strings.Fields(l) {
			if na, ok := nevraNameArch(f); ok {
				m[na] = true
			}
		}
	}
	return m
}

// nevraNameArch turns "openssl-1:3.0.7-25.el9.x86_64" into "openssl.x86_64".
func nevraNameArch(s string) (string, bool) {
	loc := nevraArch.FindStringIndex(s)
	if loc == nil {
		return "", false
	}
	arch := s[loc[0]+1:]
	nvr := s[:loc[0]]
	i := strings.LastIndexByte(nvr, '-') // before release
	if i <= 0 {
		return "", false
	}
	j := strings.LastIndexByte(nvr[:i], '-') // before [epoch:]version
	if j <= 0 {
		return "", false
	}
	return nvr[:j] + "." + arch, true
}

// RebootRequired uses needs-restarting -r (exit 1: reboot needed), from
// dnf-utils on dnf 4 or the dnf 5 plugin, else the kernel check.
func (d *Dnf) RebootRequired(ctx context.Context) (Reboot, error) {
	var rb Reboot
	try := [][]string{{"needs-restarting", "-r"}, {"dnf", "needs-restarting", "-r"}}
	for _, c := range try {
		if !d.env.has(c[0]) {
			continue
		}
		out, _, code, err := d.env.Run(ctx, c[0], c[1:]...)
		if err != nil || (code != 0 && code != 1) {
			continue
		}
		if code == 1 {
			rb.Required = true
			var why []string
			for _, l := range lines(out) {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "Reboot is required") && !strings.HasPrefix(l, "More information") {
					why = append(why, l)
				}
			}
			r := "needs-restarting: reboot required"
			if len(why) > 0 {
				r += " (" + strings.Join(why, "; ") + ")"
			}
			rb.Reasons = append(rb.Reasons, r)
		}
		return rb, nil
	}
	if need, why := kernelReboot(d.env); need {
		rb.Required = true
		rb.Reasons = append(rb.Reasons, why)
	} else if !d.env.Container {
		return rb, errors.New("needs-restarting not installed (install dnf-utils); only the kernel was checked")
	}
	return rb, nil
}

// dnfKeepMeta makes simulate and apply use the metadata the refresh just
// fetched, so the transaction that was checked is the one installed.
const dnfKeepMeta = "--setopt=metadata_expire=never"

// Simulate: `dnf upgrade --assumeno NAME.ARCH...` prints the transaction
// table and stops (exit 1 on dnf 4, "Operation aborted").
func (d *Dnf) Simulate(ctx context.Context, names []string) ([]api.PackageUpdate, error) {
	args := append([]string{dnfKeepMeta, "--assumeno", "upgrade"}, names...)
	out, errb, code, err := d.env.Run(ctx, "dnf", args...)
	if err != nil {
		return nil, fmt.Errorf("dnf upgrade --assumeno: %w", err)
	}
	all := string(out) + string(errb)
	pkgs, ok := ParseDnfTransaction([]byte(all))
	if !ok && !strings.Contains(all, "Nothing to do") {
		return nil, fmt.Errorf("dnf upgrade --assumeno exited %d without a transaction: %s", code, firstLines(all, 15))
	}
	return pkgs, nil
}

// Apply runs `dnf -y upgrade NAME.ARCH...`. dnf has no switch to refuse
// removals; the simulation before it is the check.
func (d *Dnf) Apply(ctx context.Context, names []string, _ bool, out io.Writer) error {
	args := append([]string{dnfKeepMeta, "-y", "upgrade"}, names...)
	code, err := streamWithLock(ctx, d.env, out, "dnf upgrade", dnfLocked, "dnf", args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("dnf upgrade exited %d", code)
	}
	return nil
}

func dnfLocked(out string) bool {
	return strings.Contains(out, "Waiting for process with pid") && strings.Contains(out, "Error") ||
		strings.Contains(out, "Failed to obtain the transaction lock")
}

// dnfSections maps transaction table headings to actions. Anything else
// under a heading that ends in ':' is "other" and never allowed.
func dnfSection(h string) (string, bool) {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ":"))
	switch {
	case strings.HasPrefix(h, "upgrading"):
		return api.ActionUpgrade, true
	case strings.HasPrefix(h, "installing"):
		return api.ActionInstall, true
	case strings.HasPrefix(h, "removing"):
		return api.ActionRemove, true
	case strings.HasPrefix(h, "downgrading"):
		return ActionDowngrade, true
	case strings.HasPrefix(h, "reinstalling"):
		return ActionReinstall, true
	case strings.HasPrefix(h, "transaction summary"), strings.HasPrefix(h, "package"):
		return "", false
	}
	return ActionOther, true
}

// ParseDnfTransaction reads the transaction table of dnf 4 and dnf 5
// (`dnf upgrade --assumeno`). ok is false when there is no table. A
// "replacing" line naming a different package (an obsolete) is a removal;
// dnf 5 also lists the old version of each upgraded package that way,
// which is not.
func ParseDnfTransaction(out []byte) (pkgs []api.PackageUpdate, ok bool) {
	section := ""
	pending := "" // a long name wrapped onto its own line
	for _, l := range lines(out) {
		trim := strings.TrimSpace(l)
		if trim == "" || strings.HasPrefix(trim, "===") || strings.HasPrefix(trim, "---") {
			continue
		}
		f := strings.Fields(trim)
		if !strings.HasPrefix(l, " ") && strings.HasSuffix(trim, ":") {
			act, in := dnfSection(trim)
			if strings.HasPrefix(strings.ToLower(trim), "transaction summary") {
				return pkgs, ok
			}
			section = ""
			if in {
				section, ok = act, true
			}
			pending = ""
			continue
		}
		if section == "" || !strings.HasPrefix(l, " ") {
			continue
		}
		if f[0] == "replacing" && len(f) >= 3 {
			var name, arch, ver string
			if len(f) == 3 { // dnf 4: replacing name.arch version
				name, arch, _ = cutLastDot(f[1])
				ver = f[2]
			} else { // dnf 5: replacing name arch version repo size
				name, arch, ver = f[1], f[2], f[3]
			}
			if n := len(pkgs); n > 0 && pkgs[n-1].Name == name && pkgs[n-1].Arch == arch {
				pkgs[n-1].Current = ver // the old version of this upgrade
				continue
			}
			pkgs = append(pkgs, api.PackageUpdate{Name: name, Arch: arch, Current: ver, Action: api.ActionRemove})
			continue
		}
		if len(f) == 1 {
			pending = f[0]
			continue
		}
		if pending != "" {
			f = append([]string{pending}, f...)
			pending = ""
		}
		if len(f) < 4 {
			continue
		}
		p := api.PackageUpdate{Name: f[0], Arch: f[1], Repo: f[3], Action: section}
		if section == api.ActionRemove {
			p.Current = f[2]
		} else {
			p.Available = f[2]
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, ok
}

func cutLastDot(s string) (string, string, bool) {
	i := strings.LastIndex(s, ".")
	if i <= 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}
