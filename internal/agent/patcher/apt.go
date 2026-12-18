package patcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Apt is Debian, Ubuntu and Proxmox VE.
type Apt struct{ env Env }

func (a *Apt) Name() string { return "apt" }

func aptLocked(out string) bool {
	return strings.Contains(out, "Could not get lock") ||
		strings.Contains(out, "Unable to lock") ||
		strings.Contains(out, "Unable to acquire the dpkg frontend lock") ||
		strings.Contains(out, "is another process using it")
}

// Refresh runs apt-get update. apt exits 0 even when some sources fail, so
// W: and E: lines are collected as warnings either way.
func (a *Apt) Refresh(ctx context.Context) error {
	out, errb, code, err := withLock(ctx, "apt-get update", aptLocked, func() ([]byte, []byte, int, error) {
		return a.env.Run(ctx, "apt-get", "update", "-q")
	})
	if err != nil {
		return err
	}
	var warn []string
	for _, l := range append(lines(out), lines(errb)...) {
		if strings.HasPrefix(l, "E:") || strings.HasPrefix(l, "W:") || strings.HasPrefix(l, "Err:") {
			warn = append(warn, strings.TrimSpace(l))
		}
	}
	if code != 0 || len(warn) > 0 {
		if len(warn) == 0 {
			warn = []string{fmt.Sprintf("apt-get update exited %d", code)}
		}
		return errors.New(firstLines(strings.Join(warn, "\n"), 10))
	}
	return nil
}

// Inst pkg [current] (available origin[, origin...] [arch]) [trailing deps]
var aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*?) ?\[([^\]]+)\]\)`)

// Remv pkg [current] [trailing]
var aptRemv = regexp.MustCompile(`^Remv (\S+) (?:\[([^\]]*)\])?`)

// Scan simulates dist-upgrade without taking the lock.
func (a *Apt) Scan(ctx context.Context) (Result, error) {
	out, errb, code, err := a.env.Run(ctx, "apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "dist-upgrade")
	if err != nil {
		return Result{}, fmt.Errorf("apt-get -s dist-upgrade: %w", err)
	}
	if code != 0 {
		return Result{}, fmt.Errorf("apt-get -s dist-upgrade exited %d: %s", code, firstLines(string(errb)+string(out), 15))
	}
	res := Result{Packages: ParseAptSimulate(out), SecurityKnown: true}
	if hout, _, hcode, herr := a.env.Run(ctx, "apt-mark", "showhold"); herr == nil && hcode == 0 {
		for _, l := range lines(hout) {
			if l = strings.TrimSpace(l); l != "" {
				res.Held = append(res.Held, l)
			}
		}
	}
	return res, nil
}

// ParseAptSimulate reads `apt-get -s dist-upgrade` output.
func ParseAptSimulate(out []byte) []api.PackageUpdate {
	var pkgs []api.PackageUpdate
	for _, l := range lines(out) {
		if m := aptInst.FindStringSubmatch(l); m != nil {
			p := api.PackageUpdate{Name: m[1], Current: m[2], Available: m[3], Arch: m[5], Action: api.ActionUpgrade}
			if p.Current == "" {
				p.Action = api.ActionInstall
			}
			origins := strings.Split(m[4], ", ")
			var repos []string
			for _, o := range origins {
				o = strings.TrimSpace(o)
				if o == "" {
					continue
				}
				repos = append(repos, o)
				if aptSecurityOrigin(o) {
					p.Security = true
				}
			}
			p.Repo = strings.Join(repos, ", ")
			pkgs = append(pkgs, p)
		} else if m := aptRemv.FindStringSubmatch(l); m != nil {
			pkgs = append(pkgs, api.PackageUpdate{Name: m[1], Current: m[2], Action: api.ActionRemove})
		}
	}
	return pkgs
}

// aptSecurityOrigin: "Debian-Security:13/stable-security" (Debian),
// "Ubuntu:24.04/noble-security" (Ubuntu). An origin is label:version/suite.
func aptSecurityOrigin(o string) bool {
	label, rest, _ := strings.Cut(o, ":")
	_, suite, _ := strings.Cut(rest, "/")
	return label == "Debian-Security" || strings.HasSuffix(suite, "-security")
}

// RebootRequired: /run/reboot-required (Debian and Ubuntu packages create
// it) if present; otherwise the kernel check (not in containers);
// needrestart -b for services and kernel status when installed.
func (a *Apt) RebootRequired(ctx context.Context) (Reboot, error) {
	var rb Reboot
	if _, err := os.Stat(a.env.path("/run/reboot-required")); err == nil {
		rb.Required = true
		reason := "/run/reboot-required is present"
		if b, err := os.ReadFile(a.env.path("/run/reboot-required.pkgs")); err == nil {
			var pk []string
			for _, l := range lines(b) {
				if l = strings.TrimSpace(l); l != "" {
					pk = append(pk, l)
				}
			}
			if len(pk) > 0 {
				reason += " (" + strings.Join(dedupe(pk), ", ") + ")"
			}
		}
		rb.Reasons = append(rb.Reasons, reason)
	} else if need, why := kernelReboot(a.env); need {
		rb.Required = true
		rb.Reasons = append(rb.Reasons, why)
	}
	if a.env.has("needrestart") {
		out, _, _, err := a.env.Run(ctx, "needrestart", "-b")
		if err == nil {
			ksta, svcs := ParseNeedrestart(out)
			rb.Services = svcs
			if !a.env.Container && ksta >= 2 && !rb.Required {
				rb.Required = true
				rb.Reasons = append(rb.Reasons, "needrestart: a newer kernel is installed")
			}
		}
	}
	return rb, nil
}

// ParseNeedrestart reads `needrestart -b`: NEEDRESTART-KSTA (1 current,
// 2 ABI-compatible upgrade, 3 version upgrade; 0 unknown) and
// NEEDRESTART-SVC lines.
func ParseNeedrestart(out []byte) (ksta int, services []string) {
	for _, l := range lines(out) {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "NEEDRESTART-KSTA":
			fmt.Sscan(v, &ksta)
		case "NEEDRESTART-SVC":
			services = append(services, v)
		}
	}
	return ksta, services
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Simulate: `apt-get -s install --only-upgrade NAMES` without the lock.
// --only-upgrade keeps apt from installing a named package that is not
// installed; dependencies of the upgrades may still be installed.
func (a *Apt) Simulate(ctx context.Context, names []string) ([]api.PackageUpdate, error) {
	args := append([]string{"-s", "-q", "-o", "Debug::NoLocking=1", "install", "--only-upgrade"}, names...)
	out, errb, code, err := a.env.Run(ctx, "apt-get", args...)
	if err != nil {
		return nil, fmt.Errorf("apt-get -s install: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("apt-get -s install exited %d: %s", code, firstLines(string(errb)+string(out), 15))
	}
	return ParseAptSimulate(out), nil
}

// DistUpgrade runs `apt-get dist-upgrade` non-interactively, keeping
// changed config files. Proxmox VE nodes are always upgraded this way.
func (a *Apt) DistUpgrade(ctx context.Context, out io.Writer) error {
	code, err := streamWithLock(ctx, a.env, out, "apt-get dist-upgrade", aptLocked, "apt-get", "-y", "-q",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "dist-upgrade")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("apt-get dist-upgrade exited %d", code)
	}
	return nil
}

// Apply installs the upgrades non-interactively, keeping changed config
// files (--force-confdef --force-confold). --no-remove makes apt abort
// rather than remove anything, unless removals were approved.
func (a *Apt) Apply(ctx context.Context, names []string, allowRemove bool, out io.Writer) error {
	args := []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	if !allowRemove {
		args = append(args, "--no-remove")
	}
	args = append(append(args, "install", "--only-upgrade"), names...)
	code, err := streamWithLock(ctx, a.env, out, "apt-get install", aptLocked, "apt-get", args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("apt-get install exited %d", code)
	}
	return nil
}
