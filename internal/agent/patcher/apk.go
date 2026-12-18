package patcher

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Apk is Alpine.
type Apk struct{ env Env }

func (a *Apk) Name() string { return "apk" }

func apkLocked(out string) bool {
	return strings.Contains(out, "Unable to lock database") || strings.Contains(out, "unable to obtain lock")
}

// Refresh runs apk update.
func (a *Apk) Refresh(ctx context.Context) error {
	out, errb, code, err := withLock(ctx, "apk update", apkLocked, func() ([]byte, []byte, int, error) {
		return a.env.Run(ctx, "apk", "update", "-q")
	})
	if err != nil {
		return err
	}
	var warn []string
	for _, l := range append(lines(out), lines(errb)...) {
		if strings.HasPrefix(l, "WARNING") || strings.HasPrefix(l, "ERROR") {
			warn = append(warn, strings.TrimSpace(l))
		}
	}
	if code != 0 || len(warn) > 0 {
		if len(warn) == 0 {
			warn = []string{fmt.Sprintf("apk update exited %d", code)}
		}
		return fmt.Errorf("%s", firstLines(strings.Join(warn, "\n"), 10))
	}
	return nil
}

// Scan runs `apk version -l '<'` (installed packages with a newer version
// available). Alpine has no security metadata in its indexes.
func (a *Apk) Scan(ctx context.Context) (Result, error) {
	out, errb, code, err := a.env.Run(ctx, "apk", "version", "-l", "<")
	if err != nil {
		return Result{}, fmt.Errorf("apk version: %w", err)
	}
	if code != 0 {
		return Result{}, fmt.Errorf("apk version exited %d: %s", code, firstLines(string(errb)+string(out), 15))
	}
	return Result{Packages: ParseApkVersion(out), SecurityKnown: false}, nil
}

// "busybox-1.36.1-r15   < 1.36.1-r19"
var apkLine = regexp.MustCompile(`^(\S+)\s+<\s+(\S+)`)

// apk versions end in -r<N>; the name is everything before the version.
var apkPkgVer = regexp.MustCompile(`^(.+)-([^-]+-r\d+)$`)

// ParseApkVersion reads `apk version -l '<'` output.
func ParseApkVersion(out []byte) []api.PackageUpdate {
	var pkgs []api.PackageUpdate
	for _, l := range lines(out) {
		m := apkLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		nv := apkPkgVer.FindStringSubmatch(m[1])
		if nv == nil {
			continue
		}
		pkgs = append(pkgs, api.PackageUpdate{Name: nv[1], Current: nv[2], Available: m[2], Action: api.ActionUpgrade})
	}
	return pkgs
}

// RebootRequired compares the running kernel with the newest installed one.
func (a *Apk) RebootRequired(ctx context.Context) (Reboot, error) {
	var rb Reboot
	if need, why := kernelReboot(a.env); need {
		rb.Required = true
		rb.Reasons = append(rb.Reasons, why)
	}
	return rb, nil
}

// Simulate: `apk upgrade -s NAMES`. Naming the packages upgrades only
// those (and what they need) and, unlike `apk add -u`, leaves the world
// file alone.
func (a *Apk) Simulate(ctx context.Context, names []string) ([]api.PackageUpdate, error) {
	args := append([]string{"upgrade", "-s"}, names...)
	out, errb, code, err := a.env.Run(ctx, "apk", args...)
	if err != nil {
		return nil, fmt.Errorf("apk upgrade -s: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("apk upgrade -s exited %d: %s", code, firstLines(string(errb)+string(out), 15))
	}
	return ParseApkTransaction(out), nil
}

// Apply runs `apk upgrade NAMES`. apk has no switch to refuse removals;
// the simulation before it is the check.
func (a *Apk) Apply(ctx context.Context, names []string, _ bool, out io.Writer) error {
	args := append([]string{"upgrade", "--no-interactive"}, names...)
	code, err := streamWithLock(ctx, a.env, out, "apk upgrade", apkLocked, "apk", args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("apk upgrade exited %d", code)
	}
	return nil
}

// "(1/2) Upgrading busybox (1.36.1-r15 -> 1.36.1-r19)", "(2/3) Installing
// foo (1.0-r0)", "(3/3) Purging bar (1.0-r0)"
var apkStep = regexp.MustCompile(`^\(\d+/\d+\) (\S+) (\S+) \((.*)\)`)

// ParseApkTransaction reads `apk upgrade -s` / `apk add -s` output.
func ParseApkTransaction(out []byte) []api.PackageUpdate {
	var pkgs []api.PackageUpdate
	for _, l := range lines(out) {
		m := apkStep.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		p := api.PackageUpdate{Name: m[2]}
		from, to, two := strings.Cut(m[3], " -> ")
		switch m[1] {
		case "Upgrading":
			p.Action, p.Current, p.Available = api.ActionUpgrade, from, to
		case "Installing":
			p.Action, p.Available = api.ActionInstall, m[3]
		case "Purging", "Deleting", "Removing":
			p.Action, p.Current = api.ActionRemove, m[3]
		case "Downgrading":
			p.Action, p.Current, p.Available = ActionDowngrade, from, to
		case "Re-installing", "Reinstalling":
			p.Action, p.Current = ActionReinstall, m[3]
		default: // Replacing and anything new
			p.Action, p.Current = ActionOther, from
			if two {
				p.Available = to
			}
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}
