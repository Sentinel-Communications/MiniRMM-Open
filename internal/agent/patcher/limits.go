package patcher

// Limits on the `patch` job, enforced here on the agent so that a
// compromised server cannot use patching to install software (plan:
// "Limits on patch"):
//
//   - Only packages that are installed and that this agent's own latest scan
//     lists as pending upgrades are requested. Any other name is refused.
//   - Nothing new is installed except as a dependency of a requested upgrade.
//   - The transaction is simulated first. If it would remove, downgrade or
//     reinstall anything, the patch stops with needs-reapproval and installs
//     nothing.
//   - With an approved transaction (policy runs, milestone 5) nothing may
//     happen that the approval does not list: every upgrade, new package
//     and removal in the simulation must be approved, at the approved
//     version (or newer, only when the policy accepts newer versions).
//     Approved packages that are no longer pending are skipped.

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Actions that only appear in simulated transactions, never in scans.
const (
	ActionDowngrade = "downgrade"
	ActionReinstall = "reinstall"
	ActionOther     = "other"
)

// Patch scopes.
const (
	ScopeSecurity = "security"
	ScopeAll      = "all"
	// ScopeOptional (Windows): all, plus drivers, previews and feature
	// updates.
	ScopeOptional = "optional"
)

// Refusal is a patch the agent will not run. Nothing was installed.
type Refusal struct {
	NeedsReapproval bool // the transaction changed or would remove packages
	Reason          string
}

func (r *Refusal) Error() string {
	if r.NeedsReapproval {
		return "needs-reapproval: " + r.Reason
	}
	return "refused: " + r.Reason
}

func refuse(format string, a ...any) error { return &Refusal{Reason: fmt.Sprintf(format, a...)} }
func reapprove(format string, a ...any) error {
	return &Refusal{NeedsReapproval: true, Reason: fmt.Sprintf(format, a...)}
}

// PatchRequest is what the server asked for.
type PatchRequest struct {
	Scope string
	// Approved is the exact transaction an approval recorded (milestone 5);
	// nil when the patch was started by hand.
	Approved []api.PackageUpdate
	// AcceptNewer lets an approved package install at a newer version than
	// approved (the policy's "accept newer versions of approved packages").
	AcceptNewer bool
	// DryRun stops after the check: nothing is installed
	// (`minirmm-agent patch` without --apply).
	DryRun bool
}

// PatchOutcome describes a patch that ran.
type PatchOutcome struct {
	Requested   []api.PackageUpdate
	Transaction []api.PackageUpdate
	Notes       []string
}

// Package names as package managers allow them; above all, no leading '-'
// that a package manager could read as an option.
var pkgNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._~@-]{0,199}$`)

func pkgKey(name, arch string) string { return name + "\x00" + arch }

// Select picks the upgrades to request from the latest scan.
func Select(latest *api.ScanReport, manager string, req PatchRequest) ([]api.PackageUpdate, error) {
	if latest == nil {
		return nil, refuse("no package scan on this host yet; run a scan first")
	}
	if latest.Error != "" {
		return nil, refuse("the latest scan failed (%s); run a scan first", firstLines(latest.Error, 1))
	}
	if latest.Manager != manager {
		return nil, refuse("the latest scan was made with %s, but this host now uses %s; run a scan first", latest.Manager, manager)
	}
	pending := map[string]api.PackageUpdate{}
	for _, p := range latest.Packages {
		if p.Action == api.ActionUpgrade {
			pending[pkgKey(p.Name, p.Arch)] = p
		}
	}
	var out []api.PackageUpdate
	if req.Approved != nil {
		for _, a := range req.Approved {
			if a.Action != api.ActionUpgrade || a.Channel == api.ChannelDefinitions {
				continue // dependencies come along; removals are checked against the simulation
			}
			if p, ok := pending[pkgKey(a.Name, a.Arch)]; ok {
				out = append(out, p)
			} // else: already upgraded since the approval; nothing to do

		}
	} else {
		switch req.Scope {
		case ScopeSecurity:
			if !latest.SecurityKnown {
				return nil, refuse("%s cannot tell which updates are security updates; patch with scope \"all\" instead", manager)
			}
		case ScopeAll, ScopeOptional:
		default:
			return nil, refuse("unknown patch scope %q (security, all or optional)", req.Scope)
		}
		for _, p := range latest.Packages {
			// Optional updates (drivers, previews) and Defender definitions
			// are never part of a scope: see api.PackageUpdate.Counted.
			in := p.Counted() && (req.Scope != ScopeSecurity || p.Security)
			if req.Scope == ScopeOptional && p.Channel == api.ChannelOptional {
				in = true
			}
			if p.Action == api.ActionUpgrade && in {
				out = append(out, p)
			}
		}
	}
	for _, p := range out {
		if !pkgNameRE.MatchString(p.Name) || (p.Arch != "" && !pkgNameRE.MatchString(p.Arch)) {
			return nil, refuse("package name %q is not a valid package name", p.Name)
		}
	}
	return out, nil
}

// argNames turns packages into the names the package manager takes.
func argNames(manager string, pkgs []api.PackageUpdate) []string {
	names := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		switch {
		case manager == "wua":
			names = append(names, updateID(p.Available)) // KB numbers are not unique
		case (manager == "dnf" || manager == "dnf5") && p.Arch != "":
			names = append(names, p.Name+"."+p.Arch)
		case manager == "apt" && p.Arch != "" && p.Arch != "all":
			names = append(names, p.Name+":"+p.Arch)
		default:
			names = append(names, p.Name)
		}
	}
	return names
}

// Check compares a simulated transaction with the latest scan and, when
// given, the approved transaction. It returns notes for the output.
func Check(sim []api.PackageUpdate, latest *api.ScanReport, approved []api.PackageUpdate, acceptNewer bool) ([]string, error) {
	pending := map[string]api.PackageUpdate{}
	for _, p := range latest.Packages {
		if p.Action == api.ActionUpgrade {
			pending[pkgKey(p.Name, p.Arch)] = p
		}
	}
	var notes []string
	for _, s := range sim {
		if s.Action != api.ActionUpgrade {
			continue
		}
		p, ok := pending[pkgKey(s.Name, s.Arch)]
		if !ok {
			if approved != nil {
				return nil, reapprove("the transaction would upgrade %s, which is not pending in this host's latest scan", label(s))
			}
			return nil, refuse("the transaction would upgrade %s, which is not pending in this host's latest scan; run a scan first", label(s))
		}
		if approved == nil && s.Available != "" && p.Available != "" && s.Available != p.Available {
			notes = append(notes, fmt.Sprintf("%s: %s is now available (the scan saw %s)", s.Name, s.Available, p.Available))
		}
	}
	if approved == nil {
		// Started by hand: dependencies may be installed; anything else
		// that is not an upgrade needs a human.
		for _, s := range sim {
			switch s.Action {
			case api.ActionUpgrade, api.ActionInstall:
			default:
				return nil, reapprove("the transaction would %s %s, which was not approved", s.Action, label(s))
			}
		}
		return notes, nil
	}
	appr := map[string]api.PackageUpdate{}
	for _, a := range approved {
		appr[pkgKey(a.Name, a.Arch)] = a
	}
	for _, s := range sim {
		a, ok := appr[pkgKey(s.Name, s.Arch)]
		switch {
		case !ok:
			return nil, reapprove("the transaction would %s %s, which is not in the approval", s.Action, label(s))
		case a.Action != s.Action:
			return nil, reapprove("%s: approved to %s, the transaction would now %s", label(s), a.Action, s.Action)
		case s.Action == api.ActionUpgrade || s.Action == api.ActionInstall:
			if a.Available == "" || s.Available == "" || a.Available == s.Available {
				break
			}
			if acceptNewer && CompareVersions(s.Available, a.Available) > 0 {
				notes = append(notes, fmt.Sprintf("%s: installing %s, newer than the approved %s (the policy accepts newer versions)", s.Name, s.Available, a.Available))
				break
			}
			return nil, reapprove("%s: approved version %s, the transaction would now install %s", label(s), a.Available, s.Available)
		}
	}
	seen := map[string]bool{}
	for _, s := range sim {
		seen[pkgKey(s.Name, s.Arch)] = true
	}
	skipped := 0
	for _, a := range approved {
		if a.Action == api.ActionUpgrade && !seen[pkgKey(a.Name, a.Arch)] {
			skipped++
		}
	}
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d approved upgrades are no longer pending (already installed); skipped", skipped))
	}
	return notes, nil
}

func label(p api.PackageUpdate) string {
	if p.Arch == "" {
		return p.Name
	}
	return p.Name + " (" + p.Arch + ")"
}

// repairer is a package manager that refuses to work until an installation
// that was cut off has been finished (apt).
type repairer interface {
	Repair(ctx context.Context, out io.Writer) error
}

// Patch selects, refreshes, simulates, checks and applies. A *Refusal
// error means nothing was installed. latest must be this agent's own latest
// scan report.
func Patch(ctx context.Context, p Patcher, latest *api.ScanReport, req PatchRequest, out io.Writer) (*PatchOutcome, error) {
	targets, err := Select(latest, p.Name(), req)
	if err != nil {
		return nil, err
	}
	res := &PatchOutcome{Requested: targets}
	if len(targets) == 0 {
		what := "updates"
		if req.Scope == ScopeSecurity && req.Approved == nil {
			what = "security updates"
		}
		fmt.Fprintf(out, "Nothing to patch: the latest scan (%s) lists no pending %s.\n", latest.ScannedAt.Format("2006-01-02 15:04 MST"), what)
		return res, nil
	}
	fmt.Fprintf(out, "Requested upgrades (%d, from the scan of %s):\n", len(targets), latest.ScannedAt.Format("2006-01-02 15:04 MST"))
	for _, t := range targets {
		if t.Title != "" { // Windows: the KB number and its title
			fmt.Fprintf(out, "  %s  %s\n", t.Name, t.Title)
			continue
		}
		fmt.Fprintf(out, "  %s %s -> %s\n", label(t), t.Current, t.Available)
	}
	fmt.Fprintln(out)
	if r, ok := p.(repairer); ok && !req.DryRun {
		if err := r.Repair(ctx, out); err != nil {
			return nil, fmt.Errorf("finishing an earlier installation: %w", err)
		}
	}
	fmt.Fprintf(out, "Refreshing package lists (%s)...\n", p.Name())
	if err := p.Refresh(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		fmt.Fprintf(out, "warning: %v\n", err)
	}
	names := argNames(p.Name(), targets)
	sim, err := p.Simulate(ctx, names)
	if err != nil {
		return nil, err
	}
	res.Transaction = sim
	sort.SliceStable(sim, func(i, j int) bool { return actionOrder(sim[i].Action) < actionOrder(sim[j].Action) })
	fmt.Fprintf(out, "\nSimulated transaction (%d packages):\n", len(sim))
	for _, s := range sim {
		v := s.Available
		if s.Action == api.ActionRemove {
			v = s.Current
		}
		if s.Title != "" {
			v = s.Title
		}
		fmt.Fprintf(out, "  %-9s %s %s\n", s.Action, label(s), v)
	}
	notes, err := Check(sim, latest, req.Approved, req.AcceptNewer)
	if err != nil {
		return nil, err
	}
	res.Notes = notes
	for _, n := range notes {
		fmt.Fprintf(out, "note: %s\n", n)
	}
	if req.DryRun {
		fmt.Fprintf(out, "\nDry run: the transaction passes the patch limits; nothing installed.\n")
		return res, nil
	}
	allowRemove := false
	for _, a := range req.Approved {
		if a.Action == api.ActionRemove {
			allowRemove = true
		}
	}
	fmt.Fprintf(out, "\nApplying with %s...\n", p.Name())
	if err := p.Apply(ctx, names, allowRemove, out); err != nil {
		return res, err
	}
	return res, nil
}

func actionOrder(a string) int {
	switch a {
	case api.ActionUpgrade:
		return 0
	case api.ActionInstall:
		return 1
	}
	return 2
}

// SummaryLine is a one-line summary of a patch for job output.
func SummaryLine(o *PatchOutcome) string {
	if o == nil || len(o.Requested) == 0 {
		return "nothing to patch"
	}
	up, in := 0, 0
	for _, s := range o.Transaction {
		switch s.Action {
		case api.ActionUpgrade:
			up++
		case api.ActionInstall:
			in++
		}
	}
	s := fmt.Sprintf("%d upgraded", up)
	if in > 0 {
		s += fmt.Sprintf(", %d new dependencies installed", in)
	}
	return s
}
