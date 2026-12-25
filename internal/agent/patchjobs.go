package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/inventory"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/scan"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// rebootWait is how long the agent waits for a reboot it started before it
// gives up, reports the job failed and takes jobs again.
var rebootWait = 15 * time.Minute

// patchJob is the `patch` job: select from the agent's own latest scan,
// refresh, simulate, check the limits, apply, scan again.
func (a *Agent) patchJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	if a.pve != nil {
		return a.nodePatch(ctx, job, out)
	}
	req := patcher.PatchRequest{Scope: job.Params[api.ParamScope], AcceptNewer: job.Params[api.ParamAcceptNewer] == "1"}
	if x := job.Params[api.ParamExtras]; x != "" {
		req.Extras = strings.Split(x, ",")
	}
	if x := job.Params[api.ParamPrograms]; x != "" {
		if err := json.Unmarshal([]byte(x), &req.Programs); err != nil {
			return api.JobFailed, "refused: the list of programs could not be read"
		}
	}
	if tx, ok := job.Params[api.ParamTransaction]; ok {
		if err := json.Unmarshal([]byte(tx), &req.Approved); err != nil || req.Approved == nil {
			return api.JobFailed, "refused: the approved transaction could not be read"
		}
	}
	p, err := a.scanner.Patcher(ctx)
	if err != nil {
		return api.JobFailed, err.Error()
	}
	var latest *api.ScanReport
	if sv := a.scanner.Latest(); sv != nil {
		latest = sv.Report
	}
	o, err := patcher.Patch(ctx, p, latest, req, out)
	var ref *patcher.Refusal
	if errors.As(err, &ref) {
		a.log.Warn("patch refused", "job", job.ID, "reason", ref.Error())
		if ref.NeedsReapproval {
			return api.JobNeedsReapproval, ref.Error()
		}
		return api.JobFailed, ref.Error()
	}
	summary := ""
	var left *command.LeftRunning
	if errors.As(err, &left) {
		// It goes on by itself: a scan now would show it half-way.
		summary = a.scanLater()
	} else if o != nil && len(o.Transaction)+len(o.Programs) > 0 {
		// Something may have been installed (even on failure): scan again
		// so the dashboard is current. The job's own deadline may have
		// passed, so the rescan gets its own.
		out.Printf("\nScanning again...")
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
		rep, serr := a.scanner.Run(sctx, job.ID)
		if serr != nil {
			a.log.Error("saving scan report", "err", serr)
		}
		a.flushScan(sctx)
		a.packagesChanged()
		cancel()
		summary = "\nafter patching: " + scan.Summary(rep)
	}
	if err != nil {
		return api.JobFailed, "patch failed: " + err.Error() + summary
	}
	return api.JobDone, patcher.SummaryLine(o) + summary
}

// scanLater has the packages scanned once the installation that is still
// running has ended.
func (a *Agent) scanLater() string {
	if err := a.scanner.MarkStale(); err != nil {
		a.log.Error("saving scan state", "err", err)
	}
	a.packagesChanged()
	return "\nThe packages are scanned again when it has ended."
}

// packagesChanged has the next round send the inventory again.
func (a *Agent) packagesChanged() {
	if err := inventory.Changed(a.cfg.StateDir); err != nil {
		a.log.Warn("inventory state", "err", err)
	}
}

// rebootJob is the `reboot` job. The journal records it as "rebooting"
// (with the boot ID) before the reboot; the agent reports it done when it
// starts again on a new boot, so a redelivered reboot job never reboots
// twice.
func (a *Agent) rebootJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	mode := job.Params[api.ParamMode]
	if mode == "" {
		mode = api.RebootIfRequired
	}
	if mode != api.RebootIfRequired && mode != api.RebootNow {
		return api.JobFailed, "refused: unknown reboot mode " + mode
	}
	if mode == api.RebootIfRequired && a.pve != nil {
		need, why := a.pveRebootRequired(ctx)
		if !need {
			return api.JobDone, "no reboot needed; not rebooting"
		}
		out.Printf("reboot required: %s", why)
	} else if mode == api.RebootIfRequired {
		p, err := a.scanner.Patcher(ctx)
		if err != nil {
			return api.JobFailed, err.Error()
		}
		rb, err := p.RebootRequired(ctx)
		if err != nil {
			return api.JobFailed, "reboot check failed: " + err.Error()
		}
		if !rb.Required {
			return api.JobDone, "no reboot needed; not rebooting"
		}
		out.Printf("reboot required: %s", strings.Join(rb.Reasons, "; "))
	}
	if why := a.waitForInstaller(ctx, out); why != "" {
		return api.JobFailed, "refused, not rebooting: " + why + "; a reboot would cut it off half-way. Try again when it has ended, or end it on the host"
	}
	if a.pve != nil {
		if why := a.pveGuestsLeft(ctx); why != "" {
			return api.JobFailed, "refused, not rebooting: " + why
		}
	}
	if err := a.journal.MarkRebooting(job.ID); err != nil {
		return api.JobFailed, "journal write failed; not rebooting: " + err.Error()
	}
	out.Printf("rebooting now")
	_ = a.client.SendProgress(ctx, api.JobProgress{JobID: job.ID, Attempt: job.Attempt, Output: out.String(), Rebooting: true})
	a.log.Warn("rebooting the host", "job", job.ID, "mode", mode)
	if err := a.reboot(ctx); err != nil {
		return api.JobFailed, "reboot command failed: " + err.Error()
	}
	a.rebootJobID, a.rebootSince = job.ID, time.Now()
	return jobs.StatusRebooting, ""
}

// InstallerPoll is how often waitForInstaller looks again.
var InstallerPoll = 5 * time.Second

// waitForInstaller waits until no program installs packages any more, and
// says which one still does after patcher.LockWait.
func (a *Agent) waitForInstaller(ctx context.Context, out *jobs.Output) string {
	deadline := time.Now().Add(patcher.LockWait)
	for told := false; ; told = true {
		why := a.installing()
		if why == "" || time.Now().After(deadline) {
			return why
		}
		if !told {
			out.Printf("waiting: %s", why)
		}
		select {
		case <-ctx.Done():
			return why
		case <-time.After(InstallerPoll):
		}
	}
}

// rebootPending reports whether the agent is waiting for its own reboot.
// After rebootWait it gives up: the job is failed and jobs run again.
func (a *Agent) rebootPending(ctx context.Context) bool {
	if a.rebootJobID == "" {
		return false
	}
	if time.Since(a.rebootSince) < rebootWait {
		return true
	}
	a.log.Error("the reboot did not happen; taking jobs again", "job", a.rebootJobID, "waited", rebootWait)
	_ = a.journal.Finish(a.rebootJobID, api.JobFailed, "the reboot command succeeded but the machine did not reboot within "+rebootWait.String())
	a.rebootJobID = ""
	_, _ = a.flushResults(ctx)
	return false
}

// distUpgrader is a package manager that can do a full dist-upgrade (apt).
type distUpgrader interface {
	DistUpgrade(ctx context.Context, out io.Writer) error
}

// nodePatch patches a Proxmox node as Proxmox requires: refresh, then
// `apt-get dist-upgrade` (never a plain upgrade), then scan again.
func (a *Agent) nodePatch(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	p, err := a.scanner.Patcher(ctx)
	if err != nil {
		return api.JobFailed, err.Error()
	}
	du, ok := p.(distUpgrader)
	if !ok {
		return api.JobFailed, "refused: a Proxmox node is patched with apt, found " + p.Name()
	}
	out.Printf("apt-get update")
	if err := p.Refresh(ctx); err != nil {
		out.Printf("warning: %s", err)
	}
	out.Printf("apt-get dist-upgrade")
	perr := du.DistUpgrade(ctx, out)
	var left *command.LeftRunning
	if errors.As(perr, &left) {
		return api.JobFailed, "dist-upgrade failed: " + perr.Error() + a.scanLater()
	}
	out.Printf("\nScanning again...")
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
	rep, serr := a.scanner.Run(sctx, job.ID)
	if serr != nil {
		a.log.Error("saving scan report", "err", serr)
	}
	a.flushScan(sctx)
	a.packagesChanged()
	cancel()
	if perr != nil {
		return api.JobFailed, "dist-upgrade failed: " + perr.Error() + "\nafter patching: " + scan.Summary(rep)
	}
	return api.JobDone, "dist-upgrade done\nafter patching: " + scan.Summary(rep)
}
