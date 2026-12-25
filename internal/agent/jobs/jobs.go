// Package jobs runs jobs from the fixed list, through the journal.
//
// The agent only ever runs job types on this list. The one that runs
// commands, script, runs only where the host's own config allows it
// (or leaves it to the server's "all hosts" setting).
// Host-only (Proxmox) jobs additionally need the PVE role detected locally
// and pve_host_jobs: true in the agent's local config.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Job types. Handlers arrive with their milestones: scan, patch and reboot
// in 3–4, update-agent in 9, the pve-* jobs in 7–8.
const (
	TypeScan           = "scan"
	TypePatch          = "patch"
	TypeReboot         = "reboot"
	TypeUpdateAgent    = "update-agent"
	TypePVEPrecheck    = "pve-precheck"
	TypePVEMaintenance = "pve-maintenance"
	TypePVEEvacuate    = "pve-evacuate"
	TypePVEMigrateBack = "pve-migrate-back"
	TypePVECephFlags   = "pve-ceph-flags"
	TypePVESnapshot    = "pve-snapshot"
	TypeRelPrecheck    = api.TypeReleasePrecheck
	TypeRelUpgrade     = api.TypeReleaseUpgrade
	TypeScript         = api.TypeScript    // saved scripts: only where the host's config allows them
	TypeInventory      = api.TypeInventory // send the inventory now
	TypeContainers     = api.TypeContainerUpdate
)

var fixedList = map[string]bool{
	TypeScan: true, TypePatch: true, TypeReboot: true, TypeUpdateAgent: true,
	TypePVEPrecheck: true, TypePVEMaintenance: true, TypePVEEvacuate: true,
	TypePVEMigrateBack: true, TypePVECephFlags: true, TypePVESnapshot: true,
	TypeRelPrecheck: true, TypeRelUpgrade: true, TypeScript: true, TypeInventory: true, TypeContainers: true,
}

var hostOnly = map[string]bool{
	TypePVEPrecheck: true, TypePVEMaintenance: true, TypePVEEvacuate: true,
	TypePVEMigrateBack: true, TypePVECephFlags: true, TypePVESnapshot: true,
}

// Handler runs one job, writing its progress to out, and returns a status
// (api.JobDone or api.JobFailed) and a summary, which ends the job's output.
// A handler that has started a reboot returns StatusRebooting: the journal
// entry then stays "rebooting" and is finished when the agent starts again.
type Handler func(ctx context.Context, job api.Job, out *Output) (status, summary string)

// StatusRebooting is returned by the reboot handler once the reboot is under way.
const StatusRebooting = "rebooting"

// StatusUpdating is returned by the update-agent handler once the new
// binary is in place: the result comes after the restart.
const StatusUpdating = "updating"

// StatusDetached is returned by a handler that has started work in its own
// systemd unit and marked the journal entry detached; the agent's loop
// finishes the job when the unit reports.
const StatusDetached = "detached"

// guestOnly jobs are refused on Proxmox nodes: nodes are patched and
// rebooted through the node rollout, which evacuates guests first.
// Release upgrades are refused on nodes outright: a Proxmox major upgrade
// has its own procedure (pve8to9), outside MiniRMM.
var guestOnly = map[string]bool{TypePatch: true, TypeReboot: true, TypeRelPrecheck: true, TypeRelUpgrade: true}

// ProgressFunc reports a running job's output so far.
type ProgressFunc func(job api.Job, outputTail string)

// ProgressEvery is how often a running job reports new output; without any
// it only says every ProgressQuiet that it still runs.
var (
	ProgressEvery = 10 * time.Second
	ProgressQuiet = time.Minute
)

// Runner executes jobs one at a time.
type Runner struct {
	journal     *journal.Journal
	log         *slog.Logger
	handlers    map[string]Handler
	timeouts    map[string]time.Duration
	pveHostJobs bool // local config
	isPVEHost   func() bool
	version     string
	progress    ProgressFunc
}

// OnProgress sets the progress reporter.
func (r *Runner) OnProgress(f ProgressFunc) { r.progress = f }

// NewRunner creates a runner. pveHostJobs comes from the local config only.
func NewRunner(j *journal.Journal, log *slog.Logger, pveHostJobs bool, isPVEHost func() bool, version string) *Runner {
	return &Runner{
		journal:     j,
		log:         log,
		handlers:    map[string]Handler{},
		timeouts:    map[string]time.Duration{},
		pveHostJobs: pveHostJobs,
		isPVEHost:   isPVEHost,
		version:     version,
	}
}

// Register adds a handler for a job type on the fixed list.
func (r *Runner) Register(typ string, timeout time.Duration, h Handler) {
	if !fixedList[typ] {
		panic("jobs: " + typ + " is not on the fixed job list")
	}
	r.handlers[typ] = h
	r.timeouts[typ] = timeout
}

// Run executes a job unless the journal has already seen it. It returns the
// result to send to the server: the new result, or the stored one for a job
// seen before (the server lost our earlier report). It returns nil when there
// is nothing to send.
func (r *Runner) Run(ctx context.Context, job api.Job) *api.JobResult {
	prev, err := r.journal.Get(job.ID)
	if errors.Is(err, journal.ErrBadID) {
		r.log.Warn("ignoring job with invalid ID", "id", job.ID)
		return nil
	}
	if err != nil {
		r.log.Error("journal read failed; not running job", "job", job.ID, "err", err)
		return nil
	}
	if prev != nil {
		if prev.Result != nil && (prev.State == journal.StateFinished || prev.State == journal.StateAcked) {
			r.log.Info("job already done; resending result", "job", job.ID, "type", job.Type)
			return prev.Result
		}
		return nil
	}
	if err := r.journal.Begin(job); err != nil {
		r.log.Error("journal write failed; not running job", "job", job.ID, "err", err)
		return nil
	}

	status, output := r.execute(ctx, job)
	if status == StatusRebooting {
		r.log.Info("rebooting for job", "job", job.ID)
		return nil // finished by journal.Open after the restart
	}
	if status == StatusUpdating {
		r.log.Info("agent binary replaced; restarting", "job", job.ID)
		return nil // finished after the restart, from the update state
	}
	if status == StatusDetached {
		r.log.Info("job continues in its own unit", "job", job.ID, "type", job.Type)
		return nil
	}
	r.log.Info("job finished", "job", job.ID, "type", job.Type, "status", status)
	if err := r.journal.Finish(job.ID, status, output); err != nil {
		r.log.Error("journal write failed", "job", job.ID, "err", err)
	}
	e, err := r.journal.Get(job.ID)
	if err != nil || e == nil || e.Result == nil {
		return nil
	}
	return e.Result
}

func (r *Runner) execute(ctx context.Context, job api.Job) (string, string) {
	if !fixedList[job.Type] {
		return api.JobUnsupported, fmt.Sprintf("refused: %q is not on the agent's fixed job list", job.Type)
	}
	if (job.Type == TypeRelPrecheck || job.Type == TypeRelUpgrade) && r.isPVEHost() {
		return api.JobFailed, "refused: this is a Proxmox VE node; a Proxmox major upgrade follows its own procedure (pveXtoY checklist), not a MiniRMM release upgrade"
	}
	if guestOnly[job.Type] && r.isPVEHost() {
		if job.Params[api.ParamPVERun] == "" {
			return api.JobFailed, "refused: this is a Proxmox VE node. Nodes are patched and rebooted through the node rollout, which moves guests off first; a plain " + job.Type + " job would take its guests down with it"
		}
		if !r.pveHostJobs {
			return api.JobFailed, "refused: node rollout job, and pve_host_jobs is not enabled in this node's /etc/minirmm/agent.yaml"
		}
	}
	if hostOnly[job.Type] {
		if !r.isPVEHost() {
			return api.JobFailed, "refused: host-only job, and this machine is not a Proxmox VE node"
		}
		if !r.pveHostJobs {
			return api.JobFailed, "refused: host-only job, and pve_host_jobs is not enabled in this node's /etc/minirmm/agent.yaml"
		}
	}
	h, ok := r.handlers[job.Type]
	if !ok {
		return api.JobUnsupported, fmt.Sprintf("job type %q is not implemented in agent %s", job.Type, r.version)
	}
	timeout := r.timeouts[job.Type]
	if timeout <= 0 {
		timeout = time.Hour
	}
	jctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := &Output{}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if r.progress == nil {
			return
		}
		t := time.NewTicker(ProgressEvery)
		defer t.Stop()
		sent, last := int64(-1), time.Time{}
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				n := out.Written()
				if n == sent && time.Since(last) < ProgressQuiet {
					continue
				}
				r.progress(job, out.Tail(64<<10))
				sent, last = n, time.Now()
			}
		}
	}()
	status, summary := func() (s, o string) {
		defer func() {
			if p := recover(); p != nil {
				s, o = api.JobFailed, fmt.Sprintf("agent error: %v", p)
			}
		}()
		return h(jctx, job, out)
	}()
	close(stop)
	<-done
	if status == StatusRebooting || status == StatusUpdating || status == StatusDetached {
		return status, ""
	}
	if jctx.Err() == context.DeadlineExceeded && status != api.JobDone {
		summary += fmt.Sprintf("\n[timed out after %s]", timeout)
	}
	full := out.String()
	if full != "" && summary != "" {
		full += "\n"
	}
	return status, full + summary
}
