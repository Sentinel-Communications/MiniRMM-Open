package agent

// Milestone 8: Proxmox node jobs and facts. The runner only lets these run
// when the PVE role is detected here and pve_host_jobs is set locally.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// pveFactsEvery is how often a node agent sends cluster facts with its
// check-in.
var pveFactsEvery = 5 * time.Minute

// WithPVE makes the agent a Proxmox node using env (tests).
func WithPVE(env pvenode.Env) Option {
	return func(a *Agent) { a.pve = &env }
}

func (a *Agent) isPVE() bool { return a.pve != nil }

// pveFacts returns facts to send with this check-in, when due.
func (a *Agent) pveFacts(ctx context.Context) *api.PVEFacts {
	if a.pve == nil || (!a.pveSentAt.IsZero() && time.Since(a.pveSentAt) < pveFactsEvery) {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	f := a.nodeFacts(cctx, true)
	a.pveSentAt = time.Now()
	return f
}

// nodeFacts reads the cluster's state, and says whether this node takes node
// jobs.
func (a *Agent) nodeFacts(ctx context.Context, full bool) *api.PVEFacts {
	f := pvenode.Collect(ctx, *a.pve, full)
	f.NodeJobs = api.NodeJobsOff
	if a.cfg.PVEHostJobs {
		f.NodeJobs = api.NodeJobsOn
	}
	return f
}

func (a *Agent) registerPVE(r *jobs.Runner) {
	r.Register(jobs.TypePVEPrecheck, 10*time.Minute, a.pvePrecheckJob)
	r.Register(jobs.TypePVEMaintenance, 30*time.Minute, a.pveMaintenanceJob)
	r.Register(jobs.TypePVEEvacuate, 12*time.Hour, a.pveMovesJob) // each move has its own timeout
	r.Register(jobs.TypePVEMigrateBack, 12*time.Hour, a.pveMovesJob)
	r.Register(jobs.TypePVECephFlags, 5*time.Minute, a.pveCephJob)
	r.Register(jobs.TypePVESnapshot, 35*time.Minute, a.pveSnapshotJob)
}

// pveRetries and pveRetryWait: how often, and how long after, something
// that Proxmox did not answer is asked again before a job gives up.
const (
	pveRetries   = 3
	pveRetryWait = 15 * time.Second
)

// pvePrecheckJob reads the cluster's state and returns it at the end of
// the output, after api.PVEFactsMarker, for the server to check.
// scope=health skips the guest configs; the server repeats that one itself.
func (a *Agent) pvePrecheckJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	full := job.Params[api.ParamScope] != "health"
	f := a.nodeFacts(ctx, full)
	for try := 1; full && try < pveRetries && incomplete(f); try++ {
		// The server stops the run on incomplete facts: a hiccup should
		// not cost a night's window.
		out.Printf("the facts are not complete (%s); reading them again", strings.Join(append(f.Errors, unknownGuests(f)...), "; "))
		if a.pve.Sleep(ctx, pveRetryWait) != nil {
			break
		}
		f = a.nodeFacts(ctx, full)
	}
	b, err := json.Marshal(f)
	if err != nil {
		return api.JobFailed, err.Error()
	}
	for _, e := range f.Errors {
		out.Printf("warning: %s", e)
	}
	if full {
		a.pveSentAt = time.Now()
	}
	status := api.JobDone
	if f.Node == "" || len(f.Nodes) == 0 {
		status = api.JobFailed
	}
	return status, fmt.Sprintf("node %s, cluster %q, %d nodes, %d guests\n%s%s", f.Node, f.Cluster, len(f.Nodes), len(f.Guests), api.PVEFactsMarker, b)
}

func incomplete(f *api.PVEFacts) bool { return len(f.Errors) > 0 || len(unknownGuests(f)) > 0 }

// unknownGuests lists this node's guests of which Proxmox can't say whether
// they run.
func unknownGuests(f *api.PVEFacts) []string {
	var out []string
	for _, g := range f.Guests {
		if g.Node == f.Node && !g.Template && g.Status != "running" && g.Status != "stopped" {
			out = append(out, fmt.Sprintf("guest %d: status %q", g.VMID, g.Status))
		}
	}
	return out
}

// pveGuestsLeft says why this node must not be rebooted now: guests still
// run on it, or that can't be told. The server planned the evacuation from
// facts that are minutes (in guided mode hours) old by now. On a node
// outside any cluster the guests stop with the reboot; the admin confirmed
// that in the policy.
func (a *Agent) pveGuestsLeft(ctx context.Context) string {
	for try := 1; ; try++ {
		clustered, guests, err := a.pve.RunningGuests(ctx)
		switch {
		case err == nil && (!clustered || len(guests) == 0):
			return ""
		case err == nil:
			return fmt.Sprintf("still running on this node: %s. Move or stop them, then resume the run", strings.Join(guests, ", "))
		case try == pveRetries || a.pve.Sleep(ctx, pveRetryWait) != nil:
			return "could not check that no guest runs on this node: " + err.Error()
		}
	}
}

func (a *Agent) pveNode(ctx context.Context) string {
	f := pvenode.Collect(ctx, *a.pve, false)
	return f.Node
}

func (a *Agent) pveMaintenanceJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	act := job.Params[api.ParamAction]
	if act != "enable" && act != "disable" {
		return api.JobFailed, "refused: action must be enable or disable"
	}
	node := a.pveNode(ctx)
	if node == "" {
		return api.JobFailed, "could not tell this node's name"
	}
	if err := a.pve.Maintenance(ctx, node, act == "enable", out); err != nil {
		return api.JobFailed, "maintenance " + act + " failed: " + err.Error()
	}
	return api.JobDone, fmt.Sprintf("HA maintenance %sd on %s", act, node)
}

func (a *Agent) pveMovesJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	var moves []api.PVEMove
	if err := json.Unmarshal([]byte(job.Params[api.ParamPlan]), &moves); err != nil {
		return api.JobFailed, "refused: the move plan could not be read"
	}
	if job.Type == jobs.TypePVEEvacuate {
		// An evacuation only moves guests off this node.
		node := a.pveNode(ctx)
		for _, m := range moves {
			if m.From != node && m.Action != "start" {
				return api.JobFailed, fmt.Sprintf("refused: guest %d is planned from %s, but this node is %s", m.VMID, m.From, node)
			}
		}
	}
	n, err := a.pve.RunMoves(ctx, moves, out)
	if err != nil {
		return api.JobFailed, fmt.Sprintf("%d of %d steps done; stopped: %s", n, len(moves), err)
	}
	return api.JobDone, fmt.Sprintf("%d of %d steps done", n, len(moves))
}

func (a *Agent) pveCephJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	act := job.Params[api.ParamAction]
	if act != "set" && act != "unset" {
		return api.JobFailed, "refused: action must be set or unset"
	}
	if err := a.pve.CephNoOut(ctx, act == "set", out); err != nil {
		return api.JobFailed, err.Error()
	}
	return api.JobDone, "noout " + act
}

func (a *Agent) pveSnapshotJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	vmid, err := strconv.Atoi(job.Params[api.ParamVMID])
	name := job.Params[api.ParamName]
	if err != nil || vmid <= 0 || !pvenode.ValidSnapName(name) {
		return api.JobFailed, "refused: a snapshot needs a guest ID and a minirmm- name"
	}
	if job.Params[api.ParamAction] == "delete" {
		if err := a.pve.DeleteSnapshot(ctx, vmid, name, out); err != nil {
			return api.JobFailed, err.Error()
		}
		return api.JobDone, "deleted " + name
	}
	if err := a.pve.Snapshot(ctx, vmid, name, job.Params[api.ParamDesc], out); err != nil {
		return api.JobFailed, "snapshot failed: " + err.Error()
	}
	return api.JobDone, "snapshot " + name
}

// pveRebootRequired: the kernel the node boots into next (pinned, else
// newest) differs from the running one, or Debian asks for a reboot.
func (a *Agent) pveRebootRequired(ctx context.Context) (bool, string) {
	f := pvenode.Collect(ctx, *a.pve, false)
	if f.Kernel.Reboot {
		return true, fmt.Sprintf("the node boots into kernel %s next but runs %s", f.Kernel.Boot, f.Kernel.Running)
	}
	if _, err := a.pve.ReadFile("/var/run/reboot-required"); err == nil {
		return true, "/var/run/reboot-required exists"
	}
	return false, ""
}
