package httpd

// Milestone 5: the scheduler (policies → runs at their window) and the
// batcher (runs → patch and reboot jobs, N hosts at a time, stopping at the
// failure threshold).

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// runTick is how often the engine looks at policies and runs.
var runTick = 5 * time.Second

// runEngine runs the scheduler and the batcher until ctx ends.
func (s *Server) runEngine(ctx context.Context) {
	t := time.NewTicker(runTick)
	defer t.Stop()
	for {
		s.safely("run engine", func() { s.RunEngineOnce(ctx, time.Now()) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunEngineOnce does one scheduler and batcher pass (tests call it).
func (s *Server) RunEngineOnce(ctx context.Context, now time.Time) {
	s.engineMu.Lock()
	defer s.engineMu.Unlock()
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if err := s.schedule(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Error("scheduler", "err", err)
	}
	if err := s.scheduleRollout(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Error("rollout scheduler", "err", err)
	}
	runs, err := s.st.ListRuns(ctx, store.RunRunning, 1000)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("batcher", "err", err)
		}
		return
	}
	for _, r := range runs {
		// Its state now: while Proxmox was asked for another one, an admin
		// may have pressed a button.
		if r, err = s.st.GetRun(ctx, r.ID); err != nil || r.State != store.RunRunning {
			continue
		}
		adv := s.advance
		switch r.Kind {
		case store.RunKindRolling:
			adv = s.advanceRolling
		case store.RunKindRollout:
			adv = s.advanceRollout
		}
		if err := adv(ctx, r, now); err != nil && ctx.Err() == nil {
			s.log.Error("batcher", "run", r.ID, "err", err)
		}
	}
}

// offLock runs f without the lock on the runs. f asks Proxmox, which may
// take half a minute not to answer, and the buttons on the pages must not
// wait for that. The run may have been stopped when it returns.
func (s *Server) offLock(ctx context.Context, r *store.Run, f func()) {
	func() {
		s.runMu.Unlock()
		defer s.runMu.Lock()
		f()
	}()
	if by, err := s.st.RunStoppedBy(ctx, r.ID); err == nil {
		r.StoppedBy = by
	}
}

// slowPass is how long one run may wait for Proxmox in a pass. The rest of
// its hosts come in the next one, after the other runs.
var slowPass = 20 * time.Second

// schedule starts runs for policies whose window has begun.
func (s *Server) schedule(ctx context.Context, now time.Time) error {
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		return err
	}
	pols, err := s.st.ListPolicies(ctx)
	if err != nil {
		return err
	}
	for _, g := range groups {
		p, ok := pols[g.ID]
		if !ok {
			if g.Builtin == "pve-nodes" {
				continue // node runs are never scheduled until the node policy is saved
			}
			p = store.DefaultPolicy(g.ID)
		}
		slot, due := policy.Due(p, now)
		if !due {
			continue
		}
		won, err := s.st.SetPolicySlot(ctx, g.ID, slot.Unix())
		if err != nil || !won {
			return err
		}
		if g.Builtin == "pve-nodes" {
			if runs, refusal, err := s.startRolling(ctx, g, p, "schedule", "system", slot, 0); err != nil {
				return err
			} else if refusal != "" && len(runs) == 0 {
				s.log.Warn("scheduled rolling node run not started", "reason", refusal)
				_ = s.st.AuditOf(ctx, g.Tenant, "system", "run.skip", "", fmt.Sprintf("group=%q window=%s reason=%s", g.Name, slot.Format(time.RFC3339), refusal), "")
				s.raise(ctx, alertIn{Type: alertNodeRunStopped, Key: fmt.Sprintf("start:%d:%s", g.ID, slot.Format(time.RFC3339)), GroupID: g.ID, Path: "/cluster",
					Title: "Scheduled rolling node update not started", Body: upperFirst(refusal) + "."})
			}
			continue
		}
		if active, err := s.st.ActiveRunForGroup(ctx, g.ID); err != nil {
			return err
		} else if active != nil {
			s.log.Warn("scheduled run skipped: the previous run is still going", "group", g.Name, "run", active.ID)
			_ = s.st.AuditOf(ctx, g.Tenant, "system", "run.skip", "", fmt.Sprintf("group=%q window=%s reason=previous run %s still running", g.Name, slot.Format(time.RFC3339), active.ID), "")
			continue
		}
		if _, err := s.startRun(ctx, g, p, "schedule", "system", slot); err != nil {
			return err
		}
	}
	return nil
}

// startRun creates a run for a group's guests.
func (s *Server) startRun(ctx context.Context, g store.Group, p store.Policy, trigger, by string, start time.Time) (*store.Run, error) {
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	var hosts []store.RunHost
	for _, a := range agents {
		if a.GroupID != g.ID || a.Revoked() || a.Role == api.RolePVENode {
			continue
		}
		name := a.Hostname
		if name == "" {
			name = a.ID
		}
		hosts = append(hosts, store.RunHost{AgentID: a.ID, Hostname: name, State: store.HostPending, Order: a.PatchOrder})
	}
	r := &store.Run{Kind: store.RunKindPatch, GroupID: g.ID, GroupName: g.Name, Policy: p, Trigger: trigger, CreatedBy: by,
		StartedAt: start, WindowEnd: start.Add(time.Duration(p.WindowMinutes) * time.Minute)}
	if err := s.st.CreateRun(ctx, r, hosts); err != nil {
		return nil, err
	}
	s.log.Info("patch run started", "run", r.ID, "group", g.Name, "hosts", len(hosts), "trigger", trigger)
	_ = s.st.AuditOf(ctx, g.Tenant, by, "run.start", "", fmt.Sprintf("run=%s group=%q trigger=%s hosts=%d mode=%s scope=%s", r.ID, g.Name, trigger, len(hosts), p.ApprovalMode, p.Scope), "")
	if len(hosts) == 0 {
		_ = s.st.FinishRun(ctx, r.ID, store.RunDone, "no hosts in the group")
	}
	return r, nil
}

// advance moves one run forward: collects job results, releases the next
// batch, and ends the run when every host is final.
func (s *Server) advance(ctx context.Context, r *store.Run, now time.Time) error {
	hosts, err := s.st.RunHosts(ctx, r.ID)
	if err != nil {
		return err
	}
	p := r.Policy
	began := time.Now()
	slow := func() bool { return time.Since(began) > slowPass }
	// 1. Active hosts: follow their jobs.
	for _, h := range hosts {
		switch h.State {
		case store.HostSnapshotting:
			if slow() {
				continue
			}
			if err := s.followSnapshot(ctx, r, h, now); err != nil {
				return err
			}
		case store.HostPatching:
			if err := s.followPatch(ctx, r, h); err != nil {
				return err
			}
		case store.HostRebooting:
			if err := s.followReboot(ctx, h); err != nil {
				return err
			}
		}
	}
	failed, active := 0, 0
	for _, h := range hosts {
		switch h.State {
		case store.HostFailed:
			failed++
		case store.HostSnapshotting, store.HostPatching, store.HostRebooting:
			active++
		}
	}
	stopped := failed >= p.FailureThreshold
	windowOver := !now.Before(r.WindowEnd)
	// 2. Pending hosts: skip them if the run is over for them, else
	// release up to the batch size. Hosts with different places in the
	// patch order are never worked on at the same time. The earlier ones go
	// first, but don't hold up the others while they can't start (off,
	// locked); once they can, they are next.
	place := placeBusy(hosts)
	next := 0
	for _, h := range hosts { // by their place
		if h.State != store.HostPending {
			continue
		}
		before := *h
		switch {
		case r.StoppedBy != "":
			h.State, h.Detail = store.HostSkipped, stoppedBy+r.StoppedBy
		case stopped:
			h.State, h.Detail = store.HostSkipped, fmt.Sprintf("not started: the run stopped after %d failures", failed)
		case windowOver:
			if h.Detail == "" && place != 0 && h.Order != place {
				h.Detail = fmt.Sprintf("place %d in the patch order wasn't finished", place)
			}
			h.State, h.Detail = store.HostSkipped, "not started before the window ended"+waitingWhy(h.Detail)
		case next != 0 && h.Order != next:
			continue
		case place != 0 && h.Order != place:
			if h.Order > place {
				continue
			}
			a, err := s.ready(ctx, h, now)
			if err != nil {
				return err
			}
			if a != nil {
				next, h.Detail = h.Order, ""
			}
		case active >= p.BatchSize, slow():
			continue
		default:
			started, err := s.release(ctx, r, h, now)
			if err != nil {
				return err
			}
			if started {
				active++
				place = h.Order
			}
		}
		if *h == before {
			continue // still waiting for the same thing
		}
		if err := s.st.UpdateRunHost(ctx, h); err != nil {
			return err
		}
	}
	s.approvalsWaiting(ctx, r, hosts)
	// 3. Summary, and the end of the run.
	counts := map[string]int{}
	done := true
	for _, h := range hosts {
		counts[h.Result(r.Kind)]++
		if !store.HostFinal(h.State) {
			done = false
		}
	}
	summary := runSummary(counts)
	if r.StoppedBy != "" {
		summary = stoppedBy + r.StoppedBy + "; " + summary
	}
	if !done {
		return s.st.SetRunSummary(ctx, r.ID, summary)
	}
	state := store.RunDone
	switch {
	case r.StoppedBy != "":
		state = store.RunStopped
	case stopped:
		state = store.RunStopped
		summary = fmt.Sprintf("stopped after %d failures (threshold %d); %s", failed, p.FailureThreshold, summary)
	}
	if err := s.st.FinishRun(ctx, r.ID, state, summary); err != nil {
		return err
	}
	s.log.Info("patch run ended", "run", r.ID, "group", r.GroupName, "state", state, "summary", summary)
	_ = s.st.AuditOf(ctx, r.Tenant, "system", "run.end", "", fmt.Sprintf("run=%s group=%q state=%s %s", r.ID, r.GroupName, state, summary), "")
	s.runEnded(ctx, r, state, summary, stopped && r.StoppedBy == "")
	return nil
}

// placeBusy is the place in the patch order that a run works on now; 0:
// none.
func placeBusy(hosts []*store.RunHost) int {
	for _, h := range hosts {
		switch h.State {
		case store.HostSnapshotting, store.HostPatching, store.HostRebooting:
			return h.Order
		}
	}
	return 0
}

func waitingWhy(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}

// runSummary counts the hosts of a run by their result.
func runSummary(c map[string]int) string {
	order := []string{store.ResultPatched, store.ResultUpToDate, store.HostDone, store.HostFailed, store.HostNeedsReapproval, store.HostWaitingApproval, store.HostSkipped,
		store.HostSnapshotting, store.HostPatching, store.HostRebooting, store.HostPending}
	var parts []string
	for _, st := range order {
		if c[st] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[st], st))
		}
	}
	if len(parts) == 0 {
		return "no hosts"
	}
	return strings.Join(parts, ", ")
}

// ready returns the agent of a pending host if nothing keeps the host from
// starting now, as far as the server knows. If it is nil, h is updated with
// why the host waits, or its final state.
func (s *Server) ready(ctx context.Context, h *store.RunHost, now time.Time) (*store.Agent, error) {
	a, err := s.st.GetAgent(ctx, h.AgentID)
	if err != nil {
		h.State, h.Detail = store.HostSkipped, "host no longer exists"
		return nil, nil
	}
	if a.Revoked() {
		h.State, h.Detail = store.HostSkipped, "agent revoked"
		return nil, nil
	}
	if now.Sub(a.LastSeen) > s.cfg.OfflineAfter() {
		h.Detail = "offline; waiting for it within the window"
		return nil, nil
	}
	if !h.RetryAt.IsZero() && now.Before(h.RetryAt) {
		return nil, nil // a locked guest; h.Detail says so
	}
	if a.Protocol < minFullProtocol() {
		h.Detail = "waiting: its agent needs an update (old protocol)"
		return nil, nil
	}
	if blocked, err := s.rollingBlocksGuest(ctx, a); err != nil {
		return nil, err
	} else if blocked {
		h.Detail = "waiting: a rolling Proxmox node update is running"
		return nil, nil
	}
	if busy, err := s.relupActive(ctx, a.ID); err != nil {
		return nil, err
	} else if busy {
		h.Detail = "waiting: a release upgrade is running on the host"
		return nil, nil
	}
	for _, typ := range []string{"patch", typeUpdateAgent} {
		if open, err := s.st.HasOpenJob(ctx, a.ID, typ); err != nil {
			return nil, err
		} else if open {
			h.Detail = "a " + typ + " job is open on this host; waiting"
			return nil, nil
		}
	}
	return a, nil
}

// release starts a pending host if it can start now. It reports whether a
// patch job was queued; otherwise h is updated with why it waits or its
// final state.
func (s *Server) release(ctx context.Context, r *store.Run, h *store.RunHost, now time.Time) (bool, error) {
	a, err := s.ready(ctx, h, now)
	if a == nil || err != nil {
		return false, err
	}
	params, approvalID, final, detail, err := s.planHost(ctx, r.Policy, a)
	if err != nil {
		return false, err
	}
	if final != "" {
		h.State, h.Detail = final, detail
		return false, nil
	}
	if r.Policy.Snapshot {
		var out snapOutcome
		var note string
		s.offLock(ctx, r, func() { out, note, err = s.beforePatch(ctx, r, h, a, now) })
		if err != nil {
			return false, err
		}
		if r.StoppedBy != "" && out != snapStarted && !store.HostFinal(h.State) {
			h.State, h.Detail = store.HostSkipped, stoppedBy+r.StoppedBy
			return false, nil
		}
		switch out {
		case snapStarted:
			return true, nil
		case snapWait, snapFinal:
			return false, nil
		}
		detail = joinDetail(detail, note)
	}
	if err := s.queuePatch(ctx, r, h, a, params, approvalID, detail); err != nil {
		return false, err
	}
	return true, nil
}

// queuePatch queues a run host's patch job.
func (s *Server) queuePatch(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, params map[string]string, approvalID int64, detail string) error {
	params[api.ParamRunID] = r.ID
	jobID, err := s.st.QueueRunJob(ctx, r.ID, a.ID, "patch", params, "run:"+r.ID)
	if err != nil {
		return err
	}
	h.State, h.PatchJob, h.ApprovalID, h.Detail, h.RetryAt = store.HostPatching, jobID, approvalID, detail, time.Time{}
	return nil
}

// nothingPending is why a run gives a host no job.
const nothingPending = "nothing to install"

// planHost decides what a run does on a host under its policy: the patch
// job parameters, or a final state when there is nothing to do or it waits
// for an approval.
func (s *Server) planHost(ctx context.Context, p store.Policy, a *store.Agent) (params map[string]string, approvalID int64, final, detail string, err error) {
	sc, err := s.st.GetScan(ctx, a.ID)
	if err != nil && err != store.ErrNotFound {
		return nil, 0, "", "", err
	}
	if sc == nil || sc.ScannedAt.IsZero() {
		return nil, 0, store.HostSkipped, "no successful package scan from this host yet", nil
	}
	pkgs, err := s.st.ListPackages(ctx, a.ID)
	if err != nil {
		return nil, 0, "", "", err
	}
	params = map[string]string{}
	if p.AcceptNewer {
		params[api.ParamAcceptNewer] = "1"
	}
	// Windows: what this policy installs besides the normal updates.
	optional, programs := 0, []string{}
	for _, pk := range pkgs {
		switch {
		case !p.Takes(pk):
		case pk.Channel == api.ChannelOptional:
			optional++
		case pk.Channel == api.ChannelPrograms:
			programs = append(programs, pk.Name)
		}
	}
	switch p.ApprovalMode {
	case store.ModeAuto:
		n := sc.Pending
		if p.Scope == "security" {
			if !sc.SecurityKnown {
				return nil, 0, store.HostSkipped, sc.Manager + " cannot tell security updates apart; use scope all for this group", nil
			}
			n = sc.Security
		}
		if n+optional+len(programs) == 0 {
			detail := nothingPending
			if others := sc.Pending - n; others > 0 {
				detail = fmt.Sprintf("no security updates pending; %d other%s, which this policy leaves out", others, plural(others))
			}
			return nil, 0, store.HostDone, detail, nil
		}
		params[api.ParamScope] = p.Scope
		what := fmt.Sprintf("%d updates in scope", n)
		if optional > 0 {
			params[api.ParamExtras] = strings.Join(optionalKinds(p), ",")
			what += fmt.Sprintf(", %d optional", optional)
		}
		if len(programs) > 0 {
			b, err := json.Marshal(programs)
			if err != nil {
				return nil, 0, "", "", err
			}
			params[api.ParamPrograms] = string(b)
			what += fmt.Sprintf(", %d program%s", len(programs), plural(len(programs)))
		}
		return params, 0, "", what, nil
	}
	// approve and auto-security: an approved transaction.
	dec, err := s.st.LatestDecision(ctx, a.ID)
	if err != nil {
		return nil, 0, "", "", err
	}
	var tx []api.PackageUpdate
	why := ""
	if dec != nil && dec.State == store.ApprovalActive {
		for _, t := range dec.Packages {
			if t.Channel != api.ChannelPrograms || p.TakesProgram(t.Name) { // the policy may have changed since
				tx = append(tx, t)
			}
		}
		approvalID = dec.ID
		why = fmt.Sprintf("approval #%d by %s", dec.ID, dec.CreatedBy)
	}
	if p.ApprovalMode == store.ModeAutoSecurity && sc.SecurityKnown {
		auto := securityTransaction(pkgs)
		if len(auto) > 0 {
			tx = mergeTx(tx, auto)
			why = strings.TrimPrefix(why+" + security updates (auto-security)", " + ")
		}
	}
	upgrades := 0
	for _, t := range tx {
		if t.Action == api.ActionUpgrade {
			upgrades++
		}
	}
	if upgrades == 0 {
		n := sc.Pending + optional + len(programs)
		if n == 0 {
			return nil, 0, store.HostDone, nothingPending, nil
		}
		return nil, 0, store.HostWaitingApproval, fmt.Sprintf("%d updates pending approval", n), nil
	}
	b, err := json.Marshal(tx)
	if err != nil {
		return nil, 0, "", "", err
	}
	params[api.ParamScope] = "all"
	params[api.ParamTransaction] = string(b)
	return params, approvalID, "", why, nil
}

// optionalKinds are the kinds of optional Windows updates a policy installs.
func optionalKinds(p store.Policy) []string {
	var out []string
	for _, x := range p.Extras {
		if x != store.ExtraPrograms {
			out = append(out, x)
		}
	}
	return out
}

// securityTransaction is what auto-security installs without an approval:
// the security upgrades from the scan, plus the scan's new packages, which
// may come in only as their dependencies.
func securityTransaction(pkgs []store.Package) []api.PackageUpdate {
	var out []api.PackageUpdate
	for _, p := range pkgs {
		if (p.Action == api.ActionUpgrade && p.Security) || p.Action == api.ActionInstall {
			out = append(out, toUpdate(p))
		}
	}
	return out
}

// approvalPackages is what an approval of the given kind covers under the
// host's policy. Defender definitions are never approved (Windows installs
// them itself); optional Windows updates that the policy doesn't install,
// only with ApproveOptional.
func approvalPackages(kind string, p store.Policy, pkgs []store.Package) []api.PackageUpdate {
	if kind == store.ApproveSecurity {
		return securityTransaction(pkgs)
	}
	out := make([]api.PackageUpdate, 0, len(pkgs))
	for _, pk := range pkgs {
		if p.Takes(pk) || pk.Channel == api.ChannelOptional && kind == store.ApproveOptional {
			out = append(out, toUpdate(pk))
		}
	}
	return out
}

func toUpdate(p store.Package) api.PackageUpdate {
	return api.PackageUpdate{Name: p.Name, Arch: p.Arch, Current: p.Current, Available: p.Available, Repo: p.Repo, Security: p.Security, Action: p.Action,
		Title: p.Title, Channel: p.Channel, Kind: p.Kind}
}

func mergeTx(a, b []api.PackageUpdate) []api.PackageUpdate {
	seen := map[string]bool{}
	var out []api.PackageUpdate
	for _, l := range [][]api.PackageUpdate{a, b} {
		for _, p := range l {
			k := p.Name + "\x00" + p.Arch + "\x00" + p.Action
			if !seen[k] {
				seen[k] = true
				out = append(out, p)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// followPatch moves a patching host on once its patch job has finished.
func (s *Server) followPatch(ctx context.Context, r *store.Run, h *store.RunHost) error {
	j, err := s.st.GetJob(ctx, h.PatchJob)
	if err != nil {
		h.State, h.Detail = store.HostFailed, "patch job lost: "+err.Error()
		return s.st.UpdateRunHost(ctx, h)
	}
	if j.Open() {
		return nil
	}
	switch j.Status {
	case api.JobDone:
		if h.ApprovalID != 0 {
			_ = s.st.SetApprovalState(ctx, h.ApprovalID, store.ApprovalUsed, "installed by run "+r.ID)
		}
		s.afterPatch(ctx, r, h)
		for l := range strings.Lines(j.Output) {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, api.NotePrograms) {
				h.Detail = strings.TrimPrefix(h.Detail+"; "+api.Clip(l, 500), "; ")
			}
		}
		mode := ""
		switch r.Policy.Reboot {
		case store.RebootIfRequired:
			mode = api.RebootIfRequired
		case store.RebootAlways:
			mode = api.RebootNow
		}
		ctxNote := paren(h.Detail)
		if mode == "" {
			h.State, h.Detail = store.HostDone, "patched; reboots are off in this policy"+ctxNote
			break
		}
		// An admin may have pressed Reboot meanwhile: once is enough.
		jobID := ""
		open, err := s.st.ListAllJobs(ctx, store.JobFilter{AgentID: h.AgentID, Type: "reboot", Status: "open"}, 10)
		for _, o := range open {
			if m := o.Params[api.ParamMode]; m == api.RebootNow || m == mode {
				jobID = o.ID
			}
		}
		if err == nil && jobID == "" {
			jobID, err = s.st.QueueRunJob(ctx, r.ID, h.AgentID, "reboot", map[string]string{api.ParamMode: mode, api.ParamRunID: r.ID}, "run:"+r.ID)
		}
		if err != nil {
			return err
		}
		h.State, h.RebootJob, h.Detail = store.HostRebooting, jobID, "patched; reboot "+strings.ReplaceAll(mode, "-", " ")+ctxNote
	case api.JobNeedsReapproval:
		h.State, h.Detail = store.HostNeedsReapproval, lastLine(j.Output)
		if h.ApprovalID != 0 {
			_ = s.st.SetApprovalState(ctx, h.ApprovalID, store.ApprovalStale, lastLine(j.Output))
		}
	default: // failed, unsupported, cancelled
		h.State, h.Detail = store.HostFailed, j.Status+": "+lastLine(j.Output)
	}
	return s.st.UpdateRunHost(ctx, h)
}

// followReboot finishes a host once its reboot job has reported, which a
// real reboot does only after the agent started again.
func (s *Server) followReboot(ctx context.Context, h *store.RunHost) error {
	j, err := s.st.GetJob(ctx, h.RebootJob)
	if err != nil {
		h.State, h.Detail = store.HostFailed, "reboot job lost: "+err.Error()
		return s.st.UpdateRunHost(ctx, h)
	}
	if j.Open() {
		return nil
	}
	ctxNote := ""
	if i := strings.Index(h.Detail, " ("); i >= 0 && strings.HasSuffix(h.Detail, ")") {
		ctxNote = h.Detail[i:]
	}
	if j.Status == api.JobDone {
		h.State, h.Detail = store.HostDone, "patched; "+lastLine(j.Output)+ctxNote
	} else {
		h.State, h.Detail = store.HostFailed, "patched, but the reboot "+j.Status+": "+lastLine(j.Output)+ctxNote
	}
	return s.st.UpdateRunHost(ctx, h)
}

// paren keeps what the run noted when it started the patch (the approval,
// the snapshot) for the host's final line.
func paren(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = api.Clip(s, 300) + "…"
	}
	return s
}
