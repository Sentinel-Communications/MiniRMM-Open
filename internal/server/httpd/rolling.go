package httpd

// Milestone 8: the rolling node update. One node at a time, each through
// fixed steps; every step is a job on a node agent, and the run's state
// lives in the database so the run resumes after a server restart (or the
// server's own container moving to another node).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Steps of one node, in order.
const (
	stepPrecheck  = "precheck"
	stepMaintOn   = "maintenance"
	stepEvacuate  = "evacuate"
	stepNoOut     = "noout"
	stepPatch     = "patch"
	stepReboot    = "reboot"
	stepWait      = "wait"
	stepNoOutOff  = "unset-noout"
	stepMaintOff  = "exit-maintenance"
	stepRestore   = "restore"
	stepNodeDone  = "done"
	stepWaitGuest = "waiting for guest runs"
)

var stepOrder = []string{stepPrecheck, stepMaintOn, stepEvacuate, stepNoOut, stepPatch, stepReboot, stepWait, stepNoOutOff, stepMaintOff, stepRestore, stepNodeDone}

var stepNames = map[string]string{
	stepPrecheck: "Precheck", stepMaintOn: "Enter HA maintenance", stepEvacuate: "Move guests off", stepNoOut: "Set Ceph noout",
	stepPatch: "Patch (dist-upgrade)", stepReboot: "Reboot if required", stepWait: "Wait for the node and cluster health",
	stepNoOutOff: "Unset Ceph noout", stepMaintOff: "Exit HA maintenance", stepRestore: "Start and move back guests", stepNodeDone: "Done",
}

// Timing: health is polled every rollPoll while waiting, for at most
// rollWaitMax after the reboot.
var (
	rollPoll    = 20 * time.Second
	rollWaitMax = 30 * time.Minute
)

func nextStep(step string) string {
	for i, s := range stepOrder {
		if s == step && i+1 < len(stepOrder) {
			return stepOrder[i+1]
		}
	}
	return stepNodeDone
}

// rollPlan is the stored plan of the current node.
type rollPlan struct {
	Node     string           `json:"node"`
	Plan     pveroll.Plan     `json:"plan"`
	Restore  []api.PVEMove    `json:"restore,omitempty"`
	Baseline pveroll.Baseline `json:"-"`
}

func nodeOptions(p store.Policy) pveroll.Options {
	return pveroll.Options{Unmovable: p.NodeUnmovable, LocalDisks: p.NodeLocalDisks, MoveBack: p.NodeMoveBack,
		Guided: p.NodeGuided, TwoNodeAuto: p.NodeTwoNodeAuto, Standalone: p.NodeStandalone,
		InPlace: p.Reboot == store.RebootNever}
}

// serverMACs are this machine's MAC addresses: the server's own guest is
// found by them.
func (s *Server) serverMACs() []string {
	s.macsMu.Lock()
	defer s.macsMu.Unlock()
	if s.macs != nil {
		return s.macs
	}
	ifs, _ := net.Interfaces()
	s.macs = []string{}
	for _, i := range ifs {
		if len(i.HardwareAddr) == 6 && i.Flags&net.FlagLoopback == 0 {
			s.macs = append(s.macs, strings.ToLower(i.HardwareAddr.String()))
		}
	}
	return s.macs
}

// SetServerMACs replaces the server's own MACs (tests).
func (s *Server) SetServerMACs(m []string) {
	s.macsMu.Lock()
	defer s.macsMu.Unlock()
	s.macs = m
}

// splitNodes sets standalone Proxmox machines apart from the cluster: they
// have their own guests, quorum and updates. Without any cluster there is
// nothing to set them apart from. A machine the cluster counts as a member
// stays, whatever it says itself.
func splitNodes(nf []*store.NodeFacts) (cluster, standalone []*store.NodeFacts) {
	member := map[string]bool{}
	clustered := false
	for _, n := range nf {
		if n.Cluster != "" {
			clustered = true
			for _, m := range n.Facts.Nodes {
				member[m.Name] = true
			}
		}
	}
	for _, n := range nf {
		if clustered && n.Cluster == "" && !member[n.Node] {
			standalone = append(standalone, n)
		} else {
			cluster = append(cluster, n)
		}
	}
	return cluster, standalone
}

// clusterView is what the server knows about the cluster from its node
// agents.
type clusterView struct {
	Nodes      []*store.NodeFacts // one per node agent of the cluster, by node name
	Standalone []*store.NodeFacts // Proxmox machines outside it
	ByNode     map[string]*store.NodeFacts
	Latest     *api.PVEFacts // the freshest facts
	Cluster    pveroll.Cluster
	ServerNode string
}

func (s *Server) clusterView(ctx context.Context) (*clusterView, error) {
	nf, err := s.st.ListNodeFacts(ctx)
	if err != nil {
		return nil, err
	}
	nf, alone := splitNodes(nf)
	v := &clusterView{Nodes: nf, Standalone: alone, ByNode: map[string]*store.NodeFacts{},
		Cluster: pveroll.Cluster{Versions: map[string]string{}, CPUs: map[string]string{}, Agents: map[string]bool{}, Members: map[string]bool{}}}
	for _, n := range nf {
		if n.Cluster != "" {
			for _, m := range n.Facts.Nodes {
				v.Cluster.Members[m.Name] = true
			}
		}
		v.ByNode[n.Node] = n
		v.Cluster.Versions[n.Node] = n.Facts.Version
		v.Cluster.CPUs[n.Node] = n.Facts.CPUModel
		v.Cluster.Agents[n.Node] = true
		if v.Latest == nil || n.Facts.CollectedAt.After(v.Latest.CollectedAt) {
			v.Latest = n.Facts
		}
	}
	if v.Latest != nil {
		v.Cluster.ServerVMID, v.ServerNode = pveroll.ServerGuest(v.Latest, s.serverMACs())
	}
	return v, nil
}

// isStandalone reports whether an agent is on a Proxmox machine outside the
// cluster.
func (v *clusterView) isStandalone(agentID string) bool {
	for _, n := range v.Standalone {
		if n.AgentID == agentID {
			return true
		}
	}
	return false
}

// startRolling creates a rolling run over every node agent of the cluster. refusal is a
// reason for the admin.
func (s *Server) startRolling(ctx context.Context, g store.Group, p store.Policy, trigger, by string, start time.Time) (*store.Run, string, error) {
	if r, err := s.st.ActiveRolling(ctx); err != nil {
		return nil, "", err
	} else if r != nil {
		return r, "a rolling node update is already running", nil
	}
	v, err := s.clusterView(ctx)
	if err != nil {
		return nil, "", err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, "", err
	}
	nodeAgent := map[string]*store.Agent{}
	var names []string
	for _, a := range agents {
		if a.Role != api.RolePVENode || a.Revoked() {
			continue
		}
		for _, n := range v.Nodes {
			if n.AgentID == a.ID {
				nodeAgent[n.Node] = a
				names = append(names, n.Node)
			}
		}
	}
	if len(names) == 0 {
		return nil, "no Proxmox node agent has reported cluster facts yet", nil
	}
	order := pveroll.Order(names, v.ServerNode)
	var hosts []store.RunHost
	var ids []string
	for _, n := range order {
		a := nodeAgent[n]
		hosts = append(hosts, store.RunHost{AgentID: a.ID, Hostname: n, State: store.HostPending})
		ids = append(ids, a.ID)
	}
	r := &store.Run{Kind: store.RunKindRolling, GroupID: g.ID, GroupName: g.Name, Policy: p, Trigger: trigger, CreatedBy: by,
		StartedAt: start, WindowEnd: start.Add(time.Duration(p.WindowMinutes) * time.Minute)}
	if err := s.st.CreateRun(ctx, r, hosts); err != nil {
		return nil, "", err
	}
	if err := s.st.CreateRolling(ctx, &store.Rolling{RunID: r.ID, Nodes: ids, Step: stepPrecheck}); err != nil {
		return nil, "", err
	}
	note := ""
	if v.ServerNode != "" {
		note = fmt.Sprintf("; %s runs the MiniRMM server (guest %d) and goes last", v.ServerNode, v.Cluster.ServerVMID)
	}
	_ = s.st.AddRunEvent(ctx, r.ID, "", fmt.Sprintf("rolling update of %s started by %s%s", strings.Join(order, ", "), by, note))
	_ = s.st.Audit(ctx, by, "run.start", "", fmt.Sprintf("run=%s kind=rolling trigger=%s nodes=%s", r.ID, trigger, strings.Join(order, ",")), "")
	s.log.Info("rolling node run started", "run", r.ID, "nodes", order)
	return r, "", nil
}

// advanceRolling moves a rolling run forward by at most one step.
func (s *Server) advanceRolling(ctx context.Context, r *store.Run, now time.Time) error {
	ro, err := s.st.GetRolling(ctx, r.ID)
	if err != nil {
		return err
	}
	hosts, err := s.st.RunHosts(ctx, r.ID)
	if err != nil {
		return err
	}
	if ro.Idx >= len(ro.Nodes) {
		return s.finishRolling(ctx, r, hosts, store.RunDone, "")
	}
	var h *store.RunHost
	for _, x := range hosts {
		if x.AgentID == ro.Nodes[ro.Idx] {
			h = x
		}
	}
	if h == nil {
		return fmt.Errorf("rolling run %s: node agent %s is not in the run", r.ID, ro.Nodes[ro.Idx])
	}
	stopping := r.StoppedBy != ""
	if h.State == store.HostSkipped || (stopping && ro.JobID == "") {
		return s.stopRolling(ctx, r, ro, h, "", "stopped by an admin at step "+stepNames[ro.Step])
	}
	if ro.Waiting {
		return nil
	}

	// A step in progress: look at its job.
	if ro.JobID != "" {
		j, err := s.st.GetJob(ctx, ro.JobID)
		if err != nil {
			return s.stopRolling(ctx, r, ro, h, ro.Step, "the step's job is lost: "+err.Error())
		}
		if j.Open() {
			return nil
		}
		ro.JobID = ""
		done, why, err := s.stepResult(ctx, r, ro, h, j, now)
		if err != nil {
			return err
		}
		if why != "" {
			return s.stopRolling(ctx, r, ro, h, ro.Step, why)
		}
		if !done {
			return s.st.SaveRolling(ctx, ro) // polling: try again at NextAt
		}
		return s.nextRollStep(ctx, r, ro, h, true)
	}
	if now.Before(ro.NextAt) {
		return nil
	}

	// Start the step.
	acted, why, err := s.startStep(ctx, r, ro, h, now)
	if err != nil {
		return err
	}
	if why != "" {
		return s.stopRolling(ctx, r, ro, h, ro.Step, why)
	}
	if ro.JobID == "" && !acted {
		if ro.Step == stepWaitGuest || ro.Step == stepPrecheck && h.Detail == stepWaitGuest {
			return nil
		}
		return s.nextRollStep(ctx, r, ro, h, false) // nothing to do in this step
	}
	return s.st.SaveRolling(ctx, ro)
}

// nextRollStep moves to the next step; in guided mode it first waits for
// Continue after a step that did something.
func (s *Server) nextRollStep(ctx context.Context, r *store.Run, ro *store.Rolling, h *store.RunHost, acted bool) error {
	if ro.Step == stepNodeDone {
		ro.Idx++
		ro.Step, ro.Plan = stepPrecheck, ""
	} else {
		ro.Step = nextStep(ro.Step)
	}
	ro.StepAt, ro.NextAt = time.Now(), time.Time{}
	if acted && s.rollGuided(r, ro) && ro.Step != stepNodeDone {
		ro.Waiting = true
		h.Detail = "waiting for Continue before: " + stepNames[ro.Step]
		_ = s.st.UpdateRunHost(ctx, h)
	}
	return s.st.SaveRolling(ctx, ro)
}

func (s *Server) rollGuided(r *store.Run, ro *store.Rolling) bool {
	if r.Policy.NodeGuided {
		return true
	}
	var rp rollPlan
	if json.Unmarshal([]byte(ro.Plan), &rp) == nil && rp.Plan.Topology == pveroll.TopoTwoNode && !r.Policy.NodeTwoNodeAuto && r.Policy.Reboot != store.RebootNever {
		return true
	}
	return false
}

func (s *Server) queueStep(ctx context.Context, r *store.Run, ro *store.Rolling, h *store.RunHost, typ string, params map[string]string, detail string) error {
	id, err := s.st.QueueRunJob(ctx, r.ID, h.AgentID, typ, params, "run:"+r.ID)
	if err != nil {
		return err
	}
	ro.JobID = id
	h.State, h.Detail = store.HostPatching, detail
	if typ == jobs.TypePatch {
		h.PatchJob = id
	}
	if typ == jobs.TypeReboot {
		h.RebootJob = id
		h.State = store.HostRebooting
	}
	_ = s.st.AddRunEvent(ctx, r.ID, h.Hostname, detail)
	return s.st.UpdateRunHost(ctx, h)
}

// startStep queues the current step's job. acted=false with no job means
// the step does not apply to this node.
func (s *Server) startStep(ctx context.Context, r *store.Run, ro *store.Rolling, h *store.RunHost, now time.Time) (acted bool, why string, err error) {
	var rp rollPlan
	_ = json.Unmarshal([]byte(ro.Plan), &rp)
	node := h.Hostname
	switch ro.Step {
	case stepPrecheck:
		if busy, err := s.st.GuestRunBusy(ctx); err != nil {
			return false, "", err
		} else if busy != "" {
			if h.Detail != stepWaitGuest {
				h.Detail = stepWaitGuest
				_ = s.st.AddRunEvent(ctx, r.ID, node, "waiting: guest patch run "+busy+" has hosts patching")
				_ = s.st.UpdateRunHost(ctx, h)
			}
			return false, "", nil
		}
		if now.After(r.WindowEnd) {
			return false, "", s.windowEnded(ctx, r, ro)
		}
		ro.StepAt = now
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVEPrecheck, map[string]string{api.ParamScope: "full"}, "precheck")
	case stepMaintOn:
		if !rp.Plan.Maintenance {
			return false, "", nil
		}
		if !contains(ro.Maint, node) {
			ro.Maint = append(ro.Maint, node)
		}
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVEMaintenance, map[string]string{api.ParamAction: "enable"}, "entering HA maintenance (the HA manager moves HA guests)")
	case stepEvacuate:
		if len(rp.Plan.Moves) == 0 {
			return false, "", nil
		}
		b, _ := json.Marshal(rp.Plan.Moves)
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVEEvacuate, map[string]string{api.ParamPlan: string(b)},
			fmt.Sprintf("moving guests off: %s", movesText(rp.Plan.Moves)))
	case stepNoOut:
		if !rp.Plan.Ceph {
			return false, "", nil
		}
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVECephFlags, map[string]string{api.ParamAction: "set"}, "setting Ceph noout")
	case stepPatch:
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePatch, map[string]string{api.ParamPVERun: r.ID}, "patching: apt-get dist-upgrade")
	case stepReboot:
		if r.Policy.Reboot == store.RebootNever {
			_ = s.st.AddRunEvent(ctx, r.ID, node, "reboot skipped: reboots are off in the node policy")
			return false, "", nil
		}
		mode := api.RebootIfRequired
		if r.Policy.Reboot == store.RebootAlways {
			mode = api.RebootNow
		}
		ro.StepAt = now
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypeReboot, map[string]string{api.ParamMode: mode, api.ParamPVERun: r.ID}, "rebooting ("+mode+")")
	case stepWait:
		if ro.StepAt.IsZero() || ro.StepAt.Unix() <= 0 {
			ro.StepAt = now
		}
		if now.Sub(ro.StepAt) > rollWaitMax {
			return false, fmt.Sprintf("the node or the cluster did not come back to health within %s: %s", rollWaitMax, h.Detail), nil
		}
		id, err := s.st.QueueRunJob(ctx, r.ID, h.AgentID, jobs.TypePVEPrecheck, map[string]string{api.ParamScope: "health"}, "run:"+r.ID)
		if err != nil {
			return false, "", err
		}
		ro.JobID = id
		if !strings.HasPrefix(h.Detail, "waiting for") {
			h.Detail = "waiting for the node, quorum and storage health"
			_ = s.st.AddRunEvent(ctx, r.ID, node, h.Detail)
			_ = s.st.UpdateRunHost(ctx, h)
		}
		return true, "", nil
	case stepNoOutOff:
		if !rp.Plan.Ceph {
			return false, "", nil
		}
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVECephFlags, map[string]string{api.ParamAction: "unset"}, "unsetting Ceph noout")
	case stepMaintOff:
		if !contains(ro.Maint, node) {
			return false, "", nil
		}
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVEMaintenance, map[string]string{api.ParamAction: "disable"}, "leaving HA maintenance (Proxmox moves HA guests back)")
	case stepRestore:
		if len(rp.Restore) == 0 {
			return false, "", nil
		}
		b, _ := json.Marshal(rp.Restore)
		return true, "", s.queueStep(ctx, r, ro, h, jobs.TypePVEMigrateBack, map[string]string{api.ParamPlan: string(b)},
			"restoring guests: "+movesText(rp.Restore))
	case stepNodeDone:
		h.State, h.Detail = store.HostDone, "updated"
		_ = s.st.AddRunEvent(ctx, r.ID, node, "node done")
		return false, "", s.st.UpdateRunHost(ctx, h)
	}
	return false, "", fmt.Errorf("unknown step %q", ro.Step)
}

// stepResult handles a finished job. done=false: poll again later.
func (s *Server) stepResult(ctx context.Context, r *store.Run, ro *store.Rolling, h *store.RunHost, j *store.JobRow, now time.Time) (done bool, why string, err error) {
	node := h.Hostname
	ok := j.Status == api.JobDone
	switch ro.Step {
	case stepPrecheck:
		f := factsFromOutput(j.Output)
		if !ok || f == nil {
			return false, "precheck job " + j.Status + ": " + lastLine(j.Output), nil
		}
		if f.Node != node {
			return false, fmt.Sprintf("the agent reports node %q, expected %q", f.Node, node), nil
		}
		if err := s.st.SaveNodeFacts(ctx, h.AgentID, f); err != nil {
			return false, "", err
		}
		v, err := s.clusterView(ctx)
		if err != nil {
			return false, "", err
		}
		var base pveroll.Baseline
		if ro.Baseline == "" {
			var all []*api.PVEFacts
			for _, n := range v.Nodes {
				all = append(all, n.Facts)
			}
			b, problems := pveroll.TakeBaseline(append(all, f))
			if len(problems) > 0 {
				return false, "the cluster is not healthy enough to start: " + strings.Join(problems, "; "), nil
			}
			bb, _ := json.Marshal(b)
			ro.Baseline, base = string(bb), b
			_ = s.st.AddRunEvent(ctx, r.ID, "", "health baseline: "+baselineText(b))
		} else {
			_ = json.Unmarshal([]byte(ro.Baseline), &base)
		}
		for _, g := range f.Guests {
			if _, seen := ro.Placement[g.VMID]; !seen {
				ro.Placement[g.VMID] = g.Node
			}
		}
		cl := v.Cluster
		cl.InOurRun = map[string]bool{}
		for _, m := range ro.Maint {
			cl.InOurRun[m] = true
		}
		plan := pveroll.Precheck(f, node, nodeOptions(r.Policy), cl, &base)
		for _, w := range plan.Warnings {
			_ = s.st.AddRunEvent(ctx, r.ID, node, "warning: "+w)
		}
		for _, n := range plan.Notes {
			_ = s.st.AddRunEvent(ctx, r.ID, node, n)
		}
		if len(plan.Problems) > 0 {
			return false, "precheck failed, nothing was changed on " + node + ": " + strings.Join(plan.Problems, "; "), nil
		}
		b, _ := json.Marshal(rollPlan{Node: node, Plan: plan})
		ro.Plan = string(b)
		_ = s.st.AddRunEvent(ctx, r.ID, node, fmt.Sprintf("precheck passed (%s): %d guest move%s planned", plan.Topology, len(plan.Moves), plural(len(plan.Moves))))
		return true, "", nil
	case stepWait:
		f := factsFromOutput(j.Output)
		var problems []string
		if !ok || f == nil {
			problems = []string{"the node agent has not answered yet"}
		} else {
			_ = s.st.SaveNodeFacts(ctx, h.AgentID, f)
			var base pveroll.Baseline
			_ = json.Unmarshal([]byte(ro.Baseline), &base)
			problems = pveroll.Health(base, []*api.PVEFacts{f})
		}
		if len(problems) == 0 {
			_ = s.st.AddRunEvent(ctx, r.ID, node, "node back; cluster quorate and storage healthy")
			var rp rollPlan
			_ = json.Unmarshal([]byte(ro.Plan), &rp)
			if f != nil {
				rp.Restore = pveroll.Restore(f, node, rp.Plan.Moves, r.Policy.NodeMoveBack)
			}
			b, _ := json.Marshal(rp)
			ro.Plan = string(b)
			return true, "", nil
		}
		detail := "waiting for: " + strings.Join(problems, "; ")
		if detail != h.Detail {
			h.Detail = detail
			_ = s.st.AddRunEvent(ctx, r.ID, node, detail)
			_ = s.st.UpdateRunHost(ctx, h)
		}
		ro.NextAt = now.Add(rollPoll)
		return false, "", nil
	case stepReboot:
		if !ok {
			return false, "reboot " + j.Status + ": " + lastLine(j.Output), nil
		}
		_ = s.st.AddRunEvent(ctx, r.ID, node, lastLine(j.Output))
		ro.StepAt = now // the health wait counts from here
		return true, "", nil
	case stepMaintOff:
		if ok {
			ro.Maint = remove(ro.Maint, node)
		}
	}
	if !ok {
		return false, stepNames[ro.Step] + " " + j.Status + ": " + lastLine(j.Output), nil
	}
	_ = s.st.AddRunEvent(ctx, r.ID, node, stepNames[ro.Step]+": "+lastLine(j.Output))
	return true, "", nil
}

// stopRolling ends a run at a failure (or an admin's stop) and raises the
// alert. What the node was left in is spelled out.
func (s *Server) stopRolling(ctx context.Context, r *store.Run, ro *store.Rolling, h *store.RunHost, step, why string) error {
	left := ""
	if len(ro.Maint) > 0 {
		left = " Left in HA maintenance: " + strings.Join(ro.Maint, ", ") + "."
	}
	if step != "" && step != stepPrecheck {
		var rp rollPlan
		_ = json.Unmarshal([]byte(ro.Plan), &rp)
		if rp.Plan.Ceph && indexOf(step) > indexOf(stepNoOut) && indexOf(step) <= indexOf(stepNoOutOff) {
			left += " Ceph noout is still set."
		}
	}
	if step != "" {
		h.State = store.HostFailed
	}
	h.Detail = why
	if err := s.st.UpdateRunHost(ctx, h); err != nil {
		return err
	}
	hosts, _ := s.st.RunHosts(ctx, r.ID)
	for _, x := range hosts {
		if x.State == store.HostPending {
			x.State, x.Detail = store.HostSkipped, "not started: the run stopped at "+h.Hostname
			_ = s.st.UpdateRunHost(ctx, x)
		}
	}
	ro.Waiting = false
	_ = s.st.SaveRolling(ctx, ro)
	summary := fmt.Sprintf("stopped at %s, step %s: %s%s", h.Hostname, stepNames[ro.Step], why, left)
	if step == "" {
		summary = why + "." + left
	}
	_ = s.st.AddRunEvent(ctx, r.ID, h.Hostname, "run stopped: "+why+left)
	if err := s.st.FinishRun(ctx, r.ID, store.RunStopped, summary); err != nil {
		return err
	}
	s.log.Warn("rolling node run stopped", "run", r.ID, "node", h.Hostname, "step", ro.Step, "why", why)
	s.raise(ctx, alertIn{Type: alertNodeRunStopped, Key: r.ID + ":" + h.Hostname + ":" + ro.Step, AgentID: h.AgentID, Path: "/runs/" + r.ID,
		Title: "Rolling node update stopped at " + h.Hostname,
		Body:  fmt.Sprintf("Step: %s\n%s%s\nResume the run from its page once the cause is fixed.", stepNames[ro.Step], why, left)})
	return nil
}

func (s *Server) windowEnded(ctx context.Context, r *store.Run, ro *store.Rolling) error {
	hosts, _ := s.st.RunHosts(ctx, r.ID)
	n := 0
	for _, x := range hosts {
		if x.State == store.HostPending {
			x.State, x.Detail = store.HostSkipped, "the window ended before this node's turn"
			_ = s.st.UpdateRunHost(ctx, x)
			n++
		}
	}
	_ = s.st.AddRunEvent(ctx, r.ID, "", fmt.Sprintf("the window ended; %d node%s not started", n, plural(n)))
	return s.finishRolling(ctx, r, hosts, store.RunDone, "")
}

func (s *Server) finishRolling(ctx context.Context, r *store.Run, hosts []*store.RunHost, state, extra string) error {
	hosts, _ = s.st.RunHosts(ctx, r.ID)
	c := map[string]int{}
	for _, h := range hosts {
		c[h.State]++
	}
	sum := runSummary(c) + extra
	_ = s.st.AddRunEvent(ctx, r.ID, "", "run finished: "+sum)
	s.log.Info("rolling node run finished", "run", r.ID, "summary", sum)
	return s.st.FinishRun(ctx, r.ID, state, sum)
}

// resumeRolling restarts a stopped rolling run at the step it stopped in.
func (s *Server) resumeRolling(ctx context.Context, r *store.Run, by string) (string, error) {
	if r.Kind != store.RunKindRolling || r.State != store.RunStopped {
		return "only a stopped rolling node run can be resumed", nil
	}
	if a, err := s.st.ActiveRolling(ctx); err != nil {
		return "", err
	} else if a != nil {
		return "another rolling node run is going", nil
	}
	ro, err := s.st.GetRolling(ctx, r.ID)
	if err != nil {
		return "", err
	}
	hosts, err := s.st.RunHosts(ctx, r.ID)
	if err != nil {
		return "", err
	}
	for i, id := range ro.Nodes {
		for _, h := range hosts {
			if h.AgentID != id {
				continue
			}
			switch {
			case i == ro.Idx:
				h.State, h.Detail = store.HostPatching, "resumed by "+by+" at "+stepNames[ro.Step]
			case i > ro.Idx && h.State == store.HostSkipped:
				h.State, h.Detail = store.HostPending, ""
			default:
				continue
			}
			if err := s.st.UpdateRunHost(ctx, h); err != nil {
				return "", err
			}
		}
	}
	ro.JobID, ro.Waiting, ro.NextAt, ro.StepAt = "", false, time.Time{}, time.Now()
	if err := s.st.SaveRolling(ctx, ro); err != nil {
		return "", err
	}
	if err := s.st.SetRunState(ctx, r.ID, store.RunRunning); err != nil {
		return "", err
	}
	_ = s.st.SetRunSummary(ctx, r.ID, "")
	_ = s.st.AddRunEvent(ctx, r.ID, "", "resumed by "+by+" at step "+stepNames[ro.Step])
	_ = s.st.Audit(ctx, by, "run.resume", "", "run="+r.ID+" step="+ro.Step, "")
	return "", nil
}

// continueRolling releases a guided run's next step.
func (s *Server) continueRolling(ctx context.Context, r *store.Run, by string) (string, error) {
	ro, err := s.st.GetRolling(ctx, r.ID)
	if err != nil {
		return "", err
	}
	if r.State != store.RunRunning || !ro.Waiting {
		return "the run is not waiting for Continue", nil
	}
	ro.Waiting = false
	ro.StepAt = time.Now()
	if err := s.st.SaveRolling(ctx, ro); err != nil {
		return "", err
	}
	node := ""
	if ro.Idx < len(ro.Nodes) {
		if a, err := s.st.GetAgent(ctx, ro.Nodes[ro.Idx]); err == nil {
			node = a.Hostname
		}
	}
	_ = s.st.AddRunEvent(ctx, r.ID, node, by+" continued: "+stepNames[ro.Step])
	_ = s.st.Audit(ctx, by, "run.continue", "", "run="+r.ID+" step="+ro.Step, "")
	return "", nil
}

// factsFromOutput finds the facts a pve-precheck job returned.
func factsFromOutput(out string) *api.PVEFacts {
	i := strings.LastIndex(out, api.PVEFactsMarker)
	if i < 0 {
		return nil
	}
	line := out[i+len(api.PVEFactsMarker):]
	if j := strings.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	var f api.PVEFacts
	if json.Unmarshal([]byte(line), &f) != nil {
		return nil
	}
	return &f
}

func movesText(m []api.PVEMove) string {
	var parts []string
	for _, x := range m {
		switch x.Action {
		case "migrate":
			parts = append(parts, fmt.Sprintf("%d → %s", x.VMID, x.Target))
		default:
			parts = append(parts, fmt.Sprintf("%d %s", x.VMID, x.Action))
		}
	}
	return strings.Join(parts, ", ")
}

func baselineText(b pveroll.Baseline) string {
	var parts []string
	if b.Ceph {
		if len(b.CephChecks) == 0 {
			parts = append(parts, "Ceph with no health checks")
		} else {
			parts = append(parts, "Ceph checks "+strings.Join(b.CephChecks, ", "))
		}
	}
	if len(b.ZFS) > 0 {
		parts = append(parts, "ZFS: "+strings.Join(b.ZFS, "; "))
	}
	if len(parts) == 0 {
		return "no Ceph, ZFS healthy"
	}
	return strings.Join(parts, "; ")
}

func indexOf(step string) int {
	for i, s := range stepOrder {
		if s == step {
			return i
		}
	}
	return -1
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func remove(l []string, s string) []string {
	var out []string
	for _, x := range l {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// rollingBlocksGuest: while a rolling node update runs, guest runs release
// no new Proxmox guests.
func (s *Server) rollingBlocksGuest(ctx context.Context, a *store.Agent) (bool, error) {
	if a.PVEMap != store.MapAuto && a.PVEMap != store.MapManual {
		return false, nil
	}
	r, err := s.st.ActiveRolling(ctx)
	return r != nil, err
}
