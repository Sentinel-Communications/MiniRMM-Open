package httpd

// Milestone 8: snapshots through node agents (pve-snapshot jobs) instead of
// a Proxmox API token. Guests are mapped from the facts node agents report.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// guestsFromFacts lists the cluster's guests from the freshest node facts.
func (s *Server) guestsFromFacts(ctx context.Context) ([]api.PVEVM, error) {
	v, err := s.clusterView(ctx)
	if err != nil || v.Latest == nil {
		return nil, err
	}
	return v.Latest.Guests, nil
}

// syncFromFacts maps hosts to guests from node facts.
func (s *Server) syncFromFacts(ctx context.Context, now time.Time) error {
	gs, err := s.guestsFromFacts(ctx)
	if err != nil {
		return err
	}
	if gs == nil {
		s.saveSync(ctx, pveSync{At: now, Error: "no Proxmox node agent has reported yet"})
		return nil
	}
	rows := make([]store.PVEGuest, 0, len(gs))
	for _, g := range gs {
		if g.Template {
			continue
		}
		rows = append(rows, store.PVEGuest{VMID: g.VMID, Node: g.Node, Type: g.Type, Name: g.Name, Status: g.Status, UUID: g.UUID, MACs: g.MACs, Lock: g.Lock})
	}
	if err := s.st.ReplaceGuests(ctx, rows, now); err != nil {
		return err
	}
	mapped, err := s.mapAgents(ctx, rows)
	if err != nil {
		return err
	}
	s.saveSync(ctx, pveSync{At: now, Guests: len(rows), Mapped: mapped})
	return nil
}

func (s *Server) pveAgentOnce(ctx context.Context, c *pveSettings, now time.Time) {
	if err := s.syncFromFacts(ctx, now); err != nil {
		if ctx.Err() == nil {
			s.log.Warn("proxmox sync from node facts failed", "err", err)
		}
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return
	}
	for _, a := range agents {
		if !a.Revoked() && a.Guest() {
			s.pruneAgent(ctx, a, 0, time.Duration(c.RetentionDays)*24*time.Hour, now)
		}
	}
}

// nodeAgentFor returns the node agent on a node of the cluster, or nil.
func (s *Server) nodeAgentFor(ctx context.Context, node string) (*store.Agent, error) {
	v, err := s.clusterView(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range v.Nodes {
		if n.Node == node {
			a, err := s.st.GetAgent(ctx, n.AgentID)
			if err != nil {
				return nil, err
			}
			if a.Revoked() || a.Role != api.RolePVENode {
				return nil, nil
			}
			return a, nil
		}
	}
	return nil, nil
}

func (s *Server) guestByID(ctx context.Context, vmid int) (*api.PVEVM, error) {
	gs, err := s.guestsFromFacts(ctx)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		if gs[i].VMID == vmid {
			return &gs[i], nil
		}
	}
	return nil, nil
}

// beforePatchAgent starts a snapshot through the node agent that hosts the
// guest. Without an API token there is no vzdump fallback.
func (s *Server) beforePatchAgent(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, now time.Time) (snapOutcome, string, error) {
	if !a.Guest() {
		why := "not mapped to a Proxmox guest"
		if a.PVENote != "" {
			why += ": " + a.PVENote
		}
		return s.snapFallback(ctx, r, h, a, nil, nil, why, false, now)
	}
	g, err := s.guestByID(ctx, a.PVEVMID)
	if err != nil {
		return 0, "", err
	}
	if g == nil {
		return s.snapFallback(ctx, r, h, a, nil, nil, fmt.Sprintf("guest %d is not in the node agents' facts", a.PVEVMID), true, now)
	}
	if g.Lock != "" {
		return s.lockedWait(h, g.Lock, now), "", nil
	}
	na, err := s.nodeAgentFor(ctx, g.Node)
	if err != nil {
		return 0, "", err
	}
	if na == nil {
		return s.snapFallback(ctx, r, h, a, nil, nil, "no MiniRMM agent on node "+g.Node+" to take the snapshot", false, now)
	}
	var taken []pve.Snap
	if prev, err := s.st.ListSnapshots(ctx, a.ID, 200); err == nil {
		for _, p := range prev {
			if p.Kind == "snapshot" && p.State != store.SnapDeleted && p.State != store.SnapFailed {
				taken = append(taken, pve.Snap{Name: p.Name})
			}
		}
	}
	name := pve.SnapName(now.In(time.Local), taken)
	desc := fmt.Sprintf("MiniRMM: before patch run %s (group %s)", r.ID, r.GroupName)
	id, err := s.st.QueueRunJob(ctx, r.ID, na.ID, jobs.TypePVESnapshot,
		map[string]string{api.ParamVMID: strconv.Itoa(g.VMID), api.ParamName: name, api.ParamDesc: desc}, "run:"+r.ID)
	if err != nil {
		return 0, "", err
	}
	sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "snapshot", VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: "job:" + id, State: store.SnapRunning, CreatedAt: now}
	if err := s.st.AddSnapshot(ctx, sn); err != nil {
		return 0, "", err
	}
	h.State, h.SnapID, h.RetryAt, h.Detail = store.HostSnapshotting, sn.ID, time.Time{}, "taking snapshot "+name+" through the agent on "+g.Node
	s.log.Info("snapshot job queued", "run", r.ID, "host", a.ID, "vmid", g.VMID, "node", g.Node, "job", id)
	return snapStarted, "", nil
}

// snapJobStatus reads a pve-snapshot job as a task.
func (s *Server) snapJobStatus(ctx context.Context, sn *store.Snapshot) (pve.Task, error) {
	j, err := s.st.GetJob(ctx, strings.TrimPrefix(sn.UPID, "job:"))
	if err != nil {
		return pve.Task{}, err
	}
	if j.Open() {
		return pve.Task{Running: true}, nil
	}
	if j.Status == api.JobDone {
		return pve.Task{ExitStatus: "OK"}, nil
	}
	return pve.Task{ExitStatus: "pve-snapshot job " + j.Status + ": " + lastLine(j.Output)}, nil
}

// pruneAgent applies retention from MiniRMM's own snapshot records: the
// node agent deletes them (pve-snapshot with action=delete); a record is
// marked deleted when its job reports success.
func (s *Server) pruneAgent(ctx context.Context, a *store.Agent, keep int, maxAge time.Duration, now time.Time) {
	recs, err := s.st.ListSnapshots(ctx, a.ID, 500)
	if err != nil {
		return
	}
	var ours []*store.Snapshot
	for _, sn := range recs {
		if sn.Kind == "snapshot" && sn.State == store.SnapOK && pve.Ours(sn.Name) && sn.VMID == a.PVEVMID {
			ours = append(ours, sn)
		}
	}
	sort.Slice(ours, func(i, j int) bool { return ours[i].CreatedAt.After(ours[j].CreatedAt) })
	g, err := s.guestByID(ctx, a.PVEVMID)
	if err != nil || g == nil {
		return
	}
	na, err := s.nodeAgentFor(ctx, g.Node)
	if err != nil || na == nil {
		return
	}
	if open, _ := s.st.HasOpenJob(ctx, na.ID, jobs.TypePVESnapshot); open {
		return // one at a time per node; the next pass continues
	}
	for i, sn := range ours {
		why := ""
		switch {
		case keep > 0 && i >= keep:
			why = fmt.Sprintf("beyond the newest %d", keep)
		case maxAge > 0 && now.Sub(sn.CreatedAt) > maxAge:
			why = fmt.Sprintf("older than %d days", int(maxAge.Hours()/24))
		default:
			continue
		}
		id, err := s.st.QueueJob(ctx, na.ID, jobs.TypePVESnapshot,
			map[string]string{api.ParamAction: "delete", api.ParamVMID: strconv.Itoa(sn.VMID), api.ParamName: sn.Name}, "system")
		if err != nil {
			s.log.Warn("snapshot retention", "vmid", sn.VMID, "err", err)
			return
		}
		_ = s.st.Audit(ctx, "system", "snapshot.delete", a.ID, fmt.Sprintf("vmid=%d name=%s (%s) job=%s", sn.VMID, sn.Name, why, id), "")
		return // the rest on the next pass
	}
}
