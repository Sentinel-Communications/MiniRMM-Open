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

// syncFromFacts maps hosts to guests from node facts.
func (s *Server) syncFromFacts(ctx context.Context, now time.Time) error {
	v, err := s.clusterView(ctx)
	if err != nil {
		return err
	}
	return s.syncFromView(ctx, v, now)
}

func (s *Server) syncFromView(ctx context.Context, v *clusterView, now time.Time) error {
	if v.Latest == nil || v.Latest.Guests == nil || v.missing != "" {
		msg := "no Proxmox node agent has reported yet"
		if v.missing != "" { // its hosts keep their guests until it reports again
			msg = "the agent on " + v.missing + " could not list its guests"
		}
		s.saveSync(ctx, pveSync{At: now, Error: msg})
		return nil
	}
	rows := make([]store.PVEGuest, 0, len(v.Latest.Guests))
	for _, g := range v.Latest.Guests {
		if g.Template {
			continue
		}
		rows = append(rows, guestRow(&g))
	}
	if err := s.st.ReplaceGuests(ctx, rows, now); err != nil {
		return err
	}
	mapped, err := s.mapAgents(ctx, rows, v.left)
	if err != nil {
		return err
	}
	s.saveSync(ctx, pveSync{At: now, Guests: len(rows), Mapped: mapped})
	return nil
}

func guestRow(g *api.PVEVM) store.PVEGuest {
	return store.PVEGuest{VMID: g.VMID, Node: g.Node, Type: g.Type, Name: g.Name, Status: g.Status, UUID: g.UUID, MACs: g.MACs, Lock: g.Lock}
}

func (s *Server) pveAgentOnce(ctx context.Context, c *pveSettings, now time.Time) {
	v, err := s.clusterView(ctx)
	if err == nil {
		err = s.syncFromView(ctx, v, now)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("proxmox sync from node facts failed", "err", err)
		}
		return
	}
	// Whichever guest a host is mapped to by now, if any: a snapshot that
	// nobody deletes fills up the storage.
	old, err := s.st.SnapshotsBefore(ctx, now.Add(-time.Duration(c.RetentionDays)*24*time.Hour))
	if err != nil {
		s.log.Warn("snapshot retention", "err", err)
		return
	}
	for _, sn := range old {
		if pve.Ours(sn.Name) {
			s.dropSnapshot(ctx, v, sn, fmt.Sprintf("older than %d days", c.RetentionDays))
		}
	}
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
	v, err := s.clusterView(ctx)
	if err != nil {
		return 0, "", err
	}
	g, na := v.guest(a.PVEVMID)
	if g == nil {
		return s.snapFallback(ctx, r, h, a, nil, nil, fmt.Sprintf("guest %d is not in the node agents' facts", a.PVEVMID), true, now)
	}
	if why := v.otherMachine(a, g); why != "" {
		return s.snapFallback(ctx, r, h, a, nil, nil, "not its Proxmox guest: "+why, false, now)
	}
	if g.Lock != "" {
		return s.lockedWait(h, g.Lock, now), "", nil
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
	id, err := s.st.QueueRunJob(ctx, r.ID, na.AgentID, jobs.TypePVESnapshot,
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

// pruneAgent deletes a guest's snapshots beyond the newest keep.
func (s *Server) pruneAgent(ctx context.Context, a *store.Agent, keep int) {
	if keep <= 0 {
		return
	}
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
	if len(ours) <= keep {
		return
	}
	v, err := s.clusterView(ctx)
	if err != nil {
		return
	}
	sort.Slice(ours, func(i, j int) bool { return ours[i].CreatedAt.After(ours[j].CreatedAt) })
	for _, sn := range ours[keep:] {
		s.dropSnapshot(ctx, v, sn, fmt.Sprintf("beyond the newest %d", keep))
	}
}

// dropSnapshot has a node agent delete one of MiniRMM's snapshots
// (pve-snapshot with action=delete), one at a time per node: the next pass
// goes on. Its record is marked deleted when the job reports success.
func (s *Server) dropSnapshot(ctx context.Context, v *clusterView, sn *store.Snapshot, why string) {
	takenBy := ""
	if id, ok := strings.CutPrefix(sn.UPID, "job:"); ok {
		if j, err := s.st.GetJob(ctx, id); err == nil {
			takenBy = j.AgentID
		}
	}
	node := v.snapshotAgent(sn, takenBy)
	if node == "" {
		return
	}
	if open, err := s.st.HasOpenJob(ctx, node, jobs.TypePVESnapshot); open || err != nil {
		return
	}
	id, err := s.st.QueueJob(ctx, node, jobs.TypePVESnapshot,
		map[string]string{api.ParamAction: "delete", api.ParamVMID: strconv.Itoa(sn.VMID), api.ParamName: sn.Name}, "system")
	if err != nil {
		s.log.Warn("snapshot retention", "vmid", sn.VMID, "err", err)
		return
	}
	_ = s.st.Audit(ctx, "system", "snapshot.delete", sn.AgentID, fmt.Sprintf("vmid=%d name=%s (%s) job=%s", sn.VMID, sn.Name, why, id), "")
}
