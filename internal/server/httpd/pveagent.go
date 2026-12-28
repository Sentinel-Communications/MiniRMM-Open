package httpd

// Milestone 8: snapshots through node agents (pve-snapshot jobs) instead of
// a Proxmox API token. Guests are mapped from the facts node agents report.

import (
	"context"
	"errors"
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

// syncByAgents takes a cluster's guests from the last report of its nodes.
func (s *Server) syncByAgents(ctx context.Context, v *clusterView) error {
	if len(v.Nodes) == 0 {
		return errors.New("no node agent there reports, and it has no API token")
	}
	if unread(v.Latest) { // its hosts keep their guests until the next report
		return fmt.Errorf("the agent on %s could not list its guests", v.Latest.Node)
	}
	rows := make([]store.PVEGuest, 0, len(v.Latest.Guests))
	for i := range v.Latest.Guests {
		if g := &v.Latest.Guests[i]; !g.Template {
			rows = append(rows, v.guestRow(g))
		}
	}
	return s.st.ReplaceGuests(ctx, v.C.ID, rows, v.At)
}

// notIt says why a guest is not the host that is mapped to it after all, or
// "": it is asked right before a snapshot.
func (s *Server) notIt(ctx context.Context, a *store.Agent, g store.PVEGuest, now time.Time) (string, error) {
	l, err := s.guestList(ctx, now)
	if err != nil {
		return "", err
	}
	return l.notIt(a, &g), nil
}

// guestByAgents finds a host's guest in the last report of its cluster, and
// the agent on its node (nil: none). why: it can't be used, and whether that
// is a failure.
func (s *Server) guestByAgents(ctx context.Context, a *store.Agent, now time.Time) (g *api.PVEVM, na *store.NodeFacts, why string, failure bool, err error) {
	v, err := s.clusterView(ctx, a.PVECluster)
	if err != nil {
		return nil, nil, "", false, err
	}
	if g, na = v.guest(a.PVEVMID); g == nil {
		return nil, nil, fmt.Sprintf("guest %d is not in the node agents' facts", a.PVEVMID), true, nil
	}
	if why, err = s.notIt(ctx, a, v.guestRow(g), now); err != nil {
		return nil, nil, "", false, err
	} else if why != "" {
		return nil, nil, "not its Proxmox guest: " + why, false, nil
	}
	return g, na, "", false, nil
}

// beforePatchAgent starts a snapshot through the node agent that hosts the
// guest. Without an API token there is no vzdump fallback.
func (s *Server) beforePatchAgent(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, c *store.Cluster, now time.Time) (snapOutcome, string, error) {
	g, na, why, failure, err := s.guestByAgents(ctx, a, now)
	if err != nil {
		return 0, "", err
	}
	if why != "" {
		return s.snapFallback(ctx, r, h, a, nil, nil, why, failure, now)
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
	sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "snapshot", Cluster: c.ID, VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: "job:" + id, State: store.SnapRunning, CreatedAt: now}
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
	return pve.Task{ExitStatus: "pve-snapshot job " + j.Status + ": " + jobProblem("node "+sn.Node, j)}, nil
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
		if sn.Kind == "snapshot" && sn.State == store.SnapOK && pve.Ours(sn.Name) && sn.Cluster == a.PVECluster && sn.VMID == a.PVEVMID {
			ours = append(ours, sn)
		}
	}
	if len(ours) <= keep {
		return
	}
	v, err := s.clusterView(ctx, a.PVECluster)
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
	_, n := v.guest(sn.VMID)
	if n == nil {
		return
	}
	if open, err := s.st.HasOpenJob(ctx, n.AgentID, jobs.TypePVESnapshot); open || err != nil {
		return
	}
	id, err := s.st.QueueJob(ctx, n.AgentID, jobs.TypePVESnapshot,
		map[string]string{api.ParamAction: "delete", api.ParamVMID: strconv.Itoa(sn.VMID), api.ParamName: sn.Name}, "system")
	if err != nil {
		s.log.Warn("snapshot retention", "vmid", sn.VMID, "err", err)
		return
	}
	_ = s.st.Audit(ctx, "system", "snapshot.delete", sn.AgentID, fmt.Sprintf("vmid=%d name=%s (%s) job=%s", sn.VMID, sn.Name, why, id), "")
}
