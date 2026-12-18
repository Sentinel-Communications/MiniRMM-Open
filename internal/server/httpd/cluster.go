package httpd

// Milestone 8: the Cluster page, from the facts node agents report.

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type clusterNodeRow struct {
	Name     string
	F        *store.NodeFacts // nil: no agent on this node
	N        api.PVENode
	Agent    *store.Agent
	Online   bool // agent seen recently
	Problems []string
	Warnings []string
	Server   bool
}

type clusterGuestRow struct {
	G        api.PVEVM
	Blockers []string
	Local    int64
	Server   bool
	Host     *store.Agent
}

func (s *Server) handleCluster(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v, err := s.clusterView(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	byID := map[string]*store.Agent{}
	byVMID := map[int]*store.Agent{}
	var nodeAgents, unconfirmed []*store.Agent
	for _, a := range agents {
		byID[a.ID] = a
		if a.Role == api.RolePVENode && !a.Revoked() {
			if v.isStandalone(a.ID) {
				continue
			}
			nodeAgents = append(nodeAgents, a)
			if a.PVEConfirmedAt.IsZero() {
				unconfirmed = append(unconfirmed, a)
			}
		}
		if a.Guest() {
			byVMID[a.PVEVMID] = a
		}
	}
	groups, _ := s.st.ListGroups(ctx)
	var nodeGroup *store.Group
	for i := range groups {
		if groups[i].Builtin == "pve-nodes" {
			nodeGroup = &groups[i]
		}
	}
	var pol store.Policy
	if nodeGroup != nil {
		pol, _ = s.st.GetPolicy(ctx, nodeGroup.ID)
	}
	active, _ := s.st.ActiveRolling(ctx)
	f := v.Latest
	var nodes []clusterNodeRow
	var guests []clusterGuestRow
	topo, guided := "", false
	if f != nil {
		topo, guided = pveroll.Topology(f), pveroll.Guided(f, nodeOptions(pol))
		cpuRisk := map[string]string{} // node → CPURisk for guests there
		for _, n := range f.Nodes {
			cpuRisk[n.Name] = pveroll.CPURisk(v.Cluster.CPUs, n.Name, pveroll.MigrationTargets(f, n.Name))
		}
		for _, n := range f.Nodes {
			row := clusterNodeRow{Name: n.Name, N: n, F: v.ByNode[n.Name], Server: n.Name == v.ServerNode}
			if row.F != nil {
				row.Agent = byID[row.F.AgentID]
				if row.Agent != nil {
					row.Online = time.Since(row.Agent.LastSeen) < s.cfg.OfflineAfter()
				}
				// What a run would say about this node now.
				nf := row.F.Facts
				base, _ := pveroll.TakeBaseline([]*api.PVEFacts{nf})
				p := pveroll.Precheck(nf, n.Name, nodeOptions(pol), v.Cluster, &base)
				row.Problems, row.Warnings = p.Problems, p.Warnings
			}
			nodes = append(nodes, row)
		}
		for _, g := range f.Guests {
			if g.Template {
				continue
			}
			row := clusterGuestRow{G: g, Blockers: pveroll.Blockers(g, cpuRisk[g.Node]), Server: g.VMID == v.Cluster.ServerVMID, Host: byVMID[g.VMID]}
			for _, d := range g.LocalDisks {
				row.Local += d.Size
			}
			guests = append(guests, row)
		}
		sort.Slice(guests, func(i, j int) bool { return guests[i].G.VMID < guests[j].G.VMID })
	}
	pg := s.basePage(r, "cluster")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "cluster", "", struct {
		page
		F          *api.PVEFacts
		Topology   string
		Guided     bool
		Nodes      []clusterNodeRow
		Guests     []clusterGuestRow
		NodeAgents []*store.Agent
		Group      *store.Group
		Policy     store.Policy
		Active     *store.Run
		ServerNode string
		// Agents that say they are Proxmox nodes, not yet confirmed.
		Unconfirmed []*store.Agent
		Reported    map[string]string // agent ID → node name it reports
	}{pg, f, topo, guided, nodes, guests, nodeAgents, nodeGroup, pol, active, v.ServerNode, unconfirmed, s.reportedNodes(ctx, unconfirmed)})
}

// reportedNodes is the node name each unconfirmed agent reports.
func (s *Server) reportedNodes(ctx context.Context, as []*store.Agent) map[string]string {
	out := map[string]string{}
	for _, a := range as {
		if n, err := s.st.ReportedNode(ctx, a.ID); err == nil {
			out[a.ID] = n
		}
	}
	return out
}

// handleConfirmNode: POST /cluster/{id}/confirm. An agent's role is its own
// claim, so its node facts (which drive evacuation plans, guest mapping and
// snapshots) are used only after an admin confirms it is really a node.
func (s *Server) handleConfirmNode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if err := s.st.ConfirmNodeAgent(ctx, id); err != nil {
		redirectFlash(w, r, "/cluster", "That is not an agent reporting the Proxmox node role.")
		return
	}
	user := sessionFrom(r).Username
	node, _ := s.st.ReportedNode(ctx, id)
	s.log.Info("node agent confirmed", "agent", id, "node", node, "by", user)
	_ = s.st.Audit(ctx, user, "node.confirm", id, "node="+node, remoteIP(r))
	redirectFlash(w, r, "/cluster", "Node agent confirmed. Its facts are used from now on.")
}

// handleClusterRefresh: POST /cluster/refresh queues a precheck (fresh
// facts) on every node agent of the cluster.
func (s *Server) handleClusterRefresh(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	v, err := s.clusterView(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	user := sessionFrom(r).Username
	n := 0
	for _, a := range agents {
		if a.Role != api.RolePVENode || a.Revoked() || v.isStandalone(a.ID) {
			continue
		}
		if open, _ := s.st.HasOpenJob(ctx, a.ID, jobs.TypePVEPrecheck); open {
			continue
		}
		if _, err := s.st.QueueJob(ctx, a.ID, jobs.TypePVEPrecheck, map[string]string{api.ParamScope: "full"}, user); err != nil {
			s.pageError(w, r, err)
			return
		}
		n++
	}
	_ = s.st.Audit(ctx, user, "cluster.refresh", "", fmt.Sprintf("prechecks=%d", n), remoteIP(r))
	redirectFlash(w, r, "/cluster", fmt.Sprintf("Precheck queued on %d node%s; this page updates as they report.", n, plural(n)))
}

// handleNodeMaintenance: POST /cluster/{id}/maintenance (action=enable or
// disable) queues pve-maintenance on a node agent. Refused while a rolling
// run is going: the run owns maintenance then.
func (s *Server) handleNodeMaintenance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if err != nil || a.Role != api.RolePVENode || a.Revoked() {
		redirectFlash(w, r, "/cluster", "That is not a Proxmox node agent.")
		return
	}
	act := r.PostFormValue("action")
	if act != "enable" && act != "disable" {
		redirectFlash(w, r, "/cluster", "Unknown action.")
		return
	}
	if run, _ := s.st.ActiveRolling(ctx); run != nil {
		redirectFlash(w, r, "/cluster", "A rolling node update is running; it handles maintenance itself.")
		return
	}
	if open, _ := s.st.HasOpenJob(ctx, a.ID, jobs.TypePVEMaintenance); open {
		redirectFlash(w, r, "/cluster", "A maintenance job is already open on that node.")
		return
	}
	user := sessionFrom(r).Username
	id, err := s.st.QueueJob(ctx, a.ID, jobs.TypePVEMaintenance, map[string]string{api.ParamAction: act}, user)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "node.maintenance", a.ID, "action="+act+" job="+id, remoteIP(r))
	redirectFlash(w, r, "/jobs/"+id, "HA maintenance "+strings.TrimSuffix(act, "e")+"ing queued.")
}
