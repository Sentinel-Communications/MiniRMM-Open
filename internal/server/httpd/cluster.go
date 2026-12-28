package httpd

// The Cluster pages: what the node agents report about each Proxmox cluster
// and standalone machine, or what the API shows of it.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func clusterPath(id int64) string { return fmt.Sprintf("/cluster/%d", id) }

// clusterFromPath finds the cluster a page is about, or answers and returns
// nil.
func (s *Server) clusterFromPath(w http.ResponseWriter, r *http.Request) *clusterView {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	v, err := s.clusterView(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return v
}

// nodeGroup is a tenant's group of the Proxmox nodes, with its policy.
func (s *Server) nodeGroup(ctx context.Context, tenant int64) (*store.Group, store.Policy, error) {
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		return nil, store.Policy{}, err
	}
	i := slices.IndexFunc(groups, func(g store.Group) bool { return g.Builtin == "pve-nodes" && g.Tenant == tenant })
	if i < 0 {
		return nil, store.Policy{}, store.ErrNotFound
	}
	p, err := s.st.GetPolicy(ctx, groups[i].ID)
	return &groups[i], p, err
}

// --- the list ---

// clusterRow is a cluster in a list.
type clusterRow struct {
	C        *store.Cluster
	Nodes    int
	Agents   int
	Versions string
	Guests   int
	Hosts    int        // of them hosts in MiniRMM
	Run      *store.Run // its node update
	Waits    bool       // which waits for its turn
}

func (s *Server) clusterRows(ctx context.Context) ([]clusterRow, error) {
	vs, err := s.clusterViews(ctx)
	if err != nil {
		return nil, err
	}
	guests, hosts, err := s.countGuests(ctx)
	if err != nil {
		return nil, err
	}
	var rows []clusterRow
	for _, v := range vs {
		row := clusterRow{C: v.C, Nodes: max(len(v.C.Members), len(v.Nodes)), Agents: len(v.Nodes), Guests: guests[v.C.ID], Hosts: hosts[v.C.ID]}
		var versions []string
		for _, n := range v.Nodes {
			if n.Facts.Version != "" && !slices.Contains(versions, n.Facts.Version) {
				versions = append(versions, n.Facts.Version)
			}
		}
		slices.Sort(versions)
		row.Versions = strings.Join(versions, ", ")
		if row.Run, row.Waits, err = s.clusterRun(ctx, v.C.ID); err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// clusterRun is the node update of a cluster that is going, or waits for its
// turn.
func (s *Server) clusterRun(ctx context.Context, id int64) (run *store.Run, waits bool, err error) {
	if run, err = s.st.ActiveRolling(ctx, id, false); run != nil || err != nil {
		return run, false, err
	}
	run, err = s.st.ActiveRolling(ctx, id, true)
	return run, run != nil, err
}

// claim is an agent that says it is on a Proxmox node.
type claim struct {
	*store.Agent
	Node string // as it reports
}

// claims are the node agents that no admin has confirmed yet.
func (s *Server) claims(ctx context.Context) ([]claim, error) {
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	var out []claim
	for _, a := range agents {
		if a.Role == api.RolePVENode && !a.Revoked() && a.PVEConfirmedAt.IsZero() {
			node, _ := s.st.ReportedNode(ctx, a.ID)
			out = append(out, claim{a, node})
		}
	}
	return out, nil
}

// handleClusters: GET /cluster lists the clusters; if there is only one, it
// shows that.
func (s *Server) handleClusters(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	vs, err := s.clusterViews(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if len(vs) == 1 {
		s.clusterPage(w, r, vs[0])
		return
	}
	rows, err := s.clusterRows(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	waiting, err := s.claims(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	pg := s.basePage(r, "cluster")
	var g *store.Group
	if si := sessionFrom(r); si.one != 0 || len(si.tenants) == 1 { // else each has its own
		if g, _, err = s.nodeGroup(ctx, cmp.Or(si.one, si.tenants[0].ID)); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.pageError(w, r, err)
			return
		}
	}
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "clusters", "", struct {
		page
		Clusters []clusterRow
		Waiting  []claim
		Group    *store.Group
	}{pg, rows, waiting, g})
}

// --- one cluster ---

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
	if v := s.clusterFromPath(w, r); v != nil {
		s.clusterPage(w, r, v)
	}
}

func (s *Server) clusterPage(w http.ResponseWriter, r *http.Request, v *clusterView) {
	ctx := r.Context()
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	all, err := s.st.ListClusters(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	byID := map[string]*store.Agent{}
	byVMID := map[int]*store.Agent{}
	for _, a := range agents {
		byID[a.ID] = a
		if a.Guest() && a.PVECluster == v.C.ID && !a.Revoked() {
			byVMID[a.PVEVMID] = a
		}
	}
	group, pol, err := s.nodeGroup(ctx, v.C.Tenant)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, err)
		return
	}
	run, waits, err := s.clusterRun(ctx, v.C.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	waiting, err := s.claims(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	f := v.Latest
	var nodes []clusterNodeRow
	var guests []clusterGuestRow
	topo, guided := "", false
	help := nodeJobsHelp{Command: turnOnJobs, Then: "This page shows it within a minute."}
	if f != nil {
		topo, guided = pveroll.Topology(f), pveroll.Guided(f, nodeOptions(pol))
		cpuRisk := map[string]string{} // node → CPURisk for guests there
		addNode := func(n api.PVENode) {
			row := clusterNodeRow{Name: n.Name, N: n, F: v.ByNode[n.Name], Server: n.Name == v.ServerNode}
			if row.F != nil {
				if row.Agent = byID[row.F.AgentID]; row.Agent != nil {
					row.Online = time.Since(row.Agent.LastSeen) < s.cfg.OfflineAfter()
				}
				// What a run would say about this node now.
				nf := row.F.Facts
				base, _ := pveroll.TakeBaseline([]*api.PVEFacts{nf})
				p := pveroll.Precheck(nf, n.Name, nodeOptions(pol), v.Cluster, &base)
				row.Problems, row.Warnings = p.Problems, p.Warnings
				switch nf.NodeJobs {
				case api.NodeJobsOff:
					row.Problems = append([]string{"it doesn't accept node jobs"}, row.Problems...)
					help.Nodes = append(help.Nodes, n.Name)
				case "":
					row.Warnings = append(row.Warnings, "its agent is too old to say whether it accepts node jobs")
				}
			}
			nodes = append(nodes, row)
		}
		for _, n := range f.Nodes {
			if f.Cluster != "" {
				cpuRisk[n.Name] = pveroll.CPURisk(v.Cluster.CPUs, n.Name, pveroll.MigrationTargets(f, n.Name))
			}
			addNode(n)
		}
		for _, n := range v.Nodes {
			if !listsNode(f, n.Node) { // it couldn't read the list
				a := byID[n.AgentID]
				addNode(api.PVENode{Name: n.Node, Online: a != nil && time.Since(a.LastSeen) < s.cfg.OfflineAfter()})
			}
		}
		for _, g := range f.Guests {
			if g.Template {
				continue
			}
			row := clusterGuestRow{G: g, Blockers: pveroll.Blockers(g, cpuRisk[g.Node]), Host: byVMID[g.VMID],
				Server: g.VMID == v.Cluster.ServerVMID && g.Node == v.ServerNode}
			for _, d := range g.LocalDisks {
				row.Local += d.Size
			}
			guests = append(guests, row)
		}
	} else {
		gs, err := s.st.ListGuests(ctx)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		for _, g := range gs {
			if g.Cluster == v.C.ID {
				guests = append(guests, clusterGuestRow{Host: byVMID[g.VMID],
					G: api.PVEVM{VMID: g.VMID, Type: g.Type, Name: g.Name, Node: g.Node, Status: g.Status, Lock: g.Lock}})
			}
		}
	}
	sort.SliceStable(guests, func(i, j int) bool { return guests[i].G.VMID < guests[j].G.VMID })
	pg := s.basePage(r, "cluster")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "cluster", "", struct {
		page
		C        *store.Cluster
		F        *api.PVEFacts // nil: no node agent reports
		Topology string
		Guided   bool
		Nodes    []clusterNodeRow
		Guests   []clusterGuestRow
		Group    *store.Group
		Policy   store.Policy
		Run      *store.Run
		Waits    bool // for its turn
		Waiting  []claim
		Several  bool
		Replaced []*store.NodeFacts // old entries of nodes
		JobsOff  nodeJobsHelp
	}{pg, v.C, f, topo, guided, nodes, guests, group, pol, run, waits, waiting, len(all) > 1, v.replaced, help})
}

// handleConfirmNode: POST /hosts/{id}/node/confirm. An agent's role is its
// own claim, so its node facts (which drive evacuation plans, guest mapping
// and snapshots) are used only after an admin confirms it is really a node.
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
	if err := s.sortNodes(ctx); err != nil {
		s.pageError(w, r, err)
		return
	}
	vs, err := s.clusterViews(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	v := viewOfNode(vs, id)
	if v == nil {
		redirectFlash(w, r, "/cluster", "Node agent confirmed. Its facts are used as soon as it reports.")
		return
	}
	msg := fmt.Sprintf("Node agent confirmed: %s is in the cluster %s.", node, v.C.Title())
	if v.C.Alone {
		msg = fmt.Sprintf("Node agent confirmed: %s is a standalone machine.", node)
	}
	if _, pol, err := s.nodeGroup(ctx, v.C.Tenant); err == nil && pol.Exists && pol.Enabled && pol.Days != 0 {
		msg += map[bool]string{true: " The scheduled node updates include it; its settings turn that off.",
			false: " The scheduled node updates leave it out, as its settings say."}[v.C.Updates]
	}
	redirectFlash(w, r, clusterPath(v.C.ID), msg+" "+s.syncNow(ctx, v.C.ID))
}

// handleClusterRefresh: POST /cluster/{id}/refresh queues a precheck (fresh
// facts) on every node agent of the cluster.
func (s *Server) handleClusterRefresh(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	ctx := r.Context()
	user := sessionFrom(r).Username
	n := 0
	for _, nf := range v.Nodes {
		if _, err := s.st.QueueOnly(ctx, nf.AgentID, jobs.TypePVEPrecheck, map[string]string{api.ParamScope: "full"}, user); errors.Is(err, store.ErrExists) {
			continue
		} else if err != nil {
			s.pageError(w, r, err)
			return
		}
		n++
	}
	_ = s.st.Audit(ctx, user, "cluster.refresh", "", fmt.Sprintf("cluster=%q prechecks=%d", v.C.Title(), n), remoteIP(r))
	redirectFlash(w, r, clusterPath(v.C.ID), fmt.Sprintf("Precheck queued on %d node%s; this page updates as they report.", n, plural(n)))
}

// handleClusterUpdate: POST /cluster/{id}/update starts a rolling update of
// this cluster only.
func (s *Server) handleClusterUpdate(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	g, p, err := s.nodeGroup(r.Context(), v.C.Tenant)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.startNodeRuns(w, r, *g, p, v.C.ID, clusterPath(v.C.ID))
}

// startNodeRuns starts rolling updates by hand. s.runMu is held.
func (s *Server) startNodeRuns(w http.ResponseWriter, r *http.Request, g store.Group, p store.Policy, only int64, back string) {
	runs, refusal, err := s.startRolling(r.Context(), g, p, "manual", sessionFrom(r).Username, time.Now(), only)
	switch {
	case err != nil:
		s.pageError(w, r, err)
	case refusal != "" && len(runs) > 0:
		redirectFlash(w, r, "/runs/"+runs[0].ID, "Not started: "+refusal+".")
	case refusal != "":
		redirectFlash(w, r, back, "Not started: "+refusal+".")
	case len(runs) == 1:
		redirectFlash(w, r, "/runs/"+runs[0].ID, "Rolling node update started.")
	default:
		var names []string
		for _, run := range runs {
			names = append(names, run.About)
		}
		redirectFlash(w, r, "/runs/"+runs[0].ID, fmt.Sprintf("Rolling node updates started, one after the other: %s.", strings.Join(names, ", ")))
	}
}

// handleNodeMaintenance: POST /hosts/{id}/node/maintenance (action=enable or
// disable) queues pve-maintenance on a node agent. Refused while a rolling
// run is going there: the run owns maintenance then.
func (s *Server) handleNodeMaintenance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if err != nil || a.Role != api.RolePVENode || a.Revoked() {
		redirectFlash(w, r, "/cluster", "That is not a Proxmox node agent.")
		return
	}
	cluster, err := s.st.NodeCluster(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/cluster"
	if cluster != 0 {
		back = clusterPath(cluster)
	}
	act := r.PostFormValue("action")
	if act != "enable" && act != "disable" {
		redirectFlash(w, r, back, "Unknown action.")
		return
	}
	if run, err := s.st.ActiveRolling(ctx, cluster, false); err != nil {
		s.pageError(w, r, err)
		return
	} else if run != nil {
		redirectFlash(w, r, back, "A rolling node update is running; it handles maintenance itself.")
		return
	}
	user := sessionFrom(r).Username
	id, err := s.st.QueueOnly(ctx, a.ID, jobs.TypePVEMaintenance, map[string]string{api.ParamAction: act}, user)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, back, "A maintenance job is already open on that node.")
		return
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "node.maintenance", a.ID, "action="+act+" job="+id, remoteIP(r))
	redirectFlash(w, r, "/jobs/"+id, "HA maintenance "+strings.TrimSuffix(act, "e")+"ing queued.")
}
