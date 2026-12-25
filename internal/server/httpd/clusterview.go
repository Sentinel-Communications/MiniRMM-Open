package httpd

// Which Proxmox nodes belong together. Every cluster has its own guests,
// and so has every standalone machine; their numbers repeat, and hosts,
// guests and snapshots are stored by number alone. So MiniRMM works with one
// cluster, or with the standalone machines where there is none, and only
// watches every other node.

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// clusterSilent is how long nobody in a cluster may report before MiniRMM
// works with the next one.
const clusterSilent = 7 * 24 * time.Hour

func silent(n *store.NodeFacts, now time.Time) bool { return now.Sub(n.UpdatedAt) > clusterSilent }

// pveCluster is one cluster as its node agents report it.
type pveCluster struct {
	ID       string             // "" while no agent sends it
	Name     string             // from the freshest report
	Label    string             // what to call it beside the one MiniRMM works with
	Nodes    []*store.NodeFacts // one per node, by node name
	latest   *api.PVEFacts      // see findLatest
	replaced []*store.NodeFacts // old entries of nodes that were enrolled again
	seq      int                // of the agent that was confirmed first
}

func (c *pveCluster) hasAgent(id string) bool {
	return hasAgent(c.Nodes, id) || hasAgent(c.replaced, id)
}

func hasAgent(l []*store.NodeFacts, id string) bool {
	return slices.ContainsFunc(l, func(n *store.NodeFacts) bool { return n.AgentID == id })
}

func listsNode(f *api.PVEFacts, node string) bool {
	return slices.ContainsFunc(f.Nodes, func(n api.PVENode) bool { return n.Name == node })
}

// sameMachineID reports whether two entries are of the same installation.
func sameMachineID(a, b *store.NodeFacts) bool {
	return a.MachineID != "" && a.MachineID == b.MachineID
}

// sameNode reports whether two entries count as one node that was enrolled
// again: the same installation, or a node of that name that stopped
// reporting (installed anew, or another machine that is off).
func sameNode(a, b *store.NodeFacts) bool {
	return a.Node == b.Node && (sameMachineID(a, b) || a.UpdatedAt.Sub(b.UpdatedAt).Abs() > time.Hour)
}

// newest keeps one entry per node, the one that reported last.
func newest(nf []*store.NodeFacts, same func(a, b *store.NodeFacts) bool) (keep, old []*store.NodeFacts) {
	for _, n := range nf {
		i := slices.IndexFunc(keep, func(k *store.NodeFacts) bool { return same(k, n) })
		switch {
		case i < 0:
			keep = append(keep, n)
		case n.UpdatedAt.Before(keep[i].UpdatedAt):
			old = append(old, n)
		default:
			old = append(old, keep[i])
			keep[i] = n
		}
	}
	return keep, old
}

// findClusters sorts node agents into clusters, in the order they were
// confirmed, and machines on their own.
func findClusters(nf []*store.NodeFacts) (clusters []*pveCluster, alone []*store.NodeFacts) {
	// find returns the cluster that fits, or nil if none does or several do.
	find := func(fits func(c *pveCluster) bool) *pveCluster {
		var found *pveCluster
		for _, c := range clusters {
			if fits(c) {
				if found != nil {
					return nil
				}
				found = c
			}
		}
		return found
	}
	member := func(c *pveCluster, ok func(n *store.NodeFacts) bool) bool {
		return slices.ContainsFunc(c.Nodes, func(n *store.NodeFacts) bool { return n.Cluster != "" && ok(n) })
	}
	add := func(c *pveCluster, n *store.NodeFacts) {
		if c == nil {
			c = &pveCluster{ID: n.Facts.ClusterID}
			clusters = append(clusters, c)
		}
		c.Nodes = append(c.Nodes, n)
	}
	for _, n := range nf {
		if id := n.Facts.ClusterID; n.Cluster != "" && id != "" {
			add(find(func(c *pveCluster) bool { return c.ID == id }), n)
		}
	}
	// Agents of older versions send no ID: the names decide.
	for _, n := range nf {
		if n.Cluster != "" && n.Facts.ClusterID == "" {
			add(find(func(c *pveCluster) bool {
				return member(c, func(m *store.NodeFacts) bool {
					return m.Cluster == n.Cluster && (listsNode(m.Facts, n.Node) || listsNode(n.Facts, m.Node))
				}) && !member(c, func(m *store.NodeFacts) bool { return m.Node == n.Node && !sameNode(m, n) })
			}), n)
		}
	}
	// A machine that says it is in no cluster belongs to the one that counts
	// it as a member, unless their IDs say otherwise.
	for _, n := range nf {
		if n.Cluster != "" {
			continue
		}
		c := find(func(c *pveCluster) bool {
			id := n.Facts.ClusterID
			return (id == "" || c.ID == "" || id == c.ID) &&
				member(c, func(m *store.NodeFacts) bool { return listsNode(m.Facts, n.Node) })
		})
		if c == nil {
			alone = append(alone, n)
		} else {
			add(c, n)
		}
	}
	for _, c := range clusters {
		slices.SortFunc(c.Nodes, func(a, b *store.NodeFacts) int { return a.Seq - b.Seq })
		c.seq = c.Nodes[0].Seq
		c.Nodes, c.replaced = newest(c.Nodes, func(a, b *store.NodeFacts) bool { return a.Node == b.Node })
		c.findLatest()
		byName(c.Nodes)
	}
	slices.SortFunc(clusters, func(a, b *pveCluster) int { return a.seq - b.seq })
	return clusters, alone
}

// findLatest picks the report that stands for the cluster: the freshest, but
// one that names the cluster and lists its guests, if there is any.
func (c *pveCluster) findLatest() {
	rank := func(n *store.NodeFacts) int {
		r := 0
		if n.Cluster != "" {
			r += 2
		}
		if !unread(n.Facts) {
			r++
		}
		return r
	}
	c.latest = slices.MaxFunc(c.Nodes, func(a, b *store.NodeFacts) int {
		return cmp.Or(rank(a)-rank(b), a.Facts.CollectedAt.Compare(b.Facts.CollectedAt))
	}).Facts
	c.Name = c.latest.Cluster
}

// unread reports whether an agent could not list the guests, say because its
// node had just started.
func unread(f *api.PVEFacts) bool { return f.Guests == nil && len(f.Errors) > 0 }

func byName(l []*store.NodeFacts) {
	slices.SortFunc(l, func(a, b *store.NodeFacts) int { return cmp.Or(strings.Compare(a.Node, b.Node), a.Seq-b.Seq) })
}

// clusterView is what the server knows from its node agents about the
// cluster it works with; without a cluster, about every standalone machine.
type clusterView struct {
	Nodes      []*store.NodeFacts // one per node, by node name
	Standalone []*store.NodeFacts // machines beside the cluster: only watched
	Others     []*pveCluster      // other clusters: only watched
	ByNode     map[string]*store.NodeFacts
	Latest     *api.PVEFacts // the freshest facts; of standalone machines: put together
	Cluster    pveroll.Cluster
	ServerNode string // the node with the MiniRMM server's guest

	serverAgent string                   // the agent on it, if any
	replaced    []*store.NodeFacts       // old entries of nodes, see sameNode
	on          map[int]*store.NodeFacts // guest → the agent on its node (nil: none)
	left        []leftGuest
	missing     string        // a standalone machine whose guests are not known now
	places      []*pveCluster // every cluster and every other machine, this one first
}

func (s *Server) clusterView(ctx context.Context) (*clusterView, error) {
	return s.clusterViewOf(ctx, "")
}

// clusterViewOf is the view of the cluster that a node agent is in: a
// rolling update goes on with the one it was started in.
func (s *Server) clusterViewOf(ctx context.Context, agentID string) (*clusterView, error) {
	nf, err := s.st.ListNodeFacts(ctx)
	if err != nil {
		return nil, err
	}
	return newClusterView(nf, agentID, s.serverMACs(), time.Now()), nil
}

func newClusterView(nf []*store.NodeFacts, agentID string, serverMACs []string, now time.Time) *clusterView {
	nf = slices.Clone(nf)
	slices.SortFunc(nf, func(a, b *store.NodeFacts) int { return a.Seq - b.Seq })
	clusters, alone := findClusters(nf)
	alone, old := newest(alone, sameNode)
	v := &clusterView{replaced: old, ByNode: map[string]*store.NodeFacts{}, on: map[int]*store.NodeFacts{},
		Cluster: pveroll.Cluster{Versions: map[string]string{}, CPUs: map[string]string{}, Agents: map[string]bool{}, Members: map[string]bool{}}}
	if len(clusters) == 0 {
		v.useMachines(alone, serverMACs, now)
	} else {
		// The cluster confirmed first, not the one that happened to report
		// last: which one it is must not change by itself.
		rank := func(c *pveCluster) int {
			switch {
			case c.hasAgent(agentID):
				return 0
			case slices.ContainsFunc(c.Nodes, func(n *store.NodeFacts) bool { return !silent(n, now) }):
				return 1
			}
			return 2
		}
		slices.SortStableFunc(clusters, func(a, b *pveCluster) int { return rank(a) - rank(b) })
		v.useCluster(clusters[0], serverMACs)
		v.Others, v.Standalone = clusters[1:], alone
		v.leaveOut()
	}
	v.places = clusters
	for i, n := range slices.Concat(alone, old) {
		if i < len(alone) || !slices.ContainsFunc(alone, func(m *store.NodeFacts) bool { return sameMachineID(m, n) }) {
			v.places = append(v.places, &pveCluster{Nodes: []*store.NodeFacts{n}, latest: n.Facts})
		}
	}
	for _, n := range v.Nodes {
		v.Cluster.Versions[n.Node] = n.Facts.Version
		v.Cluster.CPUs[n.Node] = n.Facts.CPUModel
		v.Cluster.Agents[n.Node] = true
	}
	return v
}

func (v *clusterView) useCluster(c *pveCluster, serverMACs []string) {
	v.Nodes, v.Latest = c.Nodes, c.latest
	v.replaced = append(v.replaced, c.replaced...)
	for _, n := range v.Nodes {
		v.ByNode[n.Node] = n
		if n.Cluster != "" {
			for _, m := range n.Facts.Nodes {
				v.Cluster.Members[m.Name] = true
			}
		}
	}
	for _, g := range v.Latest.Guests {
		v.on[g.VMID] = v.ByNode[g.Node]
	}
	v.Cluster.ServerVMID, v.ServerNode = pveroll.ServerGuest(v.Latest, serverMACs)
	if n := v.ByNode[v.ServerNode]; n != nil {
		v.serverAgent = n.AgentID
	}
}

// useMachines makes one list of what standalone machines report. A guest
// number that several of them use belongs to the machine confirmed first;
// if one is a copy of the other, to the one that runs.
func (v *clusterView) useMachines(ms []*store.NodeFacts, serverMACs []string, now time.Time) {
	var gone []*store.NodeFacts
	for _, n := range ms {
		if silent(n, now) {
			gone = append(gone, n)
			continue
		}
		v.Nodes = append(v.Nodes, n)
		if unread(n.Facts) {
			v.missing = n.Node
		}
	}
	v.Nodes = append(v.Nodes, gone...)
	at := map[int]int{} // guest → its place in the list
	for _, n := range v.Nodes {
		if v.ByNode[n.Node] == nil {
			v.ByNode[n.Node] = n
		}
		if v.Latest == nil {
			f := *n.Facts
			f.Nodes, f.Guests, f.Storages, f.HAResources = nil, nil, nil, nil
			v.Latest = &f
		}
		f := v.Latest
		if n.Facts.CollectedAt.After(f.CollectedAt) {
			f.CollectedAt = n.Facts.CollectedAt
		}
		if f.Ceph == nil {
			f.Ceph = n.Facts.Ceph
		}
		f.Nodes = append(f.Nodes, n.Facts.Nodes...)
		f.Storages = append(f.Storages, n.Facts.Storages...)
		f.HAResources = append(f.HAResources, n.Facts.HAResources...)
		for _, g := range n.Facts.Guests {
			i, taken := at[g.VMID]
			if !taken {
				at[g.VMID], v.on[g.VMID] = len(f.Guests), n
				f.Guests = append(f.Guests, g)
				continue
			}
			if u := &f.Guests[i]; g.Status == "running" && u.Status != "running" && sameMachine(u.UUID, u.MACs, g.UUID, g.MACs) {
				*u, g = g, *u
				v.on[g.VMID] = n
			}
			v.left = append(v.left, leftGuest{PVEVM: g, usedBy: v.on[g.VMID].Node})
		}
	}
	// The server's own guest, even if its number belongs to another one.
	for _, n := range v.Nodes {
		id, node := pveroll.ServerGuest(n.Facts, serverMACs)
		if id > 0 && (v.serverAgent == "" || v.on[id] == n) {
			v.Cluster.ServerVMID, v.ServerNode, v.serverAgent = id, node, n.AgentID
		}
	}
	byName(v.Nodes)
}

// leaveOut notes the guests of other clusters and of the machines beside
// the cluster.
func (v *clusterView) leaveOut() {
	for _, c := range v.Others {
		v.replaced = append(v.replaced, c.replaced...)
		c.Label = "the cluster " + c.Name
		if c.Name == v.Latest.Cluster {
			c.Label = "another cluster called " + c.Name
		}
		for _, g := range c.latest.Guests {
			v.left = append(v.left, leftGuest{PVEVM: g, cluster: c.Label})
		}
	}
	for _, n := range v.Standalone {
		for _, g := range n.Facts.Guests {
			v.left = append(v.left, leftGuest{PVEVM: g})
		}
	}
}

// isStandalone reports whether an agent is on a Proxmox machine beside the
// cluster.
func (v *clusterView) isStandalone(agentID string) bool { return hasAgent(v.Standalone, agentID) }

// otherCluster is the cluster an agent's node is in, if MiniRMM only
// watches that one, or nil.
func (v *clusterView) otherCluster(agentID string) *pveCluster {
	for _, c := range v.Others {
		if c.hasAgent(agentID) {
			return c
		}
	}
	return nil
}

// apart reports whether MiniRMM leaves an agent's node alone.
func (v *clusterView) apart(agentID string) bool {
	return v.isStandalone(agentID) || v.otherCluster(agentID) != nil || v.isReplaced(agentID)
}

// isReplaced reports whether MiniRMM uses another entry for an agent's node.
func (v *clusterView) isReplaced(agentID string) bool { return hasAgent(v.replaced, agentID) }

// guest finds a guest by its number, and the agent on its node (nil: there
// is none).
func (v *clusterView) guest(vmid int) (*api.PVEVM, *store.NodeFacts) {
	if v.Latest != nil {
		for i := range v.Latest.Guests {
			if g := &v.Latest.Guests[i]; g.VMID == vmid {
				return g, v.on[vmid]
			}
		}
	}
	return nil, nil
}

// otherMachine says why the guest with a host's number is not that host
// after all, or "" if it is, as far as one can tell.
func (v *clusterView) otherMachine(a *store.Agent, g *api.PVEVM) string {
	same := sameMachine(a.SMBIOSUUID, a.MACs, g.UUID, g.MACs)
	if same && g.Status == "running" {
		return ""
	}
	if why := newLeftOut(v.left).why(a, guestRow(g)); why != "" || same {
		return why
	}
	if a.PVEMap != store.MapManual && (a.SMBIOSUUID != "" && g.UUID != "" || len(a.MACs) > 0 && len(g.MACs) > 0) {
		return fmt.Sprintf("guest %d on %s has neither this host's SMBIOS UUID nor one of its MAC addresses any more", g.VMID, g.Node)
	}
	return ""
}

// sameMachine reports whether two hosts or guests have the SMBIOS UUID or a
// MAC address in common.
func sameMachine(uuid1 string, macs1 []string, uuid2 string, macs2 []string) bool {
	if uuid1 != "" && strings.EqualFold(uuid1, uuid2) {
		return true
	}
	return slices.ContainsFunc(macs1, func(a string) bool {
		return slices.ContainsFunc(macs2, func(b string) bool { return strings.EqualFold(a, b) })
	})
}

// leftGuest is a guest MiniRMM knows of but does not work with: one in
// another cluster, one on a machine beside the cluster, or one whose number
// belongs to another standalone machine's guest.
type leftGuest struct {
	api.PVEVM
	cluster string // its label
	usedBy  string // the other machine
}

func (g leftGuest) why() string {
	at := fmt.Sprintf("it is guest %d on %s", g.VMID, g.Node)
	switch {
	case g.usedBy != "":
		return fmt.Sprintf("%s, but %s has a guest %d too: MiniRMM can use only one of them", at, g.usedBy, g.VMID)
	case g.cluster != "":
		return at + " in " + g.cluster + ", which MiniRMM only watches"
	}
	return at + ", a machine outside the cluster, which MiniRMM only watches"
}

// leftOut finds hosts among the guests MiniRMM does not work with.
type leftOut struct{ uuid, mac map[string]*leftGuest }

func newLeftOut(left []leftGuest) leftOut {
	l := leftOut{map[string]*leftGuest{}, map[string]*leftGuest{}}
	for i := range left {
		g := &left[i]
		if g.UUID != "" {
			l.uuid[strings.ToLower(g.UUID)] = g
		}
		for _, m := range g.MACs {
			l.mac[strings.ToLower(m)] = g
		}
	}
	return l
}

// why says which of these guests a host is, rather than the guest it is
// matched to, or "". If both are the same (a copy for emergencies, say), the
// one that runs is the host.
func (l leftOut) why(a *store.Agent, matched store.PVEGuest) string {
	g := l.uuid[strings.ToLower(a.SMBIOSUUID)]
	for i := 0; g == nil && i < len(a.MACs); i++ {
		g = l.mac[strings.ToLower(a.MACs[i])]
	}
	if g == nil || sameMachine(a.SMBIOSUUID, a.MACs, matched.UUID, matched.MACs) && (matched.Status == "running" || g.Status != "running") {
		return ""
	}
	return g.why()
}

// snapshotAgent is the agent that can delete one of MiniRMM's snapshots, or
// "". It goes by where the snapshot was taken, as the guest's number may mean
// another one here: by the agent that took it, else by the node's name.
func (v *clusterView) snapshotAgent(sn *store.Snapshot, takenBy string) string {
	in := func(c *pveCluster) string {
		for i := range c.latest.Guests {
			if g := &c.latest.Guests[i]; g.VMID == sn.VMID {
				for _, n := range c.Nodes {
					if n.Node == g.Node {
						return n.AgentID
					}
				}
			}
		}
		return ""
	}
	for _, c := range v.places {
		if c.hasAgent(takenBy) {
			return in(c)
		}
	}
	known := false
	for _, c := range v.places {
		if listsNode(c.latest, sn.Node) {
			known = true
			if id := in(c); id != "" {
				return id
			}
		}
	}
	if _, n := v.guest(sn.VMID); !known && n != nil {
		return n.AgentID
	}
	return ""
}
