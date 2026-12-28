package httpd

// Which Proxmox nodes belong together. Every cluster has its own guests, and
// so has every standalone machine, and their numbers repeat. So each is an
// entry of its own (store.Cluster), and nothing is looked up by a guest's
// number alone. This file sorts the node agents into these entries, by what
// they report, and puts together what is known of each.

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// pveCluster is one cluster, or one standalone machine, as its node agents
// report it.
type pveCluster struct {
	ID       string // "" while no agent sends it
	Name     string // from the freshest report; of a standalone machine its node's
	Alone    bool
	Nodes    []*store.NodeFacts // one per node, by node name
	latest   *api.PVEFacts      // the report that stands for it, see settle
	at       time.Time          // when that came
	replaced []*store.NodeFacts // old entries of nodes that were enrolled again
	seq      int                // of the agent that was confirmed first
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

// sameNode reports whether two entries of a cluster count as one node that
// was enrolled again: the same installation, or a node of that name that
// stopped reporting (installed anew).
func sameNode(a, b *store.NodeFacts) bool {
	return a.Node == b.Node && (sameMachineID(a, b) || a.UpdatedAt.Sub(b.UpdatedAt).Abs() > time.Hour)
}

// sameStandalone is that for standalone machines. Half of them are called
// "pve", so a name says nothing, not even if one of the two is off.
func sameStandalone(a, b *store.NodeFacts) bool {
	return a.Node == b.Node && (sameMachineID(a, b) || a.Facts.ClusterID != "" && a.Facts.ClusterID == b.Facts.ClusterID)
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

// findClusters sorts node agents into clusters and standalone machines, in
// the order they were confirmed.
func findClusters(nf []*store.NodeFacts) []*pveCluster {
	var clusters []*pveCluster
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
			// A node that was separated keeps the certificate, and may be in
			// another cluster now. Two names are one cluster only while it
			// is renamed: then the nodes list each other.
			add(find(func(c *pveCluster) bool {
				return c.ID == id && member(c, func(m *store.NodeFacts) bool {
					return m.Cluster == n.Cluster || listsNode(m.Facts, n.Node) && listsNode(n.Facts, m.Node)
				})
			}), n)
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
	var alone []*pveCluster
	for _, n := range nf {
		if n.Cluster != "" {
			continue
		}
		c := find(func(c *pveCluster) bool {
			id := n.Facts.ClusterID
			return (id == "" || c.ID == "" || id == c.ID) &&
				member(c, func(m *store.NodeFacts) bool { return listsNode(m.Facts, n.Node) })
		})
		if c != nil {
			add(c, n)
			continue
		}
		i := slices.IndexFunc(alone, func(c *pveCluster) bool {
			return slices.ContainsFunc(c.Nodes, func(m *store.NodeFacts) bool { return sameStandalone(m, n) })
		})
		if i < 0 {
			i, alone = len(alone), append(alone, &pveCluster{Alone: true})
		}
		alone[i].Nodes = append(alone[i].Nodes, n)
		alone[i].ID = cmp.Or(n.Facts.ClusterID, alone[i].ID)
	}
	clusters = append(clusters, alone...)
	for _, c := range clusters {
		c.settle()
	}
	slices.SortFunc(clusters, func(a, b *pveCluster) int { return a.seq - b.seq })
	return clusters
}

// settle picks the entry that counts for every node, and the report that
// stands for the cluster: the freshest, but one that names the cluster and
// lists its guests, if there is any.
func (c *pveCluster) settle() {
	slices.SortFunc(c.Nodes, func(a, b *store.NodeFacts) int { return a.Seq - b.Seq })
	c.seq = c.Nodes[0].Seq
	c.Nodes, c.replaced = newest(c.Nodes, func(a, b *store.NodeFacts) bool { return a.Node == b.Node })
	slices.SortFunc(c.Nodes, func(a, b *store.NodeFacts) int { return strings.Compare(a.Node, b.Node) })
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
	best := slices.MaxFunc(c.Nodes, func(a, b *store.NodeFacts) int {
		return cmp.Or(rank(a)-rank(b), a.Facts.CollectedAt.Compare(b.Facts.CollectedAt))
	})
	c.latest, c.at, c.Name = best.Facts, best.UpdatedAt, best.Facts.Cluster
	if c.Alone {
		c.Name = best.Node
	}
}

// members are the names of its nodes.
func (c *pveCluster) members() []string {
	var out []string
	for _, n := range c.latest.Nodes {
		out = append(out, n.Name)
	}
	for _, n := range c.Nodes {
		if !slices.Contains(out, n.Node) {
			out = append(out, n.Node)
		}
	}
	slices.Sort(out)
	return out
}

// unread reports whether an agent could not list the guests, say because its
// node had just started. The same list has the storages, and a node has at
// least one.
func unread(f *api.PVEFacts) bool {
	return f.Guests == nil && (len(f.Errors) > 0 || len(f.Storages) == 0)
}

// lost reports whether an agent could not tell which cluster its node is in:
// every node lists at least itself.
func lost(f *api.PVEFacts) bool { return f.Cluster == "" && len(f.Nodes) == 0 }

// share reports whether two lists have a name in common.
func share(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool { return slices.Contains(b, x) })
}

// fits says how well a cluster fits an entry; 0: it is another one. before
// is how many of its agents were in it until now, and gone whether no node
// has the entry's root certificate any more.
func (c *pveCluster) fits(e *store.Cluster, before int, gone bool, guests []store.PVEGuest) int {
	members := c.members()
	same, named := c.ID != "" && c.ID == e.Ident, c.Name != "" && c.Name == e.Name
	ok, renewed := false, false
	switch {
	case c.Alone && !e.Alone && (e.Ident != "" || len(e.Members) > 0):
		// It has left that cluster, which may have an entry of its own.
	case same:
		ok = before > 0 || share(members, e.Members)
	case c.ID != "" && e.Ident != "": // or its root certificate was replaced
		ok = before > 0 && c.Alone == e.Alone && named && share(members, e.Members)
		renewed = ok && gone // it had two entries while the nodes reported that one by one
	default:
		ok = before > 0 || named && share(members, e.Members) || slices.ContainsFunc(guests, func(g store.PVEGuest) bool {
			return g.Cluster == e.ID && slices.ContainsFunc(c.latest.Guests, func(o api.PVEVM) bool {
				return o.VMID == g.VMID && sameMachine(o.UUID, o.MACs, g.UUID, g.MACs)
			})
		})
	}
	if !ok {
		return 0
	}
	return 1 + boolInt(named) + 2*boolInt(before > 0) + 4*boolInt(c.Alone == e.Alone) + 8*boolInt(same) + 16*boolInt(renewed)
}

// sortInto finds the entry for every cluster that node agents report, or
// makes a new one.
func sortInto(entries []*store.Cluster, nf []*store.NodeFacts, guests []store.PVEGuest) []store.Sorted {
	nf = slices.Clone(nf)
	slices.SortFunc(nf, func(a, b *store.NodeFacts) int { return a.Seq - b.Seq })
	// A node that has just started may not know yet where it belongs.
	var stay []*store.NodeFacts
	nf = slices.DeleteFunc(nf, func(n *store.NodeFacts) bool {
		if n.In == 0 || !lost(n.Facts) {
			return false
		}
		stay = append(stay, n)
		return true
	})
	found := findClusters(nf)
	type pair struct{ c, e, score, before int }
	var pairs []pair
	for i, c := range found {
		for j, e := range entries {
			before := 0
			for _, n := range slices.Concat(c.Nodes, c.replaced) {
				before += boolInt(n.In == e.ID)
			}
			gone := !slices.ContainsFunc(found, func(o *pveCluster) bool { return o.ID == e.Ident })
			if sc := c.fits(e, before, gone, guests); sc > 0 {
				pairs = append(pairs, pair{i, j, sc, before})
			}
		}
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		return cmp.Or(b.score-a.score, b.before-a.before, a.c-b.c, cmp.Compare(entries[a.e].ID, entries[b.e].ID))
	})
	entry := map[int]int64{}
	taken := map[int]bool{}
	for _, p := range pairs {
		if _, ok := entry[p.c]; !ok && !taken[p.e] {
			entry[p.c], taken[p.e] = entries[p.e].ID, true
		}
	}
	var out []store.Sorted
	for i, c := range found {
		s := store.Sorted{ID: entry[i], Ident: c.ID, Name: c.Name, Alone: c.Alone, Members: c.members()}
		for _, n := range slices.Concat(c.Nodes, c.replaced) {
			s.Agents = append(s.Agents, n.AgentID)
		}
		out = append(out, s)
	}
	for _, n := range stay {
		i := slices.IndexFunc(out, func(s store.Sorted) bool { return s.ID == n.In })
		if i < 0 {
			j := slices.IndexFunc(entries, func(e *store.Cluster) bool { return e.ID == n.In })
			if j < 0 {
				continue
			}
			e := entries[j]
			out = append(out, store.Sorted{ID: e.ID, Ident: e.Ident, Name: e.Name, Alone: e.Alone, Members: e.Members})
			i = len(out) - 1
		}
		out[i].Agents = append(out[i].Agents, n.AgentID)
	}
	return out
}

// sortNodes sorts all node agents into their clusters. It runs whenever
// something changes that could matter, and every pveSyncEvery. It needs all
// of them, whoever changed one.
func (s *Server) sortNodes(ctx context.Context) error {
	ctx = serverWork(ctx)
	s.sortMu.Lock()
	defer s.sortMu.Unlock()
	nf, err := s.st.ListNodeFacts(ctx)
	if err != nil {
		return err
	}
	entries, err := s.st.ListClusters(ctx)
	if err != nil {
		return err
	}
	guests, err := s.st.ListGuests(ctx)
	if err != nil {
		return err
	}
	// Every tenant's by themselves: what a node reports decides nothing about
	// another tenant's clusters.
	var sorted []store.Sorted
	seen := map[int64]bool{}
	for _, n := range nf {
		if t := n.Tenant; !seen[t] {
			seen[t] = true
			sorted = append(sorted, sortInto(slices.DeleteFunc(slices.Clone(entries), func(e *store.Cluster) bool { return e.Tenant != t }),
				slices.DeleteFunc(slices.Clone(nf), func(n *store.NodeFacts) bool { return n.Tenant != t }), guests)...)
		}
	}
	return s.st.SortNodes(ctx, sorted)
}

// saveNodeFacts stores what a node agent reports. If that tells something
// new of its cluster, the node agents are sorted again.
func (s *Server) saveNodeFacts(ctx context.Context, agentID string, f *api.PVEFacts) error {
	moved, err := s.st.SaveNodeFacts(ctx, agentID, f)
	if err != nil || !moved {
		return err
	}
	if a, err := s.st.GetAgent(ctx, agentID); err != nil || a.PVEConfirmedAt.IsZero() {
		return err // it doesn't count yet
	}
	return s.sortNodes(ctx)
}

// clusterView is a cluster and what its node agents report about it.
type clusterView struct {
	C          *store.Cluster
	Nodes      []*store.NodeFacts // one per node, by node name; none: no agent there reports
	ByNode     map[string]*store.NodeFacts
	Latest     *api.PVEFacts // the report that stands for the cluster; nil without any
	At         time.Time     // when that came
	Cluster    pveroll.Cluster
	ServerNode string // the node with the MiniRMM server's guest

	serverAgent string                   // the agent on it, if any
	replaced    []*store.NodeFacts       // old entries of nodes
	on          map[int]*store.NodeFacts // guest → the agent on its node (nil: none)
}

// clusterViews returns all clusters, by title.
func (s *Server) clusterViews(ctx context.Context) ([]*clusterView, error) {
	entries, err := s.st.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	nf, err := s.st.ListNodeFacts(ctx)
	if err != nil {
		return nil, err
	}
	return newClusterViews(entries, nf, s.serverMACs()), nil
}

// clusterView returns one cluster, or store.ErrNotFound.
func (s *Server) clusterView(ctx context.Context, id int64) (*clusterView, error) {
	vs, err := s.clusterViews(ctx)
	if err != nil {
		return nil, err
	}
	if v := viewOf(vs, id); v != nil {
		return v, nil
	}
	return nil, store.ErrNotFound
}

func viewOf(vs []*clusterView, id int64) *clusterView {
	for _, v := range vs {
		if v.C.ID == id {
			return v
		}
	}
	return nil
}

// viewOfNode is the cluster that a node agent is in, or nil.
func viewOfNode(vs []*clusterView, agentID string) *clusterView {
	for _, v := range vs {
		if hasAgent(v.Nodes, agentID) || hasAgent(v.replaced, agentID) {
			return v
		}
	}
	return nil
}

func newClusterViews(entries []*store.Cluster, nf []*store.NodeFacts, serverMACs []string) []*clusterView {
	in := map[int64][]*store.NodeFacts{}
	for _, n := range nf {
		in[n.In] = append(in[n.In], n)
	}
	var vs []*clusterView
	for _, e := range entries {
		v := &clusterView{C: e, ByNode: map[string]*store.NodeFacts{}, on: map[int]*store.NodeFacts{},
			Cluster: pveroll.Cluster{Versions: map[string]string{}, CPUs: map[string]string{}, Agents: map[string]bool{}, Members: map[string]bool{}}}
		if l := in[e.ID]; len(l) > 0 {
			c := &pveCluster{Alone: e.Alone, Nodes: l}
			c.settle()
			v.use(c)
		}
		vs = append(vs, v)
	}
	findServer(vs, serverMACs)
	return vs
}

func (v *clusterView) use(c *pveCluster) {
	v.Nodes, v.Latest, v.At, v.replaced = c.Nodes, c.latest, c.at, c.replaced
	for _, n := range v.Nodes {
		v.ByNode[n.Node] = n
		v.Cluster.Versions[n.Node] = n.Facts.Version
		v.Cluster.CPUs[n.Node] = n.Facts.CPUModel
		v.Cluster.Agents[n.Node] = true
		if n.Cluster != "" {
			for _, m := range n.Facts.Nodes {
				v.Cluster.Members[m.Name] = true
			}
		}
	}
	for _, g := range v.Latest.Guests {
		v.on[g.VMID] = v.ByNode[g.Node]
	}
}

// findServer finds the guest that is this server, by its MAC addresses. If
// there are copies of it (for emergencies, say), it is the one that runs; if
// none does, all count: better one node too many goes last.
func findServer(vs []*clusterView, macs []string) {
	for _, running := range []bool{true, false} {
		found := false
		for _, v := range vs {
			if v.Latest == nil {
				continue
			}
			for _, g := range v.Latest.Guests {
				if sameMachine("", macs, "", g.MACs) && (g.Status != "stopped" || !running) {
					v.Cluster.ServerVMID, v.ServerNode, found = g.VMID, g.Node, true
					if n := v.on[g.VMID]; n != nil {
						v.serverAgent = n.AgentID
					}
					break
				}
			}
		}
		if found {
			return
		}
	}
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

// guestRow is a guest as it is stored.
func (v *clusterView) guestRow(g *api.PVEVM) store.PVEGuest {
	return store.PVEGuest{Cluster: v.C.ID, VMID: g.VMID, Node: g.Node, Type: g.Type, Name: g.Name, Status: g.Status, UUID: g.UUID, MACs: g.MACs, Lock: g.Lock, SyncedAt: v.At}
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
