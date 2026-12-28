package httpd

// Which Proxmox guest a host is: by its SMBIOS UUID (VMs), then by its MAC
// addresses, over all clusters of its tenant. A host tells its addresses
// itself, so it can claim to be any machine: for a guest of a cluster that
// belongs to another tenant, a server admin has to say so.

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// guestKey tells guests apart: numbers repeat from cluster to cluster.
type guestKey struct {
	cluster int64
	vmid    int
}

func keyOf(g *store.PVEGuest) guestKey { return guestKey{g.Cluster, g.VMID} }

// guestList finds guests by what a host tells of itself.
type guestList struct {
	now   time.Time
	byKey map[guestKey]*store.PVEGuest
	uuid  map[string][]*store.PVEGuest
	mac   map[string][]*store.PVEGuest
	title map[int64]string  // of the clusters; nil: there is only one
	owner map[int64]int64   // the clusters' tenants
	open  map[[2]int64]bool // clusters and other tenants they are open to
}

func newGuestList(guests []store.PVEGuest, clusters []*store.Cluster, now time.Time) *guestList {
	l := &guestList{now: now, byKey: map[guestKey]*store.PVEGuest{}, uuid: map[string][]*store.PVEGuest{}, mac: map[string][]*store.PVEGuest{}, owner: map[int64]int64{}, open: map[[2]int64]bool{}}
	for _, c := range clusters {
		l.owner[c.ID] = c.Tenant
	}
	if len(clusters) > 1 {
		l.title = map[int64]string{}
		for _, c := range clusters {
			l.title[c.ID] = c.Title()
		}
	}
	for i := range guests {
		g := &guests[i]
		l.byKey[keyOf(g)] = g
		if g.UUID != "" {
			u := strings.ToLower(g.UUID)
			l.uuid[u] = append(l.uuid[u], g)
		}
		for _, m := range g.MACs {
			if m = strings.ToLower(m); !slices.Contains(l.mac[m], g) {
				l.mac[m] = append(l.mac[m], g)
			}
		}
	}
	return l
}

func (s *Server) guestList(ctx context.Context, now time.Time) (*guestList, error) {
	guests, err := s.st.ListGuests(ctx)
	if err != nil {
		return nil, err
	}
	clusters, err := s.st.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	l := newGuestList(guests, clusters, now)
	open, err := s.st.Openings(ctx) // none for a tenant, which doesn't see those guests either
	if err != nil {
		return nil, err
	}
	for _, o := range open {
		l.open[[2]int64{o.Cluster, o.Tenant}] = true
	}
	return l, nil
}

// may reports whether a tenant's host can be a guest of a cluster, and
// whether that is its tenant's own. A test's list without clusters has no
// tenants.
func (l *guestList) may(a *store.Agent, cluster int64) (may, own bool) {
	owner, known := l.owner[cluster]
	own = owner == a.Tenant || !known
	return own || l.open[[2]int64{cluster, a.Tenant}], own
}

// elsewhere returns the guest of another tenant's cluster, open to the
// host's, that the host looks like; nil if there is none, or are several.
func (l *guestList) elsewhere(a *store.Agent) *store.PVEGuest {
	all, _ := l.like(a)
	all = slices.DeleteFunc(slices.Clone(all), func(g *store.PVEGuest) bool { may, own := l.may(a, g.Cluster); return !may || own })
	if len(all) != 1 {
		return nil
	}
	return all[0]
}

// name is "101", or "101 in homelab" if there are several clusters.
func (l *guestList) name(g *store.PVEGuest) string {
	if t := l.title[g.Cluster]; t != "" {
		return fmt.Sprintf("%d in %s", g.VMID, t)
	}
	return fmt.Sprint(g.VMID)
}

func (l *guestList) names(gs []*store.PVEGuest) string {
	gs = slices.Clone(gs)
	sort.Slice(gs, func(i, j int) bool {
		return gs[i].VMID < gs[j].VMID || gs[i].VMID == gs[j].VMID && l.name(gs[i]) < l.name(gs[j])
	})
	var out []string
	for _, g := range gs {
		out = append(out, l.name(g))
	}
	return strings.Join(out, ", ")
}

// all returns the guests of its tenant's clusters that a host could be, and
// how they were found.
func (l *guestList) all(a *store.Agent) ([]*store.PVEGuest, string) {
	gs, how := l.like(a)
	return slices.DeleteFunc(slices.Clone(gs), func(g *store.PVEGuest) bool { _, own := l.may(a, g.Cluster); return !own }), how
}

// like returns every guest that has a host's UUID, or else one of its MAC
// addresses.
func (l *guestList) like(a *store.Agent) ([]*store.PVEGuest, string) {
	if gs := l.uuid[strings.ToLower(a.SMBIOSUUID)]; a.SMBIOSUUID != "" && len(gs) > 0 {
		return gs, "SMBIOS UUID"
	}
	var out []*store.PVEGuest
	for _, m := range a.MACs {
		for _, g := range l.mac[strings.ToLower(m)] {
			if !slices.Contains(out, g) {
				out = append(out, g)
			}
		}
	}
	return out, "MAC address"
}

// alive says how sure it is that a guest runs: 2 if its cluster has just
// said so, 1 if that was over an hour ago or it can't tell, 0 if not. Of
// several copies of a machine, the one that runs is the host.
func (l *guestList) alive(g *store.PVEGuest) int {
	switch {
	case g.Status == "running" && l.now.Sub(g.SyncedAt) < time.Hour:
		return 2
	case g.Status == "stopped":
		return 0
	}
	return 1
}

// find returns the guest that a host is, or nil. note says how it was found,
// or why it wasn't.
func (l *guestList) find(a *store.Agent) (g *store.PVEGuest, note string) {
	all, how := l.all(a)
	if len(all) == 0 && l.elsewhere(a) != nil {
		return nil, "it looks like a guest of another tenant's Proxmox; a server admin has to confirm that"
	}
	if len(all) == 0 {
		return nil, "no Proxmox guest matches its SMBIOS UUID or MAC addresses"
	}
	most := 0
	for _, g := range all {
		most = max(most, l.alive(g))
	}
	var top []*store.PVEGuest
	for _, g := range all {
		if l.alive(g) == most {
			top = append(top, g)
		}
	}
	if len(top) > 1 && most < 2 { // nobody knows: leave it
		if i := slices.IndexFunc(top, func(g *store.PVEGuest) bool { return a.Guest() && keyOf(g) == guestKey{a.PVECluster, a.PVEVMID} }); i >= 0 {
			top = top[i : i+1]
		}
	}
	if len(top) > 1 {
		return nil, "its " + how + " matches several guests (" + l.names(top) + "); map it by hand"
	}
	note = "matched by " + how
	if rest := slices.DeleteFunc(slices.Clone(all), func(g *store.PVEGuest) bool { return g == top[0] }); len(rest) == 1 {
		note += "; " + l.names(rest) + " looks the same, but isn't running"
	} else if len(rest) > 1 {
		note += "; " + l.names(rest) + " look the same, but aren't running"
	}
	return top[0], note
}

// notIt says why a guest is not the host that is mapped to it after all, or
// "" if it is, as far as one can tell.
func (l *guestList) notIt(a *store.Agent, g *store.PVEGuest) string {
	same := sameMachine(a.SMBIOSUUID, a.MACs, g.UUID, g.MACs)
	if same && l.alive(g) == 2 {
		return ""
	}
	all, _ := l.all(a)
	var other *store.PVEGuest
	for _, o := range all {
		if keyOf(o) != keyOf(g) && (other == nil || l.alive(o) > l.alive(other)) {
			other = o
		}
	}
	if other != nil && (!same || l.alive(other) > l.alive(g)) {
		where := ""
		if t := l.title[other.Cluster]; t != "" {
			where = " in " + t
		}
		return fmt.Sprintf("it is guest %d on %s%s", other.VMID, other.Node, where)
	}
	if !same && a.PVEMap != store.MapManual && (a.SMBIOSUUID != "" && g.UUID != "" || len(a.MACs) > 0 && len(g.MACs) > 0) {
		return fmt.Sprintf("guest %d on %s has neither this host's SMBIOS UUID nor one of its MAC addresses any more", g.VMID, g.Node)
	}
	return ""
}

type match struct {
	g    *store.PVEGuest
	mode string
	note string
}

// matchHosts says for every host which guest it is. A host that could be
// several guests, or two hosts that match one, are left out with a note
// instead of guessed. What an admin set by hand stays: a guest, or "not a
// guest" (those are not in the result).
func (l *guestList) matchHosts(agents []*store.Agent) map[string]match {
	out := map[string]match{}
	owners := map[guestKey][]*store.Agent{}
	for _, a := range agents {
		if a.Revoked() || a.Role == api.RolePVENode || a.PVEMap == store.MapNone {
			continue
		}
		if a.PVEMap != store.MapManual {
			m := match{}
			if m.g, m.note = l.find(a); m.g != nil {
				m.mode = store.MapAuto
				owners[keyOf(m.g)] = append(owners[keyOf(m.g)], a)
			}
			out[a.ID] = m
			continue
		}
		// It follows the guest if that moved to another node.
		k := guestKey{a.PVECluster, a.PVEVMID}
		owners[k] = append(owners[k], a)
		m := match{g: l.byKey[k], mode: store.MapManual}
		if m.g == nil {
			m.g = &store.PVEGuest{Cluster: a.PVECluster, VMID: a.PVEVMID, Node: a.PVENode, Type: a.PVEType}
			m.note = fmt.Sprintf("guest %s is no longer there", l.name(m.g))
			if o, _ := l.find(a); o != nil {
				m.note = l.notIt(a, m.g)
			}
		} else {
			m.note = l.notIt(a, m.g)
		}
		out[a.ID] = m
	}
	for k, as := range owners {
		if len(as) < 2 {
			continue
		}
		for _, a := range as {
			var hs []string
			for _, o := range as {
				if name := hostLabel(o); o.Tenant == a.Tenant {
					hs = append(hs, name)
				} else if name = "a host of another tenant"; !slices.Contains(hs, name) {
					hs = append(hs, name)
				}
			}
			sort.Strings(hs)
			if m := out[a.ID]; m.mode == store.MapAuto {
				out[a.ID] = match{note: fmt.Sprintf("guest %s also matches %s (a duplicate UUID or MAC, e.g. a clone); map it by hand", l.name(l.byKey[k]), strings.Join(hs, ", "))}
			}
		}
	}
	return out
}

// matchGuests matches the hosts that ctx may see to the guests of the last
// syncs. Who is which guest depends on every host and cluster, so it looks at
// all of them.
func (s *Server) matchGuests(ctx context.Context, now time.Time) error {
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return err
	}
	l, err := s.guestList(serverWork(ctx), now)
	if err != nil {
		return err
	}
	all, err := s.st.ListAgents(serverWork(ctx))
	if err != nil {
		return err
	}
	ms := l.matchHosts(all)
	for _, a := range agents {
		m, ok := ms[a.ID]
		if !ok {
			continue
		}
		is := store.PVEGuest{}
		if m.g != nil {
			is = store.PVEGuest{Cluster: m.g.Cluster, VMID: m.g.VMID, Node: m.g.Node, Type: m.g.Type}
		}
		if a.PVECluster == is.Cluster && a.PVEVMID == is.VMID && a.PVENode == is.Node && a.PVEType == is.Type && a.PVEMap == m.mode && a.PVENote == m.note {
			continue
		}
		if err := s.st.SetAgentGuest(ctx, a.ID, m.g, m.mode, m.note); err != nil {
			return err
		}
	}
	return nil
}
