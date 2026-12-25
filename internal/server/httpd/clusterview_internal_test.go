package httpd

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

var reportedAt = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// reports makes node facts from lines "agent node cluster id members age"
// and maybe the machine ID, in the order the agents were confirmed; "-" is
// empty, age is in hours. Every node has a guest 100.
func reports(t *testing.T, lines ...string) []*store.NodeFacts {
	t.Helper()
	var out []*store.NodeFacts
	for i, l := range lines {
		w := append(strings.Fields(l), "-")[:7]
		if w[5] == "-" {
			t.Fatalf("bad line %q", l)
		}
		for j := range w {
			if w[j] == "-" {
				w[j] = ""
			}
		}
		var age int
		fmt.Sscan(w[5], &age)
		at := reportedAt.Add(-time.Duration(age) * time.Hour)
		f := &api.PVEFacts{CollectedAt: at, Node: w[1], Cluster: w[2], ClusterID: w[3]}
		for _, m := range strings.Split(w[4], ",") {
			f.Nodes = append(f.Nodes, api.PVENode{Name: m, Online: true})
		}
		f.Guests = []api.PVEVM{{VMID: 100, Node: w[1], Name: "on-" + w[0], MACs: []string{"02:00:00:00:00:0" + fmt.Sprint(i)}}}
		out = append(out, &store.NodeFacts{AgentID: w[0], Node: w[1], Cluster: w[2], Facts: f, UpdatedAt: at, MachineID: w[6], Seq: i})
	}
	return out
}

func agents(l []*store.NodeFacts) string {
	var ids []string
	for _, n := range l {
		ids = append(ids, n.AgentID)
	}
	return strings.Join(ids, " ")
}

func TestFindClusters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		want  string
		lines []string
	}{
		{"one cluster and a machine beside it", "lab: a b, alone: r",
			[]string{"a pve1 lab X pve1,pve2 0", "r router - Y router 0", "b pve2 lab X pve1,pve2 0"}},
		{"two names", "lab: a, other: b",
			[]string{"a pve1 lab - pve1 0", "b pve9 other - pve9 0"}},
		{"renamed, not every node has reported since", "new: a b",
			[]string{"a pve1 lab X pve1,pve2 1", "b pve2 new X pve1,pve2 0"}},
		{"the same names twice, told apart by the ID", "lab: a b, lab: c d",
			[]string{"a pve1 lab X pve1,pve2 0", "c pve1 lab Y pve1,pve2 0", "b pve2 lab X pve1,pve2 0", "d pve2 lab Y pve1,pve2 0"}},
		{"the same cluster name, older agents: told apart by their members", "lab: a b, lab: c",
			[]string{"a pve1 lab - pve1,pve2 0", "b pve2 lab - pve1,pve2 0", "c pve9 lab - pve8,pve9 0"}},
		{"the same names twice, older agents: a node is in one cluster only", "lab: a b, lab: c",
			[]string{"a pve1 lab - pve1,pve2 0 m1", "b pve2 lab - pve1,pve2 0 m2", "c pve1 lab - pve1,pve2 0 m3"}},
		{"a node enrolled again, older agents", "lab: new b",
			[]string{"a pve1 lab - pve1,pve2 0 m1", "b pve2 lab - pve1,pve2 0 m2", "new pve1 lab - pve1,pve2 0 m1"}},
		{"an older agent belongs to the cluster that has its node", "lab: a b, lab: c",
			[]string{"b pve2 lab - pve1,pve2 0", "c pve9 lab Y pve9 0", "a pve1 lab X pve1,pve2 0"}},
		{"an older agent that could be in either", "lab: a, lab: c, lab: b",
			[]string{"a pve1 lab X pve1,pve2 0", "c pve1 lab Y pve1,pve2 0", "b pve2 lab - pve1,pve2 0"}},
		{"a member that can't read the cluster's state", "lab: a b",
			[]string{"a pve1 lab X pve1,pve2 0", "b pve2 - - pve2 0"}},
		{"a machine that only has a member's name", "lab: a, alone: b",
			[]string{"a pve1 lab X pve1,pve2 0", "b pve2 - Y pve2 0"}},
		{"a node that left the cluster and kept its certificate", "lab: a, alone: b",
			[]string{"b pve2 - X pve2 0", "a pve1 lab X pve1 0"}},
		{"a node enrolled again", "lab: a new",
			[]string{"a pve1 lab X pve1,pve2 0", "old pve2 lab X pve1,pve2 3", "new pve2 lab X pve1,pve2 0"}},
		{"machines only", "alone: a b", []string{"a pve - X pve 0", "b pve - Y pve 0"}},
	} {
		clusters, alone := findClusters(reports(t, tc.lines...))
		var got []string
		for _, c := range clusters {
			got = append(got, c.Name+": "+agents(c.Nodes))
		}
		if len(alone) > 0 {
			got = append(got, "alone: "+agents(alone))
		}
		if s := strings.Join(got, ", "); s != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, s, tc.want)
		}
	}
}

// Which cluster MiniRMM works with doesn't depend on who reported last.
func TestMainCluster(t *testing.T) {
	const week = "168"
	for _, tc := range []struct {
		name, agent, want string
		lines             []string
	}{
		{"the first confirmed", "", "lab", []string{"a pve1 lab X pve1 5", "b pve9 other Y pve9 0"}},
		{"silent for almost a week", "", "lab", []string{"a pve1 lab X pve1 " + week, "b pve9 other Y pve9 0"}},
		{"silent for longer", "", "other", []string{"a pve1 lab X pve1 169", "b pve9 other Y pve9 0"}},
		{"another of its nodes still reports", "", "lab", []string{"a pve1 lab X pve1,pve2 169", "b pve9 other Y pve9 0", "c pve2 lab X pve1,pve2 1"}},
		{"all silent", "", "lab", []string{"a pve1 lab X pve1 200", "b pve9 other Y pve9 190"}},
		{"its first node was enrolled again", "", "lab", []string{"old pve1 lab X pve1 200", "b pve9 other Y pve9 0", "a pve1 lab X pve1 0"}},
		{"that of a rolling update's node", "b", "other", []string{"a pve1 lab X pve1 0", "b pve9 other Y pve9 0"}},
	} {
		v := newClusterView(reports(t, tc.lines...), tc.agent, nil, reportedAt)
		if v.Latest.Cluster != tc.want || len(v.Others) != 1 {
			t.Errorf("%s: %s, and %d others", tc.name, v.Latest.Cluster, len(v.Others))
		}
	}
}

func TestClusterViewGuests(t *testing.T) {
	who := func(v *clusterView) string {
		g, n := v.guest(100)
		if g == nil {
			return "none"
		}
		if n == nil {
			return g.Name + " without an agent"
		}
		return g.Name + " by " + n.AgentID
	}
	// The freshest report counts, but not one that names no cluster.
	v := newClusterView(reports(t, "a pve1 lab X pve1,pve2,pve3 2", "b pve2 lab X pve1,pve2,pve3 1", "c pve3 - X pve3 0"), "", nil, reportedAt)
	if s := who(v); s != "on-b by b" || agents(v.Nodes) != "a b c" {
		t.Errorf("a cluster: %s of %s", s, agents(v.Nodes))
	}
	// Nor one without the guests, from a node that has just started.
	started := func(nf []*store.NodeFacts, i int) []*store.NodeFacts {
		nf[i].Facts.Guests, nf[i].Facts.Errors = nil, []string{"cluster resources: failed"}
		return nf
	}
	if s := who(newClusterView(started(reports(t, "a pve1 lab X pve1,pve2 0", "b pve2 lab X pve1,pve2 1"), 0), "", nil, reportedAt)); s != "on-b by b" {
		t.Errorf("a node that has just started: %s", s)
	}
	for _, tc := range []struct {
		age, i  int
		missing string
	}{{0, 1, "two"}, {0, 0, "one"}, {200, 1, ""}} {
		v := newClusterView(started(reports(t, "a one - X one 0", fmt.Sprintf("b two - Y two %d", tc.age)), tc.i), "", nil, reportedAt)
		if v.missing != tc.missing {
			t.Errorf("machine %d without its guests, %d hours ago: missing %q", tc.i, tc.age, v.missing)
		}
	}
	nf := reports(t, "a pve1 lab X pve1,pve2 0")
	nf[0].Facts.Guests[0].Node = "pve2"
	if s := who(newClusterView(nf, "", nil, reportedAt)); s != "on-a without an agent" {
		t.Errorf("a node without an agent: %s", s)
	}
	// Machines on their own: a number belongs to the first, unless that one
	// is gone.
	if s := who(newClusterView(reports(t, "a one - X one 5", "b two - Y two 0"), "", nil, reportedAt)); s != "on-a by a" {
		t.Errorf("a repeated number: %s", s)
	}
	v = newClusterView(reports(t, "a one - X one 200", "b two - Y two 0"), "", []string{"02:00:00:00:00:00"}, reportedAt)
	if s := who(v); s != "on-b by b" || len(v.Latest.Nodes) != 2 || v.ServerNode != "one" || v.serverAgent != "a" {
		t.Errorf("the first machine is gone: %s, nodes %v, the server is on %s", s, v.Latest.Nodes, v.ServerNode)
	}
	if v := newClusterView(nil, "", nil, reportedAt); who(v) != "none" || v.Latest != nil || v.snapshotAgent(&store.Snapshot{VMID: 100, Node: "one"}, "") != "" {
		t.Error("no node agents")
	}
}

// Several entries for a standalone machine: the one that reports counts.
func TestSameMachineTwice(t *testing.T) {
	for _, tc := range []struct {
		name, nodes, replaced string
		lines                 []string
	}{
		{"two machines with the default name", "a b", "", []string{"a pve - X pve 0 m1", "b pve - Y pve 0 m2"}},
		{"unknown machine IDs", "a b", "", []string{"a pve - X pve 0", "b pve - Y pve 0"}},
		{"enrolled again", "b", "a", []string{"a pve - X pve 0 m1", "b pve - X pve 0 m1"}},
		{"copies of an installation, with names of their own", "b a", "", []string{"a pve - X pve 0 m1", "b lab - X lab 0 m1"}},
		{"installed anew, or another machine that is off", "b", "a", []string{"a pve - X pve 2 m1", "b pve - Y pve 0 m2"}},
		{"the later one is off", "a", "b", []string{"a pve - X pve 0 m1", "b pve - Y pve 2 m2"}},
	} {
		v := newClusterView(reports(t, tc.lines...), "", nil, reportedAt)
		if n, r := agents(v.Nodes), agents(v.replaced); n != tc.nodes || r != tc.replaced {
			t.Errorf("%s: %q, not used: %q", tc.name, n, r)
		}
		for _, n := range v.replaced {
			if !v.apart(n.AgentID) || !v.isReplaced(n.AgentID) {
				t.Errorf("%s: %s is in use", tc.name, n.AgentID)
			}
		}
	}
}

// A copy of a guest on another machine, with the same number: the host is
// the one that runs.
func TestCopiedGuest(t *testing.T) {
	mac := []string{"02:00:00:00:77:01"}
	host := &store.Agent{MACs: mac, PVEMap: store.MapAuto}
	copies := func(t *testing.T, status1, status2 string, lines ...string) *clusterView {
		nf := reports(t, lines...)
		for i, st := range []string{status1, status2} {
			g := &nf[i].Facts.Guests[0]
			g.MACs, g.Status = mac, st
		}
		return newClusterView(nf, "", mac, reportedAt)
	}
	for _, tc := range []struct{ one, two, want string }{
		{"running", "stopped", "one"}, {"stopped", "running", "two"}, {"stopped", "stopped", "one"}, {"running", "running", "one"},
	} {
		v := copies(t, tc.one, tc.two, "a one - X one 0", "b two - Y two 0")
		g, n := v.guest(100)
		if g.Node != tc.want || n.Node != tc.want || v.ServerNode != tc.want || v.otherMachine(host, g) != "" || len(v.Latest.Guests) != 1 || len(v.left) != 1 {
			t.Errorf("%s and %s: the guest on %s, by %s; server on %s; %q", tc.one, tc.two, g.Node, n.Node, v.ServerNode, v.otherMachine(host, g))
		}
	}
	for _, tc := range []struct{ one, two, want string }{
		{"running", "stopped", ""}, {"running", "running", ""}, {"stopped", "stopped", ""},
		{"stopped", "running", "it is guest 100 on pve9 in the cluster other, which MiniRMM only watches"},
	} {
		v := copies(t, tc.one, tc.two, "a pve1 lab X pve1 0", "b pve9 other Y pve9 0")
		g, _ := v.guest(100)
		if got := v.otherMachine(host, g); g.Node != "pve1" || got != tc.want {
			t.Errorf("clusters, %s and %s: %q", tc.one, tc.two, got)
		}
		if got := newLeftOut(v.left).why(host, guestRow(g)); got != tc.want {
			t.Errorf("clusters, %s and %s, when matching: %q", tc.one, tc.two, got)
		}
	}
}

// A snapshot is deleted where it was taken.
func TestSnapshotAgent(t *testing.T) {
	cluster := reports(t, "a pve1 lab X pve1,pve2 0", "b pve9 other Y pve8,pve9 0", "r router - Z router 0")
	machines := reports(t, "a one - X one 0", "b two - Y two 0", "c two - Z two 0")
	machines[1].Facts.Guests[0].VMID = 101
	twins := reports(t, "a pve1 lab X pve1,pve2 1", "b pve1 lab Y pve1 0", "c pve2 lab X pve1,pve2 0")
	again := reports(t, "old pve - X pve 0 m1", "off pve - Y pve 9 m2", "new pve - X pve 0 m1")
	for _, tc := range []struct {
		nf   []*store.NodeFacts
		vmid int
		node string
		by   string
		want string
	}{
		{cluster, 100, "pve1", "", "a"},
		{cluster, 100, "pve2", "", "a"}, // the guest has moved
		{cluster, 100, "pve9", "", "b"},
		{cluster, 100, "pve8", "", "b"},
		{cluster, 101, "pve9", "", ""}, // no longer there
		{cluster, 100, "router", "", "r"},
		{cluster, 100, "renamed", "", "a"},
		{cluster, 100, "renamed", "b", "b"},
		{cluster, 100, "pve9", "revoked", "b"},
		{machines, 100, "one", "", "a"},
		{machines, 101, "two", "", "b"},
		{machines, 100, "two", "", "c"},
		{machines, 101, "one", "", ""},
		{machines, 100, "two", "b", ""},
		{twins, 100, "pve1", "", "c"},
		{twins, 100, "pve1", "a", "c"}, // the guest has moved
		{twins, 100, "pve1", "b", "b"},
		{again, 100, "pve", "", "new"},
		{again, 100, "pve", "old", "new"},
		{again, 100, "pve", "off", "off"},
	} {
		v := newClusterView(tc.nf, "", nil, reportedAt)
		if got := v.snapshotAgent(&store.Snapshot{VMID: tc.vmid, Node: tc.node}, tc.by); got != tc.want {
			t.Errorf("guest %d on %s, taken by %q: %q, want %q", tc.vmid, tc.node, tc.by, got, tc.want)
		}
	}
}
