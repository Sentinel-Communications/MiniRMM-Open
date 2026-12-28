package httpd

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/secrets"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

var reportedAt = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// nodeReports makes node facts from lines "agent node cluster id members
// age" and maybe the machine ID, in the order the agents were confirmed; "-"
// is empty, age is in hours. Every node has a guest 100.
func nodeReports(t *testing.T, lines ...string) []*store.NodeFacts {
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
		if w[4] != "" {
			for _, m := range strings.Split(w[4], ",") {
				f.Nodes = append(f.Nodes, api.PVENode{Name: m, Online: true})
			}
		}
		f.Guests = []api.PVEVM{{VMID: 100, Node: w[1], Name: "on-" + w[0], MACs: []string{"02:00:00:00:00:0" + fmt.Sprint(i)}}}
		out = append(out, &store.NodeFacts{AgentID: w[0], Node: w[1], Cluster: w[2], Facts: f, UpdatedAt: at, MachineID: w[6], Seq: i})
	}
	return out
}

func agentsOf(l []*store.NodeFacts) string {
	var ids []string
	for _, n := range l {
		ids = append(ids, n.AgentID)
	}
	return strings.Join(ids, " ")
}

func TestFindClusters(t *testing.T) {
	for _, tc := range []struct {
		name  string
		want  string // a standalone machine has a *; in brackets what isn't used
		lines []string
	}{
		{"one cluster and a machine beside it", "lab: a b, router*: r",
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
		{"a node enrolled again, older agents", "lab: new b (a)",
			[]string{"a pve1 lab - pve1,pve2 0 m1", "b pve2 lab - pve1,pve2 0 m2", "new pve1 lab - pve1,pve2 0 m1"}},
		{"an older agent belongs to the cluster that has its node", "lab: a b, lab: c",
			[]string{"b pve2 lab - pve1,pve2 0", "c pve9 lab Y pve9 0", "a pve1 lab X pve1,pve2 0"}},
		{"an older agent that could be in either", "lab: a, lab: c, lab: b",
			[]string{"a pve1 lab X pve1,pve2 0", "c pve1 lab Y pve1,pve2 0", "b pve2 lab - pve1,pve2 0"}},
		{"a member that can't read the cluster's state", "lab: a b",
			[]string{"a pve1 lab X pve1,pve2 0", "b pve2 - - pve2 0"}},
		{"a machine that only has a member's name", "lab: a, pve2*: b",
			[]string{"a pve1 lab X pve1,pve2 0", "b pve2 - Y pve2 0"}},
		{"a node that left the cluster and kept its certificate", "pve2*: b, lab: a",
			[]string{"b pve2 - X pve2 0", "a pve1 lab X pve1 0"}},
		{"and is in another one now", "lab: a, new: b",
			[]string{"a pve1 lab X pve1 0", "b pve2 new X pve2 0"}},
		{"a node enrolled again", "lab: a new (old)",
			[]string{"a pve1 lab X pve1,pve2 0", "old pve2 lab X pve1,pve2 3", "new pve2 lab X pve1,pve2 0"}},
		// Half of all standalone machines are called pve.
		{"two machines with the default name", "pve*: a, pve*: b",
			[]string{"a pve - X pve 0 m1", "b pve - Y pve 0 m2"}},
		{"one of them is off", "pve*: a, pve*: b",
			[]string{"a pve - X pve 2 m1", "b pve - Y pve 0 m2"}},
		{"a machine enrolled again", "pve*: b (a)",
			[]string{"a pve - X pve 0 m1", "b pve - X pve 0 m1"}},
		{"with an older agent", "pve*: b (a)",
			[]string{"a pve - - pve 0 m1", "b pve - X pve 0 m1"}},
		{"and the old entry reported last", "pve*: a (b)",
			[]string{"a pve - X pve 0 m1", "b pve - X pve 1 m1"}},
		{"copies of an installation, with names of their own", "pve*: a, lab*: b",
			[]string{"a pve - X pve 0 m1", "b lab - X lab 0 m1"}},
	} {
		var got []string
		for _, c := range findClusters(nodeReports(t, tc.lines...)) {
			s := c.Name + map[bool]string{true: "*"}[c.Alone] + ": " + agentsOf(c.Nodes)
			if len(c.replaced) > 0 {
				s += " (" + agentsOf(c.replaced) + ")"
			}
			got = append(got, s)
		}
		if s := strings.Join(got, ", "); s != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, s, tc.want)
		}
	}
}

// bareLab is a server that is only a database, with node agents that report
// what a test says.
type bareLab struct {
	*testing.T
	s   *Server
	ctx context.Context
	ids map[string]string // the test's name for an agent → its ID
}

func newBareLab(t *testing.T) *bareLab {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &bareLab{t, &Server{st: st, box: box, log: slog.New(slog.NewTextHandler(io.Discard, nil)), macs: []string{}}, store.AsServer(t.Context()), map[string]string{}}
}

// host enrolls an agent once, and returns its ID.
func (l *bareLab) host(name, role string, macs ...string) string {
	l.Helper()
	if id := l.ids[name]; id != "" {
		return id
	}
	f := api.Facts{Hostname: name, OSID: "debian", Role: role, MACs: macs, MachineID: "machine-" + name}
	id, _, err := l.s.st.EnrollAgent(l.ctx, store.Enrollment{TokenHash: store.HashSecret(name), Facts: f},
		func(string) (string, time.Time, error) { return "serial-" + name, time.Now().Add(time.Hour), nil })
	if err != nil {
		l.Fatal(err)
	}
	l.ids[name] = id
	if role == api.RolePVENode {
		if err := l.s.st.ConfirmNodeAgent(l.ctx, id); err != nil {
			l.Fatal(err)
		}
	}
	return id
}

// report has a node agent report "agent node cluster id members".
func (l *bareLab) report(line string) {
	l.Helper()
	n := nodeReports(l.T, line+" 0")[0]
	if err := l.s.saveNodeFacts(l.ctx, l.host(n.AgentID, api.RolePVENode), n.Facts); err != nil {
		l.Fatal(err)
	}
}

func (l *bareLab) views() []*clusterView {
	l.Helper()
	vs, err := l.s.clusterViews(l.ctx)
	if err != nil {
		l.Fatal(err)
	}
	slices.SortFunc(vs, func(a, b *clusterView) int { return cmp.Compare(a.C.ID, b.C.ID) })
	return vs
}

// state is all clusters with their node agents: "1 lab: a b, 2 router*: r".
func (l *bareLab) state() string {
	l.Helper()
	var out []string
	for _, v := range l.views() {
		s := fmt.Sprintf("%d %s%s:", v.C.ID, v.C.Name, map[bool]string{true: "*"}[v.C.Alone])
		for _, n := range v.Nodes {
			for name, id := range l.ids {
				if id == n.AgentID {
					s += " " + name
				}
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// Node agents are sorted into the entries as they report, one after the
// other: each keeps its number, whatever happens to the cluster.
func TestSortNodes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []string // reports, "revoke agent", and what is there after them: "= state"
	}{
		{"a cluster and a machine", []string{"a pve1 lab X pve1,pve2", "= 1 lab: a", "r router - Y router", "b pve2 lab X pve1,pve2",
			"= 1 lab: a b, 2 router*: r"}},
		{"a cluster is renamed", []string{"a pve1 lab X pve1,pve2", "b pve2 lab X pve1,pve2", "a pve1 new X pve1,pve2", "b pve2 new X pve1,pve2", "= 1 new: a b"}},
		{"a machine is renamed", []string{"a one - X one", "a two - X two", "= 1 two*: a"}},
		{"the root certificate is replaced", []string{"a pve1 lab X pve1,pve2,pve3", "b pve2 lab X pve1,pve2,pve3", "c pve3 lab X pve1,pve2,pve3",
			"a pve1 lab Z pve1,pve2,pve3", "= 1 lab: b c, 2 lab: a", "b pve2 lab Z pve1,pve2,pve3", "= 1 lab: c, 2 lab: a b",
			"c pve3 lab Z pve1,pve2,pve3", "= 1 lab: a b c"}},
		{"of a machine", []string{"a one - X one", "a one - Z one", "= 1 one*: a"}},
		{"a node joins", []string{"a pve1 lab X pve1", "b pve2 lab X pve1,pve2", "a pve1 lab X pve1,pve2", "= 1 lab: a b"}},
		{"a node leaves and keeps the certificate", []string{"a pve1 lab X pve1,pve2", "b pve2 lab X pve1,pve2", "b pve2 - X pve2", "= 1 lab: a b",
			"a pve1 lab X pve1", "= 1 lab: a, 2 pve2*: b"}},
		{"a machine makes a cluster", []string{"a one - X one", "= 1 one*: a", "a one lab X one", "= 1 lab: a"}},
		{"another one joins it", []string{"a one - X one", "b two - Y two", "= 1 one*: a, 2 two*: b", "a one lab X one,two", "= 1 lab: a, 2 two*: b",
			"b two lab X one,two", "= 1 lab: a b"}},
		{"the agents learn to send the ID", []string{"a pve1 lab - pve1,pve2", "b pve2 lab - pve1,pve2", "= 1 lab: a b",
			"a pve1 lab X pve1,pve2", "= 1 lab: a b", "b pve2 lab X pve1,pve2", "= 1 lab: a b"}},
		{"two clusters that looked like one", []string{"a pve1 lab - pve1,pve2", "b pve2 lab - pve1,pve2", "= 1 lab: a b",
			"a pve1 lab X pve1,pve2", "b pve2 lab Y pve1,pve2", "= 1 lab: a, 2 lab: b"}},
		{"a node that has just started doesn't know where it is", []string{"a pve1 lab X pve1,pve2", "b pve2 lab X pve1,pve2", "b pve2 - - -", "= 1 lab: a b",
			"a pve1 - - -", "= 1 lab: a b", "a pve1 lab X pve1,pve2", "= 1 lab: a b"}},
		{"an agent is revoked, then the other", []string{"a pve1 lab X pve1,pve2", "b pve2 lab X pve1,pve2", "r router - Y router", "revoke a",
			"= 1 lab: b, 2 router*: r", "revoke b", "= 2 router*: r"}},
		{"numbers are not used twice", []string{"a one - X one", "revoke a", "= ", "b two - Y two", "= 2 two*: b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newBareLab(t)
			for i, step := range tc.steps {
				if want, ok := strings.CutPrefix(step, "= "); ok {
					if got := l.state(); got != want {
						t.Fatalf("after step %d: %s, want %s", i, got, want)
					}
				} else if name, ok := strings.CutPrefix(step, "revoke "); ok {
					if err := l.s.st.RevokeAgent(l.ctx, l.ids[name]); err != nil {
						t.Fatal(err)
					}
					if err := l.s.sortNodes(l.ctx); err != nil {
						t.Fatal(err)
					}
				} else {
					l.report(step)
				}
			}
			// Sorting them again changes nothing.
			was := l.state()
			for range 2 {
				if err := l.s.sortNodes(l.ctx); err != nil {
					t.Fatal(err)
				}
			}
			if got := l.state(); got != was {
				t.Errorf("sorted again: %s, was %s", got, was)
			}
		})
	}
}

// An entry that was made by its API token gets the node agents of that
// cluster, and one that holds something stays without any.
func TestSortNodesToToken(t *testing.T) {
	l := newBareLab(t)
	add := func(c store.Cluster) *store.Cluster {
		t.Helper()
		c.Method = store.MethodToken
		if err := l.s.st.AddCluster(l.ctx, &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	add(store.Cluster{Ident: "X", Name: "lab", Members: []string{"pve1", "pve2"}})
	add(store.Cluster{Ident: "X", Name: "pve5", Alone: true, Members: []string{"pve5"}}) // left the cluster once
	noID := add(store.Cluster{Members: []string{"pve"}, Alone: true})
	fromSettings := add(store.Cluster{}) // nothing but guests is known of it (migration 23)
	guest := func(c *store.Cluster, name string) {
		t.Helper()
		g := store.PVEGuest{VMID: 100, Node: "x", Name: name, MACs: []string{"02:00:00:00:00:00"}} // as in nodeReports
		if err := l.s.st.ReplaceGuests(l.ctx, c.ID, []store.PVEGuest{g}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	guest(fromSettings, "x")
	l.report("a pve1 lab X pve1,pve2")
	l.report("e pve5 - X pve5")
	l.report("o pve - Y pve") // the guest says that this is the last one
	if got, want := l.state(), "1 lab: a, 2 pve5*: e, 3 *:, 4 pve*: o"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	guest(noID, "x")
	if err := l.s.st.ReplaceGuests(l.ctx, fromSettings.ID, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	l.report("p pve - Z pve")
	if got, want := l.state(), "1 lab: a, 2 pve5*: e, 3 pve*: p, 4 pve*: o"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	for _, id := range l.ids {
		if err := l.s.st.RevokeAgent(l.ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.s.sortNodes(l.ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := l.state(), "1 lab:, 2 pve5*:, 3 pve*:, 4 pve*:"; got != want {
		t.Errorf("without agents: %s, want %s", got, want)
	}
}

// viewsOf are the views of the clusters that these reports show.
func viewsOf(serverMACs []string, nf []*store.NodeFacts) []*clusterView {
	var entries []*store.Cluster
	for i, s := range sortInto(nil, nf, nil) {
		entries = append(entries, &store.Cluster{ID: int64(i + 1), Ident: s.Ident, Name: s.Name, Alone: s.Alone, Members: s.Members})
		for _, n := range nf {
			if slices.Contains(s.Agents, n.AgentID) {
				n.In = int64(i + 1)
			}
		}
	}
	return newClusterViews(entries, nf, serverMACs)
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
	vs := viewsOf(nil, nodeReports(t, "a pve1 lab X pve1,pve2,pve3 2", "b pve2 lab X pve1,pve2,pve3 1", "c pve3 - X pve3 0"))
	if s := who(vs[0]); s != "on-b by b" || agentsOf(vs[0].Nodes) != "a b c" || len(vs) != 1 {
		t.Errorf("a cluster: %s of %s", s, agentsOf(vs[0].Nodes))
	}
	// Nor one without the guests, from a node that has just started.
	nf := nodeReports(t, "a pve1 lab X pve1,pve2 0", "b pve2 lab X pve1,pve2 1")
	nf[0].Facts.Guests, nf[0].Facts.Errors = nil, []string{"cluster resources: failed"}
	if s := who(viewsOf(nil, nf)[0]); s != "on-b by b" {
		t.Errorf("a node that has just started: %s", s)
	}
	nf = nodeReports(t, "a pve1 lab X pve1,pve2 0")
	nf[0].Facts.Guests[0].Node = "pve2"
	if s := who(viewsOf(nil, nf)[0]); s != "on-a without an agent" {
		t.Errorf("a node without an agent: %s", s)
	}
	// The same number on two machines.
	vs = viewsOf(nil, nodeReports(t, "a one - X one 5", "b two - Y two 0"))
	if who(vs[0]) != "on-a by a" || who(vs[1]) != "on-b by b" {
		t.Errorf("a repeated number: %s, %s", who(vs[0]), who(vs[1]))
	}
	if v := newClusterViews([]*store.Cluster{{ID: 1}}, nil, nil)[0]; who(v) != "none" || v.Latest != nil {
		t.Error("no node agents")
	}
}

// The MiniRMM server may have a copy on another machine: the one that runs
// is it, and if none does, both nodes go last.
func TestServerNode(t *testing.T) {
	mac := []string{"02:00:00:00:77:01"}
	for _, tc := range []struct{ one, two, want1, want2 string }{
		{"running", "stopped", "one a", " "}, {"stopped", "running", " ", "two b"}, {"stopped", "stopped", "one a", "two b"}, {"running", "running", "one a", "two b"},
	} {
		nf := nodeReports(t, "a one - X one 0", "b two - Y two 0")
		for i, st := range []string{tc.one, tc.two} {
			g := &nf[i].Facts.Guests[0]
			g.MACs, g.Status = mac, st
		}
		vs := viewsOf(mac, nf)
		if got1, got2 := vs[0].ServerNode+" "+vs[0].serverAgent, vs[1].ServerNode+" "+vs[1].serverAgent; got1 != tc.want1 || got2 != tc.want2 {
			t.Errorf("%s and %s: %q and %q", tc.one, tc.two, got1, got2)
		}
	}
}

// guestsOf makes guests from lines "cluster:vmid status mac age", age in
// minutes; the node of a guest is "n" and its cluster.
func guestsOf(t *testing.T, lines ...string) []store.PVEGuest {
	t.Helper()
	var out []store.PVEGuest
	for _, l := range lines {
		var g store.PVEGuest
		var mac string
		var age int
		if _, err := fmt.Sscanf(l, "%d:%d %s %s %d", &g.Cluster, &g.VMID, &g.Status, &mac, &age); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		g.Node, g.MACs, g.SyncedAt = fmt.Sprintf("n%d", g.Cluster), []string{mac}, reportedAt.Add(-time.Duration(age)*time.Minute)
		out = append(out, g)
	}
	return out
}

func TestMatchHosts(t *testing.T) {
	two := []*store.Cluster{{ID: 1, Name: "lab"}, {ID: 2, Name: "other"}}
	const none = "no Proxmox guest matches its SMBIOS UUID or MAC addresses"
	for _, tc := range []struct {
		name     string
		clusters []*store.Cluster
		guests   []string
		host     string // "mac", and maybe the guest it has and how: "a 1:100 manual"
		want     string // "guest mode: note"
	}{
		{"the same number twice", two, []string{"1:100 running a 0", "2:100 running b 0"}, "b", "2:100 auto: matched by MAC address"},
		{"no guest", two, []string{"1:100 running a 0"}, "c", "none: " + none},
		{"the guest it had is gone", two, []string{"1:101 running a 0"}, "c 1:100 auto", "none: " + none},
		{"moved to the other cluster", two, []string{"2:100 running a 0"}, "a 1:100 auto", "2:100 auto: matched by MAC address"},
		// Copies.
		{"one runs", two, []string{"1:100 stopped a 0", "2:100 running a 0"}, "a 1:100 auto",
			"2:100 auto: matched by MAC address; 100 in lab looks the same, but isn't running"},
		{"within a cluster", two[:1], []string{"1:100 running a 0", "1:200 stopped a 0", "1:300 stopped a 0"}, "a",
			"1:100 auto: matched by MAC address; 200, 300 look the same, but aren't running"},
		{"both run", two, []string{"1:100 running a 0", "2:100 running a 0"}, "a 1:100 auto",
			"none: its MAC address matches several guests (100 in lab, 100 in other); map it by hand"},
		{"one ran an hour ago", two, []string{"1:100 running a 70", "2:100 running a 5"}, "a 1:100 auto",
			"2:100 auto: matched by MAC address; 100 in lab looks the same, but isn't running"},
		{"none runs: it stays", two, []string{"1:100 stopped a 0", "2:100 stopped a 0"}, "a 2:100 auto",
			"2:100 auto: matched by MAC address; 100 in lab looks the same, but isn't running"},
		{"none runs, and it had none", two, []string{"1:100 stopped a 0", "2:100 stopped a 0"}, "a",
			"none: its MAC address matches several guests (100 in lab, 100 in other); map it by hand"},
		// By hand.
		{"by hand", two, []string{"1:100 running a 0", "2:100 running b 0"}, "c 2:100 manual", "2:100 manual: "},
		{"by hand, one of two copies that run", two, []string{"1:100 running a 0", "2:100 running a 0"}, "a 1:100 manual", "1:100 manual: "},
		{"by hand, but it is another one", two, []string{"1:100 running b 0", "2:100 running a 0"}, "a 1:100 manual",
			"1:100 manual: it is guest 100 on n2 in other"},
		{"by hand, but the copy runs", two, []string{"1:100 stopped a 0", "2:100 running a 0"}, "a 1:100 manual",
			"1:100 manual: it is guest 100 on n2 in other"},
		{"by hand, and gone", two, []string{"1:101 running b 0"}, "a 1:100 manual", "1:100 manual: guest 100 in lab is no longer there"},
		{"by hand, gone, and there again elsewhere", two, []string{"2:100 running a 0"}, "a 1:100 manual", "1:100 manual: it is guest 100 on n2 in other"},
		{"not a guest", two, []string{"1:100 running a 0"}, "a - none", "left"},
	} {
		a := &store.Agent{ID: "h", Hostname: "h"}
		var had string
		_, _ = fmt.Sscan(tc.host, &tc.host, &had, &a.PVEMap)
		a.MACs = []string{tc.host}
		_, _ = fmt.Sscanf(had, "%d:%d", &a.PVECluster, &a.PVEVMID)
		l := newGuestList(guestsOf(t, tc.guests...), tc.clusters, reportedAt)
		got := "left"
		if m, ok := l.matchHosts([]*store.Agent{a})["h"]; ok {
			got = "none"
			if m.g != nil {
				got = fmt.Sprintf("%d:%d %s", m.g.Cluster, m.g.VMID, m.mode)
			}
			got += ": " + m.note
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}

	// Two hosts that match one guest: neither is guessed, but the one that
	// an admin mapped keeps it.
	l := newGuestList(guestsOf(t, "1:100 running a 0", "2:100 running b 0"), two, reportedAt)
	h := func(id, mode string) *store.Agent {
		return &store.Agent{ID: id, Hostname: id, MACs: []string{"a"}, PVECluster: 1, PVEVMID: 100, PVEMap: mode}
	}
	ms := l.matchHosts([]*store.Agent{h("x", store.MapAuto), h("y", ""), h("z", store.MapManual)})
	note := "guest 100 in lab also matches x, y, z (a duplicate UUID or MAC, e.g. a clone); map it by hand"
	if ms["x"].g != nil || ms["y"].g != nil || ms["x"].note != note || ms["y"].note != note || ms["z"].g == nil || ms["z"].mode != store.MapManual {
		t.Errorf("clones: %+v", ms)
	}
	node := h("n", "")
	node.Role = api.RolePVENode
	if ms := l.matchHosts([]*store.Agent{node}); len(ms) != 0 {
		t.Errorf("a node: %+v", ms)
	}
}

// Right before a snapshot: is the guest still the host?
func TestNotIt(t *testing.T) {
	two := []*store.Cluster{{ID: 1, Name: "lab"}, {ID: 2, Name: "other"}}
	for _, tc := range []struct {
		name   string
		guests []string // the first one is what the host is mapped to
		mac    string
		mode   string
		want   string
	}{
		{"it is", []string{"1:100 running a 0"}, "a", store.MapAuto, ""},
		{"made anew with that number", []string{"1:100 running b 0"}, "a", store.MapAuto, "guest 100 on n1 has neither this host's SMBIOS UUID nor one of its MAC addresses any more"},
		{"by hand, the admin knows better", []string{"1:100 running b 0"}, "a", store.MapManual, ""},
		{"by hand, but it is another one", []string{"1:100 running b 0", "2:100 running a 0"}, "a", store.MapManual, "it is guest 100 on n2 in other"},
		{"another one, whether that runs or not", []string{"1:100 running b 0", "2:100 stopped a 0"}, "a", store.MapAuto, "it is guest 100 on n2 in other"},
		{"the copy runs", []string{"1:100 stopped a 0", "2:200 running a 0"}, "a", store.MapAuto, "it is guest 200 on n2 in other"},
		{"both run", []string{"1:100 running a 0", "2:100 running a 0"}, "a", store.MapManual, ""},
		{"nobody knows", []string{"1:100 running a 90", "2:100 running a 90"}, "a", store.MapAuto, ""},
	} {
		gs := guestsOf(t, tc.guests...)
		l := newGuestList(gs, two, reportedAt)
		a := &store.Agent{MACs: []string{tc.mac}, PVEMap: tc.mode, PVECluster: 1, PVEVMID: 100}
		if got := l.notIt(a, &gs[0]); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// What an admin enters for a guest.
func TestChooseGuest(t *testing.T) {
	two := []*store.Cluster{{ID: 1, Name: "home lab"}, {ID: 2, Name: "other"}}
	l := newGuestList(guestsOf(t, "1:100 running a 0", "2:100 running b 0", "2:101 running c 0"), two, reportedAt)
	for in, want := range map[string]string{
		"101":          "2:101",
		"100 Home Lab": "1:100",
		"100 other":    "2:100",
		"2:100":        "2:100",
		"100":          `There are several guests with this number (100 in home lab, 100 in other): enter the cluster's name too, like "100 `,
		"101 home lab": "Guest 101 home lab was not in the last sync",
		"3:100":        "Guest 100 was not in the last sync",
		"0:100":        "That is no guest",
		"x:100":        "That is no guest",
		"99":           "A VMID is a number from 100 up",
		"web":          "A VMID is a number from 100 up",
	} {
		g, got := l.choose(in)
		if g != nil {
			got = fmt.Sprintf("%d:%d", g.Cluster, g.VMID)
		}
		if !strings.HasPrefix(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Up to 0.22, which cluster MiniRMM worked with didn't depend on who
// reported last; without any it was every standalone machine.
func TestWorkedWith(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		lines      []string
	}{
		{"the first confirmed", "lab", []string{"a pve1 lab X pve1 5", "b pve9 other Y pve9 0"}},
		{"silent for almost a week", "lab", []string{"a pve1 lab X pve1 167", "b pve9 other Y pve9 0"}},
		{"silent for longer", "other", []string{"a pve1 lab X pve1 169", "b pve9 other Y pve9 0"}},
		{"another of its nodes still reports", "lab", []string{"a pve1 lab X pve1,pve2 169", "b pve9 other Y pve9 0", "c pve2 lab X pve1,pve2 1"}},
		{"all silent", "lab", []string{"a pve1 lab X pve1 200", "b pve9 other Y pve9 190"}},
		{"its first node was enrolled again", "lab", []string{"old pve1 lab X pve1 200", "b pve9 other Y pve9 0", "a pve1 lab X pve1 0"}},
		{"a machine beside it", "lab", []string{"r router - Y router 0", "a pve1 lab X pve1 0"}},
		{"machines only", "one two", []string{"a one - X one 200", "b two - Y two 0"}},
		{"nothing", "", nil},
	} {
		var got []string
		for _, v := range workedWith(viewsOf(nil, nodeReports(t, tc.lines...)), reportedAt) {
			got = append(got, v.C.Name)
		}
		if s := strings.Join(got, " "); s != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, s, tc.want)
		}
	}
}
