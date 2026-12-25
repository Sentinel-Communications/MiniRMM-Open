package httpd_test

// Several Proxmox clusters, or several standalone machines, on one server:
// VM numbers repeat in each of them, and hosts, guests and snapshots are
// stored by number alone.

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func vm(vmid int, name, node, mac string) *pvesim.Guest {
	return &pvesim.Guest{VMID: vmid, Type: "qemu", Name: name, Node: node, MaxMem: 1 << 30,
		Config: map[string]any{"net0": "virtio=" + strings.ToUpper(mac) + ",bridge=vmbr0"}}
}

// named is a cluster ("" for a standalone machine) whose nodes have these
// names.
func named(cluster string, nodes ...string) *pvesim.Cluster {
	cl := pvesim.New(cluster, len(nodes))
	cl.QDevice = cluster != ""
	for i, n := range nodes {
		cl.Nodes[i].Name = n
	}
	return cl
}

// hostMAC is a MAC address of the test's guest, which runs a real agent.
func (e *m8env) hostMAC(t *testing.T) string {
	t.Helper()
	a, err := e.ts.st.GetAgent(e.ctx, e.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.MACs) == 0 {
		t.Skip("this machine reports no MAC address to match on")
	}
	return a.MACs[0]
}

// report makes every node agent send its facts now.
func (e *m8env) report(t *testing.T) {
	t.Helper()
	for _, n := range e.nodes {
		if _, err := e.ts.st.QueueJob(e.ctx, n.id, "pve-precheck", map[string]string{api.ParamScope: "full"}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	e.round(t)
}

// useNodeAgents sets up snapshots through the node agents and syncs.
func (e *m8env) useNodeAgents(t *testing.T) {
	t.Helper()
	if r, _ := e.b.post("/settings/proxmox", url.Values{"method": {"agent"}, "retention_days": {"7"}}); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
}

func (e *m8env) agent(t *testing.T, id string) *store.Agent {
	t.Helper()
	a, err := e.ts.st.GetAgent(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// guestGroup puts a host in a group that is patched with a snapshot first.
func (e *m8env) guestGroup(t *testing.T, id string) int64 {
	t.Helper()
	gid := createGroup(t, e.b, "apps")
	_ = e.ts.st.SetAgentGroup(e.ctx, id, gid)
	savePolicy(t, e.b, gid, url.Values{"approval_mode": {"auto"}, "snapshot": {"1"}, "snapshot_keep": {"1"}, "reboot": {"never"}})
	return gid
}

// patchGuests runs a group's policy and returns what became of the host.
func (e *m8env) patchGuests(t *testing.T, gid int64, id string) *store.RunHost {
	t.Helper()
	runID := runNow(t, e.b, gid)
	for range 30 {
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
		if run, _ := e.ts.st.GetRun(e.ctx, runID); run.State != store.RunRunning {
			break
		}
		e.round(t)
		if err := e.ag.RunOnce(e.ctx); err != nil {
			t.Fatal(err)
		}
	}
	return runHost(t, e.ts, runID, id)
}

func (e *m8env) node(t *testing.T, name string) *m8node {
	t.Helper()
	for _, n := range e.nodes {
		if n.name == name {
			return n
		}
	}
	t.Fatalf("no node %s", name)
	return nil
}

// Two clusters on one server, both with a VM 120: MiniRMM works with the
// one whose node agent was confirmed first, whichever reported last, and
// only watches the other.
func TestTwoClusters(t *testing.T) {
	t.Run("agents that send the cluster's ID", func(t *testing.T) { testTwoClusters(t, true) })
	t.Run("older agents", func(t *testing.T) { testTwoClusters(t, false) })
}

func testTwoClusters(t *testing.T, ids bool) {
	cl, other := named("homelab", "pve1", "pve2"), named("othersite", "pve8", "pve9")
	if !ids {
		cl.CA, other.CA = "", ""
	}
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	other.AddGuest(vm(120, "customer-db", "pve9", "02:00:00:00:77:77"))
	other.AddGuest(vm(130, "customer-web", "pve9", "02:00:00:00:77:78"))
	other.Do(func() { other.Nodes[0].Version, other.Nodes[1].Version = "9.1.1", "9.1.1" })
	e.addNodes(t, other)
	web := newFakeAgent(t, e.ts, "customer-web", "0.21.0", "", "02:00:00:00:77:78")
	e.report(t) // the other cluster is the last to report
	e.useNodeAgents(t)
	if a := e.agent(t, e.id); a.PVEVMID != 120 || a.PVENode != "pve2" {
		t.Errorf("matched to %d on %q (%s)", a.PVEVMID, a.PVENode, a.PVENote)
	}
	if a := e.agent(t, web.id); a.Guest() || !strings.Contains(a.PVENote, "guest 130 on pve9") || !strings.Contains(a.PVENote, "othersite") {
		t.Errorf("the other cluster's guest: %d %q", a.PVEVMID, a.PVENote)
	}

	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if got := cl.Guest(120).Snaps; h.State != store.HostDone || len(got) != 1 {
		t.Errorf("snapshots of the host's VM: %v; %s %s", got, h.State, h.Detail)
	}
	if got := other.Guest(120).Snaps; len(got) != 0 {
		t.Errorf("the other cluster's VM 120 got snapshots: %v", got)
	}

	// The pages: the other cluster's nodes are named, its guests are not
	// mixed in.
	_, body := e.b.get("/cluster")
	for _, want := range []string{"Proxmox cluster: homelab", "Other clusters", "othersite", "pve8", "pve9"} {
		if !strings.Contains(body, want) {
			t.Errorf("cluster page without %q", want)
		}
	}
	for _, bad := range []string{"customer-db", "mixed major versions"} {
		if strings.Contains(body, bad) {
			t.Errorf("cluster page has %q", bad)
		}
	}
	if _, body := e.b.get("/hosts/" + e.node(t, "pve9").id); !strings.Contains(body, "othersite") || !strings.Contains(body, "only watches") {
		t.Error("the host page of the other cluster's node doesn't say that it is only watched")
	}
	if _, body := e.b.get("/hosts/" + e.node(t, "pve2").id); strings.Contains(body, "only watches") {
		t.Error("a node of the cluster is called watched only")
	}
	if r, _ := e.b.post("/cluster/refresh", url.Values{}); !strings.Contains(flashOf(r), "on 2 nodes") {
		t.Errorf("refresh: %s", flashOf(r))
	}
	e.round(t)
	if r, _ := e.b.post("/settings/proxmox/test", url.Values{}); !strings.HasPrefix(flashOf(r), "Node agents on 2 of 2 nodes (pve1, pve2); 1 guests") {
		t.Errorf("test: %s", flashOf(r))
	}
	late := newFakeAgent(t, e.ts, "pve7", "0.21.0", api.RolePVENode, "02:00:00:00:77:07")
	if err := e.ts.st.SaveNodeFacts(e.ctx, late.id, &api.PVEFacts{CollectedAt: time.Now(), Node: "pve7", Cluster: "third", Version: "8.3.2",
		Nodes: []api.PVENode{{Name: "pve7", Online: true}}}); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.b.post("/cluster/"+late.id+"/confirm", url.Values{}); !strings.Contains(flashOf(r), "third") || !strings.Contains(flashOf(r), "homelab") {
		t.Errorf("confirming a node of another cluster: %s", flashOf(r))
	}

	// The rolling update covers the cluster only.
	e.saveNodePolicy(t, nil)
	id := e.startRolling(t)
	r := e.drive(t, id, nil)
	if log := events(t, e, id); r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") || strings.Contains(log, "pve8") || strings.Contains(log, "pve9") {
		t.Errorf("%s %s\n%s", r.State, r.Summary, log)
	}
	if n := e.node(t, "pve8").apt.upgrades + e.node(t, "pve9").apt.upgrades; n != 0 {
		t.Errorf("%d upgrades on the other cluster", n)
	}
}

// Two clusters with the same name and the same node names are told apart by
// the ID their agents send.
func TestClustersWithTheSameName(t *testing.T) {
	cl, twin := named("homelab", "pve1", "pve2"), named("homelab", "pve1", "pve2")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	twin.AddGuest(vm(120, "customer-db", "pve1", "02:00:00:00:77:77"))
	e.addNodes(t, twin)
	e.report(t)
	e.useNodeAgents(t)
	if a := e.agent(t, e.id); a.PVEVMID != 120 || a.PVENode != "pve2" {
		t.Errorf("matched to %d on %q (%s)", a.PVEVMID, a.PVENode, a.PVENote)
	}
	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if a, b := cl.Guest(120).Snaps, twin.Guest(120).Snaps; h.State != store.HostDone || len(a) != 1 || len(b) != 0 {
		t.Errorf("snapshots: %v, and %v in the other cluster; %s %s", a, b, h.State, h.Detail)
	}
	e.saveNodePolicy(t, nil)
	r := e.drive(t, e.startRolling(t), nil)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") {
		t.Errorf("%s %s", r.State, r.Summary)
	}
	for i, want := range []int{1, 1, 0, 0} {
		if got := e.nodes[i].apt.upgrades; got != want {
			t.Errorf("node agent %d: %d upgrades, want %d", i, got, want)
		}
	}
}

// Several standalone machines and no cluster: each keeps its guests, its
// hosts' matches and its place in the rolling update. A VM number they share
// belongs to the machine confirmed first.
func TestStandaloneMachines(t *testing.T) {
	first, second := named("", "zeta"), named("", "beta")
	e := setupM8(t, first)
	first.AddGuest(vm(100, "router", "zeta", "02:00:00:00:77:01"))
	first.AddGuest(vm(101, "files", "zeta", "02:00:00:00:77:02"))
	second.AddGuest(vm(100, "minirmm", "beta", "bc:24:11:00:03:00")) // the server itself
	second.AddGuest(vm(101, "db", "beta", "02:00:00:00:77:03"))
	second.AddGuest(vm(200, "app", "beta", e.hostMAC(t)))
	second.Do(func() { second.Nodes[0].Version = "9.1.1" })
	e.addNodes(t, second)
	files := newFakeAgent(t, e.ts, "files", "0.21.0", "", "02:00:00:00:77:02")
	db := newFakeAgent(t, e.ts, "db", "0.21.0", "", "02:00:00:00:77:03")
	e.report(t)
	e.useNodeAgents(t)
	check := func() {
		t.Helper()
		if a := e.agent(t, e.id); a.PVEVMID != 200 || a.PVENode != "beta" {
			t.Errorf("app is matched to %d on %q (%s)", a.PVEVMID, a.PVENode, a.PVENote)
		}
		if a := e.agent(t, files.id); a.PVEVMID != 101 || a.PVENode != "zeta" {
			t.Errorf("files is matched to %d on %q (%s)", a.PVEVMID, a.PVENode, a.PVENote)
		}
		if a := e.agent(t, db.id); a.Guest() || !strings.Contains(a.PVENote, "guest 101 on beta") || !strings.Contains(a.PVENote, "zeta") {
			t.Errorf("a repeated number: %d %q", a.PVEVMID, a.PVENote)
		}
	}
	check()
	if _, err := e.ts.st.QueueJob(e.ctx, e.nodes[0].id, "pve-precheck", nil, "test"); err != nil {
		t.Fatal(err)
	}
	e.round(t) // now the first machine is the last to report
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	check()
	// Right after a start, an agent may not be able to list the guests.
	f := &api.PVEFacts{CollectedAt: time.Now(), Node: "beta", Errors: []string{"cluster resources: failed"}, Nodes: []api.PVENode{{Name: "beta"}}}
	if err := e.ts.st.SaveNodeFacts(e.ctx, e.nodes[1].id, f); err != nil {
		t.Fatal(err)
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	check()
	if _, body := e.b.get("/proxmox"); !strings.Contains(body, "the agent on beta could not list its guests") {
		t.Error("the Proxmox page doesn't say why there was no sync")
	}
	e.report(t)

	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if got := second.Guest(200).Snaps; h.State != store.HostDone || len(got) != 1 {
		t.Errorf("snapshots of the host's VM: %v; %s %s", got, h.State, h.Detail)
	}

	_, body := e.b.get("/cluster")
	for _, want := range []string{"2 standalone machines", ">zeta</a>", ">beta</a>", "router", "app", "runs MiniRMM",
		"not used: zeta has a guest with this number, too", `<a href="/hosts/` + files.id + `">files</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("cluster page without %q", want)
		}
	}
	for _, bad := range []string{"mixed major versions", "Other clusters", "votes", `<a href="/hosts/` + db.id} {
		if strings.Contains(body, bad) {
			t.Errorf("cluster page has %q", bad)
		}
	}

	// The rolling update takes one after the other, the server's machine last.
	e.saveNodePolicy(t, url.Values{"node_standalone": {"1"}})
	id := e.startRolling(t)
	r := e.drive(t, id, nil)
	log := events(t, e, id)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") || !strings.Contains(log, "rolling update of zeta, beta started") {
		t.Errorf("%s %s\n%s", r.State, r.Summary, log)
	}
	if a, b := e.nodes[0].reboots, e.nodes[1].reboots; a != 1 || b != 1 {
		t.Errorf("reboots: %d, %d", a, b)
	}
}

// Two standalone machines with the installer's default name: the rolling
// update covers both.
func TestStandaloneMachinesWithTheSameName(t *testing.T) {
	e := setupM8(t, named("", "pve"))
	e.addNodes(t, named("", "pve"))
	e.round(t)
	e.saveNodePolicy(t, url.Values{"node_standalone": {"1"}})
	r := e.drive(t, e.startRolling(t), nil)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") || e.nodes[0].reboots != 1 || e.nodes[1].reboots != 1 {
		t.Errorf("%s %s, reboots %d and %d", r.State, r.Summary, e.nodes[0].reboots, e.nodes[1].reboots)
	}
}

// A node enrolled again, with its old entry still there: jobs go to the
// agent that reports.
func TestReenrolledNode(t *testing.T) {
	cl := named("homelab", "pve1", "pve2")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	gone := e.nodes[1]
	e.nodes = e.nodes[:1]
	again := named("homelab", "pve1", "pve2")
	again.Nodes = again.Nodes[1:]
	e.addNodes(t, again)
	e.nodes[1].cl, e.nodes[1].apt.c = cl, cl
	e.start(t, e.nodes[1])
	e.report(t)
	e.useNodeAgents(t)
	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if got := cl.Guest(120).Snaps; h.State != store.HostDone || len(got) != 1 {
		t.Errorf("snapshots: %v; %s %s", got, h.State, h.Detail)
	}
	e.saveNodePolicy(t, nil)
	r := e.drive(t, e.startRolling(t), nil)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") {
		t.Errorf("%s %s", r.State, r.Summary)
	}
	if js, _ := e.ts.st.ListAllJobs(e.ctx, store.JobFilter{AgentID: gone.id}, 5); len(js) != 0 {
		t.Errorf("jobs for the old entry: %+v", js[0])
	}
}

// The short report of a health check has no MAC addresses: it costs no host
// its match.
func TestHealthCheckKeepsMatches(t *testing.T) {
	cl := named("homelab", "pve1", "pve2")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	e.report(t)
	e.useNodeAgents(t)
	for _, n := range e.nodes {
		if _, err := e.ts.st.QueueJob(e.ctx, n.id, "pve-precheck", map[string]string{api.ParamScope: "health"}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	e.round(t)
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	if a := e.agent(t, e.id); a.PVEVMID != 120 {
		t.Errorf("matched to %d (%s)", a.PVEVMID, a.PVENote)
	}
}

// A host's number may mean another VM by now: no snapshot of that one.
func TestSnapshotOfTheRightGuest(t *testing.T) {
	// 120 was deleted and made anew since the last sync.
	cl := named("homelab", "pve1", "pve2")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	e.report(t)
	e.useNodeAgents(t)
	gid := e.guestGroup(t, e.id)
	cl.Do(func() { cl.Guests[0].Config["net0"] = "virtio=02:00:00:00:77:99,bridge=vmbr0" })
	e.report(t)
	h := e.patchGuests(t, gid, e.id)
	if h.State != store.HostSkipped || !strings.Contains(h.Detail, "guest 120") || len(cl.Guest(120).Snaps) != 0 {
		t.Errorf("another VM 120: %s %s, snapshots %v", h.State, h.Detail, cl.Guest(120).Snaps)
	}
}

// Mapped by hand while both clusters were one list: the number was the
// other cluster's.
func TestMappedByHandToAnotherCluster(t *testing.T) {
	cl, other := named("homelab", "pve1", "pve2"), named("othersite", "pve9")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "unrelated", "pve1", "02:00:00:00:77:01"))
	other.AddGuest(vm(120, "app", "pve9", e.hostMAC(t)))
	e.addNodes(t, other)
	e.report(t)
	e.useNodeAgents(t)
	manual := func(node string) {
		t.Helper()
		if err := e.ts.st.SetAgentGuest(e.ctx, e.id, 120, node, "qemu", store.MapManual, ""); err != nil {
			t.Fatal(err)
		}
	}
	manual("pve9")
	gid := e.guestGroup(t, e.id)
	h := e.patchGuests(t, gid, e.id)
	if h.State != store.HostSkipped || !strings.Contains(h.Detail, "othersite") || len(cl.Guest(120).Snaps) != 0 {
		t.Errorf("%s %s, snapshots %v", h.State, h.Detail, cl.Guest(120).Snaps)
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	if a := e.agent(t, e.id); a.PVEMap != store.MapManual || a.PVEVMID != 120 || a.PVENode != "pve9" || !strings.Contains(a.PVENote, "othersite") {
		t.Errorf("after the sync: %d on %s, %q", a.PVEVMID, a.PVENode, a.PVENote)
	}

	// Without a sign of being another machine, the admin's word counts.
	other.Do(func() { other.Guests[0].Config["net0"] = "virtio=02:00:00:00:77:02,bridge=vmbr0" })
	e.report(t)
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	if a := e.agent(t, e.id); a.PVENode != "pve1" || a.PVENote != "" {
		t.Errorf("mapped by hand: %d on %s, %q", a.PVEVMID, a.PVENode, a.PVENote)
	}
}

// Old snapshots are deleted where they were taken, whatever the host is
// matched to now; one that is gone already holds up nothing.
func TestRetentionWhereTaken(t *testing.T) {
	cl, other := named("homelab", "pve1", "pve2"), named("othersite", "pve9")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "app", "pve2", e.hostMAC(t)))
	other.AddGuest(vm(120, "customer-db", "pve9", "02:00:00:00:77:77"))
	other.AddGuest(vm(130, "customer-web", "pve9", "02:00:00:00:77:78"))
	e.addNodes(t, other)
	web := newFakeAgent(t, e.ts, "customer-web", "0.21.0", "", "02:00:00:00:77:78")
	old := time.Now().Add(-30 * 24 * time.Hour)
	add := func(c *pvesim.Cluster, id string, vmid int, node, name string, there bool) {
		t.Helper()
		if err := e.ts.st.AddSnapshot(e.ctx, &store.Snapshot{AgentID: id, Kind: "snapshot", VMID: vmid, Node: node, Type: "qemu", Name: name,
			State: store.SnapOK, CreatedAt: old}); err != nil {
			t.Fatal(err)
		}
		if there {
			g := c.Guest(vmid)
			c.Do(func() { g.Snaps = append(g.Snaps, name) })
		}
	}
	add(cl, e.id, 120, "pve2", "minirmm-20251101-0301", false) // deleted by hand in Proxmox
	add(cl, e.id, 120, "pve1", "minirmm-20251101-0302", true)  // the guest has moved since
	add(other, e.id, 120, "pve9", "minirmm-20251101-0303", true)
	add(other, web.id, 130, "pve9", "minirmm-20251101-0304", true)
	add(other, web.id, 140, "pve9", "minirmm-20251101-0305", false) // the guest is gone, too
	add(cl, e.id, 120, "pve2", "by-hand", true)
	e.report(t)
	e.useNodeAgents(t)
	for range 4 {
		e.round(t)
		e.ts.srv.PVEOnce(e.ctx, time.Now())
	}
	if got := strings.Join(cl.Guest(120).Snaps, " "); got != "by-hand" {
		t.Errorf("left in the cluster: %s", got)
	}
	if a, b := other.Guest(120).Snaps, other.Guest(130).Snaps; len(a)+len(b) != 0 {
		t.Errorf("left in the other cluster: %v %v", a, b)
	}
	for _, id := range []string{e.id, web.id} {
		snaps, _ := e.ts.st.ListSnapshots(e.ctx, id, 10)
		for _, sn := range snaps {
			if want := map[bool]string{true: store.SnapOK, false: store.SnapDeleted}[sn.Name == "by-hand" || sn.VMID == 140]; sn.State != want {
				t.Errorf("%s is %s", sn.Name, sn.State)
			}
		}
	}
	if js, _ := e.ts.st.ListAllJobs(e.ctx, store.JobFilter{Type: "pve-snapshot"}, 20); len(js) != 4 {
		t.Errorf("%d jobs", len(js))
	}
}
