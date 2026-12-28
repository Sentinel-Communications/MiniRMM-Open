package httpd_test

// Several Proxmox clusters and standalone machines on one server: guest
// numbers repeat in each of them.

import (
	"fmt"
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

// sync matches the hosts to the guests that the node agents reported.
func (e *m8env) sync(t *testing.T) {
	t.Helper()
	e.report(t)
	e.ts.srv.PVEOnce(e.ctx, time.Now())
}

// mapped is the guest that a host is, "120 pve2", or why it is none.
func (e *m8env) mapped(t *testing.T, id string) string {
	t.Helper()
	a := e.agent(t, id)
	if !a.Guest() {
		return a.PVENote
	}
	return fmt.Sprintf("%d %s", a.PVEVMID, a.PVENode)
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

// Two clusters on one server, both with a VM 120: each has its own page,
// matches, snapshots and node update.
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
	db := newFakeAgent(t, e.ts, "customer-db", "0.21.0", "", "02:00:00:00:77:77")
	web := newFakeAgent(t, e.ts, "customer-web", "0.21.0", "", "02:00:00:00:77:78")
	e.sync(t)
	for id, want := range map[string]string{e.id: "120 pve2", db.id: "120 pve9", web.id: "130 pve9"} {
		if got := e.mapped(t, id); got != want {
			t.Errorf("mapped to %s, want %s", got, want)
		}
	}
	home, site := e.clusterOf(t, e.node(t, "pve1").id), e.clusterOf(t, e.node(t, "pve9").id)

	// Each host's snapshot is taken in its own cluster.
	gid := e.guestGroup(t, e.id)
	h := e.patchGuests(t, gid, e.id)
	if a, b := cl.Guest(120).Snaps, other.Guest(120).Snaps; h.State != store.HostDone || len(a) != 1 || len(b) != 0 {
		t.Errorf("snapshots: %v, and %v in the other cluster; %s %s", a, b, h.State, h.Detail)
	}
	_ = e.ts.st.SetAgentGroup(e.ctx, db.id, gid)
	db.scan(t)
	run := runNow(t, e.b, gid)
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	e.b.post("/runs/"+run+"/stop", url.Values{}) // the snapshot is enough
	e.round(t)
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if a, b, h := cl.Guest(120).Snaps, other.Guest(120).Snaps, runHost(t, e.ts, run, db.id); len(a) != 1 || len(b) != 1 || !strings.HasPrefix(h.Detail, "snapshot done") {
		t.Errorf("the other host's snapshots: %v and %v; %s", a, b, h.Detail)
	}

	// The pages: a list of both, and one for each with nothing of the other.
	_, body := e.b.get("/cluster")
	for _, want := range []string{home, "homelab", site, "othersite", "8.3.2", "9.1.1"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list has no %q", want)
		}
	}
	for path, x := range map[string]struct{ has, not []string }{
		home: {[]string{"Proxmox cluster: homelab", ">pve2</a>", ">app<"}, []string{"othersite", "pve9", "customer-db", "mixed major versions"}},
		site: {[]string{"Proxmox cluster: othersite", ">pve9</a>", "customer-db", "customer-web"}, []string{"homelab", "pve2", ">app<", "mixed major versions"}},
	} {
		_, body := e.b.get(path)
		for _, want := range x.has {
			if !strings.Contains(body, want) {
				t.Errorf("%s has no %q", path, want)
			}
		}
		for _, bad := range x.not {
			if strings.Contains(body, bad) {
				t.Errorf("%s has %q", path, bad)
			}
		}
	}
	for name, want := range map[string]string{"pve9": "Proxmox VE node of othersite", "pve2": "Proxmox VE node of homelab"} {
		if _, body := e.b.get("/hosts/" + e.node(t, name).id); !strings.Contains(body, want) {
			t.Errorf("the host page of %s doesn't say %q", name, want)
		}
	}
	if _, body := e.b.get("/hosts/" + db.id); !strings.Contains(body, `on pve9 in <a href="`+site+`">othersite</a>`) {
		t.Error("a guest's host page doesn't say which cluster it is in")
	}
	if _, body := e.b.get("/proxmox"); !strings.Contains(body, `<optgroup label="othersite">`) || !strings.Contains(body, `value="`+strings.TrimPrefix(site, "/cluster/")+`:120"`) {
		t.Error("the guests page doesn't tell them apart")
	}
	if r, _ := e.b.post(home+"/refresh", url.Values{}); !strings.Contains(flashOf(r), "on 2 nodes") {
		t.Errorf("refresh: %s", flashOf(r))
	}
	e.round(t)
	for path, want := range map[string]string{home: "Node agents on 2 of 2 nodes (pve1, pve2); 1 guests", site: "Node agents on 2 of 2 nodes (pve8, pve9); 2 guests"} {
		if r, _ := e.b.post(path+"/test", url.Values{}); !strings.HasPrefix(flashOf(r), want) {
			t.Errorf("test: %s", flashOf(r))
		}
	}

	// A node of a third one appears when it is confirmed.
	late := newFakeAgent(t, e.ts, "pve7", "0.21.0", "", "02:00:00:00:77:07")
	late.f.Role = api.RolePVENode
	late.checkin()
	if err := e.ts.srv.SaveNodeFacts(e.ctx, late.id, &api.PVEFacts{CollectedAt: time.Now(), Node: "pve7", Cluster: "third", Version: "8.3.2",
		Nodes: []api.PVENode{{Name: "pve7", Online: true}}, Guests: []api.PVEVM{}, Storages: []api.PVEStor{{Name: "local"}}}); err != nil {
		t.Fatal(err)
	}
	if _, body := e.b.get("/cluster"); strings.Contains(body, "third") || !strings.Contains(body, "waiting for confirmation") {
		t.Error("the list before the confirmation")
	}
	if r, _ := e.b.post("/hosts/"+late.id+"/node/confirm", url.Values{}); flashOf(r) != "Node agent confirmed: pve7 is in the cluster third. It has 0 guests; MiniRMM has 0 of them as hosts." {
		t.Errorf("confirming a node of another cluster: %s", flashOf(r))
	}
	e.b.post(e.clusterOf(t, late.id)+"/settings", url.Values{"label": {""}, "retention_days": {"7"}, "relup_retention_days": {"7"}}) // no node updates

	// The node policy updates one cluster after the other.
	e.saveNodePolicy(t, nil)
	_, body = e.b.get(fmt.Sprintf("/policies/%d", e.gid))
	if !strings.Contains(body, `A run updates <a href="`+home+`">homelab</a>, <a href="`+site+`">othersite</a>, one after the other`) || !strings.Contains(body, "/settings\">third</a>.") {
		t.Error("the node policy's page doesn't say what a run updates")
	}
	first := e.startRolling(t)
	runs, _ := e.ts.st.ListRuns(e.ctx, store.RunRunning, 10)
	if len(runs) != 2 || runs[1].ID != first || runs[1].About != "homelab" || runs[0].About != "othersite" {
		t.Fatalf("runs: %+v", runs)
	}
	second := runs[0].ID
	if _, body := e.b.get("/runs/" + second); !strings.Contains(body, "waiting for the updates of other clusters") {
		t.Error("the second run's page doesn't say that it waits")
	}
	if _, body := e.b.get(site); !strings.Contains(body, "waiting for its turn") {
		t.Error("the second cluster's page doesn't say that it waits")
	}
	r := e.drive(t, first, func() bool { return e.node(t, "pve8").apt.upgrades > 0 })
	if log := events(t, e, first); r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") || strings.Contains(log, "pve8") || strings.Contains(log, "pve9") {
		t.Errorf("%s %s\n%s", r.State, r.Summary, log)
	}
	r = e.drive(t, second, nil)
	if log := events(t, e, second); r.State != store.RunDone || !strings.Contains(r.Summary, "2 done") || strings.Contains(log, "pve1") || !strings.Contains(log, "it waits for the update of homelab") {
		t.Errorf("%s %s\n%s", r.State, r.Summary, log)
	}
	for _, n := range e.nodes {
		if n.apt.upgrades != 1 {
			t.Errorf("%s: %d upgrades", n.name, n.apt.upgrades)
		}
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
	e.sync(t)
	if got := e.mapped(t, e.id); got != "120 pve2" {
		t.Errorf("mapped to %s", got)
	}
	if _, body := e.b.get("/cluster"); !strings.Contains(body, "homelab (#1)") || !strings.Contains(body, "homelab (#2)") {
		t.Error("the list doesn't tell them apart")
	}
	e.b.post("/cluster/2/settings", url.Values{"label": {"Customer"}, "updates": {"1"}, "retention_days": {"7"}, "relup_retention_days": {"7"}})
	if _, body := e.b.get("/cluster"); strings.Contains(body, "(#") || !strings.Contains(body, ">Customer</a>") {
		t.Error("the list after one has got a name")
	}
	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if a, b := cl.Guest(120).Snaps, twin.Guest(120).Snaps; h.State != store.HostDone || len(a) != 1 || len(b) != 0 {
		t.Errorf("snapshots: %v, and %v in the other cluster; %s %s", a, b, h.State, h.Detail)
	}
	// The button of one of them.
	e.saveNodePolicy(t, nil)
	r, _ := e.b.post("/cluster/2/update", url.Values{})
	id := strings.TrimPrefix(r.Request.URL.Path, "/runs/")
	if run := e.drive(t, id, nil); run.State != store.RunDone || run.About != "Customer" || !strings.Contains(run.Summary, "2 done") {
		t.Errorf("%s %s of %s", run.State, run.Summary, run.About)
	}
	for i, want := range []int{0, 0, 1, 1} {
		if got := e.nodes[i].apt.upgrades; got != want {
			t.Errorf("node agent %d: %d upgrades, want %d", i, got, want)
		}
	}
}

// Several standalone machines: each has its guests, its hosts' matches and
// its node update, also for the numbers that they share.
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
	e.sync(t)
	check := func() {
		t.Helper()
		for id, want := range map[string]string{e.id: "200 beta", files.id: "101 zeta", db.id: "101 beta"} {
			if got := e.mapped(t, id); got != want {
				t.Errorf("mapped to %s, want %s", got, want)
			}
		}
	}
	check()
	// Right after a start, an agent may not be able to list the guests.
	f := &api.PVEFacts{CollectedAt: time.Now(), Node: "beta", Errors: []string{"cluster resources: failed"}, Nodes: []api.PVENode{{Name: "beta"}}}
	if err := e.ts.srv.SaveNodeFacts(e.ctx, e.nodes[1].id, f); err != nil {
		t.Fatal(err)
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	check()
	if _, body := e.b.get("/proxmox"); !strings.Contains(body, "the agent on beta could not list its guests") {
		t.Error("the Proxmox page doesn't say why there was no sync")
	}
	e.sync(t)

	h := e.patchGuests(t, e.guestGroup(t, e.id), e.id)
	if got := second.Guest(200).Snaps; h.State != store.HostDone || len(got) != 1 {
		t.Errorf("snapshots of the host's VM: %v; %s %s", got, h.State, h.Detail)
	}

	_, zeta := e.b.get(e.clusterOf(t, e.nodes[0].id))
	_, beta := e.b.get(e.clusterOf(t, e.nodes[1].id))
	for _, x := range []struct{ body, want, not string }{
		{zeta, "Proxmox machine: zeta", "beta"}, {zeta, `<a href="/hosts/` + files.id + `">files</a>`, "votes"}, {zeta, "router", "runs MiniRMM"},
		{beta, "Proxmox machine: beta", "zeta"}, {beta, `<a href="/hosts/` + db.id + `">db</a>`, "router"}, {beta, "runs MiniRMM", "mixed major versions"},
	} {
		if !strings.Contains(x.body, x.want) || strings.Contains(x.body, x.not) {
			t.Errorf("a machine's page lacks %q or has %q", x.want, x.not)
		}
	}

	// The node update takes one after the other, the server's machine last,
	// though its name comes first.
	e.saveNodePolicy(t, url.Values{"node_standalone": {"1"}})
	e.startRolling(t)
	runs, _ := e.ts.st.ListRuns(e.ctx, store.RunRunning, 10)
	if len(runs) != 2 || runs[0].About != "beta" || runs[1].About != "zeta" {
		t.Fatalf("runs: %+v", runs)
	}
	for _, i := range []int{1, 0} {
		if r := e.drive(t, runs[i].ID, nil); r.State != store.RunDone || !strings.Contains(r.Summary, "1 done") {
			t.Errorf("%s %s\n%s", r.State, r.Summary, events(t, e, r.ID))
		}
	}
	if a, b := e.nodes[0].reboots, e.nodes[1].reboots; a != 1 || b != 1 {
		t.Errorf("reboots: %d, %d", a, b)
	}
}

// Two standalone machines with the installer's default name.
func TestStandaloneMachinesWithTheSameName(t *testing.T) {
	e := setupM8(t, named("", "pve"))
	e.addNodes(t, named("", "pve"))
	e.round(t)
	e.saveNodePolicy(t, url.Values{"node_standalone": {"1"}})
	e.startRolling(t)
	runs, _ := e.ts.st.ListRuns(e.ctx, store.RunRunning, 10)
	if len(runs) != 2 || runs[1].About != "pve (#1)" || runs[0].About != "pve (#2)" {
		t.Fatalf("runs: %+v", runs)
	}
	for i := range runs {
		if r := e.drive(t, runs[1-i].ID, nil); r.State != store.RunDone || !strings.Contains(r.Summary, "1 done") {
			t.Errorf("%s %s", r.State, r.Summary)
		}
	}
	if e.nodes[0].reboots != 1 || e.nodes[1].reboots != 1 {
		t.Errorf("reboots %d and %d", e.nodes[0].reboots, e.nodes[1].reboots)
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
	e.sync(t)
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
	e.sync(t)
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
	e.sync(t)
	gid := e.guestGroup(t, e.id)
	cl.Do(func() { cl.Guests[0].Config["net0"] = "virtio=02:00:00:00:77:99,bridge=vmbr0" })
	e.report(t)
	h := e.patchGuests(t, gid, e.id)
	if h.State != store.HostSkipped || !strings.Contains(h.Detail, "guest 120") || len(cl.Guest(120).Snaps) != 0 {
		t.Errorf("another VM 120: %s %s, snapshots %v", h.State, h.Detail, cl.Guest(120).Snaps)
	}
}

// A guest that an admin picks counts in the cluster that they picked it in.
func TestMappedByHandToAnotherCluster(t *testing.T) {
	cl, other := named("homelab", "pve1", "pve2"), named("othersite", "pve9")
	e := setupM8(t, cl)
	cl.AddGuest(vm(120, "unrelated", "pve1", "02:00:00:00:77:01"))
	other.AddGuest(vm(120, "app", "pve9", "02:00:00:00:77:02")) // with a MAC that the host doesn't have
	e.addNodes(t, other)
	e.sync(t)
	pick := func(v, want string) {
		t.Helper()
		if r, _ := e.b.post("/hosts/"+e.id+"/pve", url.Values{"vmid": {v}}); !strings.Contains(flashOf(r), want) {
			t.Fatalf("%q: %s", v, flashOf(r))
		}
	}
	pick("120", "There are several guests with this number (120 in homelab, 120 in othersite)")
	pick("120 elsewhere", "was not in the last sync")
	pick("120 othersite", "Mapped to qemu 120 in othersite (app) by hand.")
	gid := e.guestGroup(t, e.id)
	h := e.patchGuests(t, gid, e.id)
	if a, b := cl.Guest(120).Snaps, other.Guest(120).Snaps; h.State != store.HostDone || len(a) != 0 || len(b) != 1 {
		t.Errorf("%s %s, snapshots %v and %v", h.State, h.Detail, a, b)
	}
	e.sync(t)
	if a := e.agent(t, e.id); a.PVEMap != store.MapManual || a.PVEVMID != 120 || a.PVENode != "pve9" || a.PVENote != "" {
		t.Errorf("after the sync: %d on %s, %q", a.PVEVMID, a.PVENode, a.PVENote)
	}

	// The other cluster's guest has this host's MAC address: no snapshot.
	cl.Do(func() { cl.Guests[0].Config["net0"] = "virtio=" + e.hostMAC(t) + ",bridge=vmbr0" })
	e.sync(t)
	e.fake.mu.Lock()
	e.fake.pkgs = basePkgs()
	e.fake.mu.Unlock()
	e.action(t, "scan")
	if err := e.ag.RunOnce(e.ctx); err != nil {
		t.Fatal(err)
	}
	h = e.patchGuests(t, gid, e.id)
	if h.State != store.HostSkipped || !strings.Contains(h.Detail, "it is guest 120 on pve1 in homelab") || len(cl.Guest(120).Snaps) != 0 {
		t.Errorf("%s %s, snapshots %v", h.State, h.Detail, cl.Guest(120).Snaps)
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
	e.sync(t)
	in := map[*pvesim.Cluster]int64{}
	for _, n := range e.nodes {
		in[n.cl], _ = e.ts.st.NodeCluster(e.ctx, n.id)
	}
	add := func(c *pvesim.Cluster, id string, vmid int, node, name string, there bool) {
		t.Helper()
		if err := e.ts.st.AddSnapshot(e.ctx, &store.Snapshot{AgentID: id, Kind: "snapshot", Cluster: in[c], VMID: vmid, Node: node, Type: "qemu", Name: name,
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
	e.sync(t)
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
