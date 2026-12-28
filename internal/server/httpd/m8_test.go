package httpd_test

// Milestone 8: Proxmox node agents and the rolling node update, with real
// node agents (agent package) on a simulated cluster (pvesim).

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// nodeApt is apt on a simulated node: dist-upgrade installs a new kernel.
type nodeApt struct {
	aptSim
	c        *pvesim.Cluster
	node     string
	upgrades int
	newKern  string
	during   func() // what else happens meanwhile (under the cluster lock)
	fail     error
}

func (n *nodeApt) DistUpgrade(_ context.Context, out io.Writer) error {
	if n.fail != nil {
		return n.fail
	}
	n.upgrades++
	fmt.Fprintln(out, "Setting up proxmox-kernel-"+n.newKern+"-signed ...")
	n.c.Do(func() {
		nd := n.c.Nodes[0]
		for _, x := range n.c.Nodes {
			if x.Name == n.node {
				nd = x
			}
		}
		if n.newKern != "" && !strings.Contains(strings.Join(nd.Kernels, " "), n.newKern) {
			nd.Kernels = append(nd.Kernels, n.newKern)
		}
		if n.during != nil {
			n.during()
		}
	})
	n.mu.Lock()
	n.pkgs = nil
	n.mu.Unlock()
	return nil
}

type m8node struct {
	name    string
	cl      *pvesim.Cluster
	c       *client.Client
	id      string
	apt     *nodeApt
	ag      *agent.Agent
	reboots int
	hostJob bool
	off     bool // its agent doesn't check in
}

type m8env struct {
	*m4env
	cl    *pvesim.Cluster
	nodes []*m8node
	ctx   context.Context
	boot  int
	gid   int64
}

func (e *m8env) start(t *testing.T, n *m8node) {
	t.Helper()
	cfg := agentCfgs[n.c]
	cfg.PVEHostJobs = n.hostJob
	a, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test",
		agent.WithPVE(n.cl.Env(n.name)),
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return n.apt, nil }),
		agent.WithInstalling(func() string { return "" }),
		agent.WithFacts(func(f *api.Facts) { f.MachineID = fmt.Sprintf("%p %s", n.cl, n.name) }),
		agent.WithReboot(func(context.Context) error {
			n.reboots++
			nd := n.cl.Node(n.name)
			n.cl.Do(func() { nd.Running = nd.Kernels[len(nd.Kernels)-1] })
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	n.ag = a
}

func setupM8(t *testing.T, cl *pvesim.Cluster) *m8env {
	t.Helper()
	t.Cleanup(httpd.SetRollTiming(0, time.Hour))
	oldBoot := journal.BootID
	e := &m8env{m4env: setupM4(t), cl: cl, ctx: serverCtx}
	journal.BootID = func() string { return "boot-" + strconv.Itoa(e.boot) }
	t.Cleanup(func() { journal.BootID = oldBoot })
	e.ts.srv.SetServerMACs([]string{"bc:24:11:00:03:00"})
	// The test's guest host must not be patched by the default policy.
	p := store.DefaultPolicy(1)
	p.Days = 0
	_ = e.ts.st.SavePolicy(e.ctx, p, "test")
	e.addNodes(t, cl)
	e.round(t)
	a, err := e.ts.st.GetAgent(e.ctx, e.nodes[0].id)
	if err != nil || a.Role != api.RolePVENode || a.GroupName != "Proxmox nodes" {
		t.Fatalf("node agent: %v %+v", err, a)
	}
	groups, _ := e.ts.st.ListGroups(e.ctx)
	for _, g := range groups {
		if g.Builtin == "pve-nodes" {
			e.gid = g.ID
		}
	}
	return e
}

// addNodes enrolls and confirms a node agent on every node of cl.
func (e *m8env) addNodes(t *testing.T, cl *pvesim.Cluster) {
	t.Helper()
	for _, nd := range cl.Nodes {
		tok, _, _ := e.ts.st.CreateEnrollToken(e.ctx, "node", 0, 1, time.Hour, "test")
		c := newAgent(t, e.ts, e.ts.ca.RootFingerprint())
		f := testFacts("test")
		f.Hostname, f.Role = nd.Name, api.RolePVENode
		if _, err := c.Enroll(e.ctx, tok, f); err != nil {
			t.Fatal(err)
		}
		// Audit (milestone 10): node facts count only once an admin confirms
		// the agent as a node.
		if err := e.ts.st.ConfirmNodeAgent(e.ctx, c.Identity().AgentID); err != nil {
			t.Fatal(err)
		}
		n := &m8node{name: nd.Name, cl: cl, c: c, id: c.Identity().AgentID, hostJob: true,
			apt: &nodeApt{c: cl, node: nd.Name, newKern: "6.8.12-10-pve", aptSim: aptSim{pkgs: []api.PackageUpdate{
				{Name: "pve-manager", Arch: "amd64", Current: "8.3.2", Available: "8.3.5", Action: api.ActionUpgrade}}}}}
		e.start(t, n)
		e.nodes = append(e.nodes, n)
	}
}

// round: every node agent checks in once and runs its jobs; a node whose
// agent rebooted the machine starts again on a new boot.
func (e *m8env) round(t *testing.T) {
	t.Helper()
	for _, n := range e.nodes {
		if n.off {
			continue
		}
		before := n.reboots
		if err := n.ag.RunOnce(e.ctx); err != nil {
			t.Fatalf("%s: %v", n.name, err)
		}
		if n.reboots > before {
			e.boot++
			e.start(t, n)
		}
	}
}

// drive runs the engine and the agents until the run leaves "running", or
// until stop says so.
func (e *m8env) drive(t *testing.T, runID string, stop func() bool) *store.Run {
	t.Helper()
	for i := 0; i < 200; i++ {
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
		r, err := e.ts.st.GetRun(e.ctx, runID)
		if err != nil {
			t.Fatal(err)
		}
		if r.State != store.RunRunning || (stop != nil && stop()) {
			return r
		}
		e.round(t)
	}
	t.Fatalf("run %s did not finish", runID)
	return nil
}

func (e *m8env) startRolling(t *testing.T) string {
	t.Helper()
	r, _ := e.b.post(fmt.Sprintf("/policies/%d/run", e.gid), url.Values{})
	if !strings.HasPrefix(r.Request.URL.Path, "/runs/") {
		t.Fatalf("rolling run not started: %s %s", r.Request.URL, flashOf(r))
	}
	return strings.TrimPrefix(r.Request.URL.Path, "/runs/")
}

// clusterOf is the page of the cluster that a node agent is in.
func (e *m8env) clusterOf(t *testing.T, nodeAgent string) string {
	t.Helper()
	id, err := e.ts.st.NodeCluster(e.ctx, nodeAgent)
	if err != nil || id == 0 {
		t.Fatalf("cluster %d, %v", id, err)
	}
	return fmt.Sprintf("/cluster/%d", id)
}

func (e *m8env) saveNodePolicy(t *testing.T, v url.Values) {
	t.Helper()
	base := url.Values{"start_time": {"03:00"}, "time_zone": {"UTC"}, "window_minutes": {"240"}, "reboot": {"if-required"},
		"node_unmovable": {"shutdown"}, "node_local_disks": {"migrate"}}
	for k, vs := range v {
		base[k] = vs
	}
	r, body := e.b.post(fmt.Sprintf("/policies/%d", e.gid), base)
	if flashOf(r) != "Node policy saved." {
		t.Fatalf("node policy: %s %s", flashOf(r), between(body, `class="flash error">`, "<"))
	}
}

func events(t *testing.T, e *m8env, runID string) string {
	t.Helper()
	ev, err := e.ts.st.RunEvents(e.ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, x := range ev {
		fmt.Fprintf(&b, "%s: %s\n", x.Node, x.Text)
	}
	return b.String()
}

func threeNodes() *pvesim.Cluster {
	c := pvesim.New("homelab", 3)
	c.Ceph, c.CephHealth, c.CephChecks, c.PGs, c.PGClean = true, "HEALTH_WARN", []string{"POOL_APP_NOT_ENABLED"}, 128, 128
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 4 << 30, HA: true, Config: map[string]any{"scsi0": "shared:a,size=10G"}})
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"scsi0": "local-zfs:b,size=20G"}})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Name: "gpu", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"hostpci0": "01:00", "scsi0": "shared:c,size=10G"}})
	c.AddGuest(&pvesim.Guest{VMID: 103, Type: "qemu", Name: "old", Node: "pve3", MaxMem: 2 << 30, Status: "stopped"})
	c.AddGuest(&pvesim.Guest{VMID: 300, Type: "lxc", Name: "minirmm", Node: "pve2", MaxMem: 1 << 30,
		Config: map[string]any{"rootfs": "shared:d,size=8G", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:03:00"}})
	return c
}

func TestRollingUpdate(t *testing.T) {
	e := setupM8(t, threeNodes())
	cl := e.cl

	// Cluster page: nodes, guests, blockers, the server's container.
	_, body := e.b.get("/cluster")
	for _, want := range []string{"Proxmox cluster: homelab", "3 or more nodes", "Ceph HEALTH_WARN (POOL_APP_NOT_ENABLED), 128/128 PGs",
		"6.8.12-4-pve", "passthrough: hostpci0 (PCI)", "runs MiniRMM", "Enter maintenance", "20.0 GiB", "Start rolling update"} {
		if !strings.Contains(body, want) {
			t.Errorf("cluster page lacks %q", want)
		}
	}
	// The default node policy is never scheduled; manual runs work.
	if runs, _ := e.ts.st.ListRuns(e.ctx, store.RunRunning, 10); len(runs) != 0 {
		t.Fatal("a run started by itself")
	}
	_, body = e.b.get(fmt.Sprintf("/policies/%d", e.gid))
	if !strings.Contains(body, "Rolling node update") || strings.Contains(body, "Approval mode") {
		t.Error("node policy page")
	}
	e.saveNodePolicy(t, url.Values{"node_move_back": {"1"}})

	// A guest run started during the node run does not release Proxmox
	// guests: covered by locking below. Start the rolling update.
	runID := e.startRolling(t)
	r := e.drive(t, runID, nil)
	log := events(t, e, runID)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "3 done") {
		t.Fatalf("run %s: %s\n%s", r.State, r.Summary, log)
	}
	t.Log("\n" + log)
	// Order: pve2 runs the MiniRMM container, so it goes last.
	if !strings.Contains(log, "rolling update of pve1, pve3, pve2 started") || !strings.Contains(log, "pve2 runs the MiniRMM server (guest 300) and goes last") {
		t.Errorf("order:\n%s", log)
	}
	for _, want := range []string{
		"health baseline: Ceph checks POOL_APP_NOT_ENABLED",
		"pve1: VM 102 (gpu): shut down for the reboot (passthrough: hostpci0 (PCI)), started again afterwards",
		"pve1: VM 100 (web): HA, moved by the HA manager",
		"pve1: entering HA maintenance",
		"pve1: moving guests off: 101 → ",
		"pve1: setting Ceph noout",
		"pve1: patching: apt-get dist-upgrade",
		"pve1: rebooting (if-required)",
		"pve1: rebooted; agent started again",
		"pve1: node back; cluster quorate and storage healthy",
		"pve1: unsetting Ceph noout",
		"pve1: leaving HA maintenance",
		"pve1: restoring guests: 101 → pve1, 102 start",
		"pve2: CT 300 (minirmm): restart migration (down while it moves); this is the MiniRMM server",
		"run finished: 3 done",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q\n%s", want, log)
		}
	}
	for _, n := range e.nodes {
		if n.apt.upgrades != 1 || n.reboots != 1 {
			t.Errorf("%s: %d upgrades, %d reboots", n.name, n.apt.upgrades, n.reboots)
		}
		if nd := cl.Node(n.name); nd.Running != "6.8.12-10-pve" || nd.Maintenance {
			t.Errorf("%s: kernel %s maintenance %v", n.name, nd.Running, nd.Maintenance)
		}
	}
	if cl.NoOut {
		t.Error("noout still set")
	}
	// Guests back where they were (101 moved back; HA 100 is left to
	// Proxmox, which our sim does not move back; 102 started again).
	if g := cl.Guest(101); g.Node != "pve1" || g.Status != "running" {
		t.Errorf("101 on %s %s", g.Node, g.Status)
	}
	if g := cl.Guest(102); g.Node != "pve1" || g.Status != "running" {
		t.Errorf("102 on %s %s", g.Node, g.Status)
	}
	if g := cl.Guest(300); g.Node != "pve2" {
		t.Errorf("300 on %s", g.Node)
	}
	if g := cl.Guest(103); g.Node != "pve3" || g.Status != "stopped" {
		t.Error("the stopped guest was touched")
	}
	// Each patch and reboot carried the run marker; the run page shows the log.
	_, body = e.b.get("/runs/" + runID)
	if !strings.Contains(body, "Rolling node update") || !strings.Contains(body, "leaving HA maintenance") {
		t.Error("run page")
	}
	// Node agents refuse a plain patch from the dashboard.
	if _, err := e.ts.st.QueueJob(e.ctx, e.nodes[0].id, "patch", nil, "test"); err != nil {
		t.Fatal(err)
	}
	e.round(t)
	js, _ := e.ts.st.ListAllJobs(e.ctx, store.JobFilter{AgentID: e.nodes[0].id}, 1)
	if len(js) == 0 {
		t.Fatal("no job")
	}
	if j, _ := e.ts.st.GetJob(e.ctx, js[0].ID); j.Status != api.JobFailed || !strings.Contains(j.Output, "this is a Proxmox VE node") {
		t.Errorf("plain patch on a node: %+v", j)
	}
}

func TestRollingFailureAndResume(t *testing.T) {
	e := setupM8(t, threeNodes())
	cl := e.cl
	e.saveNodePolicy(t, nil)
	cl.FailMove[101] = true
	runID := e.startRolling(t)
	r := e.drive(t, runID, nil)
	log := events(t, e, runID)
	if r.State != store.RunStopped || !strings.Contains(r.Summary, "stopped at pve1, step Move guests off") ||
		!strings.Contains(r.Summary, "migration aborted") || !strings.Contains(r.Summary, "Left in HA maintenance: pve1") {
		t.Fatalf("stop: %s %s\n%s", r.State, r.Summary, log)
	}
	if e.nodes[0].apt.upgrades != 0 || e.nodes[0].reboots != 0 {
		t.Error("patched or rebooted after a failed evacuation")
	}
	hosts, _ := e.ts.st.RunHosts(e.ctx, runID)
	if hosts[0].State != store.HostFailed || hosts[1].State != store.HostSkipped {
		t.Errorf("hosts %s %s", hosts[0].State, hosts[1].State)
	}
	als, _ := e.ts.st.ListAlerts(e.ctx, store.AlertFilter{}, 50)
	found := false
	for _, a := range als {
		if a.Type == "node-run-stopped" && strings.Contains(a.Title, "Rolling node update stopped at pve1") && strings.Contains(a.Body, "Left in HA maintenance") {
			found = true
		}
	}
	if !found {
		t.Errorf("no alert: %+v", als)
	}
	// Fix the cause and resume: the run carries on from the failed step.
	cl.FailMove[101] = false
	r2, _ := e.b.post("/runs/"+runID+"/resume", url.Values{})
	if flashOf(r2) != "Run resumed." {
		t.Fatalf("resume: %s", flashOf(r2))
	}
	r = e.drive(t, runID, nil)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "3 done") {
		t.Fatalf("after resume: %s %s\n%s", r.State, r.Summary, events(t, e, runID))
	}
	if cl.Node("pve1").Maintenance || cl.Count("pve1: ha-manager crm-command node-maintenance enable pve1") != 1 {
		t.Error("maintenance entered twice or left on")
	}
}

func TestRollingPrecheckAndOptIn(t *testing.T) {
	cl := threeNodes()
	cl.Node("pve3").MaxMem = 4 << 30 // too small to take pve1's guests with pve2
	e := setupM8(t, cl)
	e.saveNodePolicy(t, url.Values{"node_local_disks": {"block"}})
	runID := e.startRolling(t)
	r := e.drive(t, runID, nil)
	if r.State != store.RunStopped || !strings.Contains(r.Summary, "precheck failed, nothing was changed on pve1") || !strings.Contains(r.Summary, "VM 101 (db) has local disks") {
		t.Fatalf("precheck: %s", r.Summary)
	}
	if cl.Count("pve1: ha-manager") != 0 || cl.Count("pve1: pvesh create") != 0 {
		t.Error("touched the cluster after a failed precheck")
	}
	if !strings.Contains(r.Summary, "Resume") && strings.Contains(r.Summary, "maintenance") {
		t.Error("summary claims maintenance")
	}

	// Without the local opt-in the node agent refuses.
	e2 := setupM8(t, threeNodes())
	for _, n := range e2.nodes {
		n.hostJob = false
		e2.start(t, n)
	}
	e2.saveNodePolicy(t, nil)
	runID = e2.startRolling(t)
	r = e2.drive(t, runID, nil)
	if r.State != store.RunStopped || !strings.Contains(r.Summary, "pve1, pve2 and pve3 don't accept node jobs from MiniRMM") || !strings.Contains(r.Summary, "Nothing was changed on pve1") {
		t.Fatalf("opt-in: %s", r.Summary)
	}
	// The pages and the alert say which nodes, and what to do.
	has := func(what, body string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: no %q", what, w)
			}
		}
	}
	const cmd = "echo &#39;pve_host_jobs: true&#39; &gt;&gt; /etc/minirmm/agent.yaml &amp;&amp; systemctl restart minirmm-agent"
	_, body := e2.b.get("/runs/" + runID)
	has("run", body, "Why it stopped", "Node jobs are off on pve1, pve2, pve3", cmd, "Then click Resume")
	_, body = e2.b.get("/cluster/1")
	has("cluster", body, "Node jobs are off on pve1, pve2, pve3", cmd, "stop:</span> it doesn&#39;t accept node jobs")
	js, _ := e2.ts.st.ListAllJobs(e2.ctx, store.JobFilter{AgentID: e2.nodes[0].id}, 1)
	_, body = e2.b.get("/jobs/" + js[0].ID)
	has("job", body, "Node jobs are off on ", cmd, "start the job again")
	if a := latestAlert(t, e2.ts, "node-run-stopped"); !strings.Contains(a.Body, "On each of these nodes, as root:\nsed -i") {
		t.Errorf("alert: %s", a.Body)
	}

	// Two of them allow it now: nothing is updated until the third does.
	for _, n := range e2.nodes[:2] {
		n.hostJob = true
		e2.start(t, n)
	}
	e2.round(t)
	_, body = e2.b.get("/runs/" + runID)
	has("run, one left", body, "Node jobs are off on pve3<")
	e2.b.post("/runs/"+runID+"/resume", url.Values{})
	r = e2.drive(t, runID, nil)
	if r.State != store.RunStopped || !strings.Contains(r.Summary, "pve3 doesn't accept node jobs from MiniRMM") || !strings.Contains(r.Summary, "Nothing was changed on any node") || e2.nodes[0].apt.upgrades != 0 {
		t.Fatalf("one left: %s", r.Summary)
	}
	e2.nodes[2].hostJob = true
	e2.start(t, e2.nodes[2])
	e2.round(t)
	_, body = e2.b.get("/runs/" + runID)
	has("run, all allow it", body, "Node jobs are allowed now")
	e2.b.post("/runs/"+runID+"/resume", url.Values{})
	if r = e2.drive(t, runID, nil); r.State != store.RunDone {
		t.Fatalf("all allow it: %s %s", r.State, r.Summary)
	}
	if _, body = e2.b.get("/cluster/1"); strings.Contains(body, "Node jobs are off") || strings.Contains(body, "too old to say") {
		t.Error("cluster page still says node jobs are off")
	}
}

func TestRollingGuidedAndLocks(t *testing.T) {
	cl := pvesim.New("duo", 2)
	cl.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "app", Node: "pve1", MaxMem: 2 << 30, Config: map[string]any{"scsi0": "shared:a,size=4G"}})
	e := setupM8(t, cl)
	e.saveNodePolicy(t, nil)
	_, body := e.b.get("/cluster")
	if !strings.Contains(body, "2 nodes, no QDevice") || !strings.Contains(body, "runs are <b>guided</b>") {
		t.Error("cluster page topology")
	}

	// A guest run is patching: the node run waits before its precheck.
	h := e.m4env
	if err := h.ag.RunOnce(e.ctx); err != nil {
		t.Fatal(err)
	}
	gr, err := e.ts.st.GetRun(e.ctx, runNow(t, e.b, 1))
	if err != nil {
		t.Fatal(err)
	}
	_ = gr
	hs, _ := e.ts.st.RunHosts(e.ctx, gr.ID)
	hs[0].State = store.HostPatching
	_ = e.ts.st.UpdateRunHost(e.ctx, hs[0])
	runID := e.startRolling(t)
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if !strings.Contains(events(t, e, runID), "waiting: guest patch run "+gr.ID) {
		t.Fatalf("no wait for the guest run:\n%s", events(t, e, runID))
	}
	hs[0].State, hs[0].Detail = store.HostDone, "test"
	_ = e.ts.st.UpdateRunHost(e.ctx, hs[0])

	// Guided: the run stops after each step until Continue.
	waiting := func() bool {
		ro, _ := e.ts.st.GetRolling(e.ctx, runID)
		return ro.Waiting
	}
	r := e.drive(t, runID, waiting)
	if r.State != store.RunRunning {
		t.Fatalf("guided run ended: %s\n%s", r.Summary, events(t, e, runID))
	}
	_, body = e.b.get("/runs/" + runID)
	if !strings.Contains(body, "Continue: ") || !strings.Contains(body, "waiting for Continue") {
		t.Error("run page lacks Continue")
	}
	// While the node run is active, a guest that is a Proxmox guest is
	// not released by a guest run, and node agents get no agent update.
	ag, _ := e.ts.st.GetAgent(e.ctx, e.id)
	cluster, _ := e.ts.st.NodeCluster(e.ctx, e.nodes[0].id)
	_ = e.ts.st.SetAgentGuest(e.ctx, ag.ID, &store.PVEGuest{Cluster: cluster, VMID: 100, Node: "pve1", Type: "qemu"}, store.MapManual, "")
	gid := createGroup(t, e.b, "guests")
	_ = e.ts.st.SetAgentGroup(e.ctx, ag.ID, gid)
	savePolicy(t, e.b, gid, url.Values{"approval_mode": {"auto"}})
	gRun := runNow(t, e.b, gid)
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	ghs, _ := e.ts.st.RunHosts(e.ctx, gRun)
	if len(ghs) != 1 || ghs[0].State != store.HostPending || ghs[0].Detail != "waiting: a rolling Proxmox node update is running" {
		t.Errorf("guest run not held: %+v", ghs)
	}
	steps := 0
	for i := 0; i < 40; i++ {
		r, _ = e.ts.st.GetRun(e.ctx, runID)
		if r.State != store.RunRunning {
			break
		}
		if waiting() {
			resp, _ := e.b.post("/runs/"+runID+"/continue", url.Values{})
			if flashOf(resp) != "Continuing." {
				t.Fatalf("continue: %s", flashOf(resp))
			}
			steps++
		}
		e.drive(t, runID, waiting)
	}
	if r.State != store.RunDone || steps < 8 {
		t.Fatalf("guided: %s after %d clicks: %s\n%s", r.State, steps, r.Summary, events(t, e, runID))
	}
	if !strings.Contains(events(t, e, runID), "admin continued: ") {
		t.Error("continue not logged")
	}
}

func TestSnapshotThroughNodeAgent(t *testing.T) {
	cl := pvesim.New("homelab", 2)
	cl.QDevice = true
	e := setupM8(t, cl)
	guest, err := e.ts.st.GetAgent(e.ctx, e.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(guest.MACs) == 0 {
		t.Skip("this machine reports no MAC address to match on")
	}
	cl.AddGuest(&pvesim.Guest{VMID: 120, Type: "qemu", Name: "app", Node: "pve2", MaxMem: 1 << 30,
		Config: map[string]any{"net0": "virtio=" + strings.ToUpper(guest.MACs[0]) + ",bridge=vmbr0"}})
	// Fresh facts with the new guest; without an API token MiniRMM uses the
	// node agents.
	at := e.clusterOf(t, e.nodes[0].id)
	r, _ := e.b.post(at+"/refresh", url.Values{})
	if !strings.HasPrefix(flashOf(r), "Precheck queued on 2 nodes") {
		t.Fatalf("refresh: %s", flashOf(r))
	}
	e.round(t)
	r, _ = e.b.post(at+"/test", url.Values{})
	if !strings.HasPrefix(flashOf(r), "Node agents on 2 of 2 nodes (pve1, pve2)") {
		t.Errorf("test: %s", flashOf(r))
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	if a, _ := e.ts.st.GetAgent(e.ctx, e.id); a.PVEVMID != 120 || a.PVENode != "pve2" || a.PVEMap != store.MapAuto {
		t.Fatalf("mapping from node facts: %+v", a)
	}
	gid := createGroup(t, e.b, "apps")
	_ = e.ts.st.SetAgentGroup(e.ctx, e.id, gid)
	savePolicy(t, e.b, gid, url.Values{"approval_mode": {"auto"}, "snapshot": {"1"}, "snapshot_keep": {"1"}, "reboot": {"never"}})

	patchRun := func() *store.RunHost {
		runID := runNow(t, e.b, gid)
		for i := 0; i < 30; i++ {
			e.ts.srv.RunEngineOnce(e.ctx, time.Now())
			if run, _ := e.ts.st.GetRun(e.ctx, runID); run.State != store.RunRunning {
				break
			}
			e.round(t)
			if err := e.ag.RunOnce(e.ctx); err != nil {
				t.Fatal(err)
			}
		}
		return runHost(t, e.ts, runID, e.id)
	}
	h := patchRun()
	g := cl.Guest(120)
	if h.State != store.HostDone || len(g.Snaps) != 1 || !strings.Contains(h.Detail, "snapshot "+g.Snaps[0]) {
		t.Fatalf("first run: %s %q snaps %v", h.State, h.Detail, g.Snaps)
	}
	if cl.Count("pve2: pvesh create /nodes/pve2/qemu/120/snapshot --snapname minirmm-") != 1 {
		t.Errorf("snapshot not taken by pve2's agent: %v", cl.Calls[len(cl.Calls)-5:])
	}
	first := g.Snaps[0]
	// A second run a minute later: keep 1 deletes the first snapshot,
	// through a delete job on the node agent.
	e.fake.mu.Lock()
	e.fake.pkgs = basePkgs()
	e.fake.mu.Unlock()
	time.Sleep(time.Second) // a distinct created_at
	if _, err := e.ts.st.QueueJob(e.ctx, e.id, "scan", nil, "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.ag.RunOnce(e.ctx); err != nil {
		t.Fatal(err)
	}
	h = patchRun()
	if h.State != store.HostDone {
		t.Fatalf("second run: %s %s", h.State, h.Detail)
	}
	e.round(t) // the delete job runs
	if g := cl.Guest(120); len(g.Snaps) != 1 || g.Snaps[0] == first {
		t.Errorf("retention: %v (first %s)", g.Snaps, first)
	}
	snaps, _ := e.ts.st.ListSnapshots(e.ctx, e.id, 10)
	if len(snaps) != 2 || snaps[1].State != store.SnapDeleted || snaps[0].State != store.SnapOK {
		t.Errorf("records: %+v", snaps)
	}
}

// TestRollingInPlace: with reboots off, nodes are patched where they
// stand: no HA maintenance, no guest moves or shutdowns, no Ceph noout.
func TestRollingInPlace(t *testing.T) {
	e := setupM8(t, threeNodes())
	cl := e.cl
	before := map[int]string{}
	for _, id := range []int{100, 101, 102, 103, 300} {
		g := cl.Guest(id)
		before[id] = g.Node + "/" + g.Status
	}
	e.saveNodePolicy(t, url.Values{"reboot": {"never"}, "node_move_back": {"1"}})
	_, body := e.b.get(fmt.Sprintf("/policies/%d", e.gid))
	if !strings.Contains(body, "never: patch in place, guests keep running") || !strings.Contains(body, "Patch the Proxmox nodes in place now?") {
		t.Error("policy page does not explain patching in place")
	}
	runID := e.startRolling(t)
	r := e.drive(t, runID, nil)
	log := events(t, e, runID)
	if r.State != store.RunDone || !strings.Contains(r.Summary, "3 done") {
		t.Fatalf("run %s: %s\n%s", r.State, r.Summary, log)
	}
	for _, want := range []string{
		"pve1: patch in place (reboots are off): 3 running guests stay where they are and keep running",
		"pve1: precheck passed (3 or more nodes): 0 guest moves planned",
		"pve2: patch in place (reboots are off): 1 running guest stays where",
		"pve1: patching: apt-get dist-upgrade",
		"pve1: reboot skipped: reboots are off in the node policy",
		"pve1: node back; cluster quorate and storage healthy",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q\n%s", want, log)
		}
	}
	for _, bad := range []string{"maintenance", "moving guests", "noout", "restoring guests", "shut down", "rebooting"} {
		if strings.Contains(log, bad) {
			t.Errorf("log has %q\n%s", bad, log)
		}
	}
	for _, n := range e.nodes {
		if n.apt.upgrades != 1 || n.reboots != 0 {
			t.Errorf("%s: %d upgrades, %d reboots", n.name, n.apt.upgrades, n.reboots)
		}
		if cl.Node(n.name).Maintenance {
			t.Errorf("%s left in maintenance", n.name)
		}
	}
	if cl.NoOut {
		t.Error("noout set")
	}
	for id, was := range before {
		if g := cl.Guest(id); g.Node+"/"+g.Status != was {
			t.Errorf("guest %d: %s/%s, was %s", id, g.Node, g.Status, was)
		}
	}
	// No move, shutdown, maintenance or Ceph job was ever queued.
	for _, n := range e.nodes {
		js, _ := e.ts.st.ListAllJobs(e.ctx, store.JobFilter{AgentID: n.id}, 100)
		for _, j := range js {
			switch j.Type {
			case "patch", "pve-precheck":
			default:
				t.Errorf("%s: unexpected job %s", n.name, j.Type)
			}
		}
	}
}

// Audit 6: a node was rebooted with its guests running when the list of
// guests could not be read, or did not say whether they run.
func TestRollingIncompleteFacts(t *testing.T) {
	cluster := func() *pvesim.Cluster {
		c := pvesim.New("homelab", 3)
		c.Ceph, c.PGs, c.PGClean = true, 128, 128
		c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"scsi0": "shared:b,size=20G"}})
		c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"scsi0": "shared:c,size=10G"}})
		return c
	}
	failing := func(prefix string, times int) func(string, string) (string, int, bool) {
		return func(_, call string) (string, int, bool) {
			if !strings.HasPrefix(call, prefix) || times == 0 {
				return "", 0, false
			}
			times--
			return "ipcc_send_rec[1] failed: Connection refused", 111, true
		}
	}
	for _, x := range []struct {
		name    string
		prep    func(e *m8env)
		reboots int    // of every node together
		want    string // in the run's summary
	}{
		{"guest list unreadable", func(e *m8env) { e.cl.Hook = failing("pvesh get /cluster/resources", -1) }, 0, "could not read cluster resources"},
		{"guest status unknown", func(e *m8env) { e.cl.Unknown = true }, 0, `VM 101 (db) may be running: Proxmox gives its status as "unknown"`},
		{"a hiccup is not the end", func(e *m8env) { e.cl.Hook = failing("pvesh get /cluster/resources", 1) }, 3, "3 done"},
		{"a guest started meanwhile", func(e *m8env) {
			e.nodes[0].apt.during = func() {
				e.cl.Guests = append(e.cl.Guests, &pvesim.Guest{VMID: 103, Type: "lxc", Name: "new", Node: "pve1", Status: "running", Config: map[string]any{}})
			}
		}, 0, "refused, not rebooting: still running on this node: CT 103 (new)"},
		{"ceph unreadable after a reboot", func(e *m8env) {
			e.cl.Hook = func(_, call string) (string, int, bool) {
				down := e.nodes[0].reboots > 0 && strings.HasPrefix(call, "ceph ") && !strings.Contains(call, "noout")
				return "RADOS timed out (error connecting to the cluster)", 1, down
			}
		}, 1, "pve1 could not read ceph health"},
	} {
		t.Run(x.name, func(t *testing.T) {
			e := setupM8(t, cluster())
			e.saveNodePolicy(t, nil)
			e.cl.Do(func() { x.prep(e) })
			id := e.startRolling(t)
			waits := 0
			r := e.drive(t, id, func() bool { // a run that waits for health does so for long
				if e.nodes[0].reboots > 0 {
					waits++
				}
				return x.reboots == 1 && waits == 10
			})
			n := 0
			for _, nd := range e.nodes {
				n += nd.reboots
			}
			hs, _ := e.ts.st.RunHosts(e.ctx, id)
			said := r.Summary + "\n" + hs[0].Detail
			state := map[int]string{0: store.RunStopped, 1: store.RunRunning, 3: store.RunDone}[x.reboots]
			if n != x.reboots || !strings.Contains(said, x.want) || r.State != state {
				t.Errorf("%d reboots, want %d; run %s: %s\n%s", n, x.reboots, r.State, said, events(t, e, id))
			}
			for _, vm := range []int{101, 102} {
				if g := e.cl.Guest(vm); g.Status != "running" {
					t.Errorf("guest %d is %s", vm, g.Status)
				}
			}
		})
	}
}
