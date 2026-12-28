package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// oldProxmox fills a database of 0.22.1 with what it knew of Proxmox.
func oldProxmox(exec func(q string, args ...any), setting string) {
	if setting != "" {
		exec(`INSERT INTO settings (key, value) VALUES ('proxmox', ?), ('proxmox.sync', '{"at":"2026-12-27T00:00:00Z","error":"","guests":2,"mapped":2}')`, setting)
	}
	exec(`INSERT INTO agents (id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at, pve_vmid, pve_node, pve_type, pve_map, pve_note) VALUES
		('auto', 'auto', (SELECT id FROM groups LIMIT 1), '1', 0, 0, 0, 101, 'pve1', 'qemu', 'auto', 'matched by MAC address'),
		('hand', 'hand', (SELECT id FROM groups LIMIT 1), '2', 0, 0, 0, 102, 'pve2', 'lxc', 'manual', ''),
		('none', 'none', (SELECT id FROM groups LIMIT 1), '3', 0, 0, 0, NULL, NULL, '', 'none', '')`)
	exec(`INSERT INTO agents (id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at, role, pve_confirmed_at) VALUES
		('n1', 'pve1', (SELECT id FROM groups LIMIT 1), '4', 0, 0, 0, 'pve-node', 1), ('n2', 'pve2', (SELECT id FROM groups LIMIT 1), '5', 0, 0, 0, 'pve-node', 2)`)
	exec(`INSERT INTO pve_nodes (agent_id, node, cluster, facts, updated_at) VALUES ('n1', 'pve1', 'lab', '{"node":"pve1"}', 1), ('n2', 'pve2', 'lab', '{"node":"pve2"}', 1)`)
	exec(`INSERT INTO pve_guests (vmid, node, type, name, status, uuid, macs, synced_at) VALUES (101, 'pve1', 'qemu', 'one', 'running', 'u', '["m"]', 7), (102, 'pve2', 'lxc', 'two', 'stopped', '', '[]', 7)`)
	exec(`INSERT INTO jobs (id, agent_id, type, status, created_by, created_at) VALUES ('j2', 'n2', 'pve-snapshot', 'done', 'test', 0)`)
	exec(`INSERT INTO snapshots (id, agent_id, kind, vmid, node, type, name, upid, state, created_at) VALUES
		(1, 'auto', 'snapshot', 101, 'pve1', 'qemu', 's1', 'UPID:x', 'ok', 5), (2, 'hand', 'snapshot', 102, 'renamed', 'lxc', 's2', 'job:j2', 'ok', 6),
		(3, 'hand', 'snapshot', 102, 'gone', 'lxc', 's3', 'job:lost', 'ok', 7)`)
	exec(`INSERT INTO runs (id, kind, group_id, group_name, policy, state, trigger, created_by, started_at, window_end) VALUES
		('r', 'rolling', NULL, 'Proxmox nodes', '{}', 'running', 'manual', 'admin', 1, 2), ('both', 'rolling', NULL, 'Proxmox nodes', '{}', 'done', 'manual', 'admin', 1, 2)`)
	exec(`INSERT INTO rolling (run_id, nodes, step, step_at) VALUES ('r', '["n1"]', 'precheck', 0), ('both', '["n1","n2"]', 'done', 0)`)
}

func guestOf(t *testing.T, st *Store, id string) string {
	t.Helper()
	a, err := st.GetAgent(serverCtx, id)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d:%d %s %s %t", a.PVECluster, a.PVEVMID, a.PVENode, a.PVEMap, a.Guest())
}

// TestMigration23 upgrades a database of 0.22.1 that uses an API token: the
// setting becomes a cluster, with everything that belongs to it.
func TestMigration23Token(t *testing.T) {
	exec, reopen := oldDatabase(t, 22)
	oldProxmox(exec, `{"url":"https://pve1.lan:8006","token_id":"m@pve!r","secret_sealed":"SEALED","fingerprint":"","retention_days":2,"relup_retention_days":0}`)
	st, ctx := reopen(), serverCtx
	cs, err := st.ListClusters(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("clusters: %+v, %v", cs, err)
	}
	if c := cs[0]; c.ID != 1 || !c.Token() || c.URL != "https://pve1.lan:8006" || c.TokenID != "m@pve!r" || c.Secret != "SEALED" || c.KeepDays != 2 || c.KeepRelupDays != 7 ||
		!c.Updates || c.Alone || len(c.Members) != 0 || c.Title() != "pve1.lan" || time.Since(c.CreatedAt) > time.Hour {
		t.Errorf("cluster: %+v", c)
	}
	for id, want := range map[string]string{"auto": "1:101 pve1 auto true", "hand": "1:102 pve2 manual true", "none": "0:0  none false"} {
		if got := guestOf(t, st, id); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	gs, err := st.ListGuests(ctx)
	if err != nil || len(gs) != 2 || gs[0].Cluster != 1 || gs[0].VMID != 101 || gs[0].Name != "one" || gs[0].UUID != "u" || len(gs[0].MACs) != 1 || gs[0].SyncedAt.Unix() != 7 || gs[1].Type != "lxc" {
		t.Errorf("guests: %+v, %v", gs, err)
	}
	if l, err := st.SnapshotsBefore(ctx, 1, time.Now()); err != nil || len(l) != 3 {
		t.Errorf("snapshots: %d, %v", len(l), err)
	}
	if todo, err := st.ConvertingClusters(ctx); err != nil || !todo {
		t.Errorf("the server's part: %t, %v", todo, err)
	}
	// Until then the node update that is going holds up every cluster.
	if r, err := st.ActiveRolling(ctx, 99, false); err != nil || r == nil || r.ID != "r" || r.About != "" {
		t.Errorf("rolling: %+v, %v", r, err)
	}
}

// With node agents, only the server can tell which clusters there are.
func TestMigration23Agents(t *testing.T) {
	exec, reopen := oldDatabase(t, 22)
	oldProxmox(exec, `{"url":"","token_id":"","secret_sealed":"","fingerprint":"","retention_days":2,"relup_retention_days":14,"method":"agent"}`)
	st, ctx := reopen(), serverCtx
	if cs, err := st.ListClusters(ctx); err != nil || len(cs) != 0 {
		t.Fatalf("clusters: %+v, %v", cs, err)
	}
	if got := guestOf(t, st, "hand"); got != "0:102 pve2 manual false" {
		t.Errorf("hand: %s", got)
	}
	if err := st.SortNodes(ctx, []Sorted{{Name: "lab", Ident: "X", Members: []string{"pve1", "pve2"}, Agents: []string{"n1", "n2"}}}); err != nil {
		t.Fatal(err)
	}
	cs, err := st.ListClusters(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("clusters: %+v, %v", cs, err)
	}
	cs[0].KeepDays, cs[0].Updates = 2, false
	if err := st.EndClusterConversion(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if c, err := st.GetCluster(ctx, cs[0].ID); err != nil || c.KeepDays != 2 || c.Updates || c.Name != "lab" {
		t.Errorf("cluster: %+v, %v", c, err)
	}
	// Where the old snapshots are: by the node, by the agent that took it,
	// and one that nothing tells of.
	for id, want := range map[int64]int64{1: cs[0].ID, 2: cs[0].ID, 3: 0} {
		if sn, err := st.GetSnapshot(ctx, id); err != nil || sn.Cluster != want {
			t.Errorf("snapshot %d: %+v, %v", id, sn, err)
		}
	}
	for _, id := range []string{"r", "both"} {
		if ro, err := st.GetRolling(ctx, id); err != nil || ro.Cluster != cs[0].ID || !ro.Begun || ro.Batch != "" {
			t.Errorf("node update %s: %+v, %v", id, ro, err)
		}
	}
	if r, err := st.ActiveRolling(ctx, 99, true); err != nil || r != nil {
		t.Errorf("a node update holds up another cluster: %+v, %v", r, err)
	}
	for _, key := range []string{"proxmox", "proxmox.sync"} {
		if _, err := st.GetSetting(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s is still there: %v", key, err)
		}
	}
	if todo, err := st.ConvertingClusters(ctx); err != nil || todo {
		t.Errorf("again: %t, %v", todo, err)
	}
}

// A database that never heard of Proxmox, or was only half set up.
func TestMigration23Nothing(t *testing.T) {
	for _, setting := range []string{"", `{"url":"https://pve1.lan:8006","token_id":"m@pve!r","fingerprint":"","retention_days":7}`, `{"url":"","token_id":"","fingerprint":"","retention_days":0}`} {
		exec, reopen := oldDatabase(t, 22)
		oldProxmox(exec, setting)
		st := reopen()
		if cs, err := st.ListClusters(AsServer(t.Context())); err != nil || len(cs) != 0 {
			t.Errorf("%s: %+v, %v", setting, cs, err)
		}
		if gs, err := st.ListGuests(AsServer(t.Context())); err != nil || len(gs) != 0 {
			t.Errorf("%s: %+v, %v", setting, gs, err)
		}
	}
}

func TestClusters(t *testing.T) {
	st, ctx := openTest(t), AsServer(t.Context())
	add := func(c Cluster) *Cluster {
		t.Helper()
		if err := st.AddCluster(ctx, &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	titles := func() string {
		t.Helper()
		cs, err := st.ListClusters(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range cs {
			out = append(out, c.Title())
		}
		return strings.Join(out, ", ")
	}
	lab := add(Cluster{Name: "lab", Members: []string{"b", "a"}, Updates: true})
	add(Cluster{Name: "Lab", Label: "Customer"})
	add(Cluster{URL: "https://pve.example:8006"})
	last := add(Cluster{Name: "one", Alone: true, Method: MethodToken, KeepDays: 3})
	if got, want := titles(), "Customer, lab, one, pve.example"; got != want {
		t.Errorf("titles: %s, want %s", got, want)
	}
	last.Label = "LAB"
	if err := st.SaveCluster(ctx, last); err != nil {
		t.Fatal(err)
	}
	if got, want := titles(), "Customer, lab (#1), LAB (#4), pve.example"; got != want {
		t.Errorf("titles, two alike: %s, want %s", got, want)
	}
	if c, err := st.GetCluster(ctx, last.ID); err != nil || c.Title() != "LAB (#4)" || c.Kind() != "standalone machine" || !c.Token() || c.KeepDays != 3 || c.KeepRelupDays != 7 || c.Updates {
		t.Errorf("%+v, %v", c, err)
	}
	at := time.Unix(1800000000, 0)
	if err := st.SetClusterSync(ctx, lab.ID, at, "no answer"); err != nil {
		t.Fatal(err)
	}
	lab.Name, lab.Ident, lab.Members = "new", "X", []string{"c"}
	if err := st.SaveClusterIdent(ctx, lab); err != nil {
		t.Fatal(err)
	}
	if c, err := st.GetCluster(ctx, lab.ID); err != nil || c.Name != "new" || c.Ident != "X" || strings.Join(c.Members, " ") != "c" || !c.SyncAt.Equal(at) || c.SyncError != "no answer" || !c.Updates {
		t.Errorf("%+v, %v", c, err)
	}
	for name, err := range map[string]error{"get": func() error { _, err := st.GetCluster(ctx, 99); return err }(), "save": st.SaveCluster(ctx, &Cluster{ID: 99}),
		"sync": st.SetClusterSync(ctx, 99, at, "")} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of an unknown one: %v", name, err)
		}
	}
}

// A cluster keeps what is stored for it, until it is removed; its number is
// never used again.
func TestRemoveCluster(t *testing.T) {
	st, ctx := openTest(t), AsServer(t.Context())
	host, node := enrollTest(t, st, "host"), enrollTest(t, st, "node")
	f := liveFacts("node", 1, 1)
	f.Role = api.RolePVENode
	if err := st.RecordCheckin(ctx, node, f, "192.0.2.1", "lan"); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmNodeAgent(ctx, node); err != nil {
		t.Fatal(err)
	}
	report := func(cluster string, want bool) {
		t.Helper()
		if moved, err := st.SaveNodeFacts(ctx, node, &api.PVEFacts{Node: "node", Cluster: cluster}); err != nil || moved != want {
			t.Fatalf("moved %t, %v", moved, err)
		}
	}
	report("lab", true)
	report("lab", false)
	here := []Sorted{{Name: "lab", Agents: []string{node}}}
	sort := func(sorted []Sorted, want ...int64) {
		t.Helper()
		if err := st.SortNodes(ctx, sorted); err != nil {
			t.Fatal(err)
		}
		cs, err := st.ListClusters(ctx)
		if err != nil || len(cs) != len(want) {
			t.Fatalf("%d clusters, want %v, %v", len(cs), want, err)
		}
		for i, c := range cs {
			if c.ID != want[i] {
				t.Fatalf("cluster %d, want %v", c.ID, want)
			}
		}
	}
	sort(here, 1)
	guest := []PVEGuest{{VMID: 100, Node: "node", Type: "qemu"}}
	if err := st.ReplaceGuests(ctx, 1, guest, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveCluster(ctx, 1); !errors.Is(err, ErrClusterInUse) {
		t.Errorf("removed with its node agent: %v", err)
	}
	sort(nil) // nothing holds it
	here[0].ID = 0
	sort(here, 2)
	if gs, err := st.ListGuests(ctx); err != nil || len(gs) != 0 {
		t.Errorf("guests of a cluster that is gone: %+v, %v", gs, err)
	}

	// What keeps it: a setting, a host mapped by hand, a snapshot, a run.
	map1 := func(mode string) {
		t.Helper()
		if err := st.SetAgentGuest(ctx, host, &PVEGuest{Cluster: 2, VMID: 100, Node: "node", Type: "qemu"}, mode, ""); err != nil {
			t.Fatal(err)
		}
	}
	map1(MapManual)
	sort(nil, 2)
	map1(MapAuto)
	sn := &Snapshot{AgentID: host, Kind: "snapshot", Cluster: 2, VMID: 100, Node: "node", Type: "qemu", Name: "s", State: SnapOK, CreatedAt: time.Now()}
	if err := st.AddSnapshot(ctx, sn); err != nil {
		t.Fatal(err)
	}
	sort(nil, 2)
	if err := st.MarkSnapshotDeleted(ctx, 2, 100, "s"); err != nil {
		t.Fatal(err)
	}
	run := &Run{Kind: RunKindRolling, GroupName: "nodes", Trigger: "manual", CreatedBy: "test", StartedAt: time.Now(), WindowEnd: time.Now()}
	if err := st.CreateRun(ctx, run, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRolling(ctx, &Rolling{RunID: run.ID, Cluster: 2, Begun: true}); err != nil {
		t.Fatal(err)
	}
	sort(nil, 2)
	if err := st.RemoveCluster(ctx, 2); !errors.Is(err, ErrClusterInUse) {
		t.Errorf("removed during a node update: %v", err)
	}
	if err := st.FinishRun(ctx, run.ID, RunDone, ""); err != nil {
		t.Fatal(err)
	}
	c, err := st.GetCluster(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	c.Label = "Customer"
	if err := st.SaveCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	sort(nil, 2)
	if err := st.ReplaceGuests(ctx, 2, guest, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveCluster(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if got := guestOf(t, st, host); got != "0:0   false" {
		t.Errorf("its host: %s", got)
	}
	if a, _ := st.GetAgent(ctx, host); a.PVENote != "its Proxmox cluster was removed from MiniRMM" {
		t.Errorf("note: %q", a.PVENote)
	}
	if s, err := st.GetSnapshot(ctx, sn.ID); err != nil || s.Cluster != 0 {
		t.Errorf("its snapshot: %+v, %v", s, err)
	}
	if ro, err := st.GetRolling(ctx, run.ID); err != nil || ro.Cluster != 0 {
		t.Errorf("its old run: %+v, %v", ro, err)
	}
	if gs, err := st.ListGuests(ctx); err != nil || len(gs) != 0 {
		t.Errorf("its guests: %+v, %v", gs, err)
	}
	sort(here, 3)

	// What a node told before the server started again.
	st.live.mu.Lock()
	st.live.told = map[string]string{}
	st.live.mu.Unlock()
	report("lab", false)
	report("other", true)
}

// The same number in two clusters: two guests.
func TestGuestsPerCluster(t *testing.T) {
	st, ctx := openTest(t), AsServer(t.Context())
	for _, name := range []string{"a", "b"} {
		if err := st.AddCluster(ctx, &Cluster{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	list := func() string {
		t.Helper()
		gs, err := st.ListGuests(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, g := range gs {
			out = append(out, fmt.Sprintf("%d:%d %s", g.Cluster, g.VMID, g.Name))
		}
		return strings.Join(out, ", ")
	}
	set := func(cluster int64, gs ...PVEGuest) {
		t.Helper()
		if err := st.ReplaceGuests(ctx, cluster, gs, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	set(1, PVEGuest{VMID: 101, Name: "web"}, PVEGuest{VMID: 100, Name: "db"})
	set(2, PVEGuest{VMID: 100, Name: "other"})
	if got, want := list(), "1:100 db, 2:100 other, 1:101 web"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	set(1, PVEGuest{VMID: 101, Name: "web"})
	if got, want := list(), "2:100 other, 1:101 web"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// Which patch runs a node update waits for: those of its own cluster, and
// of hosts that could be there.
func TestGuestRunBusy(t *testing.T) {
	st, ctx := openTest(t), AsServer(t.Context())
	for _, name := range []string{"a", "b"} {
		if err := st.AddCluster(ctx, &Cluster{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	host := enrollTest(t, st, "host")
	run := &Run{GroupName: "g", Trigger: "manual", CreatedBy: "test", StartedAt: time.Now(), WindowEnd: time.Now()}
	if err := st.CreateRun(ctx, run, []RunHost{{AgentID: host, Hostname: "host", State: HostPatching}}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, mode, virt string
		cluster          int64
		want1, want2     bool
	}{
		{"a guest of the first", MapAuto, "kvm", 1, true, false},
		{"by hand of the second", MapManual, "kvm", 2, false, true},
		{"nobody knows", "", "kvm", 0, true, true},
		{"an older agent, nobody knows", "", "", 0, true, true},
		{"a real machine", "", "none", 0, false, false},
		{"not a Proxmox guest", MapNone, "kvm", 0, false, false},
	} {
		var g *PVEGuest
		if x.cluster != 0 {
			g = &PVEGuest{Cluster: x.cluster, VMID: 100, Node: "n"}
		}
		if err := st.SetAgentGuest(ctx, host, g, x.mode, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `UPDATE agents SET virt = ? WHERE id = ?`, x.virt, host); err != nil {
			t.Fatal(err)
		}
		for cluster, want := range map[int64]bool{1: x.want1, 2: x.want2} {
			if id, err := st.GuestRunBusy(ctx, cluster); err != nil || (id != "") != want {
				t.Errorf("%s, cluster %d: %q, want %t, %v", x.name, cluster, id, want, err)
			}
		}
	}
}

// Node updates that were started together, in their order.
func TestNodeRunBatch(t *testing.T) {
	st, ctx := openTest(t), AsServer(t.Context())
	groups, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, name := range []string{"a", "b", "c"} {
		if err := st.AddCluster(ctx, &Cluster{Name: name}); err != nil {
			t.Fatal(err)
		}
		r := &Run{Kind: RunKindRolling, GroupID: groups[0].ID, GroupName: "nodes", About: name, Trigger: "manual", CreatedBy: "test", StartedAt: time.Now(), WindowEnd: time.Now()}
		if err := st.CreateRun(ctx, r, nil); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
		if err := st.CreateRolling(ctx, &Rolling{RunID: r.ID, Cluster: int64(i + 1), Batch: ids[0], Begun: i == 0}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(batch, active, second, secondWaiting string) {
		t.Helper()
		l, err := st.NodeRunBatch(ctx, ids[0])
		var names []string
		for _, r := range l {
			names = append(names, r.About)
		}
		if got := strings.Join(names, " "); err != nil || got != batch {
			t.Errorf("batch %q, want %q, %v", got, batch, err)
		}
		about := func(r *Run, err error) string {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			if r == nil {
				return ""
			}
			return r.About
		}
		if got := about(st.ActiveRunForGroup(ctx, groups[0].ID)); got != active {
			t.Errorf("active %q, want %q", got, active)
		}
		if a, b := about(st.ActiveRolling(ctx, 2, false)), about(st.ActiveRolling(ctx, 2, true)); a != second || b != secondWaiting {
			t.Errorf("on the second %q and %q, want %q and %q", a, b, second, secondWaiting)
		}
	}
	check("a b c", "a", "", "b")
	if err := st.FinishRun(ctx, ids[0], RunDone, "2 done"); err != nil {
		t.Fatal(err)
	}
	ro, err := st.GetRolling(ctx, ids[2])
	if err != nil {
		t.Fatal(err)
	}
	ro.Begun = true
	if err := st.SaveRolling(ctx, ro); err != nil {
		t.Fatal(err)
	}
	check("b c", "c", "", "b")

	// Only a stopped run goes on, in a window that isn't over.
	end := time.Now().Add(time.Hour)
	if err := st.ResumeRun(ctx, ids[0], end); err != nil {
		t.Fatal(err)
	}
	if r, err := st.GetRun(ctx, ids[0]); err != nil || r.State != RunDone {
		t.Errorf("a finished run goes on: %+v, %v", r, err)
	}
	if err := st.FinishRun(ctx, ids[1], RunStopped, "why"); err != nil {
		t.Fatal(err)
	}
	if err := st.ResumeRun(ctx, ids[1], end); err != nil {
		t.Fatal(err)
	}
	if r, err := st.GetRun(ctx, ids[1]); err != nil || r.State != RunRunning || r.Summary != "" || !r.EndedAt.IsZero() || r.WindowEnd.Unix() != end.Unix() || r.Title() != "nodes: b" {
		t.Errorf("resumed: %+v, %v", r, err)
	}
	if err := st.FinishRun(ctx, ids[1], RunStopped, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ResumeRun(ctx, ids[1], end.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r, _ := st.GetRun(ctx, ids[1]); r.WindowEnd.Unix() != end.Unix() {
		t.Error("a resumed run got a shorter window")
	}
}
