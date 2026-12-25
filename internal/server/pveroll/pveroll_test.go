package pveroll_test

import (
	"context"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pveroll"
)

func facts(c *pvesim.Cluster, node string) *api.PVEFacts {
	return pvenode.Collect(context.Background(), c.Env(node), true)
}

func cl(c *pvesim.Cluster) pveroll.Cluster {
	x := pveroll.Cluster{Versions: map[string]string{}, CPUs: map[string]string{}, Agents: map[string]bool{}}
	for _, n := range c.Nodes {
		x.Versions[n.Name], x.CPUs[n.Name], x.Agents[n.Name] = n.Version, n.CPU, true
	}
	return x
}

var opts = pveroll.Options{Unmovable: pveroll.UnmovableShutdown, LocalDisks: pveroll.LocalMigrate}

func has(l []string, sub string) bool {
	for _, s := range l {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestPrecheckThreeNodes(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 4 << 30, HA: true, Config: map[string]any{"scsi0": "shared:x,size=10G"}})
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 16 << 30, Config: map[string]any{"scsi0": "local-zfs:x,size=50G"}})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Name: "gpu", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"hostpci0": "01:00"}})
	c.AddGuest(&pvesim.Guest{VMID: 200, Type: "lxc", Name: "dns", Node: "pve1", MaxMem: 1 << 30, Config: map[string]any{"rootfs": "shared:y,size=8G", "net0": "name=eth0,hwaddr=BC:24:11:00:00:01"}})
	c.AddGuest(&pvesim.Guest{VMID: 103, Type: "qemu", Name: "off", Node: "pve1", MaxMem: 32 << 30, Status: "stopped"})
	c.AddGuest(&pvesim.Guest{VMID: 300, Type: "qemu", Name: "big", Node: "pve2", MaxMem: 40 << 30})
	f := facts(c, "pve1")
	x := cl(c)
	x.ServerVMID = 200
	p := pveroll.Precheck(f, "pve1", opts, x, nil)
	if len(p.Problems) > 0 {
		t.Fatalf("problems: %v", p.Problems)
	}
	if p.Topology != pveroll.TopoCluster || !p.Maintenance || p.Ceph {
		t.Errorf("plan %+v", p)
	}
	// Server guest first, then by size; shutdowns last; stopped guest left.
	if len(p.Moves) != 3 || p.Moves[0].VMID != 200 || p.Moves[1].VMID != 101 || p.Moves[2].Action != "shutdown" || p.Moves[2].VMID != 102 {
		t.Fatalf("moves %+v", p.Moves)
	}
	// 101 (16G) must avoid pve2 (64-40 = 24G room... it fits; pve3 has more room).
	if p.Moves[1].Target != "pve3" || !p.Moves[1].WithLocalDisks || p.Moves[1].TimeoutSec <= 600 {
		t.Errorf("db move %+v", p.Moves[1])
	}
	if !has(p.Notes, "MiniRMM server") || !has(p.Notes, "passthrough") || !has(p.Notes, "HA, moved by the HA manager") {
		t.Errorf("notes %v", p.Notes)
	}

	// Block instead of shutdown; local disks blocked.
	o := opts
	o.Unmovable, o.LocalDisks = pveroll.UnmovableBlock, pveroll.LocalBlock
	p = pveroll.Precheck(f, "pve1", o, x, nil)
	if !has(p.Problems, "VM 102 (gpu) cannot be live-migrated: passthrough: hostpci0 (PCI)") || !has(p.Problems, "VM 101 (db) has local disks") {
		t.Errorf("block: %v", p.Problems)
	}

	// RAM: shrink the other nodes.
	c.Do(func() {
		for _, n := range c.Nodes[1:] {
			n.MaxMem = 20 << 30
		}
	})
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Problems, "free memory") {
		t.Errorf("ram: %v", p.Problems)
	}
	c.Do(func() {
		for _, n := range c.Nodes[1:] {
			n.MaxMem = 64 << 30
		}
	})

	// CPU host with differing CPUs; local ISO; offline node; quorum.
	c.Do(func() {
		c.Guests[0].Config["cpu"] = "host" // HA guest: becomes a problem
		c.Guests[1].Config["ide2"] = "local:iso/x.iso,media=cdrom"
		c.Nodes[2].CPU = "Intel Xeon"
	})
	x = cl(c)
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Problems, "HA guest VM 100 (web) cannot be migrated by the HA manager: cpu type host") || !has(p.Notes, "VM 101 (db): shut down for the reboot (ISO on node-local storage") {
		t.Errorf("blockers: %v %v", p.Problems, p.Notes)
	}
	c.Do(func() { c.Nodes[2].Online = false })
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Problems, "node pve3 is offline") || !has(p.Problems, "keeps 1 votes, 2 are needed") {
		t.Errorf("offline: %v", p.Problems)
	}
	c.Do(func() { c.Nodes[2].Online = true; c.Nodes[1].Maintenance = true })
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Problems, "node pve2 is already in HA maintenance") {
		t.Errorf("maint: %v", p.Problems)
	}
	x.InOurRun = map[string]bool{"pve2": true}
	if p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil); has(p.Problems, "maintenance") {
		t.Errorf("our own maintenance: %v", p.Problems)
	}
	c.Do(func() { c.Nodes[1].Maintenance = false })

	// Mixed majors, but only the cluster's own nodes count.
	x.Versions["elsewhere"] = "9.0.3"
	if p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil); has(p.Problems, "mixed major versions") {
		t.Errorf("a machine outside the cluster: %v", p.Problems)
	}
	x.Versions["pve3"] = "9.0.3"
	if p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil); !has(p.Problems, "mixed major versions (PVE 8 on pve1, pve2; PVE 9 on pve3)") {
		t.Errorf("versions: %v", p.Problems)
	}
}

func TestTopologiesAndHealth(t *testing.T) {
	c := pvesim.New("duo", 2)
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve1", MaxMem: 2 << 30, HA: true})
	f := facts(c, "pve1")
	if pveroll.Topology(f) != pveroll.TopoTwoNode || !pveroll.Guided(f, opts) {
		t.Fatal("2-node topology")
	}
	p := pveroll.Precheck(f, "pve1", opts, cl(c), nil)
	if len(p.Problems) != 0 || !has(p.Warnings, "loses quorum") {
		t.Errorf("guided 2-node: %v %v", p.Problems, p.Warnings)
	}
	o := opts
	o.TwoNodeAuto = true
	if p = pveroll.Precheck(f, "pve1", o, cl(c), nil); !has(p.Problems, "blocked while HA resources exist") {
		t.Errorf("auto 2-node with HA: %v", p.Problems)
	}
	c.QDevice = true
	f = facts(c, "pve1")
	if pveroll.Topology(f) != pveroll.TopoTwoQDevice || pveroll.Guided(f, opts) {
		t.Error("qdevice topology")
	}
	if p = pveroll.Precheck(f, "pve1", opts, cl(c), nil); len(p.Problems) != 0 {
		t.Errorf("qdevice: %v", p.Problems)
	}

	s := pvesim.New("", 1)
	s.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve1", MaxMem: 2 << 30, Config: map[string]any{"onboot": "1"}})
	sf := facts(s, "pve1")
	if p = pveroll.Precheck(sf, "pve1", opts, cl(s), nil); !has(p.Problems, "Confirm this once") {
		t.Errorf("standalone: %v", p.Problems)
	}
	o.Standalone = true
	if p = pveroll.Precheck(sf, "pve1", o, cl(s), nil); len(p.Problems) != 0 || len(p.Moves) != 0 || !has(p.Notes, "onboot=true") {
		t.Errorf("standalone ok: %+v", p)
	}

	// Baseline: a long-standing warning is fine, a new one is not.
	k := pvesim.New("ceph", 3)
	k.Ceph, k.CephHealth, k.CephChecks, k.PGs, k.PGClean = true, "HEALTH_WARN", []string{"POOL_APP_NOT_ENABLED"}, 128, 128
	b, probs := pveroll.TakeBaseline([]*api.PVEFacts{facts(k, "pve1")})
	if len(probs) != 0 || !b.Ceph {
		t.Fatalf("baseline %v", probs)
	}
	if why := pveroll.Health(b, []*api.PVEFacts{facts(k, "pve2")}); len(why) != 0 {
		t.Errorf("healthy: %v", why)
	}
	k.Do(func() { k.CephChecks = append(k.CephChecks, "OSD_DOWN", "OSDMAP_FLAGS"); k.PGClean = 100 })
	why := pveroll.Health(b, []*api.PVEFacts{facts(k, "pve2")})
	if len(why) != 2 || !has(why, "new Ceph health check OSD_DOWN") || !has(why, "100 of 128 PGs") {
		t.Errorf("unhealthy: %v", why)
	}
	k.Do(func() { k.CephHealth = "HEALTH_ERR"; k.ZFS = "  pool: rpool\n state: DEGRADED\n" })
	if _, probs = pveroll.TakeBaseline([]*api.PVEFacts{facts(k, "pve1")}); len(probs) != 2 {
		t.Errorf("bad baseline: %v", probs)
	}
}

func TestRestoreAndServerGuest(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Node: "pve3", MaxMem: 1 << 30})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Node: "pve1", MaxMem: 1 << 30, Status: "stopped"})
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve2", MaxMem: 1 << 30, HA: true})
	done := []api.PVEMove{{VMID: 101, Action: "migrate", From: "pve1", Target: "pve3"}, {VMID: 100, Action: "migrate", From: "pve1", Target: "pve2"},
		{VMID: 102, Action: "shutdown", From: "pve1"}, {VMID: 999, Action: "migrate"}}
	f := facts(c, "pve1")
	r := pveroll.Restore(f, "pve1", done, false)
	if len(r) != 1 || r[0].Action != "start" || r[0].VMID != 102 {
		t.Errorf("restore %+v", r)
	}
	r = pveroll.Restore(f, "pve1", done, true)
	if len(r) != 2 || r[0].VMID != 101 || r[0].From != "pve3" || r[0].Target != "pve1" {
		t.Errorf("move back %+v", r)
	}
	c.Do(func() { c.Guests[0].Config["net0"] = "virtio=BC:24:11:AA:BB:CC" })
	if id, n := pveroll.ServerGuest(facts(c, "pve1"), []string{"bc:24:11:aa:bb:cc"}); id != 101 || n != "pve3" {
		t.Errorf("server guest %d %s", id, n)
	}
}

func TestCPURisk(t *testing.T) {
	same := map[string]string{"a": "i5-8500T", "b": "i5-8500T", "c": "i5-8500T"}
	for _, tc := range []struct {
		cpus    map[string]string
		node    string
		targets []string
		want    string
	}{
		{same, "a", []string{"b", "c"}, ""},
		{map[string]string{"a": "i5-8500T", "b": "i5-8500T", "c": "Xeon"}, "a", []string{"b", "c"}, "different CPU models"},
		{map[string]string{"a": "i5-8500T"}, "a", []string{"c", "b"}, "CPU model of b, c is unknown"},
		{map[string]string{"b": "i5-8500T"}, "a", []string{"b"}, "CPU model of a is unknown"},
		{map[string]string{"a": "i5", "b": "Xeon"}, "a", []string{"b", "c"}, "different CPU models"}, // a known difference wins
		{map[string]string{}, "a", nil, ""}, // nowhere to go
	} {
		got := pveroll.CPURisk(tc.cpus, tc.node, tc.targets)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("CPURisk(%v, %s, %v) = %q, want %q", tc.cpus, tc.node, tc.targets, got, tc.want)
		}
	}
}

// A non-HA VM with cpu type host is live-migrated only when every CPU model
// involved is known and the same; a USB device from a resource mapping
// pins its VM like host= does.
func TestPrecheckCPUHostAndMappedUSB(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.AddGuest(&pvesim.Guest{VMID: 209, Type: "qemu", Name: "eve-ng", Node: "pve1", MaxMem: 4 << 30, Config: map[string]any{"cpu": "host", "scsi0": "shared:x,size=10G"}})
	c.AddGuest(&pvesim.Guest{VMID: 213, Type: "qemu", Name: "homeassistant", Node: "pve1", MaxMem: 2 << 30, Config: map[string]any{"usb0": "mapping=zigbee", "scsi0": "shared:y,size=10G"}})
	c.Do(func() {
		for _, n := range c.Nodes {
			n.MaxMem, n.CPU = 64<<30, "i5-8500T"
		}
	})
	x := cl(c)
	p := pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Notes, "VM 209 (eve-ng): live migration to") {
		t.Errorf("same CPUs: %v", p.Notes)
	}
	if !has(p.Notes, "VM 213 (homeassistant): shut down for the reboot (passthrough: usb0 (USB, mapping zigbee))") {
		t.Errorf("mapped USB: %v", p.Notes)
	}

	delete(x.CPUs, "pve3") // no agent on pve3
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", opts, x, nil)
	if !has(p.Notes, "VM 209 (eve-ng): shut down for the reboot (cpu type host, and the CPU model of pve3 is unknown") {
		t.Errorf("unknown CPU: %v", p.Notes)
	}
	block := opts
	block.Unmovable = pveroll.UnmovableBlock
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", block, x, nil)
	if !has(p.Problems, "VM 209 (eve-ng) cannot be live-migrated: cpu type host, and the CPU model of pve3 is unknown") {
		t.Errorf("block policy: %v", p.Problems)
	}
}

// TestPrecheckInPlace: a node patched without a reboot plans nothing for
// going down, and topology refusals about going down don't apply.
func TestPrecheckInPlace(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.Ceph, c.CephHealth, c.PGs, c.PGClean = true, "HEALTH_OK", 64, 64
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 4 << 30, HA: true, Config: map[string]any{"scsi0": "shared:x,size=10G"}})
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 16 << 30, Config: map[string]any{"scsi0": "local-zfs:x,size=50G"}})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Name: "gpu", Node: "pve1", MaxMem: 8 << 30, Config: map[string]any{"hostpci0": "01:00"}})
	o := pveroll.Options{Unmovable: pveroll.UnmovableBlock, LocalDisks: pveroll.LocalBlock, InPlace: true}
	p := pveroll.Precheck(facts(c, "pve1"), "pve1", o, cl(c), nil)
	if len(p.Problems) > 0 || len(p.Moves) > 0 || p.Maintenance || p.Ceph {
		t.Fatalf("in place: %+v", p)
	}
	if !has(p.Notes, "patch in place (reboots are off): 3 running guests") {
		t.Errorf("notes %v", p.Notes)
	}
	// Losing a node's vote doesn't matter when it stays up; quorum and
	// offline nodes still do.
	c.Do(func() { c.Nodes[2].Online = false })
	p = pveroll.Precheck(facts(c, "pve1"), "pve1", o, cl(c), nil)
	if !has(p.Problems, "node pve3 is offline") || has(p.Problems, "votes") {
		t.Errorf("offline: %v", p.Problems)
	}
	// Standalone: no confirmation needed when nothing goes down.
	s := pvesim.New("one", 1)
	s.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 4 << 30})
	if p = pveroll.Precheck(facts(s, "pve1"), "pve1", o, cl(s), nil); len(p.Problems) > 0 {
		t.Errorf("standalone in place: %v", p.Problems)
	}
	o.InPlace = false
	if p = pveroll.Precheck(facts(s, "pve1"), "pve1", o, cl(s), nil); !has(p.Problems, "standalone node") {
		t.Errorf("standalone with reboot: %v", p.Problems)
	}
}

// A node whose facts are not complete does not go down: its guests may be
// missing from them.
func TestIncompleteFacts(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.Ceph, c.PGs, c.PGClean = true, 128, 128
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 1 << 30})
	inPlace := opts
	inPlace.InPlace = true
	base, probs := pveroll.TakeBaseline([]*api.PVEFacts{facts(c, "pve1")})
	if len(probs) != 0 || !base.CephPGs || strings.Join(base.CephNodes, ",") != "pve1" {
		t.Fatalf("baseline %+v %v", base, probs)
	}
	check := func(name string, f *api.PVEFacts, x pveroll.Cluster, o pveroll.Options, want string) {
		t.Helper()
		p := pveroll.Precheck(f, "pve1", o, x, &base)
		if want == "" && len(p.Problems) != 0 || want != "" && !has(p.Problems, want) {
			t.Errorf("%s: problems %q, want %q", name, p.Problems, want)
		}
	}
	x := cl(c)
	f := facts(c, "pve1")
	check("complete", f, x, opts, "")
	f.Errors = []string{"cluster resources: pvesh get /cluster/resources: Connection refused"}
	check("no guest list", f, x, opts, "could not read cluster resources")
	check("no guest list, in place", f, x, inPlace, "could not read cluster resources")
	if why := pveroll.Health(base, []*api.PVEFacts{f}); !has(why, "pve1 could not read cluster resources") {
		t.Errorf("health %v", why)
	}
	f.Errors = []string{"config of 101: no such file"}
	check("a guest's config", f, x, opts, "could not read config of 101")
	check("a guest's config, in place", f, x, inPlace, "")
	if why := pveroll.Health(base, []*api.PVEFacts{f}); len(why) != 0 {
		t.Errorf("a guest's config is not the cluster's health: %v", why)
	}

	c.Unknown = true
	f = facts(c, "pve1")
	check("status unknown", f, x, opts, `VM 101 (db) may be running: Proxmox gives its status as "unknown"`)
	check("status unknown, in place", f, x, inPlace, "")
	c.Unknown = false

	// An agent before 0.21 reports failing Ceph commands as zeros.
	f = facts(c, "pve1")
	f.Ceph.PGs, f.Ceph.PGClean = 0, 0
	check("no placement groups", f, x, opts, "placement groups could not be read")
	f.Ceph.Health = api.CephUnknown
	check("ceph unknown", f, x, opts, "Ceph's health could not be read on pve1")
	f.Ceph = nil
	check("ceph gone", f, x, opts, "pve1 no longer reports Ceph's health")
	f = facts(c, "pve1")
	f.Ceph.Health = "HEALTH_ERR"
	check("ceph error", f, x, opts, "Ceph is in HEALTH_ERR")

	// The confirmation for standalone nodes is not one for a member that
	// lost sight of its cluster.
	alone := opts
	alone.Standalone = true
	f = facts(c, "pve1")
	f.Cluster = ""
	x.Members = map[string]bool{"pve1": true}
	check("lost its cluster", f, x, alone, "another node counts it as a member")
}
