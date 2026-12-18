package pvenode_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode/pvesim"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

const pvecmOut = `Cluster information
-------------------
Name:             homelab
Config Version:   5
Transport:        knet
Secure auth:      on

Quorum information
------------------
Date:             Sat Dec 12 10:00:00 2026
Quorum provider:  corosync_votequorum
Nodes:            2
Node ID:          0x00000001
Ring ID:          1.2a
Quorate:          Yes

Votequorum information
----------------------
Expected votes:   3
Highest expected: 3
Total votes:      3
Quorum:           2
Flags:            Quorate Qdevice

Membership information
----------------------
    Nodeid      Votes    Qdevice Name
0x00000001          1    A,V,NMW 192.168.1.11 (local)
0x00000002          1    A,V,NMW 192.168.1.12
0x00000000          1            Qdevice
`

func TestParsers(t *testing.T) {
	q := pvenode.ParsePvecmStatus(pvecmOut, map[string]string{"192.168.1.11": "pve1", "192.168.1.12": "pve2"})
	want := api.PVEQuorum{Quorate: true, ExpectedVotes: 3, TotalVotes: 3, Quorum: 2, QDevice: true, NodeVotes: map[string]int{"pve1": 1, "pve2": 1}}
	if !reflect.DeepEqual(q, want) {
		t.Errorf("pvecm: %+v", q)
	}
	if v := pvenode.ParsePVEVersion("pve-manager/8.3.2/3e76eec21c4a14a7 (running kernel: 6.8.12-4-pve)\n"); v != "8.3.2" {
		t.Errorf("version %q", v)
	}
	ks := pvenode.ParseKernelPackages(`proxmox-kernel-6.8.12-10-pve-signed install ok installed
proxmox-kernel-6.8.12-4-pve-signed install ok installed
proxmox-kernel-6.8 install ok installed
pve-kernel-5.15.158-2-pve install ok installed
proxmox-kernel-6.5.13-6-pve-signed deinstall ok config-files
`)
	if !reflect.DeepEqual(ks, []string{"5.15.158-2-pve", "6.8.12-4-pve", "6.8.12-10-pve"}) {
		t.Errorf("kernels %v", ks)
	}
	if p := pvenode.ParsePinned("Manually selected kernels:\nNone.\n\nAutomatically selected kernels:\n6.8.12-4-pve\n6.8.12-10-pve\n\nPinned kernel:\n6.8.12-4-pve\n"); p != "6.8.12-4-pve" {
		t.Errorf("pinned %q", p)
	}
	if p := pvenode.ParsePinned("Automatically selected kernels:\n6.8.12-4-pve\n"); p != "" {
		t.Errorf("unpinned %q", p)
	}
	if z := pvenode.ParseZpoolStatusX("all pools are healthy\n"); z != nil {
		t.Errorf("zfs %v", z)
	}
	if z := pvenode.ParseZpoolStatusX("  pool: rpool\n state: DEGRADED\nstatus: One or more devices could not be used\n"); !reflect.DeepEqual(z, []string{"rpool: DEGRADED"}) {
		t.Errorf("zfs %v", z)
	}
	h, checks := pvenode.ParseCephHealth([]byte(`{"status":"HEALTH_WARN","checks":{"POOL_APP_NOT_ENABLED":{},"MON_CLOCK_SKEW":{}}}`))
	if h != "HEALTH_WARN" || !reflect.DeepEqual(checks, []string{"MON_CLOCK_SKEW", "POOL_APP_NOT_ENABLED"}) {
		t.Errorf("ceph %s %v", h, checks)
	}
	if tot, cl := pvenode.ParseCephPGStat([]byte(`{"pg_summary":{"num_pgs":129,"num_pg_by_state":[{"name":"active+clean","num":120},{"name":"active+undersized+degraded","num":9}]}}`)); tot != 129 || cl != 120 {
		t.Errorf("pg %d %d", tot, cl)
	}
	if tot, cl := pvenode.ParseCephPGStat([]byte(`{"num_pgs":64,"num_pg_by_state":[{"name":"active+clean","num":64}]}`)); tot != 64 || cl != 64 {
		t.Errorf("pg old %d %d", tot, cl)
	}
	if pvenode.ParseSize("32G") != 32<<30 || pvenode.ParseSize("512M") != 512<<20 || pvenode.ParseSize("1.5T") != 3<<39 {
		t.Error("sizes")
	}
}

func TestRepos(t *testing.T) {
	var r api.PVERepos
	pvenode.ScanRepos(&r, "# deb http://download.proxmox.com/debian/pve bookworm pvetest\ndeb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise\n", false)
	pvenode.ScanRepos(&r, `Types: deb
URIs: http://download.proxmox.com/debian/pve
Suites: trixie
Components: pve-no-subscription
Signed-By: /usr/share/keyrings/proxmox-archive-keyring.gpg

Types: deb
URIs: http://download.proxmox.com/debian/pve
Suites: trixie
Components: pve-test
Enabled: no
`, true)
	if !r.Enterprise || !r.NoSubscription || r.Test {
		t.Fatalf("%+v", r)
	}
	r.Subscription = "notfound"
	w := strings.Join(pvenode.RepoWarnings(r), "; ")
	if !strings.Contains(w, "without an active subscription") || !strings.Contains(w, "both the enterprise and the no-subscription") {
		t.Errorf("warnings: %s", w)
	}
	if w := pvenode.RepoWarnings(api.PVERepos{NoSubscription: true}); len(w) != 0 {
		t.Errorf("clean: %v", w)
	}
}

func TestConfigBlockers(t *testing.T) {
	shared := map[string]bool{"ceph": true, "nfs-iso": true}
	g := api.PVEVM{VMID: 100, Type: "qemu"}
	pvenode.ApplyConfig(&g, map[string]any{
		"cpu":      "host,flags=+aes",
		"scsi0":    "ceph:vm-100-disk-0,size=32G",
		"scsi1":    "local-zfs:vm-100-disk-1,size=100G",
		"ide2":     "local:iso/debian-13.iso,media=cdrom",
		"ide3":     "nfs-iso:iso/other.iso,media=cdrom",
		"hostpci0": "0000:01:00,pcie=1",
		"usb0":     "host=1234:5678",
		"usb1":     "mapping=zigbee,usb3=1", // a resource mapping still pins the VM
		"usb2":     "spice",                 // SPICE redirection does not
		"hostpci1": "mapping=gpu,pcie=1",
		"net0":     "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0",
		"onboot":   float64(1),
		"lock":     "backup",
	}, shared)
	if g.CPU != "host" || g.LocalISO != "local:iso/debian-13.iso" || !g.OnBoot || g.Lock != "backup" {
		t.Errorf("%+v", g)
	}
	if !reflect.DeepEqual(g.LocalDisks, []api.PVEDisk{{Key: "scsi1", Storage: "local-zfs", Size: 100 << 30}}) {
		t.Errorf("disks %+v", g.LocalDisks)
	}
	if !reflect.DeepEqual(g.Passthrough, []string{"hostpci0 (PCI)", "hostpci1 (PCI)", "usb0 (USB)", "usb1 (USB, mapping zigbee)"}) || !reflect.DeepEqual(g.MACs, []string{"bc:24:11:aa:bb:cc"}) {
		t.Errorf("pt %v macs %v", g.Passthrough, g.MACs)
	}
	ct := api.PVEVM{VMID: 200, Type: "lxc"}
	pvenode.ApplyConfig(&ct, map[string]any{"rootfs": "local-lvm:vm-200-disk-0,size=8G", "mp0": "/mnt/data,mp=/data", "dev0": "/dev/dri/renderD128",
		"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,ip=dhcp"}, shared)
	if len(ct.LocalDisks) != 1 || ct.LocalDisks[0].Size != 8<<30 || len(ct.Passthrough) != 2 || ct.MACs[0] != "bc:24:11:00:00:01" {
		t.Errorf("ct %+v", ct)
	}
}

func TestCollectAndActions(t *testing.T) {
	ctx := context.Background()
	c := pvesim.New("homelab", 3)
	c.Ceph, c.PGs, c.PGClean = true, 128, 128
	c.Node("pve1").Kernels = []string{"6.8.12-4-pve", "6.8.12-10-pve"}
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Name: "web", Node: "pve1", MaxMem: 4 << 30, HA: true,
		Config: map[string]any{"scsi0": "shared:vm-100-disk-0,size=32G", "cpu": "x86-64-v2-AES"}})
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", MaxMem: 8 << 30,
		Config: map[string]any{"scsi0": "local-zfs:vm-101-disk-0,size=50G"}})
	c.AddGuest(&pvesim.Guest{VMID: 200, Type: "lxc", Name: "dns", Node: "pve2", MaxMem: 512 << 20,
		Config: map[string]any{"rootfs": "shared:subvol-200-disk-0,size=8G"}})
	e := c.Env("pve1")
	f := pvenode.Collect(ctx, e, true)
	if len(f.Errors) > 0 {
		t.Fatalf("errors: %v", f.Errors)
	}
	if f.Node != "pve1" || f.Cluster != "homelab" || f.Version != "8.3.2" || !f.Quorum.Quorate || f.Quorum.Quorum != 2 || f.Quorum.NodeVotes["pve3"] != 1 {
		t.Errorf("cluster: %+v", f)
	}
	if len(f.Nodes) != 3 || f.Nodes[0].MaxMem != 64<<30 || len(f.Guests) != 3 || !f.Guests[0].HA || f.Guests[1].HA {
		t.Errorf("nodes %+v guests %+v", f.Nodes, f.Guests)
	}
	if len(f.Guests[1].LocalDisks) != 1 || len(f.Guests[0].LocalDisks) != 0 || f.Guests[0].CPU != "x86-64-v2-AES" {
		t.Errorf("configs %+v", f.Guests)
	}
	if f.Kernel.Running != "6.8.12-4-pve" || f.Kernel.Boot != "6.8.12-10-pve" || !f.Kernel.Reboot {
		t.Errorf("kernel %+v", f.Kernel)
	}
	if f.Ceph == nil || f.Ceph.Health != "HEALTH_OK" || f.Ceph.PGClean != 128 || f.Repos.NoSubscription != true || len(f.Repos.Warnings) != 0 {
		t.Errorf("ceph %+v repos %+v", f.Ceph, f.Repos)
	}
	if h := pvenode.Collect(ctx, e, false); len(h.Guests) != 3 || h.Guests[1].LocalDisks != nil {
		t.Errorf("health-only read configs: %+v", h.Guests[1])
	}

	var out strings.Builder
	if err := e.Maintenance(ctx, "pve1", true, &out); err != nil {
		t.Fatal(err)
	}
	if c.Guest(100).Node == "pve1" || !c.Node("pve1").Maintenance {
		t.Error("HA guest not moved by maintenance")
	}
	moves := []api.PVEMove{{VMID: 101, Type: "qemu", Action: "migrate", From: "pve1", Target: "pve3", WithLocalDisks: true}}
	if n, err := e.RunMoves(ctx, moves, &out); err != nil || n != 1 || c.Guest(101).Node != "pve3" {
		t.Fatalf("migrate: %d %v", n, err)
	}
	if !strings.Contains(strings.Join(c.Calls, "\n"), "pvesh create /nodes/pve1/qemu/101/migrate --target pve3 --online 1 --with-local-disks 1") {
		t.Errorf("calls: %v", c.Calls)
	}
	// Run again: nothing to do.
	if _, err := e.RunMoves(ctx, moves, &out); err != nil || c.Count("pve1: pvesh create /nodes/pve3") != 0 {
		t.Errorf("rerun: %v", err)
	}
	// Move back from another node's agent: pvesh proxies.
	back := []api.PVEMove{{VMID: 101, Type: "qemu", Action: "migrate", From: "pve3", Target: "pve1"}}
	if _, err := c.Env("pve2").RunMoves(ctx, back, &out); err != nil || c.Guest(101).Node != "pve1" {
		t.Fatalf("back: %v", err)
	}
	// lxc restart migration, shutdown and failure.
	if err := e.Move(ctx, api.PVEMove{VMID: 200, Action: "migrate", Target: "pve3"}, &out); err != nil || !strings.Contains(out.String(), "--restart 1") {
		t.Errorf("lxc: %v", err)
	}
	if err := e.Move(ctx, api.PVEMove{VMID: 200, Action: "shutdown"}, &out); err != nil || c.Guest(200).Status != "stopped" {
		t.Errorf("shutdown: %v", err)
	}
	c.FailMove[101] = true
	if _, err := e.RunMoves(ctx, []api.PVEMove{{VMID: 101, Action: "migrate", Target: "pve2"}}, &out); err == nil || !strings.Contains(err.Error(), "migration aborted") || !strings.Contains(out.String(), "task log: migration aborted") {
		t.Errorf("failed migration: %v\n%s", err, out.String())
	}
	if err := e.CephNoOut(ctx, true, &out); err != nil || !c.NoOut {
		t.Error("noout")
	}
	if err := e.Snapshot(ctx, 200, "minirmm-20261212-0300", "run x", &out); err != nil || c.Guest(200).Snaps[0] != "minirmm-20261212-0300" {
		t.Errorf("snapshot: %v", err)
	}
	if err := e.DeleteSnapshot(ctx, 200, "pre-upgrade", &out); err == nil {
		t.Error("deleted a foreign snapshot")
	}
	if err := e.DeleteSnapshot(ctx, 200, "minirmm-20261212-0300", &out); err != nil || len(c.Guest(200).Snaps) != 0 {
		t.Errorf("delete: %v", err)
	}
}

func TestStandalone(t *testing.T) {
	c := pvesim.New("", 1)
	f := pvenode.Collect(context.Background(), c.Env("pve1"), true)
	if f.Cluster != "" || f.Node != "pve1" || !f.Quorum.Quorate || f.Quorum.NodeVotes["pve1"] != 1 || len(f.Nodes) != 1 || len(f.Errors) != 0 {
		t.Errorf("%+v", f)
	}
}

func TestMaintenanceStuck(t *testing.T) {
	c := pvesim.New("lab", 3)
	c.HAStuck = true
	c.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve1", HA: true})
	var out strings.Builder
	err := c.Env("pve1").Maintenance(context.Background(), "pve1", true, &out)
	if err == nil || !strings.Contains(err.Error(), "HA guests still on pve1: vm:100") {
		t.Fatalf("stuck maintenance: %v", err)
	}
}
