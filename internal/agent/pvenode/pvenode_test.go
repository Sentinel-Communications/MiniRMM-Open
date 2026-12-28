package pvenode_test

import (
	"context"
	"os"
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
	// Switched off on Proxmox's own Repositories page.
	for _, no := range []string{"false", "False", " no", "off", "0"} {
		var off api.PVERepos
		pvenode.ScanRepos(&off, "Types: deb\nURIs: https://enterprise.proxmox.com/debian/pve\nSuites: trixie\nComponents: pve-enterprise\nEnabled: "+no+"\n\n"+
			"Types: deb\nURIs: http://download.proxmox.com/debian/pve\nSuites: trixie\nComponents: pve-no-subscription\nEnabled: true\n", true)
		if off.Subscription = "notfound"; off.Enterprise || !off.NoSubscription || len(pvenode.RepoWarnings(off)) != 0 {
			t.Errorf("Enabled: %s: %+v", no, off)
		}
	}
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
	// Gone already: fine. Still there after a failed task: a failure.
	if err := e.DeleteSnapshot(ctx, 200, "minirmm-20261212-0300", &out); err != nil || !strings.Contains(out.String(), "gone already") {
		t.Errorf("deleting it again: %v", err)
	}
	c.Do(func() {
		c.Guests[2].Snaps = []string{"minirmm-20261212-0400"}
		c.Hook = func(_, call string) (string, int, bool) {
			return "storage is not online", 2, strings.HasPrefix(call, "pvesh delete ")
		}
	})
	if err := e.DeleteSnapshot(ctx, 200, "minirmm-20261212-0400", &out); err == nil || !strings.Contains(err.Error(), "storage is not online") {
		t.Errorf("a failed deletion: %v", err)
	}
	if err := e.DeleteSnapshot(ctx, 999, "minirmm-20261212-0400", &out); err == nil {
		t.Error("no such guest: no error")
	}
}

// Every node of a cluster sends the same ID, full report or not; another
// cluster of the same name has its own.
func TestClusterID(t *testing.T) {
	ctx := context.Background()
	c, twin, lone := pvesim.New("homelab", 2), pvesim.New("homelab", 2), pvesim.New("", 1)
	id := pvenode.Collect(ctx, c.Env("pve1"), true).ClusterID
	if len(id) != 64 || pvenode.Collect(ctx, c.Env("pve2"), false).ClusterID != id {
		t.Errorf("one cluster: %q, %q", id, pvenode.Collect(ctx, c.Env("pve2"), false).ClusterID)
	}
	a, b := pvenode.Collect(ctx, twin.Env("pve1"), true).ClusterID, pvenode.Collect(ctx, lone.Env("pve1"), true).ClusterID
	if a == id || b == id || a == b || len(a) != 64 || len(b) != 64 {
		t.Errorf("others: %q, %q", a, b)
	}
	for _, ca := range []string{"", "no certificate"} {
		c.CA = ca
		if f := pvenode.Collect(ctx, c.Env("pve1"), true); f.ClusterID != "" || len(f.Errors) != 0 {
			t.Errorf("root certificate %q: %q %v", ca, f.ClusterID, f.Errors)
		}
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

func TestParseGuestConfig(t *testing.T) {
	cfg := pvenode.ParseGuestConfig("#backup%3A nightly\n#hostpci0: not a setting\nagent: 1\nname: web\nscsi0: local-zfs:vm-100-disk-0,size=32G\n" +
		"smbios1: uuid=ABCD\nlxc.mount.entry: /dev/net/tun dev/net/tun none bind\n\n[PENDING]\nhostpci1: 02:00\n\n[before]\nhostpci2: 03:00\nlock: snapshot\n")
	want := map[string]any{"agent": "1", "name": "web", "scsi0": "local-zfs:vm-100-disk-0,size=32G", "smbios1": "uuid=ABCD", "lxc.mount.entry": "/dev/net/tun dev/net/tun none bind"}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("config %v", cfg)
	}
}

// The guests' settings come from /etc/pve, not from one slow pvesh call
// per guest; pvesh is only the way out when a file can't be read.
func TestGuestConfigFromFile(t *testing.T) {
	c := pvesim.New("homelab", 2)
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1", Config: map[string]any{"scsi0": "local-zfs:x,size=50G", "onboot": 1}})
	c.AddGuest(&pvesim.Guest{VMID: 200, Type: "lxc", Name: "dns", Node: "pve2", Config: map[string]any{"rootfs": "local-zfs:y,size=8G", "mp0": "/mnt/data,mp=/data"}})
	check := func(e pvenode.Env, calls int) {
		t.Helper()
		before := c.Count("pve1: pvesh get /nodes/")
		f := pvenode.Collect(context.Background(), e, true)
		if len(f.Errors) != 0 || len(f.Guests) != 2 {
			t.Fatalf("%v %+v", f.Errors, f.Guests)
		}
		db, dns := f.Guests[0], f.Guests[1]
		if !db.OnBoot || len(db.LocalDisks) != 1 || db.LocalDisks[0].Size != 50<<30 || db.Lock != "" || len(db.Passthrough) != 0 {
			t.Errorf("db %+v", db)
		}
		if len(dns.LocalDisks) != 1 || len(dns.Passthrough) != 1 {
			t.Errorf("dns %+v", dns)
		}
		if n := c.Count("pve1: pvesh get /nodes/") - before; n != calls {
			t.Errorf("%d calls, want %d", n, calls)
		}
	}
	e := c.Env("pve1")
	check(e, 1) // the subscription
	read := e.ReadFile
	e.ReadFile = func(p string) ([]byte, error) {
		if strings.HasPrefix(p, "/etc/pve/nodes/") {
			return nil, os.ErrPermission
		}
		return read(p)
	}
	check(e, 3)
}

// What a node can't read must show up in Errors: a node that misses part
// of the picture must not look empty and healthy.
func TestCollectErrors(t *testing.T) {
	fails := func(prefix, out string, code int) func(c *pvesim.Cluster) {
		return func(c *pvesim.Cluster) {
			c.Hook = func(_, call string) (string, int, bool) { return out, code, strings.HasPrefix(call, prefix) }
		}
	}
	for name, x := range map[string]struct {
		prep func(c *pvesim.Cluster)
		want string
	}{
		"complete":             {func(*pvesim.Cluster) {}, ""},
		"status fails":         {fails("pvesh get /cluster/status", "Connection refused", 111), "cluster status: "},
		"resources fail":       {fails("pvesh get /cluster/resources", "ipcc_send_rec[1] failed", 111), "cluster resources: "},
		"resources empty":      {fails("pvesh get /cluster/resources", "[]", 0), "cluster resources: this node is not in the list"},
		"ha fails":             {fails("pvesh get /cluster/ha/resources", "no", 2), "ha resources: "},
		"ceph health fails":    {fails("ceph health", "RADOS timed out", 1), "ceph health: exit 1: RADOS timed out"},
		"ceph health garbled":  {fails("ceph health", "nothing", 0), "ceph health: the answer could not be read"},
		"ceph pg stat fails":   {fails("ceph pg stat", "RADOS timed out", 1), "ceph pg stat: exit 1: RADOS timed out"},
		"ceph pg stat garbled": {fails("ceph pg stat", "{", 0), "ceph pg stat: the answer could not be read"},
	} {
		c := pvesim.New("homelab", 3)
		c.Ceph, c.PGs, c.PGClean = true, 128, 128
		c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Node: "pve1", HA: true})
		x.prep(c)
		f := pvenode.Collect(context.Background(), c.Env("pve1"), true)
		if x.want == "" && len(f.Errors) != 0 || x.want != "" && !strings.HasPrefix(strings.Join(f.Errors, "\n"), x.want) {
			t.Errorf("%s: errors %q", name, f.Errors)
		}
	}
}

func TestRunningGuests(t *testing.T) {
	ctx := context.Background()
	c := pvesim.New("homelab", 2)
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Name: "db", Node: "pve1"})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Node: "pve1", Status: "stopped"})
	c.AddGuest(&pvesim.Guest{VMID: 200, Type: "lxc", Name: "dns", Node: "pve1"})
	c.AddGuest(&pvesim.Guest{VMID: 300, Type: "lxc", Node: "pve2"})
	c.Unknown = true // the cluster's list doesn't know; the node does
	cl, l, err := c.Env("pve1").RunningGuests(ctx)
	if err != nil || !cl || !reflect.DeepEqual(l, []string{"CT 200 (dns)", "VM 101 (db)"}) {
		t.Errorf("%v %v %v", cl, l, err)
	}
	c.Do(func() {
		c.Hook = func(_, call string) (string, int, bool) {
			return "no", 2, call == "pvesh get /nodes/pve1/lxc --output-format json"
		}
	})
	if _, _, err := c.Env("pve1").RunningGuests(ctx); err == nil {
		t.Error("an unreadable list counted as no guests")
	}
	s := pvesim.New("", 1)
	s.AddGuest(&pvesim.Guest{VMID: 100, Type: "qemu", Node: "pve1"})
	if cl, l, err := s.Env("pve1").RunningGuests(ctx); err != nil || cl || len(l) != 1 {
		t.Errorf("standalone: %v %v %v", cl, l, err)
	}
}

// A guest whose status the cluster doesn't know is asked about directly:
// "unknown" is not "already shut down".
func TestMoveUnknownStatus(t *testing.T) {
	c := pvesim.New("homelab", 2)
	c.Unknown = true
	c.AddGuest(&pvesim.Guest{VMID: 101, Type: "qemu", Node: "pve1"})
	c.AddGuest(&pvesim.Guest{VMID: 102, Type: "qemu", Node: "pve1"})
	var out strings.Builder
	e := c.Env("pve1")
	if err := e.Move(context.Background(), api.PVEMove{VMID: 101, Action: "shutdown"}, &out); err != nil || c.Guest(101).Status != "stopped" {
		t.Errorf("shutdown: %v %s\n%s", err, c.Guest(101).Status, out.String())
	}
	if err := e.Move(context.Background(), api.PVEMove{VMID: 102, Action: "start"}, &out); err != nil || !strings.Contains(out.String(), "102 is already running") {
		t.Errorf("start: %v\n%s", err, out.String())
	}
}
