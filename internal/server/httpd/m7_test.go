package httpd_test

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve/pvetest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type m7env struct {
	*m4env
	h   *m5host
	pve *pvetest.PVE
	at  string // the cluster's page
	ctx context.Context
}

func setupM7(t *testing.T) *m7env {
	t.Helper()
	e, h := setupM5(t)
	f := pvetest.New(t)
	r, body := e.b.post("/settings/proxmox", tokenForm(f))
	if !strings.HasPrefix(flashOf(r), "Added.") {
		t.Fatalf("add the cluster: %d %s", r.StatusCode, between(body, `class="flash error">`, "<"))
	}
	return &m7env{m4env: e, h: h, pve: f, at: strings.TrimSuffix(r.Request.URL.Path, "/settings"), ctx: serverCtx}
}

// tokenForm connects a fake Proxmox by its API token, pinned by fingerprint,
// as with Proxmox's self-signed certificate.
func tokenForm(f *pvetest.PVE) url.Values {
	return url.Values{"method": {"token"}, "url": {f.URL}, "token_id": {f.TokenID}, "secret": {f.Secret}, "fingerprint": {pve.Fingerprint(f.Cert)},
		"updates": {"1"}, "retention_days": {"7"}, "relup_retention_days": {"7"}}
}

// guestFor adds a fake guest that matches an agent's facts.
func (e *m7env) guestFor(t *testing.T, agentID string, vmid int, node, typ string) {
	t.Helper()
	a, err := e.ts.st.GetAgent(e.ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.MACs) == 0 && a.SMBIOSUUID == "" {
		t.Skip("this machine reports no MAC address or SMBIOS UUID to match on")
	}
	g := &pvetest.Guest{VMID: vmid, Node: node, Type: typ, Name: "guest" + strconv.Itoa(vmid), MACs: lower(a.MACs)}
	if typ == "qemu" {
		g.UUID = a.SMBIOSUUID
	}
	e.pve.Add(g)
}

func lower(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = strings.ToLower(s)
	}
	return out
}

func (e *m7env) sync(t *testing.T) string {
	t.Helper()
	r, _ := e.b.post("/proxmox/sync", url.Values{})
	return flashOf(r)
}

func (e *m7env) agent(t *testing.T, id string) *store.Agent {
	t.Helper()
	a, err := e.ts.st.GetAgent(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPVESettingsAndMapping(t *testing.T) {
	e := setupM7(t)
	ctx := e.ctx

	// The secret is sealed; bad input is refused.
	cs, err := e.ts.st.ListClusters(ctx)
	if err != nil || len(cs) != 1 || !cs[0].Token() || len(cs[0].Secret) < 40 || strings.Contains(cs[0].Secret, e.pve.Secret) {
		t.Fatalf("stored: %+v, %v", cs, err)
	}
	for _, path := range []string{"/settings/proxmox", e.at + "/settings"} {
		for k, v := range map[string]string{"url": "http://pve1:8006", "token_id": "root@pam", "fingerprint": "abc", "retention_days": "0", "relup_retention_days": "", "label": strings.Repeat("x", 65)} {
			form := tokenForm(e.pve)
			form.Set(k, v)
			if r, body := e.b.post(path, form); r.StatusCode != http.StatusBadRequest || strings.Contains(body, e.pve.Secret) {
				t.Errorf("%s: %s=%q accepted, or the secret is on the page", path, k, v)
			}
		}
	}
	if again, _ := e.ts.st.ListClusters(ctx); len(again) != 1 || !reflect.DeepEqual(again[0], cs[0]) {
		t.Errorf("changed by bad input: %+v", again)
	}
	r, _ := e.b.post(e.at+"/test", url.Values{})
	if f := flashOf(r); !strings.Contains(f, "Connected: Proxmox VE 9.1.2, 0 guests") || !strings.Contains(f, "Token rights OK") {
		t.Fatalf("test connection: %q", f)
	}
	// A wrong fingerprint: the error offers the real one to compare.
	form := tokenForm(e.pve)
	form.Set("fingerprint", strings.Repeat("ab", 32))
	r, body := e.b.post(e.at+"/settings", form)
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Connection failed") || !strings.Contains(body, pve.Fingerprint(e.pve.Cert)) {
		t.Fatal("fingerprint mismatch not explained")
	}

	// A token without VM.Audit (privilege separation with the role only on
	// its user): Proxmox lists no guests and says nothing; Test connection
	// names what is missing and the sync result warns.
	e.pve.Add(&pvetest.Guest{VMID: 150, Node: "pve1", Type: "qemu", Name: "hidden"})
	e.pve.Do(func() { e.pve.Privs = []string{"Datastore.Audit"} })
	r, _ = e.b.post(e.at+"/test", url.Values{})
	if f := flashOf(r); !strings.Contains(f, "0 guests") || !strings.Contains(f, "missing VM.Audit and VM.Snapshot on /vms") ||
		!strings.Contains(f, "privilege separation") || !strings.Contains(f, "Without VM.Backup") {
		t.Fatalf("missing rights not named: %q", f)
	}
	if f := e.sync(t); f != "Synced: 0 guests, 0 hosts mapped." {
		t.Fatalf("sync without rights: %q", f)
	}
	_, body = e.b.get("/proxmox")
	if !strings.Contains(body, ": Proxmox shows a token only what it may see") {
		t.Fatal("proxmox page does not warn about 0 guests")
	}
	e.pve.Do(func() { e.pve.Privs = nil; delete(e.pve.Guests, 150) })

	// One host, one matching guest, one other guest.
	e.guestFor(t, e.id, 101, "pve1", "qemu")
	e.pve.Add(&pvetest.Guest{VMID: 102, Node: "pve2", Type: "lxc", Name: "other", MACs: []string{"bc:24:11:99:99:99"}})
	if f := e.sync(t); f != "Synced: 2 guests, 1 hosts mapped." {
		t.Fatalf("sync: %q", f)
	}
	a := e.agent(t, e.id)
	if !a.Guest() || a.PVEVMID != 101 || a.PVENode != "pve1" || a.PVEType != "qemu" || a.PVEMap != store.MapAuto || !strings.HasPrefix(a.PVENote, "matched by") {
		t.Fatalf("mapping: %+v", a)
	}
	_, body = e.b.get("/proxmox")
	if !strings.Contains(body, "qemu 101") || !strings.Contains(body, "Guests without a host") || !strings.Contains(body, "other") {
		t.Fatal("proxmox page")
	}
	_, body = e.b.get("/hosts/" + e.id)
	if !strings.Contains(body, "qemu 101</a> on pve1") || !strings.Contains(body, "%2F101") {
		t.Fatal("host page mapping")
	}

	// The guest migrates: the mapping follows it.
	e.pve.Do(func() { e.pve.Guests[101].Node = "pve3" })
	e.sync(t)
	if a = e.agent(t, e.id); a.PVENode != "pve3" {
		t.Fatalf("after migration: %s", a.PVENode)
	}

	// A second host with the same facts (a clone): both match guest 101,
	// so neither is mapped automatically.
	h2 := addHost(t, e.ts)
	e.sync(t)
	for _, id := range []string{e.id, h2.id} {
		if a := e.agent(t, id); a.Guest() || !strings.Contains(a.PVENote, "also matches") {
			t.Fatalf("duplicate not flagged for %s: %+v", id, a)
		}
	}
	// Map the clone by hand; the first host then maps automatically again.
	r, _ = e.b.post("/hosts/"+h2.id+"/pve", url.Values{"vmid": {"102"}, "back": {"/proxmox"}})
	if !strings.Contains(flashOf(r), "Mapped to lxc 102") {
		t.Fatalf("manual: %s", flashOf(r))
	}
	e.sync(t)
	if a := e.agent(t, h2.id); a.PVEMap != store.MapManual || a.PVEVMID != 102 {
		t.Fatalf("manual mapping lost: %+v", a)
	}
	if a := e.agent(t, e.id); a.PVEVMID != 101 || a.PVEMap != store.MapAuto {
		t.Fatalf("first host after manual clone mapping: %+v", a)
	}
	// Unknown VMID and "not a guest".
	if r, _ = e.b.post("/hosts/"+h2.id+"/pve", url.Values{"vmid": {"555"}}); !strings.Contains(flashOf(r), "not in the last sync") {
		t.Fatalf("unknown vmid: %s", flashOf(r))
	}
	e.b.post("/hosts/"+h2.id+"/pve", url.Values{"vmid": {"none"}})
	e.sync(t)
	if a := e.agent(t, h2.id); a.PVEMap != store.MapNone || a.Guest() {
		t.Fatalf("none: %+v", a)
	}
	_, body = e.b.get("/audit")
	for _, want := range []string{"cluster.add", "proxmox.test", "proxmox.sync", "host.pve-map"} {
		if !strings.Contains(body, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

// runToEnd drives a run until it ends.
func (e *m7env) runToEnd(t *testing.T, runID string, hosts ...*m5host) *store.Run {
	t.Helper()
	for i := 0; i < 12; i++ {
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
		if r, _ := e.ts.st.GetRun(e.ctx, runID); r.State != store.RunRunning {
			return r
		}
		for _, h := range hosts {
			_ = h.ag.RunOnce(e.ctx)
		}
	}
	r, _ := e.ts.st.GetRun(e.ctx, runID)
	t.Fatalf("run did not end: %s %v", r.State, r.Counts)
	return nil
}

func (e *m7env) rescan(t *testing.T) {
	t.Helper()
	e.fake.mu.Lock()
	e.fake.pkgs = basePkgs()
	e.fake.failWith = nil
	e.fake.mu.Unlock()
	e.action(t, "scan")
	if err := e.h.ag.RunOnce(e.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotBeforePatch(t *testing.T) {
	e := setupM7(t)
	ctx, b := e.ctx, e.b
	e.guestFor(t, e.id, 101, "pve1", "qemu")
	old := time.Now().Add(-48 * time.Hour).Unix()
	e.pve.Do(func() {
		g := e.pve.Guests[101]
		g.Snaps = []pvetest.Snap{
			{Name: "minirmm-20261201-0300", Time: old - 3000},
			{Name: "minirmm-20261205-0300", Time: old - 2000},
			{Name: "minirmm-20261208-0300", Time: old - 1000},
			{Name: "before-upgrade", Time: old - 5000}, // not ours: never touched
		}
	})
	e.pve.TaskPolls = 1 // tasks run for one status call
	e.sync(t)
	gid := createGroup(t, b, "snap")
	b.post("/hosts/"+e.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
	r, body := savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"},
		"snapshot_fallback": {"vzdump"}, "vzdump_storage": {""}, "snapshot_keep": {"2"}})
	if _ = r; !strings.Contains(body, "needs a backup storage") {
		t.Fatal("vzdump fallback without a storage accepted")
	}
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_fallback": {"skip"}, "snapshot_keep": {"2"}})

	// Snapshot, then patch, then keep the newest 2 MiniRMM snapshots.
	runID := runNow(t, b, gid)
	e.ts.srv.RunEngineOnce(ctx, time.Now())
	if rh := runHost(t, e.ts, runID, e.id); rh.State != store.HostSnapshotting || !strings.Contains(rh.Detail, "taking snapshot minirmm-") {
		t.Fatalf("snapshotting: %s %s", rh.State, rh.Detail)
	}
	if n := e.pve.Count("POST /api2/json/nodes/pve1/qemu/101/snapshot"); n != 1 {
		t.Fatalf("snapshot calls: %d", n)
	}
	run := e.runToEnd(t, runID, e.h)
	rh := runHost(t, e.ts, runID, e.id)
	if run.State != store.RunDone || rh.State != store.HostDone || !strings.Contains(rh.Detail, "snapshot minirmm-") {
		t.Fatalf("run: %s / %s %s", run.State, rh.State, rh.Detail)
	}
	names := e.pve.SnapNames(101)
	if len(names) != 3 || names[0] != "minirmm-20261208-0300" || names[1] != "before-upgrade" || !strings.HasPrefix(names[2], "minirmm-") {
		t.Fatalf("after keep 2: %v", names)
	}
	snaps, _ := e.ts.st.ListSnapshots(ctx, e.id, 10)
	if len(snaps) != 1 || snaps[0].State != store.SnapOK || snaps[0].VMID != 101 || snaps[0].RunID != runID {
		t.Fatalf("snapshot record: %+v", snaps)
	}
	_, body = b.get("/hosts/" + e.id + "?tab=jobs")
	if !strings.Contains(body, snaps[0].Name) || !strings.Contains(body, "Snapshots → Rollback") {
		t.Fatal("host page snapshots")
	}

	// Age-based retention: everything of ours older than 7 days goes.
	e.ts.srv.PVEOnce(ctx, time.Now().Add(8*24*time.Hour))
	if names = e.pve.SnapNames(101); len(names) != 1 || names[0] != "before-upgrade" {
		t.Fatalf("after age retention: %v", names)
	}
	if s, _ := e.ts.st.GetSnapshot(ctx, snaps[0].ID); s.State != store.SnapDeleted {
		t.Fatalf("record not marked deleted: %s", s.State)
	}

	// A locked guest waits and is tried again later in the window.
	e.rescan(t)
	e.pve.Do(func() { e.pve.Guests[101].Lock = "backup" })
	runID = runNow(t, b, gid)
	e.ts.srv.RunEngineOnce(ctx, time.Now())
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostPending || !strings.Contains(rh.Detail, "guest locked (backup)") || rh.RetryAt.IsZero() {
		t.Fatalf("locked: %s %s", rh.State, rh.Detail)
	}
	calls := e.pve.Count("/qemu/101/config")
	e.ts.srv.RunEngineOnce(ctx, time.Now())
	if e.pve.Count("/qemu/101/config") != calls {
		t.Fatal("retried before the retry time")
	}
	e.pve.Do(func() { e.pve.Guests[101].Lock = "" })
	e.ts.srv.RunEngineOnce(ctx, time.Now().Add(2*time.Minute+time.Second))
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostSnapshotting {
		t.Fatalf("after the lock: %s %s", rh.State, rh.Detail)
	}
	e.runToEnd(t, runID, e.h)

	// The snapshot task fails: skipped (the fallback), and an alert.
	e.rescan(t)
	e.pve.SnapshotExit = "ERROR: storage 'local-zfs' is full"
	runID = runNow(t, b, gid)
	run = e.runToEnd(t, runID, e.h)
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostSkipped || !strings.Contains(rh.Detail, "is full") {
		t.Fatalf("failed snapshot: %s %s", rh.State, rh.Detail)
	}
	if al := latestAlert(t, e.ts, "snapshot-failed"); !strings.Contains(al.Body, "is full") || !strings.Contains(al.Body, "skip the host") {
		t.Fatalf("alert: %+v", al)
	}
	if len(e.fake.applied) != 2 {
		t.Fatalf("patched despite a failed snapshot: %d", len(e.fake.applied))
	}
	e.pve.SnapshotExit = ""

	// Storage without snapshots, fallback patch: patched, noted.
	e.pve.Do(func() { e.pve.Guests[101].NoSnapshot = true })
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_fallback": {"patch"}, "snapshot_keep": {"2"}})
	runID = runNow(t, b, gid)
	e.runToEnd(t, runID, e.h)
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostDone || !strings.Contains(rh.Detail, "no snapshot: the guest's storage cannot take snapshots") {
		t.Fatalf("fallback patch: %s %s", rh.State, rh.Detail)
	}

	// Fallback vzdump: back up, then patch.
	e.rescan(t)
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_fallback": {"vzdump"}, "vzdump_storage": {"pbs"}, "snapshot_keep": {"2"}})
	runID = runNow(t, b, gid)
	e.ts.srv.RunEngineOnce(ctx, time.Now())
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostSnapshotting || !strings.Contains(rh.Detail, "vzdump to pbs") {
		t.Fatalf("vzdump: %s %s", rh.State, rh.Detail)
	}
	e.runToEnd(t, runID, e.h)
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostDone || !strings.Contains(rh.Detail, "vzdump backup to pbs") {
		t.Fatalf("after vzdump: %s %s", rh.State, rh.Detail)
	}
	if e.pve.Count("POST /api2/json/nodes/pve1/vzdump") != 1 {
		t.Fatal("vzdump not called")
	}

	// Not a Proxmox guest: patched without a snapshot whatever the fallback.
	e.rescan(t)
	e.pve.Do(func() { e.pve.Guests[101].NoSnapshot = false })
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_fallback": {"skip"}, "snapshot_keep": {"2"}})
	b.post("/hosts/"+e.id+"/pve", url.Values{"vmid": {"none"}})
	runID = runNow(t, b, gid)
	e.runToEnd(t, runID, e.h)
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostDone || !strings.Contains(rh.Detail, "not a Proxmox guest") {
		t.Fatalf("not a guest: %s %s", rh.State, rh.Detail)
	}
	// Unmapped (automatic, no match) with fallback skip: skipped.
	e.rescan(t)
	b.post("/hosts/"+e.id+"/pve", url.Values{"vmid": {"auto"}})
	e.pve.Do(func() { e.pve.Guests[101].MACs = []string{"bc:24:11:00:00:00"}; e.pve.Guests[101].UUID = "" })
	e.sync(t)
	runID = runNow(t, b, gid)
	e.runToEnd(t, runID, e.h)
	if rh = runHost(t, e.ts, runID, e.id); rh.State != store.HostSkipped || !strings.Contains(rh.Detail, "not mapped to a Proxmox guest") {
		t.Fatalf("unmapped: %s %s", rh.State, rh.Detail)
	}
}
