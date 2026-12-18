package pve_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve/pvetest"
)

func TestClient(t *testing.T) {
	f := pvetest.New(t)
	f.Add(&pvetest.Guest{VMID: 101, Node: "pve1", Type: "qemu", Name: "web1", UUID: "0F2A0E4C-1111-2222-3333-444455556666", MACs: []string{"bc:24:11:00:00:01"}})
	f.Add(&pvetest.Guest{VMID: 202, Node: "pve2", Type: "lxc", Name: "db1", MACs: []string{"bc:24:11:00:00:02"}, NoSnapshot: true})
	ctx := context.Background()

	// Pinned by fingerprint: works without trusting the certificate.
	c, err := pve.New(pve.Config{URL: f.URL + "/", TokenID: f.TokenID, Secret: f.Secret, Fingerprint: pve.Fingerprint(f.Cert)})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c.Version(ctx); err != nil || v != "9.1.2" {
		t.Fatalf("version %q %v", v, err)
	}
	// A wrong pin is refused.
	bad, _ := pve.New(pve.Config{URL: f.URL, TokenID: f.TokenID, Secret: f.Secret, Fingerprint: strings.Repeat("ab", 32)})
	if _, err := bad.Version(ctx); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong pin: %v", err)
	}
	// No pin: the system roots, which do not include the fake.
	plain, _ := pve.New(pve.Config{URL: f.URL, TokenID: f.TokenID, Secret: f.Secret})
	if _, err := plain.Version(ctx); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	// A wrong secret.
	wrong, _ := pve.New(pve.Config{URL: f.URL, TokenID: f.TokenID, Secret: "nope", RootCAs: f.Pool})
	if _, err := wrong.Version(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong secret: %v", err)
	}

	gs, err := c.Guests(ctx)
	if err != nil || len(gs) != 2 || gs[0].VMID != 101 || gs[1].Type != "lxc" {
		t.Fatalf("guests %+v %v", gs, err)
	}
	g := gs[0]
	if err := c.LoadConfig(ctx, &g); err != nil || g.UUID != "0f2a0e4c-1111-2222-3333-444455556666" || len(g.MACs) != 1 || g.MACs[0] != "bc:24:11:00:00:01" {
		t.Fatalf("qemu config %+v %v", g, err)
	}
	ct := gs[1]
	if err := c.LoadConfig(ctx, &ct); err != nil || ct.UUID != "" || ct.MACs[0] != "bc:24:11:00:00:02" {
		t.Fatalf("lxc config %+v %v", ct, err)
	}
	if ok, _ := c.CanSnapshot(ctx, &ct); ok {
		t.Fatal("lxc without snapshot storage")
	}

	// Snapshot, wait for the task, list, delete.
	name := pve.SnapName(time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC), nil)
	if name != "minirmm-20261213-0300" {
		t.Fatal(name)
	}
	upid, err := c.Snapshot(ctx, &g, name, "before patching")
	if err != nil {
		t.Fatal(err)
	}
	if tk, err := c.WaitTask(ctx, upid, time.Millisecond); err != nil || !tk.OK() {
		t.Fatalf("task %+v %v", tk, err)
	}
	snaps, err := c.Snapshots(ctx, &g)
	if err != nil || len(snaps) != 1 || snaps[0].Name != name {
		t.Fatalf("snaps %+v %v", snaps, err)
	}
	if n := pve.SnapName(time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC), snaps); n != name+"-2" {
		t.Fatalf("taken name: %s", n)
	}
	if _, err := c.Snapshot(ctx, &g, name, ""); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("duplicate: %v", err)
	}
	upid, err = c.DeleteSnapshot(ctx, &g, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitTask(ctx, upid, time.Millisecond); err != nil || len(f.SnapNames(101)) != 0 {
		t.Fatalf("delete: %v %v", err, f.SnapNames(101))
	}
	// Locked guests.
	f.Do(func() { f.Guests[101].Lock = "backup" })
	if _, err := c.Snapshot(ctx, &g, "minirmm-x", ""); !pve.IsLocked(err) {
		t.Fatalf("locked: %v", err)
	}
	// vzdump.
	upid, err = c.Vzdump(ctx, &ct, "local", "")
	if err != nil {
		t.Fatal(err)
	}
	if tk, err := c.TaskStatus(ctx, upid); err != nil || !tk.OK() {
		t.Fatalf("vzdump %+v %v", tk, err)
	}
	if pve.GuestURL("https://pve1:8006", g) != "https://pve1:8006/#v1:0:=qemu%2F101" {
		t.Fatal(pve.GuestURL("https://pve1:8006", g))
	}
}

func TestCheck(t *testing.T) {
	if c, err := pve.Check(pve.Config{URL: "https://pve1:8006/api2/json/", TokenID: "minirmm@pve!rmm", Fingerprint: strings.Repeat("AB:", 31) + "AB"}); err != nil || c.URL != "https://pve1:8006" || c.Fingerprint != strings.Repeat("ab", 32) {
		t.Fatalf("%+v %v", c, err)
	}
	for _, c := range []pve.Config{
		{URL: "http://pve1:8006", TokenID: "a@pve!b"},
		{URL: "https://pve1:8006", TokenID: "root@pam"},
		{URL: "https://pve1:8006", TokenID: "a@pve!b", Fingerprint: "abc"},
	} {
		if _, err := pve.Check(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if pve.Ours("autosnap-1") || !pve.Ours("minirmm-20261213-0300") {
		t.Fatal("Ours")
	}
}
