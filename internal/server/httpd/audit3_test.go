package httpd_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Audit 3, H1: what an agent says about its disks, services and hardware
// is kept short, so a misbehaving agent can't fill the database.
func TestAgentReportsClipped(t *testing.T) {
	ts, _ := m9Setup(t)
	ctx := context.Background()
	a := newFakeAgent(t, ts, "noisy", "0.17.0", api.RoleGuest, "02:00:00:00:17:01")
	long := strings.Repeat("é", 5000) // 10,000 bytes, two per character
	a.f.Container, a.f.CPUs, a.f.MemTotalKB, a.f.MemAvailKB = false, 2, 1000, 500
	a.f.Disks = []api.DiskUse{{Mount: "/", FS: long, TotalKB: 100, AvailKB: 50}, {Mount: "/" + long, FS: "ext4", TotalKB: 100, AvailKB: 50}}
	for i := range 40 {
		a.f.Disks = append(a.f.Disks, api.DiskUse{Mount: fmt.Sprintf("/m%d", i), FS: "ext4", TotalKB: 100, AvailKB: 50})
	}
	a.f.ServicesKnown, a.f.FailedServices = true, []string{long}
	a.f.SMART = &api.SMARTReport{At: time.Now(), Error: long, Disks: []api.SMARTDisk{{Device: long, Model: long, Serial: long, Note: long}}}
	a.checkin()

	h, err := ts.st.GetHealth(ctx, a.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Disks) != 32 || h.Disks[0].Mount != "/" || len(h.Disks[0].FS) > 32 || h.Disks[1].Mount != "/m0" {
		t.Errorf("disks: %d, first %q (%d-byte fs), second %d bytes", len(h.Disks), h.Disks[0].Mount, len(h.Disks[0].FS), len(h.Disks[1].Mount))
	}
	if len(h.Failed) != 1 || len(h.Failed[0]) > 200 || !strings.HasPrefix(long, h.Failed[0]) {
		t.Errorf("failed services: %d bytes", len(h.Failed[0]))
	}
	var keys []string
	rows, err := ts.st.DB().Query(`SELECT metric FROM agent_metrics WHERE agent_id = ?`, a.id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		keys = append(keys, k)
	}
	rows.Close()
	for _, k := range keys {
		if len(k) > 210 {
			t.Errorf("a %d-byte graph name was kept", len(k))
		}
	}
	var smart string
	_ = ts.st.DB().QueryRow(`SELECT smart FROM agent_health WHERE agent_id = ?`, a.id).Scan(&smart)
	if len(smart) > 3000 {
		t.Errorf("SMART report kept as %d bytes", len(smart))
	}

	inv := &api.Inventory{CollectedAt: time.Now(), Manager: "dpkg",
		Hardware: api.Hardware{Vendor: long, Model: long, Serial: long, BIOS: long, CPU: long, Disks: []api.HWDisk{{Name: long, Model: long, Serial: long}}},
		Software: []api.Software{{Name: "openssl", Version: "3"}}}
	if err := a.c.SendInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	i, err := ts.st.GetInventory(ctx, a.id)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{i.Hardware.Vendor, i.Hardware.Model, i.Hardware.Serial, i.Hardware.BIOS, i.Hardware.CPU, i.Hardware.Disks[0].Model} {
		if len(s) == 0 || len(s) > 200 || !strings.HasPrefix(long, s) {
			t.Errorf("hardware field kept as %d bytes", len(s))
		}
	}
}
