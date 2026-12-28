package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

func count(t *testing.T, st *Store, q string, args ...any) (n int) {
	t.Helper()
	if err := st.DB().QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// TestDeleteTenant: nothing of a tenant is left, whatever tables there are,
// and nothing of the other is gone. Its audit entries become the server's.
func TestDeleteTenant(t *testing.T) {
	st := openTest(t)
	other := twoOfEverything(t, st)
	if _, err := st.DB().Exec(`UPDATE console_sessions SET recording = 5; UPDATE agents SET revoked_at = NULL; UPDATE runs SET state = 'done';
		UPDATE agents SET pve_cluster = ?1 * 100, pve_vmid = 101, pve_map = 'manual' WHERE tenant_id = 1`, other); err != nil {
		t.Fatal(err)
	}
	mine := func() map[string]int {
		out := map[string]int{}
		for name, b := range tables {
			if b.kind == owned || b.kind == follows {
				out[name] = count(t, st, `SELECT count(*) FROM `+name+` WHERE `+theirs(name, 1))
			}
		}
		return out
	}
	before, audits := mine(), count(t, st, `SELECT count(*) FROM audit`)
	if _, err := st.DeleteTenant(serverCtx, other); !errors.Is(err, ErrHasHosts) {
		t.Fatalf("with a host: %v", err)
	}
	if _, err := st.DeleteTenant(serverCtx, 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nobody: %v", err)
	}
	if _, err := st.DB().Exec(`UPDATE agents SET revoked_at = 5 WHERE tenant_id = ?`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteTenant(AsTenants(t.Context(), other), other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("by itself: %v", err)
	}
	recordings, err := st.DeleteTenant(serverCtx, other)
	if err != nil || len(recordings) != 1 {
		t.Fatalf("%v, %v", recordings, err)
	}
	for name, b := range tables {
		if b.kind == owned || b.kind == follows {
			q := fmt.Sprintf("tenant_id = %d", other)
			if b.kind == follows {
				q = fmt.Sprintf("%s NOT IN (SELECT id FROM %s)", b.column, b.owner)
			}
			if name == "revoked_serials" {
				continue // stay revoked for ever
			}
			if n := count(t, st, `SELECT count(*) FROM `+name+` WHERE `+q); n > 0 {
				t.Errorf("%s: %d rows left", name, n)
			}
		}
	}
	if after := mine(); !maps.Equal(before, after) {
		t.Errorf("the other tenant's rows:\n%v\n%v", before, after)
	}
	if n := count(t, st, `SELECT count(*) FROM audit`); n != audits {
		t.Errorf("%d audit entries of %d", n, audits)
	}
	if n := count(t, st, `SELECT count(*) FROM agents WHERE pve_cluster IS NOT NULL OR pve_vmid IS NOT NULL OR pve_map != ''`); n != 0 {
		t.Error("a host is still a guest of the deleted cluster")
	}
	if _, err := st.DeleteTenant(serverCtx, 1); !errors.Is(err, ErrLastTenant) {
		t.Errorf("the last one: %v", err)
	}
}

func TestTenants(t *testing.T) {
	st := openTest(t)
	id, err := st.AddTenant(serverCtx, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddTenant(serverCtx, "ACME"); !errors.Is(err, ErrExists) {
		t.Errorf("the name twice: %v", err)
	}
	if err := st.RenameTenant(serverCtx, id, "default"); !errors.Is(err, ErrExists) {
		t.Errorf("another's name: %v", err)
	}
	if err := st.RenameTenant(serverCtx, id, "Beta"); err != nil {
		t.Error(err)
	}
	if err := st.RenameTenant(serverCtx, 99, "Gamma"); !errors.Is(err, ErrNotFound) {
		t.Errorf("nobody: %v", err)
	}
	if err := st.RenameTenant(AsTenants(t.Context(), id), id, "Mine"); err == nil {
		t.Error("a tenant renamed itself")
	}
	if l, err := st.ListTenants(AsTenants(t.Context(), id)); err != nil || len(l) != 1 || l[0].Name != "Beta" {
		t.Errorf("what it sees of the others: %v, %v", l, err)
	}
	if err := st.SetTenantSetting(serverCtx, id, "alerts", "x"); err != nil {
		t.Fatal(err)
	}
	if l, err := st.TenantSettings(serverCtx, "alerts"); err != nil || !maps.Equal(l, map[int64]string{id: "x"}) {
		t.Errorf("settings: %v, %v", l, err)
	}
	if l, err := st.TenantSettings(AsTenants(t.Context(), id), "alerts"); err != nil || len(l) != 0 {
		t.Errorf("a tenant's page reads them: %v, %v", l, err)
	}
	if err := st.DeleteTenantSetting(serverCtx, id, "alerts"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetTenantSetting(serverCtx, id, "alerts"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
}

// TestMoveAgent: what is known of a host goes along, approvals and the
// group don't, and the other tenant keeps its own.
func TestMoveAgent(t *testing.T) {
	st := openTest(t)
	other := twoOfEverything(t, st)
	const host = "agents-1"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.DB().Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`UPDATE jobs SET status = 'ok'; UPDATE runs SET state = 'done'; UPDATE console_sessions SET state = 'closed'; UPDATE release_upgrades SET state = 'ok'; DELETE FROM vuln_counts; DELETE FROM cluster_tenants`)
	exec(`UPDATE agents SET role = 'guest', pve_cluster = 100, pve_vmid = 101, pve_map = 'auto' WHERE id = ?`, host)
	exec(`UPDATE alert_state SET key = 'offline:' || ? WHERE tenant_id = 1`, host)
	exec(`UPDATE audit SET target = ? WHERE tenant_id = 1`, host)
	exec(`DELETE FROM host_vulns; INSERT INTO vulns VALUES ('CVE-1', '', '', '', 0, '', '')`)
	exec(`INSERT INTO host_vulns (agent_id, cve, source, state, version, fixed, first_seen) VALUES (?, 'CVE-1', 'openssl', 'fix', '', '', 1)`, host)
	exec(`INSERT INTO vuln_counts VALUES (1, 'CVE-1', 'openssl', 1, 1, 1, 0, 0, 0)`)

	for _, x := range []struct {
		before, after string
		want          error
	}{
		{`UPDATE jobs SET status = 'sent' WHERE agent_id = 'agents-1'`, `UPDATE jobs SET status = 'ok'`, ErrBusy},
		{`UPDATE console_sessions SET state = 'open' WHERE agent_id = 'agents-1'`, `UPDATE console_sessions SET state = 'closed'`, ErrBusy},
		{`UPDATE release_upgrades SET state = 'upgrading' WHERE agent_id = 'agents-1'`, `UPDATE release_upgrades SET state = 'ok'`, ErrBusy},
		{`UPDATE runs SET state = 'running' WHERE tenant_id = 1`, `UPDATE runs SET state = 'done'`, ErrInRun},
		{`UPDATE agents SET role = 'pve-node' WHERE id = 'agents-1'`, `UPDATE agents SET role = 'guest'`, ErrIsNode},
	} {
		exec(x.before)
		if err := st.MoveAgent(serverCtx, host, other); !errors.Is(err, x.want) {
			t.Errorf("%s: %v", x.before, err)
		}
		exec(x.after)
	}
	if err := st.MoveAgent(serverCtx, host, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("to nobody: %v", err)
	}
	if err := st.MoveAgent(AsTenants(t.Context(), 1, other), host, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("not as a server admin: %v", err)
	}
	jobs := count(t, st, `SELECT count(*) FROM jobs WHERE agent_id = ?`, host)
	if err := st.MoveAgent(serverCtx, host, other); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM jobs WHERE agent_id = 'agents-1'`:                                                                                            jobs,
		`SELECT count(*) FROM approvals WHERE agent_id = 'agents-1'`:                                                                                       0,
		`SELECT count(*) FROM agents WHERE tenant_id = 1`:                                                                                                  0,
		`SELECT count(*) FROM alerts WHERE agent_id = 'agents-1' AND tenant_id = 1`:                                                                        0,
		`SELECT count(*) FROM alert_state WHERE key = 'offline:agents-1' AND tenant_id = 1`:                                                                0,
		`SELECT count(*) FROM console_sessions WHERE agent_id = 'agents-1' AND tenant_id = 1`:                                                              0,
		`SELECT count(*) FROM audit WHERE target = 'agents-1' AND tenant_id = 1`:                                                                           0,
		`SELECT count(*) FROM agents WHERE id = 'agents-1' AND pve_cluster IS NULL AND pve_map = ''`:                                                       1, // it wasn't open
		`SELECT count(*) FROM vuln_counts WHERE tenant_id = 1`:                                                                                             0,
		`SELECT count(*) FROM vuln_counts WHERE cve = 'CVE-1' AND hosts = 1 AND fix = 1`:                                                                   1,
		`SELECT count(*) FROM agents a JOIN groups g ON g.id = a.group_id WHERE a.id = 'agents-1' AND g.builtin = 'default' AND g.tenant_id = a.tenant_id`: 1,
		`SELECT count(*) FROM pragma_foreign_key_check`:                                                                                                    0,
	} {
		if n := count(t, st, q); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
	}

	// Back, and again with the cluster open: it stays the guest it is.
	if err := st.MoveAgent(serverCtx, host, 1); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE agents SET pve_cluster = 100, pve_vmid = 101, pve_map = 'auto' WHERE id = ?`, host)
	if err := st.OpenCluster(serverCtx, 100, []Opening{{Tenant: 1}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("open to its own tenant: %v", err)
	}
	if err := st.OpenCluster(serverCtx, 100, []Opening{{Tenant: other, Snapshots: true}}); err != nil {
		t.Fatal(err)
	}
	if err := st.MoveAgent(serverCtx, host, other); err != nil {
		t.Fatal(err)
	}
	guest := func() *Agent {
		t.Helper()
		a, err := st.GetAgent(serverCtx, host)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := guest(); a.Tenant != other || a.PVEMap != MapManual || a.PVECluster != 100 || a.PVEVMID != 101 {
		t.Errorf("moved to a tenant the cluster is open to: %+v", a)
	}
	for _, x := range []struct {
		cluster, tenant int64
		may, own        bool
	}{{100, 1, true, true}, {100, other, true, false}, {other * 100, 1, false, false}, {5, 1, false, false}} {
		if may, own, err := st.MaySnapshot(serverCtx, x.cluster, x.tenant); err != nil || may != x.may || own != x.own {
			t.Errorf("%+v: %t, %t, %v", x, may, own, err)
		}
	}
	if err := st.OpenCluster(serverCtx, 100, []Opening{{Tenant: other}}); err != nil {
		t.Fatal(err)
	}
	if may, _, _ := st.MaySnapshot(serverCtx, 100, other); may || !guest().Guest() {
		t.Errorf("snapshots off: %t, %+v", may, guest())
	}
	if err := st.OpenCluster(serverCtx, 100, nil); err != nil {
		t.Fatal(err)
	}
	if guest().Guest() {
		t.Error("closed, but its host is still a guest there")
	}
}

func TestTenantOf(t *testing.T) {
	st := openTest(t)
	other := twoOfEverything(t, st)
	for name, id := range map[string]any{"agents": fmt.Sprintf("agents-%d", other), "clusters": other * 100, "jobs": fmt.Sprintf("jobs-%d", other),
		"approvals": other * 100, "devices": fmt.Sprintf("devices-%d", other)} {
		if got, err := st.TenantOf(serverCtx, name, id); err != nil || got != other {
			t.Errorf("%s: %d, %v", name, got, err)
		}
		if _, err := st.TenantOf(serverCtx, name, "none"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s, nothing: %v", name, err)
		}
	}
	if _, err := st.TenantOf(serverCtx, "users", 1); err == nil {
		t.Error("users belong to nobody")
	}
	if got, err := st.AlertTenant(serverCtx, "", 0, fmt.Sprintf("devices-%d:cpu", other)); err != nil || got != other {
		t.Errorf("a device's alert: %d, %v", got, err)
	}
	if got, err := st.AlertTenant(serverCtx, "", 0, "server"); err != nil || got != 0 {
		t.Errorf("the server's: %d, %v", got, err)
	}
	ids := []int64{}
	l, err := st.ListTenants(serverCtx)
	for _, x := range l {
		ids = append(ids, x.ID)
	}
	if err != nil || !slices.Equal(ids, []int64{1, other}) || l[0].CreatedAt.After(time.Now()) {
		t.Errorf("%v, %v", l, err)
	}
}
