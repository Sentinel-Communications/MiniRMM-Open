package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func liveFacts(host string, load float64, disk int64) api.Facts {
	return api.Facts{Hostname: host, OSID: "debian", CPUs: 2, Load1: load, UptimeSec: int64(load), MemTotalKB: 100, MemAvailKB: 40,
		Disks: []api.DiskUse{{Mount: "/", TotalKB: 100, AvailKB: disk}}, ServicesKnown: true, SMART: &api.SMARTReport{Disks: []api.SMARTDisk{{Device: "sda"}}}}
}

func enrollTest(t *testing.T, st *Store, host string) string {
	t.Helper()
	id, _, err := st.EnrollAgent(serverCtx, Enrollment{TokenHash: HashSecret("t"), Facts: liveFacts(host, 0, 50)},
		func(string) (string, time.Time, error) { return "serial-" + host, time.Now().Add(time.Hour), nil })
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestListOrder: hosts by name, large and small letters alike, revoked ones
// last.
func TestListOrder(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := serverCtx
	ids := map[string]string{}
	for _, name := range []string{"web2", "Alpha", "db", "WEB1", "beta", "Gone"} {
		ids[name] = enrollTest(t, st, name)
	}
	if err := st.RevokeAgent(ctx, ids["Gone"]); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range l {
		got = append(got, a.Hostname)
	}
	if want := []string{"Alpha", "beta", "db", "WEB1", "web2", "Gone"}; !slices.Equal(got, want) {
		t.Errorf("order %q, not %q", got, want)
	}
}

// TestCheckinsWait: the numbers of a check-in wait in memory, everybody
// sees them all the same, and they are in the database after Flush or Close.
func TestCheckinsWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := serverCtx
	id := enrollTest(t, st, "one")
	inDB := func(q string) (n int64) {
		t.Helper()
		if err := st.DB().QueryRow(q, id).Scan(&n); err != nil {
			t.Fatal(q, err)
		}
		return n
	}
	start := time.Now().Add(-3 * time.Minute)
	checkin := func(i int, f api.Facts) {
		t.Helper()
		if err := st.recordCheckin(ctx, id, newReport(f, "192.0.2.1", "lan", start.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	look := func(load float64, disk int64, seen time.Time) {
		t.Helper()
		a, err := st.GetAgent(ctx, id)
		if err != nil || a.Load1 != load || a.UptimeSec != int64(load) || a.LastSeen.Unix() != seen.Unix() || a.FactsUpdatedAt.IsZero() {
			t.Fatalf("host: load %v, seen %v, not %v and %v (%v)", a.Load1, a.LastSeen, load, seen, err)
		}
		l, err := st.ListAgents(ctx)
		if err != nil || len(l) != 1 || l[0].Load1 != load || !l[0].LastSeen.Equal(a.LastSeen) {
			t.Fatalf("list differs: %+v, %v", l, err)
		}
		h, err := st.GetHealth(ctx, id)
		if err != nil || h.Disks[0].AvailKB != disk || h.CPUs != 2 || !h.ServicesKnown || h.SMART == nil || h.SMART.Disks[0].Device != "sda" {
			t.Fatalf("health: %+v, %v", h, err)
		}
		m, err := st.ListHealth(ctx)
		if err != nil || len(m) != 1 || m[id].Disks[0].AvailKB != disk || !m[id].UpdatedAt.Equal(h.UpdatedAt) {
			t.Fatalf("health list differs: %+v, %v", m, err)
		}
	}
	graph := func(want float64, n int) {
		t.Helper()
		var total float64
		var count int
		m, err := st.AgentMetrics(ctx, id, time.Now().Add(-24*time.Hour), 24*time.Hour)
		if err != nil || len(m) != 3 {
			t.Fatalf("graphs: %v, %v", m, err)
		}
		for _, p := range m["load"] {
			total, count = total+p.Avg, count+1
		}
		if count == 1 && total != want {
			t.Fatalf("load graph %v, not %v after %d check-ins", total, want, n)
		}
	}

	// The first one is written at once; the ones after it wait.
	checkin(0, liveFacts("one", 1, 50))
	look(1, 50, start)
	if n := inDB(`SELECT uptime_sec FROM facts WHERE agent_id = ?`); n != 1 {
		t.Fatalf("the first check-in isn't written: %d", n)
	}
	checkin(1, liveFacts("one", 2, 49))
	checkin(2, liveFacts("one", 3, 48))
	look(3, 48, start.Add(2*time.Second))
	graph(2, 3)
	if n := inDB(`SELECT uptime_sec FROM facts WHERE agent_id = ?`); n != 1 {
		t.Fatalf("numbers written at once: %d", n)
	}
	// Something new about the host itself is, with the numbers.
	checkin(3, liveFacts("renamed", 4, 47))
	if n := inDB(`SELECT uptime_sec FROM facts JOIN agents a ON a.id = agent_id WHERE a.hostname = 'renamed' AND agent_id = ?`); n != 4 {
		t.Fatalf("new name not written: %d", n)
	}
	look(4, 47, start.Add(3*time.Second))

	// Heard from without a check-in.
	checkin(4, liveFacts("renamed", 5, 46))
	st.TouchAgent(id, start.Add(time.Minute))
	st.TouchAgent(id, start.Add(30*time.Second))
	look(5, 46, start.Add(time.Minute))
	graph(3, 5)

	// Written: nothing changes for a reader, and nothing waits.
	if err := st.Flush(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if n := inDB(`SELECT last_seen FROM agents WHERE id = ?`); n != start.Add(time.Minute).Unix() {
		t.Fatalf("last seen %d", n)
	}
	if w := st.live.one(id); w.report != nil || !w.seen.IsZero() {
		t.Fatalf("still waits: %+v", w)
	}
	look(5, 46, start.Add(time.Minute))
	graph(3, 5)
	if err := st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n := inDB(`SELECT sum(n) FROM agent_metrics WHERE metric = 'load' AND step = 900 AND agent_id = ?`); n != 5 {
		t.Fatalf("%d values in the history, not 5", n)
	}
	if n := inDB(`SELECT sum(n) FROM agent_metrics WHERE metric = 'load' AND step = 7200 AND agent_id = ?`); n != 5 {
		t.Fatalf("%d values in the long history, not 5", n)
	}
	graph(3, 5)

	// Closing writes the rest.
	checkin(100, liveFacts("renamed", 9, 45))
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	look(9, 45, start.Add(100*time.Second))
	// After a restart nothing is written that is in the database already.
	checkin(101, liveFacts("renamed", 10, 44))
	look(10, 44, start.Add(101*time.Second))
	if n := inDB(`SELECT uptime_sec FROM facts WHERE agent_id = ?`); n != 9 {
		t.Fatalf("written again after a restart: %d", n)
	}
	if n := inDB(`SELECT sum(n) FROM agent_metrics WHERE metric = 'load' AND step = 900 AND agent_id = ?`); n != 6 {
		t.Fatalf("%d values in the history, not 6", n)
	}
}

// TestCheckinsOfDeletedHosts: what waits for a host goes with it, and
// doesn't keep the others' from being written.
func TestCheckinsOfDeletedHosts(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	gone, stays := enrollTest(t, st, "gone"), enrollTest(t, st, "stays")
	for i := range 3 {
		for _, id := range []string{gone, stays} {
			if err := st.RecordCheckin(ctx, id, liveFacts("h", float64(i), 50), "192.0.2.1", "lan"); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SaveNodeFacts(ctx, id, &api.PVEFacts{Node: "pve1"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.RevokeAgent(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteAgent(ctx, gone); err != nil {
		t.Fatal(err)
	}
	// A check-in that was under way when the host was deleted.
	if err := st.RecordCheckin(ctx, gone, liveFacts("h", 5, 50), "192.0.2.1", "lan"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("check-in of a deleted host: %v", err)
	}
	st.live.mu.Lock()
	st.live.addSums(hostHistory, gone, time.Now().Add(-3*time.Hour), map[string]float64{"load": 1})
	st.live.host(gone)
	st.live.mu.Unlock()
	if err := st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var n, up int
	if err := st.DB().QueryRow(`SELECT count(*), max(uptime_sec) FROM facts`).Scan(&n, &up); err != nil || n != 1 || up != 2 {
		t.Fatalf("%d hosts, uptime %d, %v", n, up, err)
	}
	if !st.live.idle() || len(st.live.hosts) != 1 || len(st.live.sums[hostHistory]) != 0 {
		t.Fatalf("left in memory: %d hosts, %d histories", len(st.live.hosts), len(st.live.sums[hostHistory]))
	}
}

// TestNodeFactsWait: Proxmox facts wait too, and readers get the newest.
func TestNodeFactsWait(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	id := enrollTest(t, st, "pve1")
	f := liveFacts("pve1", 1, 50)
	f.Role = api.RolePVENode
	if err := st.RecordCheckin(ctx, id, f, "192.0.2.1", "lan"); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmNodeAgent(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ node, version string }{{"pve1", "1"}, {"pve1", "2"}, {"pve2", "3"}, {"pve2", "4"}} {
		moved, err := st.SaveNodeFacts(ctx, id, &api.PVEFacts{Node: x.node, Version: x.version})
		if err != nil || moved != (x.version == "1" || x.version == "3") {
			t.Fatalf("saving %v: moved %t, %v", x, moved, err)
		}
		l, err := st.ListNodeFacts(ctx)
		if err != nil || len(l) != 1 || l[0].Node != x.node || l[0].Facts.Version != x.version {
			t.Fatalf("after %v: %+v, %v", x, l, err)
		}
	}
	if err := st.Flush(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListNodeFacts(ctx)
	if err != nil || len(l) != 1 || l[0].Facts.Version != "4" || len(st.live.nodes) != 0 {
		t.Fatalf("after writing: %+v, %v", l, err)
	}
	// The role isn't lost with what is written later.
	if a, err := st.GetAgent(ctx, id); err != nil || a.PVEConfirmedAt.IsZero() {
		t.Fatalf("no longer confirmed: %+v, %v", a, err)
	}
}
