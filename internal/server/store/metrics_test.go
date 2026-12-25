package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// TestHistoryCantBeWritten: only the newest hours wait then, or a server with
// a full disk would run out of memory too.
func TestHistoryCantBeWritten(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	if err := st.SaveDevice(ctx, &Device{ID: "d1", Name: "d1", Address: "192.0.2.1", Kind: "other", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_800_000_000, 0)
	const n = 3 * maxStretches
	for i := range n {
		if err := st.SaveDeviceCheck(ctx, "d1", "{}", false, start.Add(time.Duration(i)*15*time.Minute), map[string]float64{"rtt": float64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := st.DeviceMetrics(ctx, "d1", start, 15*time.Minute)
	if l := m["rtt"]; err != nil || len(l) != maxStretches || l[0].Avg != n-maxStretches || l[maxStretches-1].Avg != n-1 {
		t.Errorf("%d points wait, not %d: %+v, %v", len(l), maxStretches, l, err)
	}
}

// TestHistory: graphs and averages come out right from the two steps, and
// old rows go away.
func TestHistory(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	for _, id := range []string{"d1", "d2", "d3"} {
		if err := st.SaveDevice(ctx, &Device{ID: id, Name: id, Address: "192.0.2.1", Kind: "other", Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	// d1: up all the time but for the last 6 hours. d2: always up.
	const days = 5
	for at := now.Add(-days * 24 * time.Hour); at.Before(now); at = at.Add(5 * time.Minute) {
		if at.Unix()%7200 == 0 { // the last two hours wait
			if err := st.Flush(ctx, at); err != nil {
				t.Fatal(err)
			}
		}
		up := 100.0
		if now.Sub(at) <= 6*time.Hour {
			up = 0
		}
		for id, m := range map[string]map[string]float64{"d1": {"up": up, "rtt": 7}, "d2": {"up": 100}} {
			if err := st.SaveDeviceCheck(ctx, id, "{}", false, at, m); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, x := range []struct {
		over time.Duration
		want float64
	}{{24 * time.Hour, 75}, {days * 24 * time.Hour, 95}, {30 * 24 * time.Hour, 95}} {
		all, err := st.DeviceAverages(ctx, "", "up", now, x.over)
		if err != nil || math.Abs(all["d1"]-x.want) > 1 || all["d2"] != 100 || len(all) != 2 {
			t.Errorf("over %s: %v, %v", x.over, all, err)
		}
		one, err := st.DeviceAverages(ctx, "d1", "up", now, x.over)
		if err != nil || len(one) != 1 || one["d1"] != all["d1"] {
			t.Errorf("one device over %s: %v, %v", x.over, one, err)
		}
	}
	graph := func(span, step time.Duration, points int) {
		t.Helper()
		m, err := st.DeviceMetrics(ctx, "d1", now.Add(-span), step)
		if err != nil || len(m) != 2 || len(m["up"]) < points-1 || len(m["up"]) > points+1 {
			t.Fatalf("%s: %d metrics, %d points, not %d: %v", span, len(m), len(m["up"]), points, err)
		}
		for i, p := range m["rtt"] {
			if p.Avg != 7 || p.Peak != 7 || i > 0 && p.At.Sub(m["rtt"][i-1].At) != step {
				t.Fatalf("%s: point %d is %+v", span, i, p)
			}
		}
	}
	graph(24*time.Hour, 15*time.Minute, 96)
	graph(days*24*time.Hour, 2*time.Hour, days*12)
	graph(days*24*time.Hour, 8*time.Hour, days*3)

	// The same once it is written, and after old rows are gone.
	if err := st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	graph(24*time.Hour, 15*time.Minute, 96)
	graph(days*24*time.Hour, 8*time.Hour, days*3)
	if err := st.PruneMetrics(ctx, now, 3*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	rows := func(where string) (n int) {
		_ = st.DB().QueryRow(`SELECT count(*) FROM device_metrics WHERE ` + where).Scan(&n)
		return n
	}
	if n := rows(`step = 900`); n < 3*103 || n > 3*105 {
		t.Errorf("%d rows of 15 minutes", n)
	}
	if n := rows(`step = 7200`); n < 3*36 || n > 3*37 {
		t.Errorf("%d rows of 2 hours", n)
	}
	graph(24*time.Hour, 15*time.Minute, 96)
}

// TestNewerDatabase: an older server leaves the database of a newer one alone.
func TestNewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations)+1)); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer MiniRMM") {
		st.Close()
		t.Errorf("opened: %v", err)
	}
}

// TestMigration21 upgrades a database of 0.20.0 that has a history, a
// vulnerability list and devices.
func TestMigration21(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%.80s: %v", q, err)
		}
	}
	for _, m := range migrations[:20] {
		exec(m)
	}
	exec(`PRAGMA user_version = 20`)
	exec(`INSERT INTO agents (id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at) VALUES ('a', 'a', (SELECT id FROM groups LIMIT 1), 'x', 0, 0, 0), ('b', 'b', (SELECT id FROM groups LIMIT 1), 'y', 0, 0, 0)`)
	exec(`INSERT INTO devices (id, name, address, kind, config, created_at) VALUES ('d', 'd', '192.0.2.1', 'other', '{"interval_sec":60}', 0)`)
	now := time.Now().Truncate(15 * time.Minute)
	for i := range 30 * 96 { // 30 days
		at := now.Add(-time.Duration(i) * 15 * time.Minute).Unix()
		exec(`INSERT INTO agent_metrics VALUES ('a', 'load', ?, 15, 30, ?)`, at, 2+i%8)
		exec(`INSERT INTO device_metrics VALUES ('d', 'up', ?, 15, ?, 100)`, at, 1500-100*(i%2))
	}
	exec(`INSERT INTO vulns VALUES ('CVE-2026-1', 'high', '7', 's', 1, '', ''), ('CVE-2026-2', 'low', '1', 's', 0, '', '')`)
	exec(`INSERT INTO host_vulns VALUES ('a', 'CVE-2026-1', 'curl', '1', '2', 'fix', 1), ('a', 'CVE-2026-1', 'openssl', '1', '', 'none', 1), ('b', 'CVE-2026-1', 'curl', '1', '2', 'restart', 1), ('b', 'CVE-2026-2', 'curl', '1', '', 'none', 1)`)
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	for step, want := range map[time.Duration]int{15 * time.Minute: 97, 2 * time.Hour: 360, 8 * time.Hour: 90} {
		span := 30 * 24 * time.Hour
		if step == 15*time.Minute {
			span = 24 * time.Hour
		}
		m, err := st.AgentMetrics(ctx, "a", now.Add(-span), step)
		if err != nil || len(m["load"]) < want-1 || len(m["load"]) > want+1 {
			t.Fatalf("%s: %d points, not %d, %v", step, len(m["load"]), want, err)
		}
		for _, p := range m["load"][1 : len(m["load"])-1] {
			if p.Avg != 2 || step > 15*time.Minute && p.Peak != 9 {
				t.Fatalf("%s: %+v", step, p)
			}
		}
	}
	if up, err := st.DeviceAverages(ctx, "", "up", now, 30*24*time.Hour); err != nil || math.Abs(up["d"]-96.67) > 0.1 {
		t.Errorf("uptime %v, %v", up, err)
	}
	if due, err := st.DueDevices(ctx, false, time.Now(), 0); err != nil || len(due) != 1 {
		t.Errorf("devices to check: %v, %v", due, err)
	}
	c, err := st.CountVulns(ctx)
	if want := (VulnCounts{Fix: 1, Restart: 1, None: 2, Exploited: 1}); err != nil || c != want {
		t.Errorf("vulnerabilities: %+v, %v", c, err)
	}
	h, err := st.HostVulnCounts(ctx, "")
	if want := (map[string]VulnCounts{"a": {Fix: 1, None: 1, Exploited: 1}, "b": {Restart: 1, None: 1, Exploited: 1}}); err != nil || fmt.Sprint(h) != fmt.Sprint(want) {
		t.Errorf("by host: %+v, %v", h, err)
	}
	l, err := st.ListVulns(ctx, VulnFilter{Limit: 10})
	if err != nil || len(l) != 2 || l[0].CVE != "CVE-2026-1" || l[0].Hosts != 2 || l[0].Todo != 2 || l[0].Sources != "curl,openssl" {
		t.Errorf("list: %+v, %v", l, err)
	}
	// A new check-in goes on where the old history ended.
	if err := st.RecordCheckin(ctx, "a", api.Facts{CPUs: 1, Load1: 2, OSID: "debian"}, "192.0.2.1", "lan"); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneMetrics(ctx, time.Now(), 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
}
