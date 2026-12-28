package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

var serverCtx = AsServer(context.Background())

func init() { OnNobody = func() { panic("a database call that doesn't say for whom it is") } }

func openTest(t testing.TB) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func addHost(t testing.TB, st *Store, id string) {
	t.Helper()
	addHostOf(t, st, 1, id)
}

func addHostOf(t testing.TB, st *Store, tenant int64, id string) {
	t.Helper()
	if _, err := st.DB().Exec(`INSERT INTO agents (tenant_id, id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at, os_id, os_version)
		VALUES (?2, ?1, ?1, (SELECT id FROM groups WHERE tenant_id = ?2 LIMIT 1), ?1, 0, 0, 0, 'debian', '13')`, id, tenant); err != nil {
		t.Fatal(err)
	}
}

// TestVulnNumbers (P4, P7): the numbers kept with the CVEs and the hosts
// stay right through checks, updates on hosts and deleted hosts, for each
// tenant and for all of them.
func TestVulnNumbers(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	rnd := rand.New(rand.NewPCG(1, 2))
	exploited := func(cve string) bool { return cve == "CVE-2026-3" || cve == "CVE-2026-7" }
	other, err := st.AddTenant(ctx, "Other")
	if err != nil {
		t.Fatal(err)
	}
	of := map[string]int64{"a": 1, "b": 1, "c": other, "d": other}
	found := map[string][]vulns.Match{}
	states := []string{vulns.StateFix, vulns.StateRestart, vulns.StatePro, vulns.StateNone}
	check := func(when string) {
		t.Helper()
		var bad int
		if err := st.DB().QueryRow(`SELECT count(*) FROM vuln_counts v JOIN (SELECT tenant_id, cve, count(DISTINCT agent_id) AS hosts,
				count(DISTINCT CASE WHEN state != 'none' THEN agent_id END) AS todo, count(DISTINCT CASE WHEN state = 'fix' THEN agent_id END) AS fix,
				count(DISTINCT CASE WHEN state = 'restart' THEN agent_id END) AS restart, count(DISTINCT CASE WHEN state = 'pro' THEN agent_id END) AS pro,
				count(DISTINCT CASE WHEN state = 'none' THEN agent_id END) AS none FROM host_vulns JOIN agents ON agents.id = agent_id GROUP BY tenant_id, cve) h ON h.cve = v.cve AND h.tenant_id = v.tenant_id
			WHERE (v.hosts, v.todo, v.fix, v.restart, v.pro, v.none) != (h.hosts, h.todo, h.fix, h.restart, h.pro, h.none)`).Scan(&bad); err != nil || bad != 0 {
			t.Errorf("%s: %d CVEs with wrong numbers, %v", when, bad, err)
		}
		if err := st.DB().QueryRow(`SELECT count(*) FROM vuln_counts c WHERE hosts > 0 AND NOT EXISTS (SELECT 1 FROM host_vulns v JOIN agents a ON a.id = v.agent_id WHERE v.cve = c.cve AND a.tenant_id = c.tenant_id)`).Scan(&bad); err != nil || bad != 0 {
			t.Errorf("%s: %d CVEs say they are on hosts, but aren't, %v", when, bad, err)
		}
		var rows, want int
		_ = st.DB().QueryRow(`SELECT count(*) FROM host_vulns`).Scan(&rows)
		hosts, err := st.HostVulnCounts(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		for id, l := range found {
			want += len(l)
			if c := CountOf(l, exploited); hosts[id] != c {
				t.Errorf("%s: %s: %+v, not %+v", when, id, hosts[id], c)
			}
		}
		if rows != want {
			t.Errorf("%s: %d rows, not %d", when, rows, want)
		}
		for who, ctx := range map[int64]context.Context{0: ctx, 1: AsTenants(ctx, 1), other: AsTenants(ctx, other)} {
			all, hosts := map[string]vulns.States{}, map[string]map[string]bool{}
			for id, l := range found {
				for _, m := range l {
					if who == 0 || who == of[id] {
						all[m.CVE] |= vulns.StateOf(m.State)
						if hosts[m.CVE] == nil {
							hosts[m.CVE] = map[string]bool{}
						}
						hosts[m.CVE][id] = true
					}
				}
			}
			var sp vulns.Spread
			x := 0
			for cve, s := range all {
				sp.Count(s, 1)
				if exploited(cve) {
					x++
				}
			}
			if c, err := st.CountVulns(ctx); err != nil || c != (VulnCounts{sp.Fix, sp.Restart, sp.Pro, sp.None, x}) {
				t.Errorf("%s: tenant %d: %+v, not %+v and %d, %v", when, who, c, sp, x, err)
			}
			l, err := st.ListVulns(ctx, VulnFilter{Limit: 10000})
			if err != nil || len(l) != len(all) {
				t.Errorf("%s: tenant %d: %d CVEs listed, not %d, %v", when, who, len(l), len(all), err)
			}
			for _, v := range l {
				if v.Hosts != len(hosts[v.CVE]) || v.Sources != "x" {
					t.Errorf("%s: tenant %d: %s on %d hosts in %s, not on %d", when, who, v.CVE, v.Hosts, v.Sources, len(hosts[v.CVE]))
					break
				}
			}
		}
	}
	save := func() {
		t.Helper()
		var list []*Vuln
		type at struct {
			cve    string
			tenant int64
		}
		by := map[at]map[string]vulns.States{}
		for id, l := range found {
			for _, m := range l {
				k := at{m.CVE, of[id]}
				if by[k] == nil {
					by[k] = map[string]vulns.States{}
				}
				by[k][id] |= vulns.StateOf(m.State)
			}
		}
		for k, hosts := range by {
			var sp vulns.Spread
			for _, s := range hosts {
				sp.Count(s, 1)
			}
			list = append(list, &Vuln{CVE: k.cve, Tenant: k.tenant, Info: vulns.Info{Severity: "high", Exploited: exploited(k.cve)}, Sources: "x",
				Hosts: sp.Hosts, Todo: sp.Todo, Fix: sp.Fix, Restart: sp.Restart, Pro: sp.Pro, None: sp.None})
		}
		if err := st.SaveVulns(ctx, list); err != nil {
			t.Fatal(err)
		}
		var covered []vulns.Host
		for id, l := range found {
			covered = append(covered, vulns.Host{ID: id})
			if err := st.SaveHostVulns(ctx, id, l, CountOf(l, exploited), time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.DropOtherVulns(ctx, covered); err != nil {
			t.Fatal(err)
		}
	}
	draw := func(id string) {
		var l []vulns.Match
		for c := range 1200 {
			for _, src := range []string{"openssl", "curl"} {
				if rnd.IntN(3) == 0 {
					l = append(l, vulns.Match{Host: id, CVE: fmt.Sprintf("CVE-2026-%d", c), Source: src, Version: "1", Fixed: "2", State: states[rnd.IntN(4)]})
				}
			}
		}
		found[id] = l
	}
	for _, id := range []string{"a", "b", "c", "d"} {
		addHostOf(t, st, of[id], id)
		draw(id)
	}
	save()
	check("first check")
	seen := func() (n int) {
		_ = st.DB().QueryRow(`SELECT count(*) FROM host_vulns WHERE first_seen = 1`).Scan(&n)
		return n
	}
	if _, err := st.DB().Exec(`UPDATE host_vulns SET first_seen = 1`); err != nil {
		t.Fatal(err)
	}
	before := seen()
	save()
	check("the same again")
	if n := seen(); n != before {
		t.Errorf("first seen forgotten: %d of %d left", n, before)
	}
	// An update on one host fixes some.
	var gone, left []vulns.Match
	for _, m := range found["b"] {
		if rnd.IntN(4) == 0 {
			gone = append(gone, m)
		} else {
			left = append(left, m)
		}
	}
	found["b"] = left
	if err := st.DropHostVulns(ctx, "b", gone); err != nil {
		t.Fatal(err)
	}
	check("after an update")
	draw("a")
	draw("d")
	save()
	check("next check")
	// A host is deleted.
	if _, err := st.DB().Exec(`UPDATE agents SET revoked_at = 1 WHERE id = 'c'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteAgent(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	delete(found, "c")
	check("a host deleted")
	// One is no longer covered.
	delete(found, "d")
	save()
	check("a host left out")
}

// TestSoftwareChanges: an inventory writes only what changed, and says when
// the programs did.
func TestSoftwareChanges(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	addHost(t, st, "a")
	list := func(hash string, soft ...api.Software) string {
		t.Helper()
		if _, err := st.SaveInventory(ctx, "a", hash, &api.Inventory{CollectedAt: time.Now(), Sources: true, Software: soft}, time.Now()); err != nil {
			t.Fatal(err)
		}
		_, sum, err := st.VulnHosts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	has := func(want ...string) {
		t.Helper()
		l, err := st.VulnPackages(ctx, "a")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range l {
			got = append(got, p.Name+" "+p.Version+" "+p.Source)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("have %q, want %q", got, want)
		}
	}
	one := list("1", api.Software{Name: "a", Version: "1", Source: "x"}, api.Software{Name: "b", Version: "1"}, api.Software{Name: "b", Version: "1", Source: "twice"})
	has("a 1 x", "b 1 ")
	if two := list("2", api.Software{Name: "a", Version: "1", Source: "y"}, api.Software{Name: "b", Version: "1"}); two == one {
		t.Log("the same programs, one listed once less: counts as a change") // harmless
	}
	has("a 1 y", "b 1 ")
	three := list("3", api.Software{Name: "a", Version: "2"}, api.Software{Name: "c", Version: "1"})
	has("a 2 ", "c 1 ")
	if four := list("4", api.Software{Name: "a", Version: "2"}, api.Software{Name: "c", Version: "1"}); four != three {
		t.Error("the same programs count as a change")
	}
}
