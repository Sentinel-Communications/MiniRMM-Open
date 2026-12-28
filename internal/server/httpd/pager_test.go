package httpd_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestLongLists: with many hosts, the lists of hosts come in pages, and what
// acts on a whole group acts on all of it.
func TestLongLists(t *testing.T) {
	ts, b := m9Setup(t)
	const n = 450
	for _, q := range []string{
		`WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < 450) INSERT INTO agents (tenant_id, id, hostname, group_id, token_hash, last_seen, enrolled_at, created_at, scripts_mode)
			SELECT 1, printf('aaaaaaaaaaaaaaaaaaaaaa%04d', n), printf('host%04d', n), (SELECT id FROM groups WHERE builtin = 'default'), 'x', unixepoch(), 1, 1, 'auto' FROM i`,
		`INSERT INTO scans (agent_id, manager, scanned_at, attempted_at, received_at, pending, security, security_known) SELECT id, 'apt', unixepoch(), 1, 1, 2, 1, 1 FROM agents`,
		`INSERT INTO packages (agent_id, name, action, current, available, security) SELECT id, 'openssl', 'upgrade', '1', '2', 1 FROM agents`,
		`INSERT INTO packages (agent_id, name, action, current, available, security) SELECT id, 'vim-' || substr(hostname, 5), 'upgrade', '1', '2', 0 FROM agents`,
		`INSERT INTO inventory (agent_id, hardware, hash, collected_at, changed_at) SELECT id, '{"vendor":"Maker","serial":"S' || substr(hostname, 5) || '"}', '', 1, 1 FROM agents`,
		`INSERT INTO containers (agent_id, name, image, digests, state, project, can_update, why_not) SELECT id, 'web', 'nginx', '[]', 'running', 'p', 0, 'x' FROM agents`,
	} {
		if _, err := ts.st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	page := func(path, row string, rows int, want ...string) string {
		t.Helper()
		r, body := b.get(path)
		if got := strings.Count(body, row); r.StatusCode != 200 || got != rows {
			t.Errorf("%s: status %d, %d rows, not %d", path, r.StatusCode, got, rows)
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: no %q", path, w)
			}
		}
		return body
	}
	for _, p := range []string{"/hosts", "/hosts/table"} {
		first := page(p, `class="c-host"`, 200, "1 to 200 of 450", "All <b>450</b>", `href="/hosts?page=2">Next`, `href="/hosts?per=1000"`, "host0001<", "host0200<")
		if strings.Contains(first, "Previous") || strings.Contains(first, "host0201<") {
			t.Errorf("%s: more than the first page", p)
		}
		page(p+"?page=2", `class="c-host"`, 200, "201 to 400 of 450", `href="/hosts">← Previous`, `href="/hosts?page=3">Next`, "host0201<")
		last := page(p+"?page=3&sort=-host", `class="c-host"`, 50, "401 to 450 of 450", `href="/hosts?page=2&amp;sort=-host"`, "host0050<", "host0001<")
		// Another order or filter starts at its first page.
		if strings.Contains(last, "Next") || !strings.Contains(last, `href="/hosts?show=security&amp;sort=-host"`) || !strings.Contains(last, `href="/hosts?sort=os"`) {
			t.Errorf("%s: links of the last page", p)
		}
		page(p+"?page=99", `class="c-host"`, 50, "401 to 450 of 450")
		page(p+"?page=-1", `class="c-host"`, 200, "1 to 200 of 450")
		page(p+"?per=1000", `class="c-host"`, n, `href="/hosts?per=1000&amp;show=security"`, "200 hosts a page")
		if few := page(p+"?q=host001", `class="c-host"`, 10); strings.Contains(few, "a page") || strings.Contains(few, `class="pager"`) {
			t.Errorf("%s: pages for ten hosts", p)
		}
	}
	page("/inventory", `class="mono">S0`, 200, "1 to 200 of 450", `href="/inventory?page=2"`, "S0200<")
	page("/inventory?q=maker&page=3", `class="mono">S0`, 50, `href="/inventory?page=2&amp;q=maker"`, "S0450<")
	page("/containers?page=5", `class="mono">nginx<`, 50, "450 containers", "401 to 450 of 450")

	// Approvals: a page of hosts with their packages, and the count of all.
	var g string
	if err := ts.st.DB().QueryRow(`SELECT id FROM groups WHERE builtin = 'default'`).Scan(&g); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DB().Exec(`INSERT INTO policies (group_id, approval_mode, updated_at) VALUES (?, 'approve', 1) ON CONFLICT DO UPDATE SET approval_mode = 'approve'`, g); err != nil {
		t.Fatal(err)
	}
	page("/approvals", `class="detail"`, 100, "450 to review", "1 to 100 of 450", ">vim-0100<")
	page("/approvals?page=5", `class="detail"`, 50, "450 to review", "401 to 450 of 450", ">vim-0450<")
	if r, _ := b.post("/approvals/group/"+g+"/security", url.Values{}); !strings.Contains(flashOf(r), "on 450 hosts") {
		t.Errorf("approved %q", flashOf(r))
	}
	page("/approvals?page=2", "ap-approved", 100)
	var approved int
	if err := ts.st.DB().QueryRow(`SELECT count(*) FROM approvals WHERE state = ?`, store.ApprovalActive).Scan(&approved); err != nil || approved != n {
		t.Errorf("%d hosts approved, %v", approved, err)
	}

	// Runs: what needs a look comes first, and the page that refreshes itself
	// stays the page it is.
	for _, q := range []string{
		`INSERT INTO runs (tenant_id, id, group_id, group_name, policy, trigger, created_by, state, started_at, window_end) VALUES (1, 'rrrrrrrrrrrrrrrrrrrrrrrrrr', 1, 'g', '{}', 'manual', 'admin', 'running', unixepoch(), unixepoch() + 99)`,
		`INSERT INTO run_hosts (run_id, agent_id, hostname, state, updated_at) SELECT 'rrrrrrrrrrrrrrrrrrrrrrrrrr', id, hostname, CASE hostname WHEN 'host0333' THEN 'failed' WHEN 'host0444' THEN 'pending' ELSE 'done' END, 1 FROM agents`,
		`INSERT INTO script_runs (tenant_id, id, script_id, name, lang, body, created_by, created_at, hosts) VALUES (1, 'ssssssssssssssssssssssssss', 1, 's', 'sh', 'x', 'admin', 1, 450)`,
		`INSERT INTO jobs (id, agent_id, type, params, status, created_by, created_at) SELECT 'j' || substr(id, 2), id, 'script', '{"script_run":"ssssssssssssssssssssssssss"}', CASE hostname WHEN 'host0333' THEN 'failed' WHEN 'host0444' THEN 'running' ELSE 'done' END, 'admin', 1 FROM agents`,
	} {
		if _, err := ts.st.DB().Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	for path, row := range map[string]string{"/runs/rrrrrrrrrrrrrrrrrrrrrrrrrr": `tag rh-`, "/scripts/runs/ssssssssssssssssssssssssss": `tag js-`} {
		body := page(path, row, 200, "1 to 200 of 450", `data-poll="`+path+`"`, "host0333<", "host0444<")
		if a, b, c := strings.Index(body, "host0333<"), strings.Index(body, "host0444<"), strings.Index(body, "host0001<"); a > b || b > c {
			t.Errorf("%s: failed, open and done in the order %d %d %d", path, a, b, c)
		}
		page(path+"?page=3", row, 50, `data-poll="`+path+`?page=3"`)
	}

	// The message at the end of a run lists the first 200, failed ones first.
	if _, err := ts.st.DB().Exec(`UPDATE runs SET window_end = 1`); err != nil {
		t.Fatal(err)
	}
	ts.srv.RunEngineOnce(serverCtx, time.Now())
	var text string
	if err := ts.st.DB().QueryRow(`SELECT body FROM alerts WHERE type = 'run-summary'`).Scan(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "448 up to date, 1 failed, 1 skipped") || !strings.Contains(text, "Only 200 of the 450 hosts") || !strings.Contains(text, "host0333") || strings.Count(text, "\nhost0") != 200 {
		t.Errorf("summary: %.600s", text)
	}

	// Alerts that wait: the first ones.
	b.post("/maintenance", url.Values{"name": {"all"}, "repeat": {"once"}, "until": {time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04")}, "time_zone": {"UTC"}, "scope": {"all"}})
	ts.srv.AlertsOnce(serverCtx, time.Now().Add(time.Hour))
	page("/maintenance", "<td>offline</td>", 200, "Only the first 200 of 450", `href="/hosts?show=offline"`)

	// A message that names every host stays short enough for an address.
	r, _ := b.post("/hosts/bulk", url.Values{"action": {"scan"}, "id": manyIDs(n), "query": {"/hosts?page=2&per=1000"}})
	if f := flashOf(r); f == "" || len(r.Header.Get("Location")) > 8000 {
		t.Errorf("message of %d bytes: %.100s", len(f), f)
	}
}

func manyIDs(n int) []string {
	var out []string
	for i := range n {
		out = append(out, "nonexistent"+strings.Repeat("x", 12)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	return out
}
