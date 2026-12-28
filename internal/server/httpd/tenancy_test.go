package httpd_test

// One tenant's logins must neither see nor change what is another's,
// whatever they ask for.

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

// theirThings are the IDs of one of everything a tenant can have.
type theirThings struct {
	tenant                                                   int64
	mark                                                     string
	host, node, job, run, script, scriptRun, device, console string
	group, maintenance, cluster, relup, token, cve           string
}

// things gives a tenant one of everything. Every name has the mark in it.
func things(t *testing.T, ts *testServer, tenant int64, mark string, n int) *theirThings {
	t.Helper()
	ctx := store.AsTenants(t.Context(), tenant)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", mark, err)
		}
	}
	x := &theirThings{tenant: tenant, mark: mark, cve: fmt.Sprintf("CVE-2026-%d", 11110+n)}
	// Numbers that are seen when they turn up somewhere else.
	_, err := ts.st.DB().Exec(`UPDATE sqlite_sequence SET seq = ? WHERE name = 'groups'`, 77000+n*100)
	must(err)
	gid, err := ts.st.CreateGroup(ctx, mark+"-group")
	must(err)
	x.group = strconv.FormatInt(gid, 10)
	enroll := func(name, role string, group int64) *fakeAgent {
		tok, _, err := ts.st.CreateEnrollToken(ctx, mark+"-token", group, 0, time.Hour, mark+"-admin")
		must(err)
		c := newAgent(t, ts, ts.ca.RootFingerprint())
		f := testFacts("0.23.0")
		f.Hostname, f.Role, f.MACs, f.MachineID = name, role, []string{fmt.Sprintf("02:00:00:00:%02x:%02x", n, len(name))}, name
		f.ScriptsMode, f.CPUs, f.ServicesKnown, f.FailedServices = api.ScriptsAuto, 2, true, []string{mark + ".service"}
		f.Disks = []api.DiskUse{{Mount: "/" + mark + "-disk", FS: "ext4", TotalKB: 100, AvailKB: 5}}
		if _, err := c.Enroll(serverCtx, tok, f); err != nil {
			t.Fatal(err)
		}
		a := &fakeAgent{t: t, c: c, id: c.Identity().AgentID, f: f}
		a.checkin()
		return a
	}
	host, node := enroll(mark+"-web", api.RoleGuest, gid), enroll(mark+"-node", api.RolePVENode, 0)
	x.host, x.node = host.id, node.id
	must(ts.st.ConfirmNodeAgent(ctx, node.id))
	must(ts.srv.SaveNodeFacts(serverCtx, node.id, &api.PVEFacts{CollectedAt: time.Now(), Node: mark + "-node", Cluster: mark + "-cluster", ClusterID: strings.Repeat(strconv.Itoa(n), 64),
		Version: "8.3.2", Nodes: []api.PVENode{{Name: mark + "-node", Online: true}},
		Guests: []api.PVEVM{{VMID: 100 + n, Type: "qemu", Name: mark + "-web", Node: mark + "-node", Status: "running", MACs: host.f.MACs}}}))
	must(ts.srv.SortNodes(serverCtx))
	cs, err := ts.st.ListClusters(ctx)
	must(err)
	if len(cs) != 1 {
		t.Fatalf("%s has %d clusters", mark, len(cs))
	}
	x.cluster = strconv.FormatInt(cs[0].ID, 10)

	pkgs := []api.PackageUpdate{{Name: mark + "-pkg", Action: "upgrade", Current: "1", Available: "2", Security: true}}
	must(host.c.SendScan(serverCtx, &api.ScanReport{Manager: "apt", ScannedAt: time.Now().UTC(), SecurityKnown: true, Packages: pkgs, RebootRequired: true, RebootReasons: []string{mark + "-kernel"}}))
	_, err = ts.st.SaveInventory(ctx, host.id, "h", &api.Inventory{CollectedAt: time.Now(), Manager: "apt", Sources: true, Docker: true,
		Hardware:   api.Hardware{Vendor: mark + "-maker", Serial: mark + "-serial"},
		Software:   []api.Software{{Name: mark + "-soft", Version: "1", Source: mark + "-soft", SourceVersion: "1"}},
		Containers: []api.Container{{Name: mark + "-box", Image: "nginx:1", Project: mark + "-project", CanUpdate: true, State: "running", Digests: []string{"sha256:" + strings.Repeat("a", 64)}}}}, time.Now())
	must(err)
	must(ts.st.SaveImage(serverCtx, "nginx:1", "sha256:"+strings.Repeat("b", 64), "", time.Now()))
	_, err = ts.st.CreateApproval(ctx, &store.Approval{AgentID: host.id, Kind: "security", State: "superseded", Packages: pkgs, ScanHash: mark + "-hash", ScannedAt: time.Now(), CreatedBy: mark + "-admin"})
	must(err)
	x.job, err = ts.st.QueueJob(ctx, host.id, "scan", map[string]string{}, mark+"-admin")
	must(err)
	pre, err := ts.st.QueueJob(ctx, host.id, "release-precheck", map[string]string{}, mark+"-admin")
	must(err)
	r := &store.Run{ID: store.NewID(), Kind: "patch", GroupID: gid, GroupName: mark + "-group", State: store.RunRunning, Trigger: "manual", CreatedBy: mark + "-admin", StartedAt: time.Now(), WindowEnd: time.Now().Add(time.Hour)}
	x.run = r.ID
	must(ts.st.CreateRun(ctx, r, []store.RunHost{{AgentID: host.id, Hostname: mark + "-web", State: "pending"}}))
	must(ts.st.AddRunEvent(ctx, r.ID, mark+"-node", mark+"-event"))
	sc := &store.Script{Name: mark + "-clean", Description: mark + "-about", Lang: "sh", Body: "echo " + mark, TimeoutSec: 60}
	must(ts.st.SaveScript(ctx, sc, mark+"-admin", time.Now()))
	x.script = strconv.FormatInt(sc.ID, 10)
	sr := &store.ScriptRun{ID: store.NewID(), ScriptID: sc.ID, Name: sc.Name, Lang: "sh", Body: sc.Body, CreatedBy: mark + "-admin", CreatedAt: time.Now(), Hosts: 1}
	must(ts.st.AddScriptRun(ctx, sr))
	x.scriptRun = sr.ID
	_, err = ts.st.QueueJob(ctx, host.id, "script", map[string]string{"script_run": sr.ID}, mark+"-admin")
	must(err)
	d := &store.Device{ID: store.NewID(), Name: mark + "-switch", Address: "192.0.2." + strconv.Itoa(n), Kind: "other", Enabled: true, CreatedAt: time.Now(),
		Config: store.DeviceConfig{IntervalSec: 60, DownAfter: 3, Ping: true, Behind: &store.Scope{Hosts: []string{host.id}}}}
	must(ts.st.SaveDevice(ctx, d))
	x.device = d.ID
	must(ts.st.SaveDeviceCheck(ctx, d.ID, `{"status":"up"}`, false, time.Now(), map[string]float64{"ping": 1}))
	m := &store.Maintenance{Name: mark + "-window", Scope: store.Scope{Groups: []int64{gid}, Hosts: []string{host.id}}, Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), CreatedBy: mark + "-admin", CreatedAt: time.Now()}
	must(ts.st.SaveMaintenance(ctx, m))
	x.maintenance = strconv.FormatInt(m.ID, 10)
	con := &store.ConsoleSession{ID: store.NewID(), AgentID: host.id, Hostname: mark + "-web", Account: "root", Admin: mark + "-admin", State: store.ConsoleClosed, RequestedAt: time.Now()}
	must(ts.st.InsertConsole(ctx, con))
	con.ClosedAt, con.Reason, con.Recording = time.Now(), mark+"-reason", 10
	must(ts.st.CloseConsole(ctx, con))
	x.console = con.ID
	dir := filepath.Join(ts.dataDir, "recordings")
	must(os.MkdirAll(dir, 0o700))
	must(os.WriteFile(filepath.Join(dir, con.ID+".cast"), []byte(mark), 0o600))
	ru := &store.Relup{AgentID: host.id, From: "Debian 12", To: "Debian 13", Target: "13", PrecheckJob: pre, State: store.RelupFailed, Detail: mark + "-detail", CreatedBy: mark + "-admin", CreatedAt: time.Now()}
	must(ts.st.AddRelup(ctx, ru))
	x.relup = strconv.FormatInt(ru.ID, 10)
	must(ts.st.InsertAlert(ctx, &store.Alert{Type: "offline", Key: "offline:" + host.id, AgentID: host.id, Title: mark + "-title", Body: mark + "-body", Priority: "high", State: store.AlertLogged, Count: 1, CreatedAt: time.Now(), DueAt: time.Now()}))
	must(ts.st.Audit(ctx, mark+"-admin", "policy.save", x.group, mark+"-detail", ""))
	found := []vulns.Match{{Host: host.id, CVE: x.cve, Source: mark + "-soft", Version: "1", Fixed: "2", State: vulns.StateFix}}
	must(ts.st.SaveVulns(serverCtx, []*store.Vuln{{CVE: x.cve, Tenant: tenant, Info: vulns.Info{Severity: "high", Summary: mark + "-summary"}, Sources: mark + "-soft", Hosts: 1, Todo: 1, Fix: 1}}))
	must(ts.st.SaveHostVulns(serverCtx, host.id, found, store.VulnCounts{Fix: 1}, time.Now()))
	must(ts.st.DB().QueryRow(`SELECT max(id) FROM enroll_tokens WHERE tenant_id = ?`, tenant).Scan(&x.token))
	must(ts.st.Flush(serverCtx, time.Time{}))
	return x
}

// path fills in a pattern's IDs.
func (x *theirThings) path(t *testing.T, pattern string) string {
	t.Helper()
	at := map[string]string{
		"/hosts/{id}/release/{rid}": "/hosts/" + x.host + "/release/" + x.relup,
		"/hosts/{id}/node":          "/hosts/" + x.node + "/node",
		"/hosts/{id}":               "/hosts/" + x.host, "/cluster/{id}": "/cluster/" + x.cluster, "/maintenance/{id}": "/maintenance/" + x.maintenance,
		"/console/{id}": "/console/" + x.console, "/consoles/{id}": "/consoles/" + x.console, "/devices/{id}": "/devices/" + x.device,
		"/scripts/runs/{rid}": "/scripts/runs/" + x.scriptRun, "/scripts/{sid}": "/scripts/" + x.script, "/vulns/{cve}": "/vulns/" + x.cve,
		"/policies/{gid}": "/policies/" + x.group, "/groups/{gid}": "/groups/" + x.group, "/approvals/group/{gid}": "/approvals/group/" + x.group,
		"/approvals/{id}": "/approvals/" + x.host, "/runs/{id}": "/runs/" + x.run, "/jobs/{id}": "/jobs/" + x.job, "/enroll/tokens/{id}": "/enroll/tokens/" + x.token,
	}
	at["/settings/tenants/{tid}"] = "/settings/tenants/1"
	_, p, _ := strings.Cut(pattern, " ")
	for _, k := range slices.SortedFunc(maps.Keys(at), func(a, b string) int { return len(b) - len(a) }) {
		if strings.HasPrefix(p, k) {
			p = strings.Replace(p, k, at[k], 1)
			break
		}
	}
	if strings.Contains(p, "{") && p != "/{$}" && !strings.HasPrefix(p, "/settings/") && !strings.HasPrefix(p, "/users/") && !strings.HasPrefix(p, "/updates/") {
		t.Fatalf("this test has no ID for %s", pattern)
	}
	return p
}

// form is what the page would send with a button, about these things.
func (x *theirThings) form(pattern string) url.Values {
	_, p, _ := strings.Cut(pattern, " ")
	until := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04")
	about := url.Values{"scope": {"some"}, "host": {x.host}, "group": {x.group}, "device": {x.device}}
	with := func(base url.Values, kv ...string) url.Values {
		out := maps.Clone(base)
		for i := 0; i < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	switch p {
	case "/maintenance", "/maintenance/{id}":
		return with(about, "name", "new", "repeat", "once", "until", until, "time_zone", "UTC")
	case "/maintenance/now":
		return with(about, "hours", "1")
	case "/devices", "/devices/{id}":
		f := deviceForm("other", 161)
		f.Del("snmp")
		return with(f, "scope", "some", "host", x.host, "group", x.group)
	case "/cluster/{id}/settings":
		return url.Values{"updates": {"1"}, "method": {"agents"}, "label": {"new"}, "retention_days": {"3"}, "relup_retention_days": {"9"}}
	case "/hosts/{id}/node/maintenance":
		return url.Values{"action": {"enable"}}
	case "/hosts/{id}/pve":
		return url.Values{"vmid": {"none"}}
	case "/hosts/{id}/transport":
		return url.Values{"transport": {"lan"}}
	case "/hosts/{id}/release/upgrade":
		return url.Values{"precheck": {"x"}, "confirm": {x.mark + "-web"}, "ack_removals": {"1"}}
	case "/hosts/{id}/jobs":
		return url.Values{"action": {"patch-security"}}
	case "/hosts/bulk":
		return url.Values{"action": {"patch-all"}, "id": {x.host}}
	case "/hosts/{id}/group":
		return url.Values{"group_id": {x.group}}
	case "/hosts/{id}/order":
		return url.Values{"place": {"9"}}
	case "/hosts/{id}/programs":
		return url.Values{"program": {x.mark}}
	case "/hosts/{id}/health-ignore":
		return url.Values{"ignore": {"cron.service"}}
	case "/hosts/{id}/containers":
		return url.Values{"project": {x.mark + "-project"}}
	case "/scripts/new", "/scripts/{sid}":
		return url.Values{"name": {"new" + p}, "lang": {"sh"}, "timeout_min": {"1"}, "body": {"true"}}
	case "/scripts/{sid}/run":
		return url.Values{"id": {x.host}}
	case "/policies/{gid}":
		return url.Values{"enabled": {"1"}, "start_time": {"04:44"}, "time_zone": {"UTC"}, "approval_mode": {"approve"}, "scope": {"all"},
			"batch_size": {"5"}, "failure_threshold": {"2"}, "reboot": {"if-required"}, "window_minutes": {"120"}}
	case "/groups":
		return url.Values{"name": {"New"}}
	case "/approvals/{id}":
		return url.Values{"kind": {store.ApproveSecurity}}
	case "/enroll/tokens":
		return url.Values{"label": {"new"}, "uses": {"1"}, "ttl": {"1h"}, "group": {x.group}, "group_id": {x.group}}
	}
	return url.Values{}
}

// needsServer skips a test in "make test-tenant", where the pages are limited
// to one tenant: it is about something that belongs to the server itself.
func needsServer(t *testing.T, what string) {
	t.Helper()
	if limitedRun() {
		t.Skip("no tenant sees ", what)
	}
}

func limitedRun() bool { return os.Getenv("MINIRMM_TEST_LIMITED") != "" }

// person is a login with a role at one tenant. A manager has both extras.
func person(t *testing.T, ts *testServer, name, role string, tenant int64) *browser {
	t.Helper()
	hash, _ := auth.HashPassword("correct horse battery")
	if err := ts.st.CreateUser(serverCtx, name, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DB().Exec(`UPDATE roles SET role = ?1, tenant_id = ?2, console = ?1 = 'manager', scripts = ?1 = 'manager' WHERE user_id = (SELECT id FROM users WHERE username = ?3)`, role, tenant, name); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	ts.srv.ResetLimits()
	b.loginFirst(name, "correct horse battery")
	// Redirects are answers too: they aren't followed.
	b.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return b
}

// answer is everything that comes back: status, headers and body.
func (b *browser) answer(method, path string, form url.Values) (int, string) {
	b.t.Helper()
	b.ts.srv.ResetLimits()
	var r *http.Response
	var err error
	if method == http.MethodGet {
		r, err = b.hc.Get(b.base + path)
	} else {
		form.Set("csrf", b.csrf)
		form.Set("code", b.code())
		req, _ := http.NewRequest(method, b.base+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.base)
		r, err = b.hc.Do(req)
	}
	if err != nil {
		b.t.Fatal(err)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)
	loc, _ := url.QueryUnescape(r.Header.Get("Location"))
	return r.StatusCode, fmt.Sprint(r.Header) + loc + "\n" + string(body)
}

// rowsOf are the rows of every table that are a tenant's, or shared.
func rowsOf(t *testing.T, ts *testServer, tenant int64) map[string]string {
	t.Helper()
	out := map[string]string{}
	rows, err := ts.st.DB().Query(`SELECT m.name, group_concat(i.name) FROM sqlite_master m, pragma_table_info(m.name) i
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' GROUP BY m.name`)
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string][]string{}
	for rows.Next() {
		var n, c string
		if err := rows.Scan(&n, &c); err != nil {
			t.Fatal(err)
		}
		columns[n] = strings.Split(c, ",")
	}
	rows.Close()
	for name, cols := range columns {
		where := "1"
		switch has := func(c string) bool { return slices.Contains(cols, c) }; {
		case slices.Contains([]string{"sessions", "users", "roles", "recovery_codes", "setup_links"}, name):
			continue // logging in changes them; they aren't a tenant's
		case has("tenant_id"):
			where = "tenant_id = ?"
		case has("agent_id"):
			where = "agent_id IN (SELECT id FROM agents WHERE tenant_id = ?)"
		case has("device_id"):
			where = "device_id IN (SELECT id FROM devices WHERE tenant_id = ?)"
		case has("run_id"):
			where = "run_id IN (SELECT id FROM runs WHERE tenant_id = ?)"
		case has("cluster_id"):
			where = "cluster_id IN (SELECT id FROM clusters WHERE tenant_id = ?)"
		case has("group_id"):
			where = "group_id IN (SELECT id FROM groups WHERE tenant_id = ?)"
		}
		var args []any
		if strings.Contains(where, "?") {
			args = append(args, tenant)
		}
		rows, err := ts.st.DB().Query("SELECT "+strings.Join(cols, " || '|' || ")+" FROM (SELECT "+quoteAll(cols)+" FROM "+name+" WHERE "+where+") ORDER BY 1", args...)
		if err != nil {
			t.Fatal(name, err)
		}
		var l []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(name, err)
			}
			l = append(l, s)
		}
		rows.Close()
		out[name] = strings.Join(l, "\n")
	}
	return out
}

func quoteAll(cols []string) string {
	l := make([]string, len(cols))
	for i, c := range cols {
		l[i] = "quote(" + c + ") AS " + c
	}
	return strings.Join(l, ", ")
}

func differs(a, b map[string]string) (out []string) {
	for n := range a {
		if a[n] != b[n] {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// TestRoutesApart: the manager of one tenant opens every page and presses
// every button with the IDs of another. Nothing of it is seen or changed.
// So that this proves something, the other tenant's own manager does the
// same, and sees or changes it.
func TestRoutesApart(t *testing.T) {
	ts := startServer(t)
	other, err := ts.st.AddTenant(serverCtx, "Zeta")
	if err != nil {
		t.Fatal(err)
	}
	acme, zeta := things(t, ts, 1, "acme", 1), things(t, ts, other, "zeta", 2)
	bob, alice := person(t, ts, "bob", "manager", other), person(t, ts, "alice", "manager", 1)
	ids := []string{acme.host, acme.node, acme.job, acme.run, acme.scriptRun, acme.device, acme.console, acme.cve, "77101"}

	if err := ts.st.SetSetting(serverCtx, "vulns", `{"enabled":true}`); err != nil {
		t.Fatal(err)
	}
	if err := ts.st.SetSetting(serverCtx, "scripts", `{"enabled":true,"all_hosts":true}`); err != nil {
		t.Fatal(err)
	}

	// Pages on which nothing of a tenant is to be seen, and buttons that
	// change nothing here: why.
	nothing := map[string]string{
		"GET /account": "the own account", "GET /{$}": "goes to the hosts",
		"GET /console/{id}":                "it has ended; goes to its record",
		"GET /console/{id}/ws":             "needs a terminal; TestConsoleApart",
		"POST /consoles/{id}/end":          "needs one that is open; TestConsoleApart",
		"POST /hosts/{id}/console":         "consoles are turned off; TestConsoleApart",
		"POST /settings/proxmox":           "asks a Proxmox",
		"GET /scripts/new":                 "an empty form",
		"POST /cluster/{id}/test":          "says what the node agents report",
		"POST /hosts/{id}/release/upgrade": "needs a finished precheck",
		"POST /hosts/{id}/programs":        "not a Windows machine",
		"POST /runs/{id}/continue":         "not a node run",
		"POST /runs/{id}/resume":           "not a node run",
	}
	check := func(what string, code int, body string) {
		t.Helper()
		if code >= 500 {
			t.Errorf("%s: %d", what, code)
		}
		for _, w := range append([]string{"acme"}, ids...) {
			if i := strings.Index(body, w); i >= 0 {
				t.Errorf("%s shows %q: …%s…", what, w, strings.ReplaceAll(body[max(0, i-80):min(len(body), i+80)], "\n", " "))
				return
			}
		}
	}
	var posts []string
	before := rowsOf(t, ts, 1)
	for _, x := range ts.srv.Routes() {
		method, path, _ := strings.Cut(x.Pattern, " ")
		if x.Right == "open" || x.Right == "pending" || x.Right == "own" && method == http.MethodPost {
			continue // nobody's, or the login's own
		}
		code, body := bob.answer(method, acme.path(t, x.Pattern), acme.form(x.Pattern))
		// What was asked for may come back in the address of an answer.
		asked := body
		for _, id := range ids {
			if strings.Contains(acme.path(t, x.Pattern), id) || strings.HasPrefix(path, "/audit") || path == "/hosts/bulk" {
				asked = strings.ReplaceAll(asked, id, "ID")
			}
		}
		if x.Right == "server" {
			if code != http.StatusForbidden {
				t.Errorf("%s: %d for somebody who isn't a server admin", x.Pattern, code)
			}
			continue
		}
		check(x.Pattern, code, asked)
		if code == http.StatusForbidden && x.Pattern != "GET /console/{id}/ws" {
			t.Errorf("%s: 403 for a manager", x.Pattern)
		}
		if method == http.MethodPost {
			posts = append(posts, x.Pattern)
			if d := differs(before, rowsOf(t, ts, 1)); d != nil {
				t.Errorf("%s as another tenant changed %v", x.Pattern, d)
				before = rowsOf(t, ts, 1)
			}
			continue
		}
		// The page works for one's own.
		own, body := bob.answer(method, zeta.path(t, x.Pattern), nil)
		if !strings.HasPrefix(path, "/audit") { // what was asked for before, and refused
			check(x.Pattern+" with one's own", own, body)
		}
		sees := strings.Contains(body, "zeta")
		if _, ok := nothing[x.Pattern]; ok == sees || !ok && own != http.StatusOK {
			t.Errorf("%s with one's own: %d, says something of the tenant: %t", x.Pattern, own, sees)
		}
		if strings.Contains(path, "{") && code == http.StatusOK && own == http.StatusOK {
			t.Errorf("%s with another tenant's ID: 200", x.Pattern)
		}
	}

	// One's own things, with another tenant's in the form.
	for _, x := range ts.srv.Routes() {
		if !slices.Contains(posts, x.Pattern) {
			continue
		}
		code, body := bob.answer(http.MethodPost, zetaButLast(t, zeta, x.Pattern), acme.form(x.Pattern))
		if x.Pattern == "POST /hosts/bulk" {
			body = strings.ReplaceAll(body, acme.host, "ID")
		}
		check(x.Pattern+" with another tenant's form", code, body)
	}
	for _, action := range []string{"move", "order", "scan", "script", "maintenance"} {
		code, body := bob.answer(http.MethodPost, "/hosts/bulk", url.Values{"action": {action}, "id": {acme.host, zeta.host}, "group_id": {acme.group}, "place": {"3"}})
		for _, id := range ids { // they are in the next page's address
			body = strings.ReplaceAll(body, id, "ID")
		}
		check("bulk "+action, code, body)
	}
	for _, q := range []string{"/hosts?q=acme", "/hosts?group=" + acme.group, "/jobs?host=" + acme.host, "/audit?target=" + acme.host, "/consoles?host=" + acme.host, "/inventory?q=acme-soft",
		"/containers?q=acme", "/vulns?q=acme", "/alerts?type=offline", "/maintenance/new?id=" + acme.host, "/devices/new?host=" + acme.host, "/runs?state=running"} {
		code, body := bob.answer(http.MethodGet, q, nil)
		if i := strings.Index(body, "</head>"); i > 0 {
			body = body[i:]
		}
		for _, echo := range []string{`value="acme"`, `value="acme-soft"`, "q=acme-soft", "q=acme", `“acme-soft”`, `“acme”`, acme.host, acme.group} {
			body = strings.ReplaceAll(body, echo, "")
		}
		check(q, code, body)
	}
	if d := differs(before, rowsOf(t, ts, 1)); d != nil {
		t.Errorf("changed with another tenant's forms: %v", d)
	}
	for table, rows := range rowsOf(t, ts, other) {
		if table == "vulns" { // shared: a tenant sees those on its hosts
			continue
		}
		for _, id := range append([]string{"acme"}, ids...) {
			if strings.Contains(rows, id) && table != "audit" { // that has what was asked for
				t.Errorf("%s: tenant %d's rows name another's %s", table, other, id)
			}
		}
	}

	// The control: with alice, the same things are seen and changed.
	last := func(p string) int {
		return slices.Index([]string{"POST /devices/{id}/delete", "POST /maintenance/{id}/delete", "POST /scripts/{sid}/delete", "POST /cluster/{id}/remove",
			"POST /hosts/{id}/revoke", "POST /hosts/{id}/delete", "POST /groups/{gid}/delete"}, p)
	}
	slices.SortStableFunc(posts, func(a, b string) int { return last(a) - last(b) })
	for _, p := range posts {
		// What the one before started mustn't be in the way.
		quiet := []string{`UPDATE jobs SET status = 'done'`, `UPDATE runs SET state = 'done'`, `DELETE FROM approvals WHERE state != 'superseded'`,
			`UPDATE agents SET group_id = ` + acme.group + ` WHERE hostname = 'acme-web'`}
		switch p {
		case "POST /jobs/{id}/cancel":
			quiet[0] = `UPDATE jobs SET status = 'queued'`
		case "POST /runs/{id}/stop":
			quiet[1] = `UPDATE runs SET state = 'running'`
		case "POST /cluster/{id}/remove":
			if err := errors.Join(ts.st.RevokeAgent(serverCtx, acme.node), ts.srv.SortNodes(serverCtx)); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range quiet {
			if _, err := ts.st.DB().Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		now := rowsOf(t, ts, 1)
		form := acme.form(p)
		if p == "POST /hosts/{id}/group" {
			form.Set("group_id", "1") // not the one it is in
		}
		code, body := alice.answer(http.MethodPost, acme.path(t, p), form)
		changed := differs(now, rowsOf(t, ts, 1))
		why, ok := nothing[p]
		if ok == (changed != nil) || code >= 400 && !ok {
			loc := regexp.MustCompile(`Location:\[[^\]]*\]`).FindString(body)
			t.Errorf("control: %s: %d %s changed %v (%q)", p, code, loc, changed, why)
		}
	}
}

func zetaButLast(t *testing.T, x *theirThings, pattern string) string {
	if strings.HasSuffix(pattern, "/delete") || strings.HasSuffix(pattern, "/revoke") || strings.HasSuffix(pattern, "/remove") {
		return x.path(t, "GET /hosts") // these have no form
	}
	return x.path(t, pattern)
}

// TestConsoleApart: another tenant's manager can't join, watch or end a
// console, and one whose role is taken away is thrown out of it.
func TestConsoleApart(t *testing.T) {
	e := setupM15(t, false)
	other, err := e.ts.st.AddTenant(serverCtx, "Zeta")
	if err != nil {
		t.Fatal(err)
	}
	bob := person(t, e.ts, "bob", "manager", other)
	tm := e.open()
	tm.until("opened by admin")
	now := func() *store.ConsoleSession {
		t.Helper()
		l, err := e.ts.st.ListConsoles(serverCtx, "", 1)
		if err != nil || len(l) != 1 {
			t.Fatal(len(l), err)
		}
		return l[0]
	}
	id := now().ID
	for _, p := range []string{"/console/" + id, "/consoles/" + id, "/consoles/" + id + "/recording", "/consoles"} {
		code, body := bob.answer(http.MethodGet, p, nil)
		if strings.Contains(body, "shellhost") || strings.Contains(body, e.id) || code == http.StatusOK && p != "/consoles" {
			t.Errorf("%s: %d shows another tenant's console", p, code)
		}
	}
	if _, body := bob.answer(http.MethodPost, "/consoles/"+id+"/end", url.Values{}); !strings.Contains(body, "already ended") {
		t.Errorf("ending another tenant's console: %.300s", body)
	}
	if code, _ := bob.answer(http.MethodPost, "/hosts/"+e.id+"/console", url.Values{}); code != http.StatusNotFound {
		t.Errorf("a console on another tenant's host: %d", code)
	}
	time.Sleep(200 * time.Millisecond)
	if c := now(); c.State != store.ConsoleOpen {
		t.Fatalf("the console is %s: %s", c.State, c.Reason)
	}
	// The admin becomes one of the other tenant only.
	if _, err := e.ts.st.DB().Exec(`UPDATE roles SET role = 'manager', console = 1, tenant_id = ? WHERE user_id = (SELECT id FROM users WHERE username = 'admin')`, other); err != nil {
		t.Fatal(err)
	}
	if why := tm.until(""); !strings.Contains(why, "may no longer open consoles") {
		t.Errorf("ended: %q", why)
	}

}

// widened are the places that work for the whole server though a request may
// come from somebody limited to a tenant. Each needs a reason: nothing of
// what is read there may show up in the answer.
var widened = map[string]string{
	"admin.go hostProxmox":          "for server admins: which guest of another tenant's cluster a host looks like",
	"alertsets.go alertSets":        "whose settings count; a page shows the names of channels that its tenant's alerts went to",
	"guestmatch.go matchGuests":     "reads every host and cluster to find duplicates; writes to the tenant's own hosts, and its notes name no others",
	"proxmoxpages.go handleHostPVE": "for server admins: a guest of a cluster that is open to the host's tenant",
	"relup.go startRelupSnapshot":   "the host's own guest, on a cluster that allows its tenant snapshots",
	"tenantpages.go openingRows":    "for server admins: which tenants a cluster is open to",
	"tenants.go tenantOfPath":       "whose something is; that it is another tenant's looks as if it weren't there",
	"agentapi.go forServer":         "the agents' side: no login; an agent is checked by its certificate or token",
	"alertpages.go tellBefore":      "stores an alert about the server",
	"alerts.go raiseAt":             "who hears of an alert isn't the business of whose request it was",
	"auth.go loadSession":           "nobody is logged in yet",
	"auth.go guard":                 "looks at the session only; limit comes next",
	"clusterview.go sortNodes":      "needs all node agents; answers with an error or nothing",
	"console.go runConsole":         "copies between one browser and one host; asks consoleForbidden",
	"console.go finishConsole":      "ends the one session",
	"consolepages.go freshCode":     "the login's own authenticator code",
	"routes.go require":             "pages without a login",
	"routes.go limit":               "server admins, and one's own account",
	"routes.go serverWork":          "it is this",
	"server.go Run":                 "the server's own work",
}

func TestWidened(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?(\w+)`)
	use := regexp.MustCompile(`store\.AsServer\(|[^c] serverWork\(|\.ForServer\(|\(serverWork\(`)
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		at := fn.FindAllStringSubmatchIndex(s, -1)
		for _, u := range use.FindAllStringIndex(s, -1) {
			name := f + " "
			for _, m := range at {
				if m[0] <= u[0] {
					name = f + " " + s[m[2]:m[3]]
				}
			}
			seen[name] = true
			if widened[name] == "" {
				t.Errorf("%s works for the whole server and isn't on the list", name)
			}
		}
		if strings.Contains(s, "AsTenants(") && f != "routes.go" && f != "console.go" && f != "alerts.go" { // there: a tenant's weekly report
			t.Errorf("%s chooses tenants itself", f)
		}
	}
	for name := range widened {
		if !seen[name] {
			t.Errorf("%s is on the list, but isn't there", name)
		}
	}
}
