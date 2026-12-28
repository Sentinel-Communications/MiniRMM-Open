package httpd_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestPathsAreSomebodys: every page about one thing works as the tenant of
// that thing, so the list that says what the ID in an address is must be
// complete.
func TestPathsAreSomebodys(t *testing.T) {
	ts := startServer(t)
	shared := map[string]string{"/vulns/{cve}": "a CVE is nobody's"}
	routes := map[string]bool{}
	for _, x := range ts.srv.Routes() {
		routes[x.Pattern] = true
		_, path, _ := strings.Cut(x.Pattern, " ")
		if x.Right == "open" || x.Right == "pending" || x.Right == "own" || x.Right == "server" || !strings.Contains(path, "{") || shared[path] != "" {
			continue
		}
		if httpd.Whose(x.Pattern) == "" {
			t.Errorf("%s: whose is it?", x.Pattern)
		}
	}
	for p := range httpd.NeedsTenant() {
		if !routes[p] {
			t.Errorf("no route %s", p)
		}
	}
}

// twoTenants is a server with the things of two, and a server admin's
// browser that doesn't follow redirects.
func twoTenants(t *testing.T) (ts *testServer, b *browser, acme, zeta *theirThings, other int64) {
	t.Helper()
	needsServer(t, "both tenants")
	ts = startServer(t)
	other, err := ts.st.AddTenant(serverCtx, "Zeta")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.st.RenameTenant(serverCtx, 1, "Acme Inc"); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"vulns": `{"enabled":true}`, "scripts": `{"enabled":true,"all_hosts":true}`} {
		if err := ts.st.SetSetting(serverCtx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	return ts, withRole(t, ts, "root", store.Role{Name: store.RoleAdmin}), things(t, ts, 1, "acme", 1), things(t, ts, other, "zeta", 2), other
}

var mainRE = regexp.MustCompile(`(?s)<main>.*</main>`)

func (b *browser) see(path string) (int, string) {
	b.t.Helper()
	code, body := b.answer(http.MethodGet, path, nil)
	return code, mainRE.FindString(body)
}

// press presses a button and returns the message that the next page shows.
func (b *browser) press(path string, form url.Values) (int, string) {
	b.t.Helper()
	code, all := b.answer(http.MethodPost, path, form)
	head, body, _ := strings.Cut(all, "\n")
	if code == http.StatusSeeOther {
		return code, head
	}
	return code, body
}

// TestTenantChoice: a list shows every tenant's things and says whose they
// are, or one tenant's; its links keep that; something new asks for whom.
func TestTenantChoice(t *testing.T) {
	ts, b, acme, zeta, other := twoTenants(t)
	at := fmt.Sprintf("tenant=%d", other)
	for _, x := range ts.srv.Routes() {
		method, path, _ := strings.Cut(x.Pattern, " ")
		if method != http.MethodGet || strings.Contains(path, "{") || httpd.NeedsTenant()[x.Pattern] || strings.HasSuffix(path, ".csv") || path == "/hosts/table" ||
			x.Right == "open" || x.Right == "pending" || x.Right == "own" || x.Right == "server" {
			continue
		}
		code, all := b.see(path)
		if code != http.StatusOK {
			t.Errorf("%s: %d", path, code)
		}
		if path == "/inventory" || path == "/audit" || path == "/proxmox" || path == "/cluster" || path == "/hosts" || path == "/jobs" || path == "/runs" ||
			path == "/devices" || path == "/policies" || path == "/approvals" || path == "/scripts" || path == "/consoles" || path == "/maintenance" || path == "/alerts" || path == "/containers" || path == "/vulns" {
			for _, name := range []string{"Acme Inc", "Zeta"} {
				if !strings.Contains(all, `<span class="tag">`+name+`</span>`) {
					t.Errorf("%s doesn't say what is %s's", path, name)
				}
			}
		} else {
			t.Errorf("%s: is it a list?", path)
		}
		code, one := b.see(path + "?" + at)
		if code != http.StatusOK || !strings.Contains(one, "zeta") || strings.Contains(one, "acme") {
			t.Errorf("%s of one tenant: %d, zeta %t, acme %t", path, code, strings.Contains(one, "zeta"), strings.Contains(one, "acme"))
		}
		if strings.Contains(one, `<span class="tag">Zeta</span>`) {
			t.Errorf("%s of one tenant says whose everything is", path)
		}
		// Links to lists keep the choice.
		for _, m := range regexp.MustCompile(`href="(/[a-z]*)(\?[^"]*)?"`).FindAllStringSubmatch(one, -1) {
			if m[1] == path && !strings.Contains(m[2], at) {
				t.Errorf("%s of one tenant links to %s%s", path, m[1], m[2])
			}
		}
		for _, f := range regexp.MustCompile(`(?s)<form method="get".*?</form>`).FindAllString(one, -1) {
			if !strings.Contains(f, `name="tenant"`) {
				t.Errorf("%s of one tenant: a form drops the choice: %.200s", path, f)
			}
		}
	}

	// A page about one thing is about its tenant.
	if _, body := b.see("/hosts/" + zeta.host); !strings.Contains(body, `<span class="tag">Zeta</span>`) || strings.Contains(body, "acme") {
		t.Error("a host's page doesn't say whose it is, or shows another tenant's things")
	}
	if _, body := b.see("/audit?" + at + "&action=job."); !strings.Contains(body, "/audit.csv?action=job.&amp;"+at) {
		t.Error("the audit log's CSV isn't of the tenant and filter chosen")
	}
	if code, body := b.see("/policies/" + zeta.group); code != http.StatusOK || strings.Contains(body, "acme") {
		t.Errorf("a policy's page: %d", code)
	}

	// Something new.
	for p := range httpd.NeedsTenant() {
		method, path, _ := strings.Cut(p, " ")
		before := rowsOf(t, ts, 1)
		beforeZ := rowsOf(t, ts, other)
		if method == http.MethodGet {
			code, body := b.see(path)
			if code != http.StatusOK || !strings.Contains(body, "For which tenant?") || strings.Contains(body, `class="tenants"`) || !strings.Contains(body, path+"?"+at) {
				t.Errorf("%s doesn't ask for whom: %d", path, code)
			}
			if code, body = b.see(path + "?" + at); code != http.StatusOK || strings.Contains(body, "For which tenant?") || strings.Contains(body, "acme") {
				t.Errorf("%s for one tenant: %d", path, code)
			}
			if path != "/enroll" && path != "/settings/proxmox" && !strings.Contains(body, `<input type="hidden" name="tenant" value="`+fmt.Sprint(other)+`">`) {
				t.Errorf("%s: its form doesn't say for whom", path)
			}
			if code, _ = b.see(path + "?tenant=99"); code != http.StatusNotFound {
				t.Errorf("%s for a tenant that doesn't exist: %d", path, code)
			}
			continue
		}
		if path == "/maintenance/now" { // on the page of a host
			continue
		}
		form := zeta.form(p)
		if code, _ := b.press(path, form); code != http.StatusBadRequest {
			t.Errorf("%s without a tenant: %d", p, code)
		}
		if d := append(differs(before, rowsOf(t, ts, 1)), differs(beforeZ, rowsOf(t, ts, other))...); d != nil {
			t.Errorf("%s without a tenant changed %v", p, d)
		}
		if path == "/settings/proxmox" {
			continue
		}
		form.Set("tenant", fmt.Sprint(other))
		code, body := b.press(path, form)
		if code >= 400 || differs(beforeZ, rowsOf(t, ts, other)) == nil {
			t.Errorf("%s for a tenant: %d %.300s", p, code, body)
		}
		if d := differs(before, rowsOf(t, ts, 1)); d != nil {
			t.Errorf("%s for one tenant changed the other's %v", p, d)
		}
	}
	if _, loc := b.press("/maintenance/now", url.Values{"host": {zeta.host}, "hours": {"1"}}); !strings.Contains(loc, "Maintenance started") {
		t.Errorf("maintenance from a host's page: %s", loc)
	}

	// Selected hosts.
	pick := func(action string, more ...string) string {
		_, loc := b.press("/hosts/bulk", url.Values{"action": {action}, "id": {acme.host, zeta.host}, "group_id": append(more, "0")})
		return loc
	}
	for _, action := range []string{"script", "maintenance"} {
		if loc := pick(action); !strings.Contains(loc, "one tenant only") {
			t.Errorf("%s on hosts of two tenants: %s", action, loc)
		}
	}
	if _, loc := b.press("/hosts/bulk", url.Values{"action": {"script"}, "id": {zeta.host}}); !strings.Contains(loc, "/scripts?") || !strings.Contains(loc, at) {
		t.Errorf("a script on a host: %s", loc)
	}
	if loc := pick("move", acme.group); !strings.Contains(loc, "another tenant's") {
		t.Errorf("moving a host to another tenant's group: %s", loc)
	}
	if a, _ := ts.st.GetAgent(serverCtx, zeta.host); fmt.Sprint(a.GroupID) == acme.group {
		t.Error("a host is in another tenant's group")
	}

	// Somebody who sees one tenant sees no trace of there being others.
	eve := withRole(t, ts, "eve", store.Role{Tenant: other, Name: store.RoleViewer})
	for _, p := range []string{"/hosts", "/jobs", "/hosts/" + zeta.host, "/account"} {
		if _, body := eve.answer(http.MethodGet, p, nil); strings.Contains(body, "Acme") || strings.Contains(body, `class="tenants"`) || strings.Contains(body, "data-list") {
			t.Errorf("%s tells a login of one tenant about others", p)
		}
	}
	// Two roles: what one allows doesn't count at the other tenant.
	if err := ts.st.SetRole(serverCtx, "eve", store.Role{Tenant: 1, Name: store.RoleManager}); err != nil {
		t.Fatal(err)
	}
	if code, body := eve.see("/hosts/" + acme.host + "?tab=agent"); code != http.StatusOK || !strings.Contains(body, "/hosts/"+acme.host+"/revoke") {
		t.Errorf("a manager's page: %d", code)
	}
	if code, body := eve.see("/hosts/" + zeta.host + "?tab=agent"); code != http.StatusOK || strings.Contains(body, "<button type=\"submit\" class=\"small\">Move") || strings.Contains(body, "/revoke") {
		t.Errorf("a viewer's page has a manager's buttons, or: %d", code)
	}
	if code, _ := eve.press("/hosts/"+zeta.host+"/revoke", url.Values{}); code != http.StatusNotFound {
		t.Errorf("a viewer revoked a host: %d", code)
	}
}

// TestTenantPages: adding, renaming, deleting, moving a host, opening a
// cluster; nothing without the code.
func TestTenantPages(t *testing.T) {
	ts, b, acme, zeta, other := twoTenants(t)
	code, loc := b.press("/settings/tenants", url.Values{"name": {"Third"}})
	if code != http.StatusSeeOther || !strings.Contains(loc, "Third added") {
		t.Fatalf("adding: %d %s", code, loc)
	}
	list, _ := ts.st.ListTenants(serverCtx)
	third := list[1].ID
	path := fmt.Sprintf("/settings/tenants/%d", third)
	if _, loc = b.press("/settings/tenants", url.Values{"name": {"third"}}); !strings.Contains(loc, "with that name") {
		t.Errorf("a second one of that name: %s", loc)
	}
	if _, loc = b.press(path, url.Values{"name": {"<b>"}}); !strings.Contains(loc, "Not renamed") {
		t.Errorf("a bad name: %s", loc)
	}
	if _, loc = b.press(path, url.Values{"name": {"Tertius"}}); !strings.Contains(loc, "Renamed") {
		t.Errorf("renaming: %s", loc)
	}
	for _, p := range []string{"/settings/tenants", path, fmt.Sprintf("/settings/tenants/%d", other)} {
		if code, body := b.see(p); code != http.StatusOK || !strings.Contains(body, "enant") {
			t.Errorf("%s: %d", p, code)
		}
	}

	// A host moves.
	move := func(id string, to int64) string {
		_, loc := b.press("/hosts/"+id+"/tenant", url.Values{"tenant": {fmt.Sprint(to)}})
		return loc
	}
	if loc := move(acme.node, third); !strings.Contains(loc, "stays with its cluster") {
		t.Errorf("moving a node: %s", loc)
	}
	if _, err := ts.st.DB().Exec(`UPDATE jobs SET status = 'queued' WHERE agent_id = ?`, acme.host); err != nil {
		t.Fatal(err)
	}
	if loc := move(acme.host, third); !strings.Contains(loc, "Not moved") {
		t.Errorf("moving a busy host: %s", loc)
	}
	for _, q := range []string{`UPDATE jobs SET status = 'done'`, `UPDATE runs SET state = 'done'`, `UPDATE console_sessions SET state = 'ended'`, `UPDATE release_upgrades SET state = 'done'`} {
		if _, err := ts.st.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if loc := move(acme.host, third); !strings.Contains(loc, "Moved to Tertius") {
		t.Errorf("moving a host: %s", loc)
	}
	if a, err := ts.st.GetAgent(serverCtx, acme.host); err != nil || a.Tenant != third {
		t.Errorf("the host is with %v, %v", a, err)
	}

	// Deleting needs the name, and no hosts.
	del := func(name string) string {
		_, loc := b.press(path+"/delete", url.Values{"confirm": {name}})
		return loc
	}
	if loc := del("Tertius"); !strings.Contains(loc, "move or revoke them first") {
		t.Errorf("deleting one with hosts: %s", loc)
	}
	if err := ts.st.RevokeAgent(serverCtx, acme.host); err != nil {
		t.Fatal(err)
	}
	if loc := del("Tertiu"); !strings.Contains(loc, "Type the tenant's name") {
		t.Errorf("deleting with the wrong name: %s", loc)
	}
	if loc := del("Tertius"); !strings.Contains(loc, "Tertius is deleted") {
		t.Errorf("deleting: %s", loc)
	}
	if code, _ := b.see("/hosts/" + acme.host); code != http.StatusNotFound {
		t.Errorf("its host: %d", code)
	}

	// A cluster is opened.
	open := "/cluster/" + acme.cluster + "/tenants"
	if _, loc := b.press(open, url.Values{"open": {fmt.Sprint(other)}}); !strings.Contains(loc, "Open to Zeta.") {
		t.Errorf("opening a cluster: %s", loc)
	}
	if _, body := b.see("/cluster/" + acme.cluster + "/settings"); !regexp.MustCompile(`name="open" value="\d+" aria-label="Open to Zeta" checked`).MatchString(body) {
		t.Error("the cluster's settings don't show it")
	}

	// Without the code nothing of this works.
	before := rowsOf(t, ts, other)
	for _, x := range []struct {
		path string
		form url.Values
	}{{"/settings/tenants", url.Values{"name": {"Nope"}}}, {"/hosts/" + zeta.host + "/tenant", url.Values{"tenant": {"1"}}}, {open, url.Values{}},
		{"/settings/alerts/own", url.Values{"tenant": {fmt.Sprint(other)}, "action": {"give"}}}} {
		x.form.Set("csrf", b.csrf)
		x.form.Set("code", "000000")
		ts.srv.ResetLimits()
		req, _ := http.NewRequest(http.MethodPost, b.base+x.path, strings.NewReader(x.form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.base)
		r, err := b.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if loc, _ := url.QueryUnescape(r.Header.Get("Location")); !strings.Contains(loc, "Not changed.") {
			t.Errorf("%s with a wrong code: %d %s", x.path, r.StatusCode, loc)
		}
	}
	if d := differs(before, rowsOf(t, ts, other)); d != nil {
		t.Errorf("changed without the code: %v", d)
	}
}

// TestRolesAtTenants: a user gets a role at one tenant and another at every
// one, and loses one of them.
func TestRolesAtTenants(t *testing.T) {
	ts, b, _, _, other := twoTenants(t)
	person(t, ts, "bob", "viewer", 1)
	roles := func() string {
		t.Helper()
		u, err := ts.st.GetUserRoles(serverCtx, "bob")
		if err != nil {
			t.Fatal(err)
		}
		var l []string
		for _, x := range u.Roles {
			l = append(l, fmt.Sprintf("%s@%d", x.Name, x.Tenant))
		}
		return strings.Join(l, " ")
	}
	set := func(kv ...string) string {
		f := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		_, loc := b.press("/users/bob/role", f)
		return loc
	}
	if loc := set("role", "manager"); !strings.Contains(loc, "Choose at which tenant") || roles() != "viewer@1" {
		t.Errorf("no tenant chosen: %s: %s", roles(), loc)
	}
	if loc := set("role", "manager", "tenant", "99"); !strings.Contains(loc, "Choose at which tenant") {
		t.Errorf("a tenant that doesn't exist: %s", loc)
	}
	if loc := set("role", "manager", "tenant", fmt.Sprint(other)); !strings.Contains(loc, "Manager at Zeta") {
		t.Errorf("a role at a tenant: %s", loc)
	}
	set("role", "technician", "tenant", "0")
	if got := roles(); !strings.Contains(got, "viewer@1") || !strings.Contains(got, fmt.Sprintf("manager@%d", other)) || !strings.Contains(got, "technician@0") {
		t.Errorf("roles: %s", got)
	}
	if _, body := b.see("/users/bob"); !strings.Contains(body, "every tenant") || strings.Count(body, "Take away") != 3 {
		t.Error("the user's page doesn't list the three roles")
	}
	if _, body := b.see("/users"); !strings.Contains(body, "Viewer at Acme Inc") {
		t.Error("the list of users doesn't say where")
	}
	if loc := set("action", "drop", "tenant", "1"); !strings.Contains(loc, "no longer: Viewer at Acme Inc") || strings.Contains(roles(), "viewer") {
		t.Errorf("taking a role away: %s: %s", roles(), loc)
	}
	if loc := set("role", "admin"); !strings.Contains(loc, "Server admin") || roles() != "admin@0" {
		t.Errorf("a server admin: %s: %s", roles(), loc)
	}
}

// TestForeignCluster: a host that says it is a guest of another tenant's
// cluster isn't believed, even if that is open to its tenant; a server
// admin maps it. Snapshots there need a permission of their own.
func TestForeignCluster(t *testing.T) {
	ts, b, acme, zeta, other := twoTenants(t)
	mine := func(col string) (v string) {
		t.Helper()
		if err := ts.st.DB().QueryRow(`SELECT coalesce(`+col+`, '') FROM agents WHERE id = ?`, zeta.host).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	mac := "bc:24:11:00:77:01"
	if _, err := ts.st.DB().Exec(`UPDATE agents SET macs = ?, smbios_uuid = '', pve_cluster = NULL, pve_vmid = NULL, pve_node = NULL, pve_map = '', pve_note = '' WHERE id = ?`, `["`+mac+`"]`, zeta.host); err != nil {
		t.Fatal(err)
	}
	var cluster int64
	fmt.Sscan(acme.cluster, &cluster)
	guest := store.PVEGuest{Cluster: cluster, VMID: 7701, Node: "acme-pve", Type: "qemu", Name: "acme-secret", Status: "running", MACs: []string{mac}, SyncedAt: time.Now()}
	if err := ts.st.ReplaceGuests(serverCtx, cluster, []store.PVEGuest{guest}, time.Now()); err != nil {
		t.Fatal(err)
	}
	match := func() {
		t.Helper()
		if err := ts.srv.MatchGuests(serverCtx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	match()
	if mine("pve_vmid") != "" || !strings.Contains(mine("pve_note"), "no Proxmox guest matches") {
		t.Fatalf("a closed cluster: guest %q, %q", mine("pve_vmid"), mine("pve_note"))
	}
	try := url.Values{"vmid": {acme.cluster + ":7701"}}
	if _, loc := b.press("/hosts/"+zeta.host+"/pve", try); mine("pve_vmid") != "" {
		t.Errorf("mapped to a closed cluster: %s", loc)
	}
	if err := ts.st.OpenCluster(serverCtx, cluster, []store.Opening{{Cluster: cluster, Tenant: other}}); err != nil {
		t.Fatal(err)
	}
	match()
	if mine("pve_vmid") != "" || !strings.Contains(mine("pve_note"), "has to confirm") {
		t.Fatalf("an open cluster: guest %q, %q", mine("pve_vmid"), mine("pve_note"))
	}
	if _, body := b.see("/hosts/" + zeta.host); !strings.Contains(body, "acme-secret") {
		t.Error("the server admin isn't asked to confirm it")
	}
	bob := person(t, ts, "bob", "manager", other)
	if _, body := bob.see("/hosts/" + zeta.host); strings.Contains(body, "acme") || strings.Contains(body, "7701") {
		t.Error("the tenant's manager is told of the other's guest")
	}
	if _, loc := bob.press("/hosts/"+zeta.host+"/pve", try); mine("pve_vmid") != "" || strings.Contains(loc, "acme") {
		t.Errorf("the tenant's manager mapped it: %s", loc)
	}
	b.press("/hosts/"+zeta.host+"/pve", try)
	match()
	if mine("pve_vmid") != "7701" || mine("pve_map") != store.MapManual {
		t.Fatalf("confirmed: guest %q, %q %q", mine("pve_vmid"), mine("pve_map"), mine("pve_note"))
	}
	// The manager's own sync doesn't lose it.
	bob.press("/proxmox/sync", url.Values{})
	if mine("pve_vmid") != "7701" || strings.Contains(mine("pve_note"), "no longer") {
		t.Errorf("after the tenant's sync: guest %q, %q", mine("pve_vmid"), mine("pve_note"))
	}
	a, err := ts.st.GetAgent(serverCtx, zeta.host)
	if err != nil {
		t.Fatal(err)
	}
	if _, why, err := ts.srv.RelupSnapshot(store.AsTenants(context.Background(), other), a); err != nil || !strings.Contains(why, "allows no snapshots") {
		t.Errorf("a snapshot without permission: %q, %v", why, err)
	}
	if err := ts.st.OpenCluster(serverCtx, cluster, []store.Opening{{Cluster: cluster, Tenant: other, Snapshots: true}}); err != nil {
		t.Fatal(err)
	}
	if _, why, err := ts.srv.RelupSnapshot(store.AsTenants(context.Background(), other), a); err != nil || strings.Contains(why, "allows no snapshots") {
		t.Errorf("a snapshot with permission: %q, %v", why, err)
	}
	// Closed again: it is no guest there any more.
	if err := ts.st.OpenCluster(serverCtx, cluster, nil); err != nil {
		t.Fatal(err)
	}
	if mine("pve_vmid") != "" {
		t.Error("still mapped to a cluster that was closed")
	}
}

// TestAlertsPerTenant: alerts go by the server's settings and say whose they
// are, or by the tenant's own once it has some; never by both, and never by
// another tenant's.
func TestAlertsPerTenant(t *testing.T) {
	ts, b, acme, zeta, other := twoTenants(t)
	at := fmt.Sprintf("?tenant=%d", other)
	servers, zetas := newHookSink(t), newHookSink(t)
	do := func(want, path string, f url.Values) {
		t.Helper()
		if code, loc := b.press(path, f); code != http.StatusSeeOther || !strings.Contains(loc, want) {
			t.Fatalf("%s: %d %.600s", path, code, loc)
		}
	}
	setUp := func(of string, sink *hookSink) {
		t.Helper()
		f := url.Values{"kind": {"webhook"}, "name": {"hook" + of}, "enabled": {"on"}, "webhook_format": {"json"}, "webhook_url": {sink.URL + "/x"}}
		if of != "" {
			f.Set("tenant", of)
		}
		do("Channel added", "/settings/alerts/channels", f)
		q := ""
		if of != "" {
			q = "?tenant=" + of
		}
		_, page := b.see("/settings/alerts" + q)
		m := regexp.MustCompile(`href="/settings/alerts/channels/(\w+)(\?tenant=\d+)?">hook` + of + `<`).FindStringSubmatch(page)
		if m == nil || m[2] != q {
			t.Fatalf("the settings page doesn't list the channel: %q", m)
		}
		r := url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {m[1]}}
		if of != "" {
			r.Set("tenant", of)
			if code, _ := b.press("/settings/alerts/rules", url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {m[1]}, "tenant": {of}, "host": {acme.host}}); code != http.StatusBadRequest {
				t.Errorf("a tenant's rule about another's host: %d", code)
			}
			if code, _ := b.press("/settings/alerts/rules", url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {m[1]}}); code != http.StatusBadRequest {
				t.Errorf("a server's rule with a tenant's channel: %d", code)
			}
			if _, page := b.see("/settings/alerts/rules/new" + q); strings.Contains(page, "acme") || !strings.Contains(page, "zeta") {
				t.Error("a tenant's rule offers another's hosts, or not its own")
			}
			if code, page := b.see("/settings/alerts/channels/" + m[1] + q); code != http.StatusOK || !strings.Contains(page, `name="tenant" value="`+of+`"`) {
				t.Errorf("the channel's page: %d", code)
			}
			if code, _ := b.see("/settings/alerts/channels/" + m[1]); code != http.StatusNotFound {
				t.Errorf("a tenant's channel among the server's: %d", code)
			}
		}
		do("Rule saved", "/settings/alerts/rules", r)
	}
	now := time.Now()
	sent := map[*hookSink]int{}
	pass := func(sink *hookSink) string {
		t.Helper()
		var l []string
		all := sink.got()
		for _, r := range all[sent[sink]:] {
			l = append(l, string(r.Body))
		}
		sent[sink] = len(all)
		return strings.Join(l, "\n")
	}
	send := func() {
		now = now.Add(2 * time.Hour) // past the grouping window
		ts.srv.SendDue(serverCtx, now)
	}
	if code, _ := b.see("/settings/alerts" + at); code != http.StatusNotFound {
		t.Errorf("settings that a tenant doesn't have: %d", code)
	}
	if code, _ := b.press("/settings/alerts", url.Values{"tenant": {fmt.Sprint(other)}}); code != http.StatusNotFound {
		t.Errorf("saving settings that a tenant doesn't have: %d", code)
	}
	setUp("", servers)
	general := url.Values{"quiet_start": {"22:00"}, "quiet_end": {"07:00"}, "dedup_minutes": {"60"}, "reboot_days": {"7"}, "weekly_day": {"1"}, "weekly_hour": {"8"}, "backup_days": {"0"}}
	do("Saved.", "/settings/alerts", general) // no quiet hours, no report
	send()
	pass(servers)

	ts.srv.RaiseAlert("patch-failed", "a1", zeta.host, 0, "Patch failed on zeta-web", "x")
	send()
	if got := pass(servers); !strings.Contains(got, `"title":"[Zeta] Patch failed on zeta-web"`) || !strings.Contains(got, `"tenant":"Zeta"`) {
		t.Errorf("by the server's settings: %s", got)
	}

	do("These settings are for Zeta only", "/settings/alerts/own", url.Values{"tenant": {fmt.Sprint(other)}, "action": {"give"}})
	send()
	if got := pass(servers); !strings.Contains(got, "has its own alert settings") {
		t.Errorf("the server's channels aren't told: %s", got)
	}
	setUp(fmt.Sprint(other), zetas)
	send()
	if got := pass(servers); !strings.Contains(got, "Alert settings of a tenant changed") {
		t.Errorf("the server's channels aren't told of a change: %s", got)
	}
	if got := pass(zetas); got != "" {
		t.Errorf("a tenant hears of the server: %s", got)
	}
	ts.srv.RaiseAlert("patch-failed", "a2", zeta.host, 0, "Patch failed on zeta-web", "x")
	ts.srv.RaiseAlert("patch-failed", "a3", acme.host, 0, "Patch failed on acme-web", "x")
	ts.srv.RaiseAlert("backup-failed", "server", "", 0, "The backup failed", "x")
	send()
	if got := pass(zetas); !strings.Contains(got, `"title":"Patch failed on zeta-web"`) || strings.Contains(got, "acme") || strings.Contains(got, "backup") || strings.Contains(got, `"tenant"`) {
		t.Errorf("by its own settings: %s", got)
	}
	if got := pass(servers); strings.Contains(got, "zeta") || !strings.Contains(got, "[Acme Inc] Patch failed on acme-web") || !strings.Contains(got, "The backup failed") {
		t.Errorf("the server's: %s", got)
	}
	// What the server does by itself for a tenant's group is that tenant's.
	var zg int64
	fmt.Sscan(zeta.group, &zg)
	if _, err := ts.st.DB().Exec(`DELETE FROM audit`); err != nil {
		t.Fatal(err)
	}
	p := store.DefaultPolicy(zg)
	p.Enabled, p.Days, p.StartTime = true, 127, now.Format("15:04")
	if err := ts.st.SavePolicy(serverCtx, p, "test"); err != nil {
		t.Fatal(err)
	}
	ts.srv.RunEngineOnce(serverCtx, now.Add(time.Minute))
	var n, whose int64
	if err := ts.st.DB().QueryRow(`SELECT count(*), coalesce(max(tenant_id), 0) FROM audit WHERE action LIKE 'run.%'`).Scan(&n, &whose); err != nil || n == 0 || whose != other {
		t.Errorf("%d entries about a run, of tenant %d, %v", n, whose, err)
	}
	pass(servers)

	// The history names the channel to those who see the alert.
	bob := person(t, ts, "bob", "viewer", other)
	if _, page := bob.see("/alerts"); !strings.Contains(page, "hook"+fmt.Sprint(other)+": sent") {
		t.Error("the tenant's alerts don't say where they went")
	}

	// The weekly report: one each, of its own hosts.
	general.Set("weekly_enabled", "on")
	local := now.Local().AddDate(0, 0, 8)
	general.Set("weekly_day", fmt.Sprint(int(local.Weekday())))
	general.Set("weekly_hour", "0")
	do("Saved.", "/settings/alerts", general)
	general.Set("tenant", fmt.Sprint(other))
	do("Saved.", "/settings/alerts", general)
	send()
	pass(servers)
	pass(zetas)
	now = local
	at0 := now.Add(-time.Hour).Unix()
	if _, err := ts.st.DB().Exec(`UPDATE runs SET state = 'done', started_at = ?1`, at0); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DB().Exec(`UPDATE runs SET state = 'stopped' WHERE tenant_id = 1`); err != nil {
		t.Fatal(err)
	}
	ts.srv.AlertsOnce(serverCtx, now)
	send()
	reports := func(got string) (l []string) {
		for _, x := range strings.Split(got, "\n") {
			if strings.Contains(x, `"type":"weekly-report"`) {
				l = append(l, x)
			}
		}
		return l
	}
	a, z := reports(pass(servers)), reports(pass(zetas))
	if len(a) != 1 || !strings.Contains(a[0], "[Acme Inc]") || strings.Contains(a[0], "zeta") || !strings.Contains(a[0], "backup") {
		t.Errorf("the server's weekly report: %v", a)
	}
	if len(z) != 1 || strings.Contains(z[0], "acme") || strings.Contains(z[0], "backup") || !strings.Contains(z[0], "Patch runs this week: 1 done, 0 stopped") {
		t.Errorf("the tenant's weekly report: %v", z)
	}

	// Without its own settings, the server's count again.
	do("uses the server", "/settings/alerts/own", url.Values{"tenant": {fmt.Sprint(other)}, "action": {"drop"}})
	send()
	pass(servers)
	pass(zetas)
	ts.srv.RaiseAlert("patch-failed", "a4", zeta.host, 0, "Patch failed on zeta-web", "x")
	send()
	if got := pass(servers); !strings.Contains(got, "[Zeta]") || pass(zetas) != "" {
		t.Errorf("by the server's again: %s", got)
	}
}
