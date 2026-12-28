package httpd_test

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// everyRole are all roles that somebody can have at tenant 1, with and
// without the extras, and the server admin last.
var everyRole = []struct {
	name string
	role store.Role
}{
	{"viewer", store.Role{Tenant: 1, Name: store.RoleViewer}},
	{"technician", store.Role{Tenant: 1, Name: store.RoleTechnician}},
	{"technician-console", store.Role{Tenant: 1, Name: store.RoleTechnician, Console: true}},
	{"technician-scripts", store.Role{Tenant: 1, Name: store.RoleTechnician, Scripts: true}},
	{"manager", store.Role{Tenant: 1, Name: store.RoleManager}},
	{"manager-both", store.Role{Tenant: 1, Name: store.RoleManager, Console: true, Scripts: true}},
	{"boss", store.Role{Name: store.RoleAdmin}},
}

// withRole logs in a new user with a role, given the way the pages do it.
func withRole(t *testing.T, ts *testServer, name string, role store.Role) *browser {
	t.Helper()
	hash, _ := auth.HashPassword("correct horse battery")
	if err := ts.st.CreateUser(serverCtx, name, hash); err != nil {
		t.Fatal(err)
	}
	if err := ts.st.SetRole(serverCtx, name, role); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	ts.srv.ResetLimits()
	b.loginFirst(name, "correct horse battery")
	b.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return b
}

// rolesSetup is a server with one of everything, and what a page can show
// beyond that: runs and jobs of every kind in the states with buttons.
// need are buttons that take more than their route says.
func rolesSetup(t *testing.T) (ts *testServer, x *theirThings, more []string, need map[string]string) {
	t.Helper()
	ts = startServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ts.st.CreateUser(serverCtx, "first", hash)) // so that no other is the last admin
	x = things(t, ts, 1, "acme", 1)
	for k, v := range map[string]string{"vulns": `{"enabled":true}`, "scripts": `{"enabled":true,"all_hosts":true}`, "console": `{"enabled":true,"all_hosts":true}`, "images": `{"enabled":true}`} {
		must(ts.st.SetSetting(serverCtx, k, v))
	}
	ctx := store.AsTenants(context.Background(), 1)
	need = map[string]string{}
	job := func(host, typ string, params map[string]string) {
		id, err := ts.st.QueueJob(serverCtx, host, typ, params, "first")
		must(err)
		more = append(more, "/jobs/"+id)
	}
	enroll := func(name, role string) string {
		tok, _, err := ts.st.CreateEnrollToken(ctx, name, 0, 1, time.Hour, "first")
		must(err)
		c := newAgent(t, ts, ts.ca.RootFingerprint())
		f := testFacts("0.23.0")
		f.Hostname, f.Role, f.MachineID, f.MACs = name, role, name, nil
		_, err = c.Enroll(serverCtx, tok, f)
		must(err)
		more = append(more, "/hosts/"+c.Identity().AgentID)
		return c.Identity().AgentID
	}
	must(ts.st.RevokeAgent(ctx, enroll("old", api.RoleGuest)))
	pending := enroll("pending", api.RolePVENode)
	must(ts.srv.SaveNodeFacts(serverCtx, pending, &api.PVEFacts{CollectedAt: time.Now(), Node: "pending", Version: "8.3.2", Nodes: []api.PVENode{{Name: "pending", Online: true}}}))
	_, err := ts.st.DB().Exec(`UPDATE agents SET console = 'root' WHERE id = ?`, x.host)
	must(err)
	open := &store.ConsoleSession{ID: store.NewID(), AgentID: x.host, Hostname: "acme-web", Account: "root", Admin: "first", State: store.ConsoleOpen, RequestedAt: time.Now()}
	must(ts.st.InsertConsole(ctx, open))
	more = append(more, "/consoles/"+open.ID)
	must(ts.st.SaveDeviceCheck(ctx, x.device, `{"status":"up","reading":{"ports":[{"index":1,"name":"1","admin":true,"up":true}]}}`, false, time.Now(), nil))
	far := &store.Cluster{Tenant: 1, Name: "far", Alone: true, Label: "far", Updates: true, Method: store.MethodToken, URL: "https://192.0.2.9:8006", CreatedAt: time.Now()}
	must(ts.st.AddCluster(ctx, far))
	more = append(more, fmt.Sprintf("/cluster/%d", far.ID), fmt.Sprintf("/cluster/%d/settings", far.ID))
	job(x.node, "pve-precheck", map[string]string{})
	job(x.node, "update-agent", map[string]string{})
	job(x.host, "patch", map[string]string{"scope": "all"})
	scripts, err := ts.st.ListJobs(serverCtx, x.host, 100)
	must(err)
	for _, j := range scripts {
		if j.Type == api.TypeScript || j.Type == "release-precheck" {
			more = append(more, "/jobs/"+j.ID)
		}
	}
	for _, p := range more {
		if id, ok := strings.CutPrefix(p, "/jobs/"); ok {
			j, err := ts.st.GetJob(serverCtx, id)
			must(err)
			switch j.Type {
			case api.TypeScript:
				need["GET "+p], need["POST "+p+"/cancel"] = "scripts", "scripts"
			case "update-agent":
				need["POST "+p+"/cancel"] = "server"
			case "pve-precheck", "release-precheck":
				need["POST "+p+"/cancel"] = "upgrade"
			}
		}
	}
	nodes := nodeGroup(t, ts)
	for _, state := range []string{store.RunRunning, store.RunStopped} {
		r := &store.Run{ID: store.NewID(), Kind: store.RunKindRolling, GroupID: nodes.ID, GroupName: nodes.Name, State: store.RunRunning, Trigger: "manual", CreatedBy: "first", StartedAt: time.Now(), WindowEnd: time.Now().Add(time.Hour)}
		must(ts.st.CreateRun(ctx, r, []store.RunHost{{AgentID: x.node, Hostname: "acme-node", State: "pending"}}))
		must(ts.st.CreateRolling(ctx, &store.Rolling{RunID: r.ID, Cluster: far.ID, Begun: true, Nodes: []string{x.node}, Step: "precheck"}))
		_, err := ts.st.DB().Exec(`UPDATE rolling SET waiting = ? WHERE run_id = ?`, state == store.RunRunning, r.ID)
		must(err)
		_, err = ts.st.DB().Exec(`UPDATE runs SET state = ? WHERE id = ?`, state, r.ID)
		must(err)
		more = append(more, "/runs/"+r.ID)
		need["POST /runs/"+r.ID+"/stop"] = "upgrade"
	}
	for _, tab := range []string{"overview", "health", "inventory", "vulns", "containers", "jobs", "agent"} {
		more = append(more, "/hosts/"+x.host+"?tab="+tab, "/hosts/"+x.node+"?tab="+tab)
	}
	more = append(more, "/policies/1", fmt.Sprintf("/policies/%d", nodes.ID), "/hosts?show=pending", "/users/first")
	need[fmt.Sprintf("POST /policies/%d/run", nodes.ID)] = "upgrade"
	return ts, x, more, need
}

func nodeGroup(t *testing.T, ts *testServer) store.Group {
	t.Helper()
	groups, err := ts.st.ListGroups(store.AsTenants(serverCtx, 1))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(groups, func(g store.Group) bool { return g.Builtin == "pve-nodes" })
	if i < 0 {
		t.Fatal("no group of nodes")
	}
	return groups[i]
}

var (
	tagRE    = regexp.MustCompile(`(?s)<(form|/form|a|button|option|img|script|link)\b((?:[^>"]|"[^"]*")*)>`)
	attrRE   = regexp.MustCompile(`([\w-]+)="([^"]*)"`)
	anyTagRE = regexp.MustCompile(`<(/?)(form|fieldset|section|div|p|span|table|tbody|tr|td|details|dl|a|ul|li|label|select)\b`)
	navRE    = regexp.MustCompile(`(?s)<(nav|header)\b.*?</(nav|header)>`)
)

// buttons are what a page lets somebody do and open, as "METHOD /address",
// each with the right that it takes. The menu and the tabs are apart: they
// lead to the first page of a section that somebody may open.
func buttons(t *testing.T, ts *testServer, more map[string]string, page, body string) (acts, menu map[string]string) {
	t.Helper()
	collect := func(s string) map[string]string {
		out := map[string]string{}
		add := func(method, href, extra string) {
			u, err := url.Parse(html.UnescapeString(href))
			if err != nil || u.Scheme != "" || u.Host != "" || href == "" || strings.HasPrefix(href, "#") {
				return
			}
			path := u.Path
			if own, _, _ := strings.Cut(page, "?"); path == "" || path == own && method == http.MethodGet {
				if method == http.MethodGet {
					return // another part of the same page
				}
				path = own
			}
			pattern, want := ts.srv.RightOf(method, path)
			if want == "" {
				t.Errorf("%s: %s %s leads nowhere", page, method, href)
			}
			if w := more[method+" "+path]; w != "" {
				want = w
			}
			if pattern == "POST /hosts/bulk" || pattern == "POST /hosts/{id}/jobs" {
				switch extra {
				case "update-agent":
					want = "server"
				case "script":
					want = "scripts"
				case "maintenance", "move", "order":
					want = "manage"
				}
			}
			if extra != "" {
				extra = " " + extra
			}
			out[method+" "+path+extra] = want
		}
		method, action := "", ""
		for _, m := range tagRE.FindAllStringSubmatch(s, -1) {
			at := map[string]string{}
			for _, a := range attrRE.FindAllStringSubmatch(m[2], -1) {
				at[a[1]] = a[2]
			}
			switch m[1] {
			case "form":
				method, action = strings.ToUpper(at["method"]), at["action"]
				if method == "" {
					method = "GET"
				}
				add(method, action, "")
			case "/form":
				method, action = "", ""
			case "button":
				if to := at["formaction"]; to != "" {
					add(http.MethodPost, to, "")
				} else if at["name"] == "action" && method != "" {
					add(method, action, at["value"])
				}
			case "a", "link":
				add(http.MethodGet, at["href"], "")
			case "img", "script":
				add(http.MethodGet, at["src"], "")
			}
		}
		return out
	}
	var navs strings.Builder
	for _, n := range navRE.FindAllString(body, -1) {
		navs.WriteString(n)
	}
	return collect(navRE.ReplaceAllString(body, "")), collect(navs.String())
}

// TestPagesByRole opens every page as everybody. Nobody is shown a button or
// a link that their role can't use, and everything it can use is there as on
// the server admin's page.
func TestPagesByRole(t *testing.T) {
	ts, x, pages, need := rolesSetup(t)
	for _, r := range ts.srv.Routes() {
		if p, ok := strings.CutPrefix(r.Pattern, "GET "); ok && r.Right != "open" && r.Right != "pending" && !strings.Contains(p, "/ws") && p != "/{$}" {
			pages = append(pages, strings.NewReplacer("/channels/{id}", "/channels/1", "/rules/{id}", "/rules/1", "/users/{name}", "/users/first").Replace(x.path(t, r.Pattern)))
		}
	}
	slices.Sort(pages)
	pages = slices.Compact(pages)
	logins := map[string]*browser{}
	for _, r := range everyRole {
		logins[r.name] = withRole(t, ts, r.name, r.role)
	}
	seen := map[string]bool{} // which buttons there were to check
	for _, p := range pages {
		path, _, _ := strings.Cut(p, "?")
		_, want := ts.srv.RightOf(http.MethodGet, path)
		if w := need["GET "+path]; w != "" {
			want = w
		}
		code, full := logins["boss"].answer(http.MethodGet, p, nil)
		if code >= 400 && !(code == 404 && strings.HasPrefix(p, "/settings/alerts/")) {
			t.Errorf("%s: %d for a server admin", p, code)
			continue
		}
		all, _ := buttons(t, ts, need, p, full)
		for k := range all {
			seen[k] = true
		}
		for _, r := range everyRole {
			code2, body := code, full
			if r.name != "boss" {
				code2, body = logins[r.name].answer(http.MethodGet, p, nil)
			}
			if allowed := httpd.Gives(r.role, want) || want == "own"; !allowed {
				if code2 != http.StatusForbidden || !strings.Contains(body, "Your account may not do this") {
					t.Errorf("%s as %s: %d", p, r.name, code2)
				}
				continue
			} else if code2 != code {
				t.Errorf("%s as %s: %d, not %d", p, r.name, code2, code)
				continue
			}
			// Hiding a part mustn't leave half a tag pair behind.
			opened := map[string]int{}
			for _, m := range anyTagRE.FindAllStringSubmatch(body, -1) {
				if m[1] == "" {
					opened[m[2]]++
				} else {
					opened[m[2]]--
				}
			}
			for tag, n := range opened {
				if n != 0 {
					t.Errorf("%s as %s: <%s> is opened %+d times more than closed", p, r.name, tag, n)
				}
			}
			acts, menu := buttons(t, ts, need, p, body)
			for k, takes := range acts {
				if takes != "own" && takes != "open" && !httpd.Gives(r.role, takes) {
					t.Errorf("%s shows %s to a %s, who may not (%s)", p, k, r.name, takes)
				}
			}
			for k, takes := range menu {
				if takes != "own" && takes != "open" && !httpd.Gives(r.role, takes) {
					t.Errorf("%s: the menu shows %s to a %s", p, k, r.name)
				}
			}
			for k, takes := range all {
				if _, ok := acts[k]; !ok && httpd.Gives(r.role, takes) {
					t.Errorf("%s doesn't show %s to a %s, who may use it", p, k, r.name)
				}
			}
		}
	}
	// With everything turned off, pages say where to turn it on: only to
	// those who can.
	for _, k := range []string{"vulns", "scripts", "console", "images"} {
		if err := ts.st.SetSetting(serverCtx, k, `{}`); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range pages {
		for _, r := range everyRole {
			code, body := logins[r.name].answer(http.MethodGet, p, nil)
			if code != http.StatusOK {
				continue
			}
			acts, menu := buttons(t, ts, need, p, body)
			for _, m := range []map[string]string{acts, menu} {
				for k, takes := range m {
					if takes != "own" && takes != "open" && !httpd.Gives(r.role, takes) {
						t.Errorf("turned off: %s shows %s to a %s, who may not (%s)", p, k, r.name, takes)
					}
				}
			}
		}
	}
	// What no page here shows isn't checked: say what, and why. The buttons
	// of server admins only are on pages that nobody else can open.
	missing := map[string]string{}
	for _, r := range ts.srv.Routes() {
		if method, p, _ := strings.Cut(r.Pattern, " "); method == http.MethodPost && r.Right != "open" && r.Right != "pending" && r.Right != "server" {
			found := false
			for k := range seen {
				m, path, _ := strings.Cut(k, " ")
				path, _, _ = strings.Cut(path, " ")
				if pat, _ := ts.srv.RightOf(m, path); pat == r.Pattern {
					found = true
				}
			}
			if !found {
				missing[p] = r.Right
			}
		}
	}
	for p, why := range neverShown {
		if _, ok := missing[p]; !ok {
			t.Errorf("%s is on a page after all (%s)", p, why)
		}
		delete(missing, p)
	}
	for p, right := range missing {
		t.Errorf("no page shows the button for %s (%s)", p, right)
	}
}

// neverShown are the buttons that need a state which this test doesn't have.
var neverShown = map[string]string{
	"/hosts/{id}/programs":        "a Windows machine with other programs; TestProgramsByRole",
	"/hosts/{id}/release/upgrade": "a finished precheck; the page is only for those who may",
}

// TestRoutesByRole asks for everything as everybody. It is refused exactly
// if the role lacks the right, and then nothing changes.
func TestRoutesByRole(t *testing.T) {
	ts, x, _, _ := rolesSetup(t)
	fill := strings.NewReplacer("{name}", "first", "{version}", "0.1.0", "{id}", "1")
	for _, r := range everyRole[:len(everyRole)-1] {
		b := withRole(t, ts, r.name, r.role)
		before := rowsOf(t, ts, 1)
		var allowed []string
		for _, a := range ts.srv.Routes() {
			method, _, _ := strings.Cut(a.Pattern, " ")
			if a.Right == "open" || a.Right == "pending" || a.Right == "own" {
				continue
			}
			if httpd.Gives(r.role, a.Right) {
				allowed = append(allowed, a.Pattern)
				continue
			}
			code, body := b.answer(method, fill.Replace(x.path(t, a.Pattern)), x.form(a.Pattern))
			if code != http.StatusForbidden || !strings.Contains(body, "Your account may not do this") {
				t.Errorf("%s as %s: %d", a.Pattern, r.name, code)
			}
		}
		if d := differs(before, rowsOf(t, ts, 1)); len(d) > 0 {
			t.Errorf("refused, but %s changed: %v", r.name, d)
		}
		if len(allowed) == 0 {
			t.Errorf("%s may do nothing", r.name)
		}
		for _, p := range allowed {
			method, path, _ := strings.Cut(p, " ")
			if strings.HasSuffix(path, "/delete") || strings.HasSuffix(path, "/remove") || strings.HasSuffix(path, "/revoke") || strings.HasSuffix(path, "/ws") {
				continue // the others need it; TestRoutesApart presses them
			}
			if code, body := b.answer(method, x.path(t, p), x.form(p)); code == http.StatusForbidden || code >= 500 {
				t.Errorf("%s as %s: %d %.200s", p, r.name, code, body)
			}
		}
	}
}

// TestMoreThanTheRoute: buttons that share a route with harmless ones, but
// take more.
func TestMoreThanTheRoute(t *testing.T) {
	ts, x, pages, _ := rolesSetup(t)
	jobs, runs := map[string]string{}, map[string]string{}
	for _, p := range pages {
		if id, ok := strings.CutPrefix(p, "/jobs/"); ok {
			j, err := ts.st.GetJob(serverCtx, id)
			if err != nil {
				t.Fatal(err)
			}
			jobs[j.Type] = id
		} else if id, ok := strings.CutPrefix(p, "/runs/"); ok {
			r, err := ts.st.GetRun(serverCtx, id)
			if err != nil {
				t.Fatal(err)
			}
			runs[r.State] = id
		}
	}
	if len(jobs) != 5 || len(runs) != 2 {
		t.Fatal(jobs, runs)
	}
	nodeRun := fmt.Sprintf("/policies/%d/run", nodeGroup(t, ts).ID)
	form := func(kv ...string) url.Values {
		f := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			f.Add(kv[i], kv[i+1])
		}
		return f
	}
	for _, r := range everyRole {
		b := withRole(t, ts, r.name, r.role)
		// The admin comes last: these work, and there is nothing left then.
		for _, a := range []struct {
			need, path string
			f          url.Values
		}{
			{"server", "/hosts/" + x.host + "/jobs", form("action", "update-agent")},
			{"server", "/hosts/bulk", form("action", "update-agent", "id", x.host)},
			{"manage", "/hosts/bulk", form("action", "move", "id", x.host, "group_id", x.group)},
			{"manage", "/hosts/bulk", form("action", "order", "id", x.host, "place", "3")},
			{"scripts", "/jobs/" + jobs["script"] + "/cancel", form()},
			{"upgrade", "/jobs/" + jobs["pve-precheck"] + "/cancel", form()},
			{"upgrade", "/jobs/" + jobs["release-precheck"] + "/cancel", form()},
			{"server", "/jobs/" + jobs["update-agent"] + "/cancel", form()},
			{"patch", "/jobs/" + jobs["patch"] + "/cancel", form()},
			{"upgrade", nodeRun, form()},
			{"upgrade", "/runs/" + runs["running"] + "/stop", form()},
		} {
			before := rowsOf(t, ts, 1)
			code, body := b.answer(http.MethodPost, a.path, a.f)
			if ok := httpd.Gives(r.role, a.need); ok != (code != http.StatusForbidden) || code >= 500 {
				t.Errorf("%s %v as %s: %d %.200s", a.path, a.f["action"], r.name, code, body)
			} else if d := differs(before, rowsOf(t, ts, 1)); !ok && len(d) > 0 {
				t.Errorf("%s %v as %s: refused, but %v changed", a.path, a.f["action"], r.name, d)
			}
		}
		// The audit log on a host's page is for those who may see it.
		_, body := b.answer(http.MethodGet, "/hosts/"+x.host+"?tab=jobs", nil)
		_, body2 := b.answer(http.MethodGet, "/hosts/"+x.host, nil)
		if has := strings.Contains(body+body2, "acme-detail") || strings.Contains(body+body2, ">History<"); has != httpd.Gives(r.role, "users") {
			t.Errorf("the history of a host as %s: %t", r.name, has)
		}
	}
	for typ, id := range jobs {
		if j, err := ts.st.GetJob(serverCtx, id); err != nil || j.Status != "canceled" && j.Status != "cancelled" {
			t.Errorf("%s: %v %v", typ, j.Status, err)
		}
	}
}

// TestProgramsByRole: the other programs of a Windows machine are for all to
// see, and for those who patch to update.
func TestProgramsByRole(t *testing.T) {
	w := newWin(t)
	w.scan(program("Mozilla.Firefox", "2.0"))
	for _, r := range everyRole {
		b := withRole(t, w.ts, r.name, r.role)
		_, body := b.answer(http.MethodGet, "/hosts/"+w.a.id, nil)
		if !strings.Contains(body, "Mozilla.Firefox") {
			t.Errorf("%s doesn't see the program", r.name)
		}
		button := strings.Contains(body, `action="/hosts/`+w.a.id+`/programs"`)
		boxes := strings.Contains(body, `name="program"`)
		if may := httpd.Gives(r.role, "patch"); button != may || boxes != may {
			t.Errorf("%s: button %t, boxes %t", r.name, button, boxes)
		}
	}
}

// TestRoleChange: who gets which role by the Users page, and what comes with
// a change.
func TestRoleChange(t *testing.T) {
	needsServer(t, "users")
	ts, b := m9Setup(t) // logged in as admin
	text := func(name string) string {
		t.Helper()
		u, err := ts.st.GetUserRoles(serverCtx, name)
		if err != nil {
			t.Fatal(err)
		}
		return httpd.RoleText(u.Roles)
	}
	set := func(name string, f url.Values, code bool) string {
		t.Helper()
		if code {
			_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
			ts.srv.ResetLimits()
			f.Set("code", b.code())
		}
		r, _ := b.post("/users/"+name+"/role", f)
		return flashOf(r)
	}
	ann := withRole(t, ts, "ann", store.Role{Tenant: 1, Name: store.RoleViewer})
	if code, _ := ann.answer(http.MethodGet, "/enroll", nil); code != http.StatusForbidden {
		t.Errorf("a viewer on the enroll page: %d", code)
	}
	alerts := func() int { return count(t, ts, "alerts WHERE type = 'admin-change'") }
	was := alerts()

	// Refused: without a code, with nonsense, for oneself.
	for _, x := range []struct {
		name, want string
		f          url.Values
		code       bool
	}{
		{"ann", "code", url.Values{"role": {"manager"}}, false},
		{"ann", "Choose a role", url.Values{"role": {"owner"}}, true},
		{"ann", "Choose a role", url.Values{}, true},
		{"ann", "can't be ticked", url.Values{"role": {"viewer"}, "console": {"1"}}, true},
		{"ann", "No changes", url.Values{"role": {"viewer"}}, true},
		{"admin", "your own role", url.Values{"role": {"manager"}}, true},
	} {
		if f := set(x.name, x.f, x.code); !strings.Contains(f, x.want) {
			t.Errorf("%s %v: %q", x.name, x.f, f)
		}
	}
	if r, _ := b.post("/users/nobody/role", url.Values{"role": {"viewer"}}); r.StatusCode != http.StatusNotFound {
		t.Errorf("nobody: %d", r.StatusCode)
	}
	if text("ann") != "Viewer" || text("admin") != "Server admin" || alerts() != was {
		t.Fatalf("something changed: %s, %s, %d alerts", text("ann"), text("admin"), alerts()-was)
	}

	// It counts from the next request on, in a session that is open.
	if f := set("ann", url.Values{"role": {"manager"}, "scripts": {"1"}}, true); !strings.Contains(f, "ann is now: Manager + scripts") {
		t.Errorf("%q", f)
	}
	if code, _ := ann.answer(http.MethodGet, "/enroll", nil); code != http.StatusOK {
		t.Errorf("a manager on the enroll page: %d", code)
	}
	if code, _ := ann.answer(http.MethodGet, "/consoles", nil); code != http.StatusForbidden {
		t.Errorf("consoles without the tick: %d", code)
	}
	if alerts() != was+1 || count(t, ts, `audit WHERE action = 'user.role' AND actor = 'admin' AND detail LIKE '%user=ann%Viewer%Manager + scripts%'`) != 1 {
		t.Errorf("%d alerts, or no audit entry", alerts()-was)
	}

	// An admin's own links end when they are an admin no more. The extras
	// aren't kept for one who gets all rights and loses them again.
	if f := set("ann", url.Values{"role": {"admin"}, "console": {"1"}}, true); !strings.Contains(f, "ann is now: Server admin.") {
		t.Errorf("%q", f)
	}
	if r, _ := ann.answer(http.MethodPost, "/users/links", url.Values{"kind": {"new-user"}, "username": {"backdoor"}, "role": {"admin"}}); r != http.StatusOK {
		t.Fatalf("a link by the new admin: %d", r)
	}
	if n := count(t, ts, "setup_links WHERE username = 'backdoor' AND role = 'admin'"); n != 1 {
		t.Fatalf("%d links", n)
	}
	if f := set("ann", url.Values{"role": {"technician"}}, true); !strings.Contains(f, "ann is now: Technician.") {
		t.Errorf("%q", f)
	}
	if n := count(t, ts, "setup_links WHERE username = 'backdoor'"); n != 0 {
		t.Error("the link of a former admin is still there")
	}
	if code, _ := ann.answer(http.MethodGet, "/users", nil); code != http.StatusForbidden {
		t.Errorf("a former admin on the users page: %d", code)
	}

	// A link gives the role that was chosen, whatever the form says later.
	_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
	_, body := b.post("/users/links", url.Values{"kind": {"new-user"}, "username": {"bob"}, "role": {"technician"}, "console": {"1"}, "code": {b.code()}})
	link := html.UnescapeString(between(body, `<pre class="copy">`, `</pre>`))
	i := strings.Index(link, "/setup/")
	if i < 0 {
		t.Fatalf("no link: %.300s", body)
	}
	n := newBrowser(t, ts)
	n.post(link[i:], url.Values{"password": {"correct horse battery"}, "password2": {"correct horse battery"}, "role": {"admin"}, "scripts": {"1"}})
	if text("bob") != "Technician + consoles" {
		t.Errorf("bob is %s", text("bob"))
	}
	// Without a role there is no link.
	_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
	if r, body := b.post("/users/links", url.Values{"kind": {"new-user"}, "username": {"eve"}, "code": {b.code()}}); r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Choose a role") {
		t.Errorf("a link without a role: %d", r.StatusCode)
	}
	// The pages say it.
	_, body = b.get("/users")
	body = html.UnescapeString(body)
	for _, w := range []string{"Technician + consoles", "Server admin", `href="/users/bob"`} {
		if !strings.Contains(body, w) {
			t.Errorf("the users page lacks %q", w)
		}
	}
	if _, body = b.get("/users/admin"); strings.Contains(body, "/users/admin/role") || strings.Contains(body, "/users/admin/delete") {
		t.Error("one's own page has the forms")
	}
	if _, body = ann.answer(http.MethodGet, "/account", nil); !strings.Contains(body, "Technician") {
		t.Error("the account page doesn't say the role")
	}
}

// TestRoleEndsConsole: taking the tick away ends the console that is open.
func TestRoleEndsConsole(t *testing.T) {
	e := setupM15(t, false)
	hash, _ := auth.HashPassword("correct horse battery")
	if err := e.ts.st.CreateUser(serverCtx, "second", hash); err != nil {
		t.Fatal(err)
	}
	set := func(x store.Role) {
		t.Helper()
		if err := e.ts.st.SetRole(serverCtx, "admin", x); err != nil {
			t.Fatal(err)
		}
	}
	set(store.Role{Tenant: 1, Name: store.RoleTechnician, Console: true})
	tm := e.open()
	tm.until("opened by admin")
	set(store.Role{Tenant: 1, Name: store.RoleTechnician})
	if why := tm.until(""); !strings.Contains(why, "may no longer open consoles") {
		t.Errorf("ended: %q", why)
	}
}
