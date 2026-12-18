package httpd_test

// Milestone 10: tests for fixes from the security audit
// (docs/security-audit.md). F1 is covered in TestAgentLifecycle, F2 in the
// agent's pvenode package.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// F3: an agent's role is its own claim. A guest that says it is a Proxmox
// node must not get its cluster facts used until an admin confirms it.
func TestNodeRoleNeedsConfirmation(t *testing.T) {
	e := setupM4(t)
	ctx := context.Background()
	ts := e.ts

	f := facts.Collect("test")
	f.Role = api.RolePVENode
	fake := &api.PVEFacts{CollectedAt: time.Now(), Node: "pve-evil", Version: "8.3.2",
		Nodes:  []api.PVENode{{Name: "pve-evil", Online: true}},
		Guests: []api.PVEVM{{VMID: 999, Type: "qemu", Name: "planted-guest", Node: "pve-evil", Status: "running"}}}
	if _, err := e.c.CheckinPVE(ctx, f, fake); err != nil {
		t.Fatal(err)
	}

	_, body := e.b.get("/cluster")
	if !strings.Contains(body, "Node agents waiting for confirmation") || !strings.Contains(body, "pve-evil") {
		t.Fatal("cluster page does not list the unconfirmed node agent")
	}
	if strings.Contains(body, "planted-guest") {
		t.Fatal("facts from an unconfirmed node agent were used")
	}
	if nf, _ := ts.st.ListNodeFacts(ctx); len(nf) != 0 {
		t.Fatalf("unconfirmed node facts listed: %d", len(nf))
	}
	var gid int64
	groups, _ := ts.st.ListGroups(ctx)
	for _, g := range groups {
		if g.Builtin == "pve-nodes" {
			gid = g.ID
		}
	}
	// The agent stays in its group (default): put it in the node group to
	// show a rolling update still ignores it.
	_ = ts.st.SetAgentGroup(ctx, e.id, gid)
	r, _ := e.b.post(fmt.Sprintf("/policies/%d/run", gid), url.Values{})
	if f := flashOf(r); !strings.Contains(f, "no Proxmox node agent has reported") {
		t.Fatalf("rolling update with only an unconfirmed node: %q", f)
	}

	// The admin confirms it: now its facts count.
	r, _ = e.b.post("/cluster/"+e.id+"/confirm", url.Values{})
	if f := flashOf(r); !strings.HasPrefix(f, "Node agent confirmed") {
		t.Fatalf("confirm: %q", f)
	}
	if _, body = e.b.get("/cluster"); !strings.Contains(body, "planted-guest") || strings.Contains(body, "waiting for confirmation") {
		t.Fatal("confirmed node agent's facts not used")
	}
	_, audit := e.b.get("/audit")
	if !strings.Contains(audit, "node.confirm") {
		t.Error("no node.confirm audit entry")
	}

	// Reporting another role drops the confirmation; claiming the node
	// role again needs a new one.
	f.Role = api.RoleGuest
	if _, err := e.c.Checkin(ctx, f); err != nil {
		t.Fatal(err)
	}
	f.Role = api.RolePVENode
	if _, err := e.c.CheckinPVE(ctx, f, fake); err != nil {
		t.Fatal(err)
	}
	if a, _ := ts.st.GetAgent(ctx, e.id); !a.PVEConfirmedAt.IsZero() {
		t.Fatal("confirmation survived a role change")
	}
	if nf, _ := ts.st.ListNodeFacts(ctx); len(nf) != 0 {
		t.Fatal("facts used after the role changed")
	}

	// A guest cannot be confirmed as a node.
	f.Role = api.RoleGuest
	_, _ = e.c.Checkin(ctx, f)
	if r, _ = e.b.post("/cluster/"+e.id+"/confirm", url.Values{}); !strings.Contains(flashOf(r), "not an agent reporting") {
		t.Fatalf("guest confirmed as a node: %q", flashOf(r))
	}
}

// F5: GitHub downloads do not follow a redirect to plain HTTP.
func TestGitHubRedirectsHTTPSOnly(t *testing.T) {
	req := func(u string) *http.Request { r, _ := http.NewRequest(http.MethodGet, u, nil); return r }
	if err := httpd.HTTPSRedirectsOnly(req("http://example.invalid/a"), []*http.Request{req("https://example.invalid/")}); err == nil {
		t.Error("redirect to http allowed")
	}
	if err := httpd.HTTPSRedirectsOnly(req("https://objects.example.invalid/a"), []*http.Request{req("https://example.invalid/")}); err != nil {
		t.Errorf("redirect to https refused: %v", err)
	}
}

// F6: the post-login redirect stays on this site, including tricks that
// browsers turn into "//host".
func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/hosts/abc":           "/hosts/abc",
		"/jobs?status=open":    "/jobs?status=open",
		"//evil.example":       "/hosts",
		"/\\evil.example":      "/hosts",
		"/\t/evil.example":     "/hosts",
		"/\n/evil.example":     "/hosts",
		"/\r\n/evil.example":   "/hosts",
		"/ /evil.example":      "/hosts",
		"https://evil.example": "/hosts",
		"evil.example":         "/hosts",
		"/login/totp":          "/hosts",
		"":                     "/hosts",
	} {
		if got := httpd.SafeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// F8: TLS 1.2 on the admin listener offers forward-secret AEAD suites only,
// and static files have no directory listing.
func TestAdminTLSAndStatic(t *testing.T) {
	e := setupM4(t)
	for _, id := range e.ts.srv.AdminTLSConfig().CipherSuites {
		name := tls.CipherSuiteName(id)
		if !strings.HasPrefix(name, "TLS_ECDHE_") || !(strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20")) {
			t.Errorf("admin TLS 1.2 offers %s", name)
		}
	}
	if len(e.ts.srv.AdminTLSConfig().CipherSuites) == 0 {
		t.Error("admin TLS uses Go's default suites (with CBC-SHA1)")
	}
	if r, _ := e.b.get("/static/"); r.StatusCode != http.StatusNotFound {
		t.Errorf("/static/ listing: %d", r.StatusCode)
	}
	if r, _ := e.b.get("/static/app.js"); r.StatusCode != http.StatusOK {
		t.Errorf("/static/app.js: %d", r.StatusCode)
	}
}

// Audit round 2: whatever safeNext returns, a browser must read it as a
// path on this site. Browsers drop tabs and newlines and read "\" as "/".
func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/hosts", "//x", "/\t/x", "/\\x", "/%09/x", "/a?b=//c", "https://x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := httpd.SafeNext(in)
		b := strings.Map(func(r rune) rune {
			switch r {
			case '\t', '\n', '\r':
				return -1
			case '\\':
				return '/'
			}
			return r
		}, strings.TrimLeft(out, "\x00 \t\n\r\f"))
		if !strings.HasPrefix(b, "/") || strings.HasPrefix(b, "//") {
			t.Fatalf("safeNext(%q) = %q, which a browser reads as %q", in, out, b)
		}
		if u, err := url.Parse(b); err != nil || u.Host != "" || u.Scheme != "" {
			t.Fatalf("safeNext(%q) = %q leaves the site", in, out)
		}
	})
}

// F10: a panic in a background pass is logged and the loop goes on.
func TestBackgroundPanicRecovered(t *testing.T) {
	ts := startServer(t)
	ran := false
	ts.srv.Safely("test", func() { panic("boom") })
	ts.srv.Safely("test", func() { ran = true })
	if !ran {
		t.Fatal("the loop did not go on after a panic")
	}
}

// After a reboot the agent scans again at once, so the reboot flag from the
// scan before the reboot clears within a check-in, not at the next
// scheduled scan hours later. A plain agent restart does not rescan.
func TestRescanAfterBoot(t *testing.T) {
	e := setupM4(t)
	ctx := context.Background()
	e.fake.mu.Lock()
	e.fake.reboot = true
	e.fake.mu.Unlock()
	e.boot = time.Now().Add(-24 * time.Hour)
	e.ag = e.newAgent(t)
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	first, err := e.ts.st.GetScan(ctx, e.id)
	if err != nil || !first.RebootRequired {
		t.Fatalf("first scan: %v %+v", err, first)
	}
	time.Sleep(1100 * time.Millisecond) // scan times are kept in whole seconds

	// The agent restarts without a reboot (say, after a self-update): the
	// scan is still current; no rescan.
	e.fake.mu.Lock()
	e.fake.reboot = false
	e.fake.mu.Unlock()
	e.ag = e.newAgent(t)
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.ts.st.GetScan(ctx, e.id); !s.RebootRequired || !s.ScannedAt.Equal(first.ScannedAt) {
		t.Fatalf("rescanned without a reboot: %+v", s)
	}

	// The machine reboots: the scan predates the boot, so the agent scans
	// again and the flag clears.
	e.boot = time.Now()
	time.Sleep(1100 * time.Millisecond)
	e.ag = e.newAgent(t)
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := e.ts.st.GetScan(ctx, e.id)
	if after.RebootRequired || !after.ScannedAt.After(first.ScannedAt) {
		t.Fatalf("no rescan after the reboot: %+v", after)
	}

	// Only once per boot: later rounds and restarts wait for the interval.
	time.Sleep(1100 * time.Millisecond)
	_ = e.ag.RunOnce(ctx)
	e.ag = e.newAgent(t)
	_ = e.ag.RunOnce(ctx)
	if s, _ := e.ts.st.GetScan(ctx, e.id); !s.ScannedAt.Equal(after.ScannedAt) {
		t.Fatalf("scanned again in the same boot: %v then %v", after.ScannedAt, s.ScannedAt)
	}
}

// Only a revoked host can be deleted, never while it is in a running run;
// deleting removes its history but keeps its certificates revoked and its
// audit entries.
func TestDeleteRevokedHost(t *testing.T) {
	e := setupM4(t)
	ctx := context.Background()
	if err := e.ag.RunOnce(ctx); err != nil { // facts and a scan
		t.Fatal(err)
	}
	e.action(t, "scan")
	_ = e.ag.RunOnce(ctx)
	del := func() string {
		t.Helper()
		r, _ := e.b.post("/hosts/"+e.id+"/delete", url.Values{})
		return flashOf(r)
	}

	// Not revoked: refused, no button.
	if _, body := e.b.get("/hosts/" + e.id); strings.Contains(body, "Delete host") {
		t.Fatal("delete button on an active host")
	}
	if f := del(); !strings.Contains(f, "Only a revoked host") {
		t.Fatalf("active host: %q", f)
	}
	a, err := e.ts.st.GetAgent(ctx, e.id)
	if err != nil {
		t.Fatal(err)
	}

	r, _ := e.b.post("/hosts/"+e.id+"/revoke", url.Values{})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", r.StatusCode)
	}
	if _, body := e.b.get("/hosts/" + e.id); !strings.Contains(body, "Delete host") || !strings.Contains(body, "/hosts/"+e.id+"/delete") {
		t.Fatal("no delete button on a revoked host")
	}

	// In a running run: refused until the run ends.
	run := &store.Run{GroupName: "Default", Trigger: "manual", CreatedBy: "test", StartedAt: time.Now(), WindowEnd: time.Now().Add(time.Hour)}
	if err := e.ts.st.CreateRun(ctx, run, []store.RunHost{{AgentID: e.id, Hostname: a.Hostname, State: store.HostPending}}); err != nil {
		t.Fatal(err)
	}
	if f := del(); !strings.Contains(f, "running patch run or rollout") {
		t.Fatalf("in a run: %q", f)
	}
	_ = e.ts.st.FinishRun(ctx, run.ID, store.RunDone, "")

	// With a wrong CSRF token: refused.
	if r, _ := e.b.post("/hosts/"+e.id+"/delete", url.Values{"csrf": {"wrong"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf: %d", r.StatusCode)
	}

	if f := del(); !strings.Contains(f, "Deleted "+a.Hostname+" ("+e.id+")") {
		t.Fatalf("delete: %q", f)
	}
	if _, err := e.ts.st.GetAgent(ctx, e.id); err != store.ErrNotFound {
		t.Fatalf("agent still there: %v", err)
	}
	if _, err := e.ts.st.GetScan(ctx, e.id); err != store.ErrNotFound {
		t.Fatalf("scan left behind: %v", err)
	}
	if js, _ := e.ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: e.id}, 10); len(js) != 0 {
		t.Fatalf("jobs left behind: %d", len(js))
	}
	if hs, _ := e.ts.st.RunHosts(ctx, run.ID); len(hs) != 0 {
		t.Fatalf("run rows left behind: %d", len(hs))
	}
	if rev, _ := e.ts.st.SerialRevoked(ctx, a.CertSerial); !rev {
		t.Fatal("certificate no longer revoked")
	}
	au, _ := e.ts.st.ListAudit(ctx, e.id, 20)
	var acts []string
	for _, x := range au {
		acts = append(acts, x.Action)
	}
	if !strings.Contains(strings.Join(acts, " "), "host.delete") || !strings.Contains(strings.Join(acts, " "), "agent.revoke") {
		t.Fatalf("audit: %v", acts)
	}
	if r, _ := e.b.get("/hosts/" + e.id); r.StatusCode != http.StatusNotFound {
		t.Fatalf("host page after delete: %d", r.StatusCode)
	}
	if f := del(); f != "" {
		t.Fatalf("second delete: %q", f)
	}
	// The agent itself still cannot get in.
	if err := e.ag.RunOnce(ctx); err == nil {
		t.Fatal("deleted agent checked in")
	}
}
