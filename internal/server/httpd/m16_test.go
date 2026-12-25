package httpd_test

// Milestones 16, 20 and 21: host health, inventory and saved scripts.

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
)

func freshCode(t *testing.T, ts *testServer, b *browser) string {
	t.Helper()
	_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
	c, _ := auth.TOTPCode(b.secret, auth.TOTPStep(time.Now()))
	return c
}

func alertsOf(t *testing.T, ts *testServer, typ string) []string {
	t.Helper()
	rows, err := ts.st.DB().Query(`SELECT title FROM alerts WHERE type = ? ORDER BY id`, typ)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// A real agent runs saved scripts only where both its own config and the
// server allow it, and a run takes an authenticator code.
func TestSavedScripts(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "x", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("0.16.0")); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	cfg := agentCfgs[c]
	newAg := func() *agent.Agent {
		ag, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "0.16.0",
			agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return &aptSim{}, nil }),
			agent.WithFacts(func(f *api.Facts) { f.Hostname, f.OSID = "scripthost", "debian" }))
		if err != nil {
			t.Fatal(err)
		}
		return ag
	}
	ag := newAg()
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if a, _ := ts.st.GetAgent(ctx, id); a.ScriptsMode != api.ScriptsAuto {
		t.Fatalf("scripts mode %q", a.ScriptsMode)
	}
	// The script.
	r, body := b.post("/scripts/new", url.Values{"name": {"hello"}, "lang": {"sh"}, "timeout_min": {"1"},
		"body": {"echo \"hi from $MINIRMM_SCRIPT\"\r\necho '<b>'\nexit 3\n"}})
	if !strings.HasPrefix(r.Request.URL.Path, "/scripts/") || flashOf(r) != "Saved." {
		t.Fatalf("save: %s %s", r.Request.URL, between(body, `class="flash error">`, "<"))
	}
	page := r.Request.URL.Path
	if _, body := b.post("/scripts/new", url.Values{"name": {"HELLO"}, "lang": {"sh"}, "timeout_min": {"1"}, "body": {"x"}}); !strings.Contains(body, "Another script has that name") {
		t.Error("duplicate name allowed")
	}
	run := func(code string) (string, string) {
		t.Helper()
		r, _ := b.post(page+"/run", url.Values{"id": {id}, "code": {code}})
		return r.Request.URL.Path, flashOf(r)
	}
	// Scripts are off on the server.
	if _, f := run(freshCode(t, ts, b)); !strings.Contains(f, "turned off on the server") {
		t.Errorf("off: %s", f)
	}
	set := func(v url.Values) string {
		t.Helper()
		v.Set("code", freshCode(t, ts, b))
		r, body := b.post("/settings/scripts", v)
		return flashOf(r) + between(body, `class="flash error">`, "<")
	}
	if f := set(url.Values{"enabled": {"on"}, "alert": {"on"}}); !strings.HasPrefix(f, "Saved.No alert rule sends") {
		t.Fatal(f)
	}
	// The host leaves it to the server, which doesn't allow all hosts.
	if _, f := run(freshCode(t, ts, b)); !strings.Contains(f, "Not run") || !strings.Contains(f, "leaves it to the server") {
		t.Errorf("auto without all hosts: %s", f)
	}
	if f := set(url.Values{"enabled": {"on"}, "all_hosts": {"on"}, "alert": {"on"}}); !strings.HasPrefix(f, "Saved.") {
		t.Fatal(f)
	}
	if _, f := run("000000"); !strings.Contains(f, "Wrong or already used") {
		t.Errorf("wrong code: %s", f)
	}
	path, f := run(freshCode(t, ts, b))
	if !strings.HasPrefix(path, "/scripts/runs/") || f != "Queued on 1 host." {
		t.Fatalf("run: %s %s", path, f)
	}
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	_, body = b.get(path)
	for _, w := range []string{"script: hello", ">failed<", "&lt;b&gt;", "scripthost"} {
		if !strings.Contains(body, w) {
			t.Errorf("run page lacks %q", w)
		}
	}
	js, _ := ts.st.ScriptRunJobs(ctx, strings.TrimPrefix(path, "/scripts/runs/"))
	for i := range js {
		js[i], _ = ts.st.GetJob(ctx, js[i].ID) // lists have no output
	}
	if len(js) != 1 || js[0].Status != api.JobFailed || !strings.Contains(js[0].Output, "hi from hello") || !strings.Contains(js[0].Output, "exit code 3") {
		t.Fatalf("job: %+v", js)
	}
	if a := alertsOf(t, ts, "script-run"); len(a) != 1 || !strings.Contains(a[0], `"hello" started by admin on 1 host`) {
		t.Errorf("run alerts %q", a)
	}
	if a := alertsOf(t, ts, "script-settings"); len(a) != 2 {
		t.Errorf("settings alerts %q", a)
	}
	// A PowerShell script isn't sent to Linux.
	r, _ = b.post("/scripts/new", url.Values{"name": {"ps"}, "lang": {"powershell"}, "timeout_min": {"1"}, "body": {"Get-Date"}})
	if r2, _ := b.post(r.Request.URL.Path+"/run", url.Values{"id": {id}, "code": {freshCode(t, ts, b)}}); !strings.Contains(flashOf(r2), "PowerShell script runs on Windows only") {
		t.Errorf("powershell on linux: %s", flashOf(r2))
	}
	// From the hosts list.
	r, body = b.post("/hosts/bulk", url.Values{"action": {"script"}, "id": {id}})
	if r.Request.URL.Path != "/scripts" || !strings.Contains(body, "Choose a script to run on the 1 host you selected") || !strings.Contains(body, "?id="+id) {
		t.Errorf("bulk: %s", r.Request.URL)
	}
	// The host says off: the server refuses, and so would the agent.
	off := false
	cfg.Scripts.Enabled = &off
	ag = newAg()
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, f := run(freshCode(t, ts, b)); !strings.Contains(f, "turned off on the host") {
		t.Errorf("host off: %s", f)
	}
	jid, _ := ts.st.QueueJob(ctx, id, api.TypeScript, map[string]string{api.ParamScriptLang: "sh", api.ParamScriptBody: "touch /tmp/minirmm-should-not-exist"}, "test")
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if j, _ := ts.st.GetJob(ctx, jid); j.Status != api.JobFailed || !strings.Contains(j.Output, "off in this host's config") {
		t.Errorf("agent ran a script against its config: %s %s", j.Status, j.Output)
	}
	// The host says on: a script that runs too long is stopped, with the
	// processes it started.
	on := true
	cfg.Scripts.Enabled = &on
	ag = newAg()
	pidFile := t.TempDir() + "/pid"
	jid, _ = ts.st.QueueJob(ctx, id, api.TypeScript, map[string]string{api.ParamScriptLang: "sh", api.ParamTimeoutSec: "1",
		api.ParamScriptBody: "sleep 300 &\necho $! > " + pidFile + "\necho started\nwait\n"}, "test")
	start := time.Now()
	if err := ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("the timeout took %s", took)
	}
	if j, _ := ts.st.GetJob(ctx, jid); j.Status != api.JobFailed || !strings.Contains(j.Output, "started") || !strings.Contains(j.Output, "longer than its 1s timeout") {
		t.Errorf("timeout: %s %q", j.Status, j.Output)
	}
	if b, err := os.ReadFile(pidFile); err == nil {
		time.Sleep(200 * time.Millisecond)
		if _, err := os.Stat("/proc/" + strings.TrimSpace(string(b))); err == nil {
			st, _ := os.ReadFile("/proc/" + strings.TrimSpace(string(b)) + "/stat")
			if !strings.Contains(string(st), ") Z ") {
				t.Errorf("the script's child %s outlived it", b)
			}
		}
	} else {
		t.Error(err)
	}
	if ents, _ := os.ReadDir(cfg.StateDir + "/scripts"); len(ents) != 0 {
		t.Errorf("script files left: %v", ents)
	}
	// The settings page and the audit log.
	if _, body := b.get("/settings/scripts"); !strings.Contains(between(body, "Hosts that allow scripts", "</section>"), "scripthost</a>") {
		t.Error("settings page")
	}
	var n int
	_ = ts.st.DB().QueryRow(`SELECT count(*) FROM audit WHERE action IN ('script.run', 'script.refused', 'script.save', 'script.settings')`).Scan(&n)
	if n < 6 {
		t.Errorf("%d audit entries", n)
	}
}

func TestHostHealth(t *testing.T) {
	t.Cleanup(httpd.SetServiceAfter(0))
	ts, b := m9Setup(t)
	ctx := context.Background()
	a := newFakeAgent(t, ts, "busy", "0.16.0", api.RoleGuest, "02:00:00:00:16:01")
	old := newFakeAgent(t, ts, "oldie", "0.12.2", api.RoleGuest, "02:00:00:00:16:02")
	a.f.Container, a.f.OSID, a.f.CPUs, a.f.Load5, a.f.ScriptsMode = false, "debian", 2, 9, api.ScriptsAuto
	a.f.MemTotalKB, a.f.MemAvailKB = 1000, 500
	a.f.Disks = []api.DiskUse{{Mount: "/", FS: "ext4", TotalKB: 100, AvailKB: 5}, {Mount: "/data", FS: "xfs", TotalKB: 100, AvailKB: 50}}
	a.f.ServicesKnown, a.f.FailedServices = true, []string{"nginx.service", "ModemManager.service"}
	a.f.SMART = &api.SMARTReport{At: time.Now(), Disks: []api.SMARTDisk{{Device: "/dev/sda", Model: "Old disk", Serial: "S1", Passed: false, WearPct: -1}}}
	a.checkin()
	old.f.CPUs, old.f.Disks, old.f.MemTotalKB, old.f.MemAvailKB = 0, nil, 1000, 10
	old.checkin()
	_, _ = ts.st.DB().Exec(`DELETE FROM agent_health WHERE agent_id = ?`, old.id) // its enrollment had today's facts
	r, _ := b.post("/settings/health", url.Values{"enabled": {"on"}, "disk_pct": {"90"}, "mem_pct": {"95"}, "load_per_cpu": {"2"}, "sustain_min": {"0"}, "services": {"on"}, "smart": {"on"}})
	if !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
	b.post("/hosts/"+a.id+"/health-ignore", url.Values{"ignore": {"ModemManager.service\n"}})
	now := time.Now()
	ts.srv.AlertsOnce(ctx, now)
	got := strings.Join(alertsOf(t, ts, "host-health"), "\n")
	for _, w := range []string{"busy: disk / is 95% full", "busy: load is 9.0 over 5 minutes on 2 CPUs", "busy: service nginx.service failed",
		"busy: disk /dev/sda (Old disk) fails its SMART self-assessment", "oldie: memory is 99% used"} {
		if !strings.Contains(got, w) {
			t.Errorf("no alert %q in\n%s", w, got)
		}
	}
	if strings.Contains(got, "ModemManager") || strings.Contains(got, "/data") || strings.Count(got, "\n") != 4 {
		t.Errorf("alerts:\n%s", got)
	}
	ts.srv.AlertsOnce(ctx, now.Add(time.Minute)) // nothing new
	if n := len(alertsOf(t, ts, "host-health")); n != 5 {
		t.Errorf("%d alerts after a second pass", n)
	}
	_, body := b.get("/hosts/" + a.id)
	if !strings.Contains(body, "Disk / is 95% full") || !strings.Contains(body, "?tab=health") {
		t.Error("no notice on the overview")
	}
	_, body = b.get("/hosts/" + a.id + "?tab=health")
	for _, w := range []string{"nginx.service", "ModemManager.service <span class=\"muted\">(ignored)", "failing", "Memory used", "Disk /data used"} {
		if !strings.Contains(body, w) {
			t.Errorf("health tab lacks %q", w)
		}
	}
	_, body = b.get("/hosts/" + old.id + "?tab=health")
	if !strings.Contains(body, "reports only its main disk") {
		t.Error("old agent's health tab")
	}
	// Fixed: the all-clear.
	a.f.Disks[0].AvailKB, a.f.FailedServices, a.f.Load5 = 50, nil, 0.5
	a.checkin()
	ts.srv.AlertsOnce(ctx, now.Add(2*time.Minute))
	ok := strings.Join(alertsOf(t, ts, "host-health-ok"), "\n")
	for _, w := range []string{"busy: resolved: disk / is 95% full", "busy: resolved: service nginx.service failed", "busy: resolved: load"} {
		if !strings.Contains(ok, w) {
			t.Errorf("no all-clear %q in\n%s", w, ok)
		}
	}
	if strings.Contains(ok, "SMART") {
		t.Error("SMART resolved itself")
	}
	// Turned off: open problems end quietly.
	r, _ = b.post("/settings/health", url.Values{"disk_pct": {"90"}, "mem_pct": {"95"}, "load_per_cpu": {"2"}, "sustain_min": {"15"}})
	ts.srv.AlertsOnce(ctx, now.Add(3*time.Minute))
	if n := len(alertsOf(t, ts, "host-health-ok")); n != 3 {
		t.Errorf("%d all-clears after turning it off", n)
	}
	var states int
	_ = ts.st.DB().QueryRow(`SELECT count(*) FROM alert_state WHERE key LIKE 'health:%'`).Scan(&states)
	if states != 0 {
		t.Errorf("%d health states left", states)
	}
}

func TestInventory(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	a := newFakeAgent(t, ts, "invhost", "0.16.0", api.RoleGuest, "02:00:00:00:20:01")
	a.f.ScriptsMode = api.ScriptsAuto
	a.checkin()
	inv := &api.Inventory{CollectedAt: time.Now(), Manager: "dpkg",
		Hardware: api.Hardware{Vendor: "Dell Inc.", Model: "OptiPlex 7070", Serial: "ABC123", CPU: "Intel i5", Cores: 6, MemoryKB: 16 << 20,
			Disks: []api.HWDisk{{Name: "sda", Model: "Samsung 870", Serial: "S6PX", Bytes: 1 << 40}}},
		Software: []api.Software{{Name: "openssl", Version: "3.5.1-1"}, {Name: "<script>alert(1)</script>", Version: "1"}, {Name: "100%_sure", Version: "2"}}}
	if err := a.c.SendInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	i1, err := ts.st.GetInventory(ctx, a.id)
	if err != nil || i1.SoftwareN != 3 || i1.Hardware.Serial != "ABC123" {
		t.Fatalf("%+v %v", i1, err)
	}
	time.Sleep(1100 * time.Millisecond)
	inv.CollectedAt = time.Now()
	_ = a.c.SendInventory(ctx, inv)
	if i2, _ := ts.st.GetInventory(ctx, a.id); !i2.ChangedAt.Equal(i1.ChangedAt) || !i2.CollectedAt.After(i1.CollectedAt) {
		t.Error("an unchanged inventory moved its change date, or not its collection date")
	}
	for q, want := range map[string]string{"abc123": "OptiPlex 7070", "OPENSSL": "3.5.1-1", "s6px": "invhost", "100%": "100%_sure", "_s": "100%_sure"} {
		_, body := b.get("/inventory?q=" + url.QueryEscape(q))
		if !strings.Contains(body, want) {
			t.Errorf("search %q lacks %q", q, want)
		}
	}
	if _, body := b.get("/inventory?q=_"); strings.Contains(body, "openssl") {
		t.Error("LIKE wildcards not escaped")
	}
	_, body := b.get("/hosts/" + a.id + "?tab=inventory")
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "Samsung 870") {
		t.Error("inventory tab")
	}
	r, _ := b.post("/hosts/"+a.id+"/inventory", url.Values{})
	if !strings.HasPrefix(flashOf(r), "Inventory requested") {
		t.Errorf("refresh: %s", flashOf(r))
	}
	if r, _ := b.post("/hosts/"+a.id+"/inventory", url.Values{}); !strings.Contains(flashOf(r), "already open") {
		t.Error("two inventory jobs")
	}
	big := &api.Inventory{CollectedAt: time.Now(), Software: make([]api.Software, api.MaxSoftware+1)}
	for i := range big.Software {
		big.Software[i] = api.Software{Name: "p", Version: "1"}
	}
	if err := a.c.SendInventory(ctx, big); err == nil {
		t.Error("an oversized inventory was taken")
	}
}
