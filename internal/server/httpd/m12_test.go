package httpd_test

// Milestone 12: release upgrades, end to end with a real agent on a fake
// system (os-release, apt sources and commands in a temp dir) and the fake
// Proxmox.

import (
	"context"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/relup"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const relupOSBookworm = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"

// relupHost is a fake Debian 12 container for the agent's release jobs.
type relupHost struct {
	root    string
	reboots int
	failAt  string // a step of the unit that fails ("full-upgrade")
	removed string // the package the dry run removes ("" = oldlib)
	hold    bool   // the unit stays "running" (it does not run the steps)
	active  bool   // systemctl is-active, when hold
}

func optVal(args []string, key string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, key+"="); ok {
			return v
		}
	}
	return ""
}

func (h *relupHost) run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	switch {
	case name == "apt-get" && last == "update":
		lists := optVal(args, "Dir::State::Lists")
		_ = os.WriteFile(filepath.Join(lists, "deb.debian.org_debian_dists_trixie_InRelease"), []byte("Origin: Debian\nSuite: stable\nCodename: trixie\n"), 0o600)
		return nil, nil, 0, nil
	case name == "apt-get" && slices.Contains(args, "--print-uris"):
		return []byte("'http://deb.debian.org/debian/pool/a.deb' a.deb 52428800 SHA256:x\n"), nil, 0, nil
	case name == "apt-get":
		rm := h.removed
		if rm == "" {
			rm = "oldlib"
		}
		return []byte("Inst libc6 [2.36-9] (2.41-12 Debian:13/stable [amd64])\nRemv " + rm + " [1.0]\n"), nil, 0, nil
	}
	return nil, nil, 0, nil // dpkg --audit, systemctl, apt list: all quiet
}

func (h *relupHost) cmd(ctx context.Context, w io.Writer, name string, args ...string) (int, error) {
	line := name + " " + strings.Join(args, " ")
	io.WriteString(w, "ran "+line+"\n")
	if h.failAt != "" && strings.Contains(line, h.failAt) {
		// Text from a package script must not make it a "recheck".
		io.WriteString(w, api.RecheckPrefix+"printed by a maintainer script\n")
		return 100, nil
	}
	if strings.HasSuffix(line, "full-upgrade") {
		_ = os.WriteFile(filepath.Join(h.root, "etc/os-release"), []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"), 0o644)
	}
	return 0, nil
}

func (h *relupHost) reset(t *testing.T) {
	for p, c := range map[string]string{"etc/os-release": relupOSBookworm, "etc/apt/sources.list": "deb http://deb.debian.org/debian bookworm main\n"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(h.root, p)), 0o755)
		if err := os.WriteFile(filepath.Join(h.root, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func (h *relupHost) agent(t *testing.T, e *m7env) *agent.Agent {
	t.Helper()
	opts := []agent.Option{
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return e.fake, nil }),
		agent.WithInstalling(func() string { return "" }),
		agent.WithReboot(func(context.Context) error { return nil }),
		agent.WithFacts(func(f *api.Facts) {
			osr := map[string]string{}
			b, _ := os.ReadFile(filepath.Join(h.root, "etc/os-release"))
			for _, l := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(l, "="); ok {
					osr[k] = strings.Trim(v, `"`)
				}
			}
			f.OSID, f.OSVersion, f.OSPretty = osr["ID"], osr["VERSION_ID"], osr["PRETTY_NAME"]
			f.MACs, f.SMBIOSUUID = []string{"02:00:00:00:12:01"}, ""
		}),
		agent.WithRelup(func(c *relup.Checker) {
			c.Env.Root, c.Env.Run, c.Env.Container = h.root, h.run, true
			c.Statfs = func(string) (uint64, error) { return 20 << 30, nil }
		}, func(ctx context.Context, job, dir string) error {
			if h.hold {
				h.active = true
				st, _ := relup.ReadState(dir)
				st.Phase, st.Step = relup.PhaseUpgrading, "apt-get full-upgrade"
				return relup.WriteState(dir, st)
			}
			// The unit, run at once: it ends asking for a reboot (or failed).
			r := &relup.Runner{Dir: dir, Root: h.root, Cmd: h.cmd, BootID: journal.BootID,
				Reboot: func(context.Context) error { h.reboots++; return nil }}
			_ = r.Run(ctx)
			return nil
		}, func(string) bool { return h.hold && h.active }),
	}
	a, err := agent.New(agentCfgs[e.c], slog.New(slog.NewTextHandler(io.Discard, nil)), "0.12.0", opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestReleaseUpgrade(t *testing.T) {
	e := setupM7(t)
	ctx, b := e.ctx, e.b
	boot := "boot-1"
	oldBoot := journal.BootID
	journal.BootID = func() string { return boot }
	t.Cleanup(func() { journal.BootID = oldBoot })
	e.ts.srv.SetServerMACs([]string{"02:00:00:00:00:99"})
	h := &relupHost{root: t.TempDir()}
	h.reset(t)
	ag := h.agent(t, e)
	run := func() {
		t.Helper()
		if err := ag.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.fake.mu.Lock()
	e.fake.pkgs = nil // fully patched
	e.fake.mu.Unlock()
	run()
	page := func() string { _, body := b.get("/hosts/" + e.id + "/release"); return body }

	// Not a Proxmox guest yet: the precheck may run, the upgrade may not.
	if body := page(); !strings.Contains(body, "Debian 13 (trixie)") || !strings.Contains(body, "not mapped to a Proxmox guest") {
		t.Fatalf("page before mapping:\n%s", between(body, "<main", "</main>"))
	}
	if _, body := b.get("/hosts"); !strings.Contains(body, "upgrade available") {
		t.Fatal("hosts list tag")
	}
	e.guestFor(t, e.id, 120, "pve1", "lxc")
	e.sync(t)
	if !e.agent(t, e.id).Guest() {
		t.Fatal("not mapped")
	}

	// Precheck.
	r, _ := b.post("/hosts/"+e.id+"/release/precheck", url.Values{})
	if !strings.HasPrefix(flashOf(r), "Precheck queued") {
		t.Fatalf("precheck: %s", flashOf(r))
	}
	run()
	pj := e.lastJob(t, api.TypeReleasePrecheck)
	if j, _ := e.ts.st.GetJob(ctx, pj.ID); j.Status != api.JobDone || !strings.Contains(j.Output, "precheck passed") {
		t.Fatalf("precheck job %s:\n%s", j.Status, j.Output)
	}
	body := page()
	for _, w := range []string{"Free space on /", "oldlib", "→ <span class=\"mono\">trixie</span>", "Take snapshot and upgrade", "50.0 MiB to download"} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	if _, jb := b.get("/jobs/" + pj.ID); strings.Contains(jb, api.PrecheckMarker) {
		t.Error("job page shows the report line")
	}

	// Confirmation.
	host := e.agent(t, e.id).Hostname
	start := func(v url.Values) string {
		v.Set("precheck", pj.ID)
		r, _ := b.post("/hosts/"+e.id+"/release/upgrade", v)
		return flashOf(r)
	}
	if f := start(url.Values{"confirm": {"nope"}, "ack_removals": {"1"}}); !strings.Contains(f, "type the host's name") {
		t.Fatalf("wrong name: %s", f)
	}
	if f := start(url.Values{"confirm": {host}}); !strings.Contains(f, "packages the upgrade removes") {
		t.Fatalf("no ack: %s", f)
	}
	if n := e.pve.Count("/lxc/120/snapshot"); n != 0 {
		t.Fatalf("snapshot taken before confirmation: %d", n)
	}
	if f := start(url.Values{"confirm": {host}, "ack_removals": {"1"}}); !strings.Contains(f, "Taking snapshot minirmm-relup-") {
		t.Fatalf("start: %s", f)
	}
	open, _ := e.ts.st.OpenRelups(ctx)
	if len(open) != 1 || open[0].State != store.RelupSnapshotting {
		t.Fatalf("open: %+v", open)
	}
	// While it runs: patch refused, no second start, a tag on the hosts list.
	if f := e.action(t, "patch-all"); !strings.Contains(f, "release upgrade is running") {
		t.Errorf("patch during upgrade: %s", f)
	}
	if f := start(url.Values{"confirm": {host}, "ack_removals": {"1"}}); !strings.Contains(f, "already running") {
		t.Errorf("second start: %s", f)
	}
	if _, body := b.get("/hosts"); !strings.Contains(body, ">upgrading<") {
		t.Error("hosts list upgrading tag")
	}

	// Proxmox hangs: the pass gives up soon and asks again later (audit 6).
	restore, answer := httpd.SetSlowPass(300*time.Millisecond), make(chan bool)
	e.pve.Do(func() { e.pve.OnCall = func(string) { <-answer } })
	began := time.Now()
	e.ts.srv.RelupOnce(ctx, time.Now())
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("a pass waited %s for Proxmox", d)
	}
	close(answer)
	e.pve.Do(func() { e.pve.OnCall = nil })
	restore()
	if rel, _ := e.ts.st.GetRelup(ctx, open[0].ID); rel.State != store.RelupSnapshotting {
		t.Fatalf("after a pass without an answer: %s %s", rel.State, rel.Detail)
	}

	// Snapshot done → job queued → the agent prepares and starts the unit.
	for i := 0; i < 3; i++ {
		e.ts.srv.RelupOnce(ctx, time.Now())
	}
	rel, _ := e.ts.st.GetRelup(ctx, open[0].ID)
	if rel.State != store.RelupUpgrading || rel.JobID == "" {
		t.Fatalf("after snapshot: %s %s", rel.State, rel.Detail)
	}
	snaps := e.pve.SnapNames(120)
	if len(snaps) != 1 || !strings.HasPrefix(snaps[0], "minirmm-relup-") {
		t.Fatalf("snapshots: %v", snaps)
	}
	run() // runs the job: precheck again, sources rewritten, unit "started"
	if b, _ := os.ReadFile(filepath.Join(h.root, "etc/apt/sources.list")); string(b) != "deb http://deb.debian.org/debian trixie main\n" {
		t.Fatalf("sources: %q", b)
	}
	if h.reboots != 1 {
		t.Fatalf("reboots: %d", h.reboots)
	}
	run() // same boot: still rebooting
	if j, _ := e.ts.st.GetJob(ctx, rel.JobID); !j.Open() {
		t.Fatalf("job closed before the reboot: %s", j.Status)
	}
	if why, _ := e.ts.srv.OfflineExpected(ctx, e.agent(t, e.id)); why != "upgrading its release" {
		t.Errorf("offline expected: %q", why)
	}
	boot = "boot-2"
	run() // after the boot: inspect, report
	run()
	e.ts.srv.RelupOnce(ctx, time.Now())
	rel, _ = e.ts.st.GetRelup(ctx, rel.ID)
	if rel.State != store.RelupDone || !strings.Contains(rel.Detail, "now Debian 13 (trixie)") {
		t.Fatalf("result: %s %s", rel.State, rel.Detail)
	}
	if al, _ := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "release-upgrade-finished"}, 5); len(al) != 1 {
		t.Errorf("finished alerts: %d", len(al))
	}
	if a := e.agent(t, e.id); a.OSVersion != "13" {
		t.Errorf("facts after: %s", a.OSVersion)
	}
	// Debian 14 is not out: no tag, and the page says so.
	if _, body := b.get("/hosts"); strings.Contains(body, "upgrade available") {
		t.Error("upgrade offered to an unreleased Debian 14")
	}
	if body := page(); !strings.Contains(body, "Debian 14 (forky) is not released yet") {
		t.Error("release page does not say Debian 14 is unreleased")
	}

	// Retention: the patch rules leave it alone; its own rule deletes it.
	e.ts.srv.PVEOnce(ctx, time.Now().Add(8*24*time.Hour))
	if snaps = e.pve.SnapNames(120); len(snaps) != 1 {
		t.Fatalf("patch retention touched the release-upgrade snapshot: %v", snaps)
	}
	e.ts.srv.RelupOnce(ctx, time.Now().Add(6*24*time.Hour))
	if snaps = e.pve.SnapNames(120); len(snaps) != 1 {
		t.Fatalf("deleted before 7 days: %v", snaps)
	}
	e.ts.srv.RelupOnce(ctx, time.Now().Add(8*24*time.Hour))
	if snaps = e.pve.SnapNames(120); len(snaps) != 0 {
		t.Fatalf("not deleted after 7 days: %v", snaps)
	}
	if sn, err := e.ts.st.GetSnapshot(ctx, rel.SnapID); err != nil || sn.State != store.SnapDeleted {
		t.Errorf("its record: %+v %v", sn, err) // else it is deleted again and again
	}

	// The server's own host is refused.
	e.ts.srv.SetServerMACs([]string{"02:00:00:00:12:01"})
	if body := page(); !strings.Contains(body, "server&#39;s own host") {
		t.Error("server's own host not refused")
	}
	e.ts.srv.SetServerMACs([]string{"02:00:00:00:00:99"})
}

func TestReleaseUpgradeFailure(t *testing.T) {
	e := setupM7(t)
	ctx, b := e.ctx, e.b
	e.ts.srv.SetServerMACs([]string{"02:00:00:00:00:99"})
	h := &relupHost{root: t.TempDir(), failAt: "full-upgrade"}
	h.reset(t)
	ag := h.agent(t, e)
	run := func() {
		t.Helper()
		if err := ag.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.fake.mu.Lock()
	e.fake.pkgs = nil
	e.fake.mu.Unlock()
	run()
	e.guestFor(t, e.id, 121, "pve1", "lxc")
	e.sync(t)
	b.post("/hosts/"+e.id+"/release/precheck", url.Values{})
	run()
	pj := e.lastJob(t, api.TypeReleasePrecheck)
	host := e.agent(t, e.id).Hostname

	// A stale precheck is refused.
	if _, err := e.ts.st.DB().ExecContext(ctx, `UPDATE jobs SET finished_at = ? WHERE id = ?`, time.Now().Add(-2*time.Hour).Unix(), pj.ID); err != nil {
		t.Fatal(err)
	}
	r, _ := b.post("/hosts/"+e.id+"/release/upgrade", url.Values{"precheck": {pj.ID}, "confirm": {host}, "ack_removals": {"1"}})
	if f := flashOf(r); !strings.Contains(f, "more than an hour old") {
		t.Fatalf("stale precheck: %s", f)
	}
	b.post("/hosts/"+e.id+"/release/precheck", url.Values{})
	run()
	pj = e.lastJob(t, api.TypeReleasePrecheck)
	r, _ = b.post("/hosts/"+e.id+"/release/upgrade", url.Values{"precheck": {pj.ID}, "confirm": {host}, "ack_removals": {"1"}})
	if f := flashOf(r); !strings.Contains(f, "Taking snapshot") {
		t.Fatalf("start: %s", f)
	}
	for i := 0; i < 3; i++ {
		e.ts.srv.RelupOnce(ctx, time.Now())
	}
	run() // the unit fails at full-upgrade (twice)
	run()
	e.ts.srv.RelupOnce(ctx, time.Now())
	rs, _ := e.ts.st.ListRelups(ctx, e.id, 1)
	rel := rs[0]
	if rel.State != store.RelupFailed || !strings.Contains(rel.Detail, "full-upgrade failed twice") {
		t.Fatalf("result: %s %s", rel.State, rel.Detail)
	}
	if al, _ := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "release-upgrade-failed"}, 5); len(al) != 1 || !strings.Contains(al[0].Body, "minirmm-relup-") {
		t.Fatalf("failed alert: %+v", al)
	}
	// Kept after a failure, however old, until cleared.
	e.ts.srv.RelupOnce(ctx, time.Now().Add(30*24*time.Hour))
	if n := len(e.pve.SnapNames(121)); n != 1 {
		t.Fatalf("snapshot of a failed upgrade deleted: %d", n)
	}
	r, _ = b.post("/hosts/"+e.id+"/release/"+strconv.FormatInt(rel.ID, 10)+"/clear", url.Values{})
	if f := flashOf(r); !strings.HasPrefix(f, "Cleared.") {
		t.Fatalf("clear: %s", f)
	}
	e.ts.srv.RelupOnce(ctx, time.Now().Add(40*24*time.Hour))
	if n := len(e.pve.SnapNames(121)); n != 0 {
		t.Fatal("not deleted 7 days after clearing")
	}
}

func TestReleaseUpgradeRecheckAndRestart(t *testing.T) {
	e := setupM7(t)
	ctx, b := e.ctx, e.b
	e.ts.srv.SetServerMACs([]string{"02:00:00:00:00:99"})
	h := &relupHost{root: t.TempDir()}
	h.reset(t)
	ag := h.agent(t, e)
	run := func() {
		t.Helper()
		if err := ag.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	e.fake.mu.Lock()
	e.fake.pkgs = nil
	e.fake.mu.Unlock()
	run()
	e.guestFor(t, e.id, 122, "pve1", "lxc")
	e.sync(t)
	host := e.agent(t, e.id).Hostname
	upgrade := func() *store.Relup {
		t.Helper()
		b.post("/hosts/"+e.id+"/release/precheck", url.Values{})
		run()
		pj := e.lastJob(t, api.TypeReleasePrecheck)
		r, _ := b.post("/hosts/"+e.id+"/release/upgrade", url.Values{"precheck": {pj.ID}, "confirm": {host}, "ack_removals": {"1"}})
		if f := flashOf(r); !strings.Contains(f, "Taking snapshot") {
			t.Fatalf("start: %s", f)
		}
		for i := 0; i < 3; i++ {
			e.ts.srv.RelupOnce(ctx, time.Now())
		}
		rs, _ := e.ts.st.ListRelups(ctx, e.id, 1)
		return rs[0]
	}

	// The dry run removes something else by the time the job runs: it
	// stops before changing anything.
	rel := upgrade()
	h.removed = "important-daemon"
	run()
	e.ts.srv.RelupOnce(ctx, time.Now())
	rel, _ = e.ts.st.GetRelup(ctx, rel.ID)
	if rel.State != store.RelupRecheck || !strings.Contains(rel.Detail, "important-daemon") {
		t.Fatalf("recheck: %s %s", rel.State, rel.Detail)
	}
	if b, _ := os.ReadFile(filepath.Join(h.root, "etc/apt/sources.list")); !strings.Contains(string(b), "bookworm") {
		t.Fatal("sources changed on a recheck")
	}
	if al, _ := e.ts.st.ListAlerts(ctx, store.AlertFilter{Type: "release-upgrade-failed"}, 5); len(al) != 0 {
		t.Error("a recheck raised a failure alert")
	}

	// The agent restarts while the unit runs: it picks the upgrade up
	// again, keeps reporting, and fails it when the unit dies without a
	// result.
	h.hold = true
	rel = upgrade()
	run()
	ag = h.agent(t, e) // restart
	run()
	if j, _ := e.ts.st.GetJob(ctx, rel.JobID); j.Status != "running" || !strings.Contains(j.Output, "Upgrade started in systemd unit minirmm-relup-") {
		t.Fatalf("after restart: %s\n%s", j.Status, j.Output)
	}
	if f := e.action(t, "reboot-now"); !strings.Contains(f, "release upgrade is running") {
		t.Errorf("reboot during upgrade: %s", f)
	}
	h.active = false
	run()
	e.ts.srv.RelupOnce(ctx, time.Now())
	rel, _ = e.ts.st.GetRelup(ctx, rel.ID)
	if rel.State != store.RelupFailed || !strings.Contains(rel.Detail, "unit stopped during apt-get full-upgrade") {
		t.Fatalf("dead unit: %s %s", rel.State, rel.Detail)
	}
}
