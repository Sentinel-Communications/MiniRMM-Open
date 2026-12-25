package httpd_test

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// TestWindowsHost: a Windows agent enrolls and is shown as Windows (a
// build, no load average). It is offered Windows releases only, never a
// Linux one, and no release upgrade.
func TestWindowsHost(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	f := api.Facts{
		Hostname: "testwin11", OSID: "windows", OSVersion: "10.0.26100", Kernel: "10.0.26100.2605",
		OSPretty: "Windows 11 Pro 24H2", Arch: "amd64", Virt: "kvm", Role: api.RoleGuest,
		SMBIOSUUID: "12345678-1234-5678-9abc-def011223344", MACs: []string{"bc:24:11:aa:bb:cc"},
		AgentVersion: "0.6.0", AgentTime: time.Now().UTC(),
	}
	if _, err := c.Enroll(ctx, tok, f); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID

	// A Linux release is imported: the Windows host must not get it.
	e := &updEnv{ts: ts, b: b, c: c, id: id}
	e.importRelease(t, "0.6.1")
	r, _ := b.post("/hosts/"+id+"/jobs", url.Values{"action": {"update-agent"}})
	if f := flashOf(r); !strings.Contains(f, "no release for windows/amd64") {
		t.Fatalf("Linux release offered to Windows: %s", f)
	}
	b.post("/updates/all", url.Values{})
	if js, _ := ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: id, Type: "update-agent"}, 1); len(js) > 0 {
		t.Fatalf("update-all queued %s for a Windows host with only a Linux release", js[0].Type)
	}
	// A Windows release: offered, for windows/amd64.
	bin := fakeBinary("0.6.2")
	man, sig := signRelease(t, testReleasePriv, "0.6.2", "windows/amd64", bin)
	if f := flashOf(b.upload("/updates/upload", map[string][]byte{"binary": bin, "manifest": man, "signature": sig})); !strings.HasPrefix(f, "Imported 0.6.2") {
		t.Fatalf("import windows release: %s", f)
	}
	r, _ = b.post("/hosts/"+id+"/jobs", url.Values{"action": {"update-agent"}})
	if f := flashOf(r); !strings.Contains(f, "queued") {
		t.Fatalf("Windows release not offered: %s", f)
	}
	js, _ := ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: id, Type: "update-agent"}, 1)
	if len(js) != 1 || js[0].Params[api.ParamPlatform] != "windows/amd64" || js[0].Params[api.ParamVersion] != "0.6.2" {
		t.Fatalf("update job: %+v", js)
	}

	_, hosts := b.get("/hosts")
	if !strings.Contains(hosts, "Windows 11 Pro 24H2") {
		t.Error("hosts page: Windows host not shown as such")
	}
	if strings.Contains(hosts, "upgrade available") {
		t.Error("release upgrade offered to Windows")
	}
	_, over := b.get("/hosts/" + id)
	_, host := b.get("/hosts/" + id + "?tab=agent")
	if !strings.Contains(host, "<dt>Build</dt>") || strings.Contains(over, "<span>Load</span>") || !strings.Contains(host, "10.0.26100.2605") {
		t.Error("host page: no build, or a load average")
	}
}

// TestWindows32: a host with 32-bit Windows gets the agent built for it,
// by hand and in a rollout, and never the 64-bit one.
func TestWindows32(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, api.Facts{
		Hostname: "testwin10", OSID: "windows", OSVersion: "10.0.19045", Kernel: "10.0.19045.5247",
		OSPretty: "Windows 10 Pro 22H2", Arch: "386", Role: api.RoleGuest, AgentVersion: "0.6.0", AgentTime: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	upload := func(version, platform string) {
		t.Helper()
		bin := fakeBinary(version + platform)
		man, sig := signRelease(t, testReleasePriv, version, platform, bin)
		if f := flashOf(b.upload("/updates/upload", map[string][]byte{"binary": bin, "manifest": man, "signature": sig})); !strings.HasPrefix(f, "Imported "+version) {
			t.Fatalf("import %s: %s", platform, f)
		}
	}
	upload("0.6.3", "windows/amd64")
	r, _ := b.post("/hosts/"+id+"/jobs", url.Values{"action": {"update-agent"}})
	if f := flashOf(r); !strings.Contains(f, "no release for windows/386") {
		t.Errorf("the 64-bit release: %s", f)
	}
	b.post("/updates/all", url.Values{})
	if js, _ := ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: id, Type: "update-agent"}, 1); len(js) > 0 {
		t.Fatalf("64-bit release queued: %+v", js[0].Params)
	}
	upload("0.6.2", "windows/386")
	if _, page := b.get("/updates"); !strings.Contains(page, "windows/386") {
		t.Error("updates page: the 32-bit release is not listed")
	}
	r, _ = b.post("/hosts/"+id+"/jobs", url.Values{"action": {"update-agent"}})
	js, _ := ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: id, Type: "update-agent"}, 1)
	if len(js) != 1 || js[0].Params[api.ParamPlatform] != "windows/386" || js[0].Params[api.ParamVersion] != "0.6.2" {
		t.Fatalf("%s; update job: %+v", flashOf(r), js)
	}
}

// TestWindowsScan: a Windows Update scan is stored with titles, channels
// and sizes; optional updates and Defender definitions are not pending;
// policy notes and the optional count show on the host page.
func TestWindowsScan(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, api.Facts{Hostname: "win", OSID: "windows", OSPretty: "Windows 11 Pro 25H2", Arch: "amd64", Role: api.RoleGuest, AgentVersion: "0.13.0", AgentTime: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	rep := api.ScanReport{Manager: "wua", ScannedAt: time.Now().UTC(), SecurityKnown: true, RebootRequired: true,
		RebootReasons: []string{"Component Based Servicing has a restart pending"},
		Notes:         []string{"Group Policy defers quality updates by 30 days"},
		Packages: []api.PackageUpdate{
			{Name: "KB5071234", Available: "aaaa.1", Repo: "Security Updates", Security: true, Action: api.ActionUpgrade, Title: "2026-12 Cumulative Update for Windows 11", Channel: api.ChannelSecurity, Size: 812000000},
			{Name: "KB5070001", Available: "bbbb.200", Repo: "Updates", Action: api.ActionUpgrade, Title: ".NET <Framework> update", Channel: api.ChannelUpdate, Size: 70000000},
			{Name: "KB2267602", Available: "cccc.1", Repo: "Definition Updates", Action: api.ActionUpgrade, Title: "Defender definitions", Channel: api.ChannelDefinitions},
			{Name: "eeeeeeee", Available: "eeee.1", Repo: "Drivers", Action: api.ActionUpgrade, Title: "Red Hat - Net", Channel: api.ChannelOptional},
		}}
	if err := c.SendScan(ctx, &rep); err != nil {
		t.Fatal(err)
	}
	sc, err := ts.st.GetScan(ctx, id)
	if err != nil || sc.Pending != 2 || sc.Security != 1 || sc.Optional != 1 || len(sc.Notes) != 1 {
		t.Fatalf("stored scan: %+v %v", sc, err)
	}
	_, host := b.get("/hosts/" + id)
	for _, want := range []string{"Windows Update", "<dd>2, <strong>1 security</strong>", "1 optional (drivers, previews)", "defers quality updates by 30 days",
		"2026-12 Cumulative Update for Windows 11", ".NET &lt;Framework&gt; update", ">definitions<", ">optional<"} {
		if !strings.Contains(strings.Join(strings.Fields(host), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("host page lacks %q", want)
		}
	}
	// Windows Update reports the size of every variant of an update (90 GB
	// for a cumulative update), not the download: not shown.
	if strings.Contains(host, "774.4 MiB") {
		t.Error("host page shows Windows Update's size")
	}
	_, hosts := b.get("/hosts")
	if !strings.Contains(hosts, `title="security updates">1 sec`) {
		t.Error("hosts page: security count")
	}
}

// TestWindowsJobLimits: patch jobs, and reboots of Windows, get longer
// before the server marks them failed.
func TestWindowsJobLimits(t *testing.T) {
	for _, c := range []struct {
		os, typ string
		want    time.Duration
	}{
		{"windows", "patch", 4 * time.Hour},
		{"windows", "reboot", 45 * time.Minute},
		{"windows", "scan", 15 * time.Minute},
		{"debian", "patch", 4 * time.Hour},
		{"debian", "reboot", 15 * time.Minute},
		{"debian", "something-else", time.Hour},
	} {
		if got := httpd.JobLimit(&store.JobRow{OSID: c.os, Type: c.typ}); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.os, c.typ, got, c.want)
		}
	}
}

// TestWindowsApprovals: "Approve all" never covers optional updates or
// Defender definitions; "Approve all + optional" adds the optional ones;
// new definitions don't make an approval "changed"; the Group Policy
// conflict alerts once; the optional patch action is Windows only.
func TestWindowsApprovals(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, api.Facts{Hostname: "win", OSID: "windows", OSPretty: "Windows 11 Pro", Arch: "amd64", Role: api.RoleGuest, AgentVersion: "0.13.0", AgentTime: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	scan := func(defVersion string, notes ...string) {
		t.Helper()
		rep := api.ScanReport{Manager: "wua", ScannedAt: time.Now().UTC(), SecurityKnown: true, Notes: notes, Packages: []api.PackageUpdate{
			{Name: "KB5071234", Available: "aaaa.1", Repo: "Security Updates", Security: true, Action: api.ActionUpgrade, Title: "Cumulative Update", Channel: api.ChannelSecurity},
			{Name: "KB5070001", Available: "bbbb.1", Repo: "Updates", Action: api.ActionUpgrade, Title: ".NET update", Channel: api.ChannelUpdate},
			{Name: "KB2267602", Available: defVersion, Repo: "Definition Updates", Action: api.ActionUpgrade, Title: "Defender definitions", Channel: api.ChannelDefinitions},
			{Name: "eeeeeeee", Available: "eeee.1", Repo: "Drivers", Action: api.ActionUpgrade, Title: "Red Hat - Net", Channel: api.ChannelOptional},
		}}
		if err := c.SendScan(ctx, &rep); err != nil {
			t.Fatal(err)
		}
	}
	scan("cccc.1")
	gid := createGroup(t, b, "win")
	if r, _ := savePolicy(t, b, gid, url.Values{}); flashOf(r) != "Policy saved." {
		t.Fatalf("save: %s", flashOf(r))
	}
	b.post("/hosts/"+id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})

	_, body := b.get("/approvals")
	if !strings.Contains(body, "ap-needs-approval") || !strings.Contains(body, "+1 optional") || !strings.Contains(body, `value="optional"`) ||
		!strings.Contains(body, "Cumulative Update") || strings.Contains(body, "Defender definitions") {
		t.Fatal("approvals page: Windows host not shown as expected")
	}
	ph := regexp.MustCompile(`name="hash" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	if r, _ := b.post("/approvals/"+id, url.Values{"kind": {"all"}, "hash": {ph}, "back": {"/approvals"}}); !strings.Contains(flashOf(r), "Approved all") {
		t.Fatalf("approve all: %s", flashOf(r))
	}
	names := func() string {
		d, err := ts.st.LatestDecision(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, p := range d.Packages {
			n = append(n, p.Name)
		}
		return strings.Join(n, " ")
	}
	if got := names(); got != "KB5071234 KB5070001" {
		t.Errorf("approve all covers %q", got)
	}
	// New Defender definitions: still approved.
	scan("cccc.2")
	if _, body = b.get("/approvals"); !strings.Contains(body, "ap-approved") {
		t.Error("new definitions made the approval changed")
	}
	ph = regexp.MustCompile(`name="hash" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	if r, _ := b.post("/approvals/"+id, url.Values{"kind": {"optional"}, "hash": {ph}, "back": {"/approvals"}}); !strings.Contains(flashOf(r), "optional ones") {
		t.Fatalf("approve optional: %s", flashOf(r))
	}
	if got := names(); got != "KB5071234 KB5070001 eeeeeeee" {
		t.Errorf("approve all + optional covers %q", got)
	}

	// The optional patch action is on the Windows host's page.
	if _, host := b.get("/hosts/" + id); !strings.Contains(host, `value="patch-optional"`) {
		t.Error("no optional patch action on a Windows host")
	}

	// A Group Policy conflict alerts once, however often it is reported.
	note := api.NoteWUConflict + " (AUOptions=4), probably by Group Policy"
	scan("cccc.3", note)
	scan("cccc.4", note)
	al, err := ts.st.ListAlerts(ctx, store.AlertFilter{AgentID: id, Type: "windows-update-conflict"}, 10)
	if err != nil || len(al) != 1 || !strings.Contains(al[0].Title, "Windows Update settings overridden on win") {
		t.Fatalf("conflict alerts: %v %v", al, err)
	}
}

// TestOptionalPatchNotLinux: the optional patch action is refused for a
// host that is not Windows.
func TestOptionalPatchNotLinux(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, api.Facts{Hostname: "deb", OSID: "debian", Arch: "amd64", Role: api.RoleGuest, AgentVersion: "0.13.0", AgentTime: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	if _, host := b.get("/hosts/" + id); strings.Contains(host, `value="patch-optional"`) {
		t.Error("optional patch action offered on Linux")
	}
	r, _ := b.post("/hosts/"+id+"/jobs", url.Values{"action": {"patch-optional"}})
	if !strings.Contains(flashOf(r), "not Windows") {
		t.Errorf("refusal: %s", flashOf(r))
	}
}
