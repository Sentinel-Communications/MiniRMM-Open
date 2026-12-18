package httpd_test

// Milestone 5: groups, policies, approvals, the scheduler and the batcher,
// driven through the dashboard with real agents (fake package manager).

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type m5host struct {
	c    *client.Client
	id   string
	fake *aptSim
	ag   *agent.Agent
	boot []string
}

func basePkgs() []api.PackageUpdate {
	return []api.PackageUpdate{
		{Name: "openssl", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade},
		{Name: "libssl3t64", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade},
		{Name: "tzdata", Arch: "all", Current: "2025b", Available: "2026f", Action: api.ActionUpgrade},
	}
}

func (h *m5host) restart(t *testing.T) {
	t.Helper()
	a, err := agent.New(agentCfgs[h.c], slog.New(slog.NewTextHandler(io.Discard, nil)), "test",
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return h.fake, nil }),
		agent.WithReboot(func(context.Context) error { h.boot = append(h.boot, "reboot"); return nil }))
	if err != nil {
		t.Fatal(err)
	}
	h.ag = a
}

func addHost(t *testing.T, ts *testServer) *m5host {
	t.Helper()
	ctx := context.Background()
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "m5", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, facts.Collect("test")); err != nil {
		t.Fatal(err)
	}
	h := &m5host{c: c, id: c.Identity().AgentID, fake: &aptSim{pkgs: basePkgs()}}
	h.restart(t)
	if err := h.ag.RunOnce(ctx); err != nil { // check-in and first scan
		t.Fatal(err)
	}
	return h
}

func setupM5(t *testing.T) (*m4env, *m5host) {
	t.Helper()
	e := setupM4(t)
	// No scheduled runs for the default group while testing (the default
	// policy is Sundays 03:00 server time).
	p := store.DefaultPolicy(1)
	p.Days = 0
	if err := e.ts.st.SavePolicy(context.Background(), p, "test"); err != nil {
		t.Fatal(err)
	}
	h := &m5host{c: e.c, id: e.id, fake: e.fake}
	h.restart(t) // reboots recorded in h.boot
	if err := h.ag.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e, h
}

var flashRE = regexp.MustCompile(`flash=([^&]*)`)

func flashOf(r *http.Response) string {
	m := flashRE.FindStringSubmatch(r.Request.URL.RawQuery)
	if m == nil {
		return ""
	}
	s, _ := url.QueryUnescape(m[1])
	return s
}

func createGroup(t *testing.T, b *browser, name string) int64 {
	t.Helper()
	r, _ := b.post("/groups", url.Values{"name": {name}})
	id, err := strconv.ParseInt(strings.TrimPrefix(r.Request.URL.Path, "/policies/"), 10, 64)
	if err != nil {
		t.Fatalf("create group: %s %s", r.Request.URL, flashOf(r))
	}
	return id
}

func savePolicy(t *testing.T, b *browser, gid int64, v url.Values) (*http.Response, string) {
	t.Helper()
	base := url.Values{"enabled": {"1"}, "start_time": {"03:00"}, "time_zone": {"UTC"}, "approval_mode": {"approve"}, "scope": {"all"},
		"batch_size": {"5"}, "failure_threshold": {"2"}, "reboot": {"if-required"}, "window_minutes": {"120"}}
	for k, vs := range v {
		base[k] = vs
	}
	return b.post("/policies/"+strconv.FormatInt(gid, 10), base)
}

func runNow(t *testing.T, b *browser, gid int64) string {
	t.Helper()
	r, _ := b.post("/policies/"+strconv.FormatInt(gid, 10)+"/run", url.Values{})
	if !strings.HasPrefix(r.Request.URL.Path, "/runs/") {
		t.Fatalf("run now: %s %s", r.Request.URL, flashOf(r))
	}
	return strings.TrimPrefix(r.Request.URL.Path, "/runs/")
}

func runHost(t *testing.T, ts *testServer, runID, agentID string) *store.RunHost {
	t.Helper()
	hs, err := ts.st.RunHosts(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.AgentID == agentID {
			return h
		}
	}
	t.Fatalf("host %s not in run %s", agentID, runID)
	return nil
}

func TestPolicyApprovalRun(t *testing.T) {
	boot := "boot-1"
	oldBoot := journal.BootID
	journal.BootID = func() string { return boot }
	t.Cleanup(func() { journal.BootID = oldBoot })

	e, h := setupM5(t)
	ctx := context.Background()
	ts, b := e.ts, e.b
	engine := func() { ts.srv.RunEngineOnce(ctx, time.Now()) }

	gid := createGroup(t, b, "web")
	// Invalid settings are refused with the reason.
	r, body := savePolicy(t, b, gid, url.Values{"time_zone": {"Mars/Olympus"}})
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "unknown time zone") {
		t.Fatalf("bad tz: %d", r.StatusCode)
	}
	if r, _ = savePolicy(t, b, gid, url.Values{}); flashOf(r) != "Policy saved." {
		t.Fatalf("save: %s", flashOf(r))
	}
	// Move the host into the group.
	r, _ = b.post("/hosts/"+h.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
	if flashOf(r) != "Moved to web." {
		t.Fatalf("move: %s", flashOf(r))
	}

	// Approvals: the host needs a decision.
	_, body = b.get("/approvals")
	if !strings.Contains(body, "ap-needs-approval") || !strings.Contains(body, "Approve security") {
		t.Fatal("approvals page does not list the host")
	}
	hash := regexp.MustCompile(`name="hash" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]

	// A run without an approval: the host waits, nothing installs.
	runID := runNow(t, b, gid)
	engine()
	if rh := runHost(t, ts, runID, h.id); rh.State != store.HostWaitingApproval {
		t.Fatalf("no approval: %s %s", rh.State, rh.Detail)
	}
	if run, _ := ts.st.GetRun(ctx, runID); run.State != store.RunDone {
		t.Fatalf("run state %s", run.State)
	}

	// A stale form (package list changed meanwhile) is refused.
	r, _ = b.post("/approvals/"+h.id, url.Values{"kind": {"security"}, "hash": {"0000"}, "back": {"/approvals"}})
	if !strings.Contains(flashOf(r), "changed while you were looking") {
		t.Fatalf("stale hash: %s", flashOf(r))
	}
	// Approve the security updates.
	r, _ = b.post("/approvals/"+h.id, url.Values{"kind": {"security"}, "hash": {hash}, "back": {"/approvals"}})
	if !strings.Contains(flashOf(r), "Approved the security updates") {
		t.Fatalf("approve: %s", flashOf(r))
	}
	if _, body = b.get("/approvals"); !strings.Contains(body, "ap-approved") {
		t.Fatal("not shown as approved")
	}

	// Run: patch job with the approved transaction; faster check-ins.
	runID = runNow(t, b, gid)
	engine()
	rh := runHost(t, ts, runID, h.id)
	if rh.State != store.HostPatching || rh.ApprovalID == 0 {
		t.Fatalf("release: %s %s", rh.State, rh.Detail)
	}
	pj, _ := ts.st.GetJob(ctx, rh.PatchJob)
	if !strings.Contains(pj.Params[api.ParamTransaction], `"openssl"`) || strings.Contains(pj.Params[api.ParamTransaction], "tzdata") {
		t.Fatalf("transaction %s", pj.Params[api.ParamTransaction])
	}
	if busy, _ := ts.st.InActiveRun(ctx, h.id); !busy {
		t.Fatal("not in active run")
	}
	if resp, err := h.c.Checkin(ctx, facts.Collect("test")); err != nil || resp.NextCheckinSec != 5 {
		t.Fatalf("fast check-in: %v %d", err, resp.NextCheckinSec)
	}
	_ = h.ag.RunOnce(ctx) // patch
	if len(h.fake.applied) != 1 || len(h.fake.applied[0]) != 2 {
		t.Fatalf("applied %v", h.fake.applied)
	}
	engine() // → reboot job (the fake needs a reboot after patching)
	if rh = runHost(t, ts, runID, h.id); rh.State != store.HostRebooting {
		t.Fatalf("after patch: %s %s", rh.State, rh.Detail)
	}
	_ = h.ag.RunOnce(ctx) // reboots
	engine()
	if rh = runHost(t, ts, runID, h.id); rh.State != store.HostRebooting || len(h.boot) != 1 {
		t.Fatalf("waiting for reboot: %s %v", rh.State, h.boot)
	}
	boot = "boot-2"
	h.restart(t)
	_ = h.ag.RunOnce(ctx) // back up: reboot job done
	engine()
	if rh = runHost(t, ts, runID, h.id); rh.State != store.HostDone {
		t.Fatalf("done: %s %s", rh.State, rh.Detail)
	}
	run, _ := ts.st.GetRun(ctx, runID)
	if run.State != store.RunDone || !strings.Contains(run.Summary, "1 done") {
		t.Fatalf("run: %s %s", run.State, run.Summary)
	}
	if ap, _ := ts.st.GetApproval(ctx, rh.ApprovalID); ap.State != store.ApprovalUsed {
		t.Fatalf("approval state %s", ap.State)
	}

	// Approve all (tzdata is left); the mirror then moves tzdata on: the
	// run stops that host as needs-reapproval, nothing installs, and it
	// does not count as a failure.
	_, body = b.get("/approvals")
	hash = regexp.MustCompile(`name="hash" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	b.post("/approvals/"+h.id, url.Values{"kind": {"all"}, "hash": {hash}})
	h.fake.simVer = map[string]string{"tzdata": "2026g"}
	runID = runNow(t, b, gid)
	engine()
	_ = h.ag.RunOnce(ctx)
	engine()
	rh = runHost(t, ts, runID, h.id)
	if rh.State != store.HostNeedsReapproval || !strings.Contains(rh.Detail, "approved version 2026f") || len(h.fake.applied) != 1 {
		t.Fatalf("stale approval: %s %q %v", rh.State, rh.Detail, h.fake.applied)
	}
	if run, _ = ts.st.GetRun(ctx, runID); run.State != store.RunDone {
		t.Fatalf("needs-reapproval stopped the run: %s", run.State)
	}
	if _, body = b.get("/approvals"); !strings.Contains(body, "ap-needs-reapproval") {
		t.Fatal("approvals page lacks needs-reapproval")
	}

	// With "accept newer versions" the same approval installs.
	savePolicy(t, b, gid, url.Values{"accept_newer": {"1"}, "reboot": {"never"}})
	_, body = b.get("/approvals")
	hash = regexp.MustCompile(`name="hash" value="([0-9a-f]+)"`).FindStringSubmatch(body)[1]
	b.post("/approvals/"+h.id, url.Values{"kind": {"all"}, "hash": {hash}})
	runID = runNow(t, b, gid)
	engine()
	_ = h.ag.RunOnce(ctx)
	engine()
	if rh = runHost(t, ts, runID, h.id); rh.State != store.HostDone || len(h.fake.applied) != 2 {
		t.Fatalf("accept newer: %s %q", rh.State, rh.Detail)
	}
	pj, _ = ts.st.GetJob(ctx, rh.PatchJob)
	if !strings.Contains(pj.Output, "newer than the approved") {
		t.Errorf("no accept-newer note:\n%s", pj.Output)
	}

	// Pages render.
	for _, p := range []string{"/policies", "/policies/" + strconv.FormatInt(gid, 10), "/runs", "/runs/" + runID, "/hosts/" + h.id} {
		if r, _ := b.get(p); r.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	_, body = b.get("/audit")
	for _, w := range []string{"policy.save", "group.create", "agent.group", "approval.security", "approval.all", "run.start", "run.end"} {
		if !strings.Contains(body, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}

func TestPolicyBatchesAndThreshold(t *testing.T) {
	e, h1 := setupM5(t)
	ctx := context.Background()
	ts, b := e.ts, e.b
	h2, h3 := addHost(t, ts), addHost(t, ts)
	hosts := []*m5host{h1, h2, h3}
	gid := createGroup(t, b, "batch")
	for _, h := range hosts {
		b.post("/hosts/bulk", url.Values{"action": {"move"}, "group_id": {strconv.FormatInt(gid, 10)}, "id": {h.id}})
	}
	if g, _ := ts.st.GetGroup(ctx, gid); g.Hosts != 3 {
		t.Fatalf("bulk move: %d hosts", g.Hosts)
	}
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "batch_size": {"1"}, "failure_threshold": {"1"}, "reboot": {"never"}})

	// Every patch fails: the first failure stops the run, the rest are skipped.
	for _, h := range hosts {
		h.fake.failWith = errors.New("dpkg: error processing package openssl")
	}
	runID := runNow(t, b, gid)
	ts.srv.RunEngineOnce(ctx, time.Now())
	busy := 0
	for _, h := range hosts {
		if runHost(t, ts, runID, h.id).State == store.HostPatching {
			busy++
		}
	}
	if busy != 1 {
		t.Fatalf("batch of 1 released %d hosts", busy)
	}
	for _, h := range hosts {
		_ = h.ag.RunOnce(ctx)
	}
	ts.srv.RunEngineOnce(ctx, time.Now())
	run, _ := ts.st.GetRun(ctx, runID)
	if run.State != store.RunStopped || run.Counts[store.HostFailed] != 1 || run.Counts[store.HostSkipped] != 2 || !strings.Contains(run.Summary, "stopped after 1 failures") {
		t.Fatalf("threshold: %s %v %s", run.State, run.Counts, run.Summary)
	}

	// Now they succeed: one at a time until all are done.
	for _, h := range hosts {
		h.fake.failWith = nil
	}
	runID = runNow(t, b, gid)
	for i := 0; i < 10; i++ {
		ts.srv.RunEngineOnce(ctx, time.Now())
		if r, _ := ts.st.GetRun(ctx, runID); r.State != store.RunRunning {
			break
		}
		active := 0
		for _, h := range hosts {
			if st := runHost(t, ts, runID, h.id).State; st == store.HostPatching {
				active++
			}
		}
		if active > 1 {
			t.Fatalf("%d hosts patching at once with batch size 1", active)
		}
		for _, h := range hosts {
			_ = h.ag.RunOnce(ctx)
		}
	}
	run, _ = ts.st.GetRun(ctx, runID)
	if run.State != store.RunDone || run.Counts[store.HostDone] != 3 {
		t.Fatalf("sequential run: %s %v", run.State, run.Counts)
	}

	// Stop: pending hosts are skipped and the run ends as stopped.
	for _, h := range hosts {
		h.fake.pkgs = basePkgs()
		_ = h.ag.RunOnce(ctx)
	}
	runID = runNow(t, b, gid)
	r, _ := b.post("/runs/"+runID+"/stop", url.Values{})
	if !strings.Contains(flashOf(r), "Run stop") {
		t.Fatalf("stop: %s", flashOf(r))
	}
	ts.srv.RunEngineOnce(ctx, time.Now())
	if run, _ = ts.st.GetRun(ctx, runID); run.State != store.RunStopped || !strings.Contains(run.Summary, "run stopped by admin") {
		t.Fatalf("stopped run: %s %s", run.State, run.Summary)
	}
}

func TestScheduler(t *testing.T) {
	e, h := setupM5(t)
	ctx := context.Background()
	ts := e.ts
	gid := createGroup(t, e.b, "nightly")
	e.b.post("/hosts/"+h.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
	now := time.Now().UTC()
	p := store.DefaultPolicy(gid)
	p.Days, p.TimeZone, p.ApprovalMode, p.Reboot = 127, "UTC", store.ModeAuto, store.RebootNever
	p.StartTime = now.Add(-time.Minute).Format("15:04")
	if err := ts.st.SavePolicy(ctx, p, "test"); err != nil {
		t.Fatal(err)
	}
	// Saving through the dashboard would not start the window already
	// begun; the store save does, so the scheduler starts it now.
	ts.srv.RunEngineOnce(ctx, now)
	runs, _ := ts.st.ListRuns(ctx, "", 10)
	if len(runs) != 1 || runs[0].Trigger != "schedule" || runs[0].GroupID != gid {
		t.Fatalf("scheduled run: %+v", runs)
	}
	ts.srv.RunEngineOnce(ctx, now.Add(time.Second))
	if runs, _ = ts.st.ListRuns(ctx, "", 10); len(runs) != 1 {
		t.Fatalf("second run for the same window: %d", len(runs))
	}
	// Let the scheduled run finish.
	_ = h.ag.RunOnce(ctx)
	ts.srv.RunEngineOnce(ctx, time.Now())
	if r, _ := ts.st.GetRun(ctx, runs[0].ID); r.State != store.RunDone || r.Counts[store.HostDone] != 1 {
		t.Fatalf("scheduled run: %s %v", r.State, r.Counts)
	}
	// A manual run whose hosts are all offline when the window ends: they
	// are skipped. (Seen from 3 hours later, both hosts look offline.)
	late := now.Add(3 * time.Hour)
	for _, x := range []*m5host{h} {
		x.fake.pkgs = basePkgs()
		_ = x.ag.RunOnce(ctx)
	}
	h2 := addHost(t, ts)
	e.b.post("/hosts/"+h2.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
	p.Days, p.StartTime = 0, "03:00"
	_ = ts.st.SavePolicy(ctx, p, "test")
	runID := runNow(t, e.b, gid)
	ts.srv.RunEngineOnce(ctx, late) // both hosts look offline at +3h; window over
	run, _ := ts.st.GetRun(ctx, runID)
	if run.State != store.RunDone || run.Counts[store.HostSkipped] != 2 {
		t.Fatalf("window end: %s %v", run.State, run.Counts)
	}
	if rh := runHost(t, ts, runID, h2.id); !strings.Contains(rh.Detail, "window ended") {
		t.Fatalf("detail %q", rh.Detail)
	}
}
