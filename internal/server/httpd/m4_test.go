package httpd_test

// Milestone 4: on-demand scan, patch and reboot jobs, single and bulk,
// with the agent's patch limits, live progress, timeouts and cancelling.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// aptSim is a fake apt: a package list that patching shrinks.
type aptSim struct {
	mu       sync.Mutex
	pkgs     []api.PackageUpdate
	extraSim []api.PackageUpdate // added to every simulation (e.g. a removal)
	applied  [][]string
	reboot   bool
	failWith error             // Apply fails with this
	simVer   map[string]string // Simulate reports these versions (a mirror moved on)
}

func (f *aptSim) Name() string                  { return "apt" }
func (f *aptSim) Refresh(context.Context) error { return nil }
func (f *aptSim) Scan(context.Context) (patcher.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return patcher.Result{Packages: append([]api.PackageUpdate(nil), f.pkgs...), SecurityKnown: true}, nil
}
func (f *aptSim) RebootRequired(context.Context) (patcher.Reboot, error) {
	return patcher.Reboot{Required: f.reboot, Reasons: []string{"/run/reboot-required is present"}}, nil
}
func (f *aptSim) Simulate(_ context.Context, names []string) ([]api.PackageUpdate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []api.PackageUpdate
	for _, n := range names {
		for _, p := range f.pkgs {
			if p.Name+":"+p.Arch == n || p.Name == n {
				if v, ok := f.simVer[p.Name]; ok {
					p.Available = v
				}
				out = append(out, p)
			}
		}
	}
	return append(out, f.extraSim...), nil
}
func (f *aptSim) Apply(ctx context.Context, names []string, _ bool, w io.Writer) error {
	for _, n := range names {
		fmt.Fprintf(w, "Setting up %s ...\n", n)
		time.Sleep(30 * time.Millisecond) // long enough for progress reports
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return f.failWith
	}
	f.applied = append(f.applied, names)
	var left []api.PackageUpdate
	for _, p := range f.pkgs {
		done := false
		for _, n := range names {
			if p.Name+":"+p.Arch == n || p.Name == n {
				done = true
			}
		}
		if !done {
			left = append(left, p)
		}
	}
	f.pkgs = left
	f.reboot = true
	return nil
}

type m4env struct {
	ts    *testServer
	b     *browser
	c     *client.Client
	id    string
	fake  *aptSim
	boots []string // reboot calls
	ag    *agent.Agent
	boot  time.Time // system boot time given to new agents; zero: the real one
	extra []agent.Option
}

func (e *m4env) newAgent(t *testing.T) *agent.Agent {
	t.Helper()
	cfg := agentCfgs[e.c]
	opts := []agent.Option{
		agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return e.fake, nil }),
		agent.WithReboot(func(context.Context) error { e.boots = append(e.boots, "reboot"); return nil }),
		agent.WithInstalling(func() string { return "" }),
	}
	opts = append(opts, e.extra...)
	if !e.boot.IsZero() {
		opts = append(opts, agent.WithBootTime(e.boot))
	}
	a, err := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", opts...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *m4env) action(t *testing.T, key string) string {
	t.Helper()
	r, _ := e.b.post("/hosts/"+e.id+"/jobs", url.Values{"action": {key}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d", key, r.StatusCode)
	}
	return r.Request.URL.Query().Get("flash")
}

func (e *m4env) lastJob(t *testing.T, typ string) *store.JobRow {
	t.Helper()
	js, err := e.ts.st.ListAllJobs(context.Background(), store.JobFilter{AgentID: e.id, Type: typ}, 1)
	if err != nil || len(js) == 0 {
		t.Fatalf("no %s job: %v", typ, err)
	}
	j, err := e.ts.st.GetJob(context.Background(), js[0].ID) // lists have no output
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func setupM4(t *testing.T) *m4env {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 5, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	e := &m4env{ts: ts, b: b, c: c, id: c.Identity().AgentID, fake: &aptSim{pkgs: []api.PackageUpdate{
		{Name: "openssl", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade, Repo: "Debian-Security:13/stable-security"},
		{Name: "libssl3t64", Arch: "amd64", Current: "3.5.1", Available: "3.5.10", Security: true, Action: api.ActionUpgrade},
		{Name: "tzdata", Arch: "all", Current: "2025b", Available: "2026f", Action: api.ActionUpgrade},
	}}}
	e.ag = e.newAgent(t)
	return e
}

func TestPatchAndRebootJobs(t *testing.T) {
	oldEvery := jobs.ProgressEvery
	jobs.ProgressEvery = 10 * time.Millisecond
	t.Cleanup(func() { jobs.ProgressEvery = oldEvery })
	boot := "boot-A"
	oldBoot := journal.BootID
	journal.BootID = func() string { return boot }
	t.Cleanup(func() { journal.BootID = oldBoot })

	e := setupM4(t)
	ctx := context.Background()

	// First round: check-in and the startup scan.
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if s, err := e.ts.st.GetScan(ctx, e.id); err != nil || s.Pending != 3 || s.Security != 2 {
		t.Fatalf("scan: %v %+v", err, s)
	}
	_, body := e.b.get("/hosts/" + e.id)
	for _, want := range []string{"Patch security updates", "Patch all updates", "Reboot if required", "Reboot now", `data-confirm=`} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}

	// Patch security: queued once.
	if f := e.action(t, "patch-security"); !strings.Contains(f, "queued; the agent") {
		t.Fatalf("flash %q", f)
	}
	if f := e.action(t, "patch-security"); !strings.Contains(f, "already queued") {
		t.Fatalf("duplicate: %q", f)
	}
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	j := e.lastJob(t, "patch")
	if j.Status != api.JobDone || j.Params["scope"] != "security" {
		t.Fatalf("patch job: %s\n%s", j.Status, j.Output)
	}
	if len(e.fake.applied) != 1 || len(e.fake.applied[0]) != 2 || !strings.Contains(strings.Join(e.fake.applied[0], " "), "openssl:amd64") || !strings.Contains(strings.Join(e.fake.applied[0], " "), "libssl3t64:amd64") {
		t.Fatalf("applied %v", e.fake.applied)
	}
	for _, want := range []string{"Requested upgrades (2", "Simulated transaction (2", "Setting up openssl:amd64", "2 upgraded", "after patching: apt: 1 pending"} {
		if !strings.Contains(j.Output, want) {
			t.Errorf("patch output lacks %q:\n%s", want, j.Output)
		}
	}
	if j.StartedAt.IsZero() || j.ProgressAt.IsZero() {
		t.Errorf("no progress recorded: %+v", j)
	}
	// The rescan reached the server: 1 pending, reboot required.
	if s, _ := e.ts.st.GetScan(ctx, e.id); s.Pending != 1 || !s.RebootRequired {
		t.Fatalf("rescan: %+v", s)
	}
	// Job page: output, finished (no polling).
	_, body = e.b.get("/jobs/" + j.ID)
	if !strings.Contains(body, "Setting up openssl:amd64") || strings.Contains(body, "data-poll") || !strings.Contains(body, "patch (security)") {
		t.Fatal("job page")
	}
	_, body = e.b.get("/jobs?type=patch")
	if !strings.Contains(body, "/jobs/"+j.ID) {
		t.Fatal("jobs list")
	}

	// Patch all with a removal in the simulation: needs re-approval,
	// nothing applied.
	e.fake.extraSim = []api.PackageUpdate{{Name: "oldpkg", Arch: "amd64", Current: "1", Action: api.ActionRemove}}
	e.action(t, "patch-all")
	_ = e.ag.RunOnce(ctx)
	j = e.lastJob(t, "patch")
	if j.Status != api.JobNeedsReapproval || !strings.Contains(j.Output, "would remove oldpkg") || len(e.fake.applied) != 1 {
		t.Fatalf("removal: %s %v\n%s", j.Status, e.fake.applied, j.Output)
	}
	e.fake.extraSim = nil

	// Reboot if required: required now (after the patch). The journal marks
	// it rebooting; the server sees it running; no more jobs until reboot.
	e.action(t, "reboot-if-required")
	e.action(t, "scan")
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.boots) != 1 {
		t.Fatalf("reboots: %v", e.boots)
	}
	j = e.lastJob(t, "reboot")
	if j.Status != store.JobRunning || !strings.Contains(j.Output, "rebooting now") {
		t.Fatalf("reboot job before restart: %s %q", j.Status, j.Output)
	}
	if sj := e.lastJob(t, "scan"); sj.Status == api.JobDone {
		t.Fatal("ran a job while waiting for the reboot")
	}
	_ = e.ag.RunOnce(ctx) // redelivered reboot job: never reboots twice
	if len(e.boots) != 1 {
		t.Fatalf("reboot loop: %v", e.boots)
	}

	// The machine reboots (new boot ID) and the agent starts again.
	boot = "boot-B"
	e.ag = e.newAgent(t)
	if err := e.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	j = e.lastJob(t, "reboot")
	if j.Status != api.JobDone || !strings.Contains(j.Output, "rebooted") {
		t.Fatalf("reboot job after restart: %s %q", j.Status, j.Output)
	}
	if sj := e.lastJob(t, "scan"); sj.Status != api.JobDone {
		t.Fatalf("queued scan after reboot: %s", sj.Status)
	}
	if len(e.boots) != 1 {
		t.Fatalf("reboots: %v", e.boots)
	}

	// Reboot if required when it is not: done, no reboot.
	e.fake.reboot = false
	e.action(t, "reboot-if-required")
	_ = e.ag.RunOnce(ctx)
	if j = e.lastJob(t, "reboot"); j.Status != api.JobDone || !strings.Contains(j.Output, "no reboot needed") || len(e.boots) != 1 {
		t.Fatalf("not required: %s %q %v", j.Status, j.Output, e.boots)
	}

	// Audit trail.
	_, body = e.b.get("/audit")
	if !strings.Contains(body, "type=patch scope=security") || !strings.Contains(body, "type=reboot mode=if-required") {
		t.Error("audit lacks job.queue details")
	}
}

func TestBulkCancelTimeout(t *testing.T) {
	e := setupM4(t)
	ctx := context.Background()
	ts := e.ts

	// Two more hosts: a Proxmox node and a revoked guest.
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t2", 0, 5, time.Hour, "test")
	node := newAgent(t, ts, ts.ca.RootFingerprint())
	nf := testFacts("test")
	nf.Hostname, nf.Role = "pve1", api.RolePVENode
	if _, err := node.Enroll(ctx, tok, nf); err != nil {
		t.Fatal(err)
	}
	if _, err := node.Checkin(ctx, nf); err != nil {
		t.Fatal(err)
	}
	gone := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := gone.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	_ = ts.st.RevokeAgent(ctx, gone.Identity().AgentID)
	nodeID, goneID := node.Identity().AgentID, gone.Identity().AgentID

	_, body := e.b.get("/hosts")
	if !strings.Contains(body, `form="bulk"`) || !strings.Contains(body, `value="patch-security"`) {
		t.Fatal("hosts page has no bulk form")
	}
	if strings.Contains(body, `value="`+goneID+`" form="bulk"`) {
		t.Error("revoked host is selectable")
	}

	bulk := func(action string, ids ...string) string {
		r, _ := e.b.post("/hosts/bulk", url.Values{"action": {action}, "id": ids})
		return r.Request.URL.Query().Get("flash")
	}
	f := bulk("patch-security", e.id, nodeID, goneID, e.id)
	if !strings.Contains(f, "queued on 1 host.") || !strings.Contains(f, "Proxmox VE node") || !strings.Contains(f, "Skipped 1 (the agent is revoked)") {
		t.Fatalf("bulk patch: %q", f)
	}
	f = bulk("scan", e.id, nodeID)
	if !strings.Contains(f, "queued on 2 hosts.") {
		t.Fatalf("bulk scan: %q", f)
	}
	if f = bulk("scan", e.id); !strings.Contains(f, "already queued") {
		t.Fatalf("bulk duplicate: %q", f)
	}
	if f = bulk("", e.id); f != "Choose an action." {
		t.Fatalf("no action: %q", f)
	}
	if f = bulk("scan"); f != "Select at least one host." {
		t.Fatalf("no hosts: %q", f)
	}

	// Cancel the node's queued scan: it is not delivered.
	js, _ := ts.st.ListAllJobs(ctx, store.JobFilter{AgentID: nodeID, Status: "open"}, 10)
	if len(js) != 1 {
		t.Fatalf("node jobs: %d", len(js))
	}
	r, _ := e.b.post("/jobs/"+js[0].ID+"/cancel", url.Values{})
	if !strings.Contains(r.Request.URL.Query().Get("flash"), "cancelled") {
		t.Fatal("cancel")
	}
	if resp, _ := node.Checkin(ctx, nf); len(resp.Jobs) != 0 {
		t.Fatal("cancelled job delivered")
	}
	r, _ = e.b.post("/jobs/"+js[0].ID+"/cancel", url.Values{})
	if !strings.Contains(r.Request.URL.Query().Get("flash"), "Only jobs that have not started") {
		t.Fatal("second cancel")
	}

	// Timeout: a running job with no result is failed by the server; a late
	// result still replaces it.
	resp, _ := e.c.Checkin(ctx, testFacts("test"))
	var patch api.Job
	for _, j := range resp.Jobs {
		if j.Type == "patch" {
			patch = j
		}
	}
	if patch.ID == "" {
		t.Fatal("patch job not delivered")
	}
	// A long job: the agent does not check in while it runs, but its
	// progress posts keep the host online (it was shown offline while the
	// live log was streaming).
	if err := ts.st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DB().ExecContext(ctx, `UPDATE agents SET last_seen = last_seen - 3600 WHERE id = ?`, e.id); err != nil {
		t.Fatal(err)
	}
	if _, body = e.b.get("/hosts"); !strings.Contains(body, "Offline <b>1</b>") {
		t.Fatal("setup: host should look offline after an hour without a check-in")
	}
	if err := e.c.SendProgress(ctx, api.JobProgress{JobID: patch.ID, Attempt: patch.Attempt, Output: "working..."}); err != nil {
		t.Fatal(err)
	}
	if _, body = e.b.get("/hosts"); !strings.Contains(body, "Offline <b>0</b>") {
		t.Fatal("a host posting job progress is shown offline")
	}
	_, body = e.b.get("/jobs/" + patch.ID)
	if !strings.Contains(body, "data-poll") || !strings.Contains(body, "working...") {
		t.Fatal("running job page should poll and show progress")
	}
	// Late by its limit, or silent for too long.
	for _, c := range []struct {
		after          time.Duration
		limit, silence time.Duration
		want           string // "" = not yet
	}{
		{65 * time.Minute, time.Hour, 0, ""},
		{65 * time.Minute, 4 * time.Hour, time.Hour, ""},
		{75 * time.Minute, 4 * time.Hour, time.Hour, "no sign of life from the agent for 1h10m0s"},
		{75 * time.Minute, time.Hour, 0, "no result from the agent within 1h10m0s"},
	} {
		if _, err := ts.st.DB().ExecContext(ctx, `UPDATE jobs SET status = 'running', output = 'x', closed_by_server = 0, finished_at = NULL WHERE id = ?`, patch.ID); err != nil {
			t.Fatal(err)
		}
		closed, err := ts.st.TimeOutJobs(ctx, time.Now().Add(c.after), func(j *store.JobRow) (time.Duration, time.Duration) {
			if j.Type != "patch" || j.OSID == "" {
				t.Errorf("limits asked for %+v", j)
			}
			return c.limit, c.silence
		}, 10*time.Minute)
		if err != nil || (len(closed) == 1) != (c.want != "") {
			t.Fatalf("%+v: %v %d", c, err, len(closed))
		}
		if j, _ := ts.st.GetJob(ctx, patch.ID); c.want != "" && (closed[0].ID != patch.ID || j.Status != api.JobFailed || !j.ClosedByServer || !strings.Contains(j.Output, c.want)) {
			t.Fatalf("%+v: %+v", c, j)
		}
	}
	if err := e.c.SendResult(ctx, api.JobResult{JobID: patch.ID, Attempt: patch.Attempt, Status: api.JobDone, Output: "late but fine", StartedAt: time.Now(), FinishedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if j, _ := ts.st.GetJob(ctx, patch.ID); j.Status != api.JobDone || j.ClosedByServer {
		t.Fatalf("late result: %+v", j)
	}
	// Progress for a finished or unknown job: 410.
	err := e.c.SendProgress(ctx, api.JobProgress{JobID: patch.ID, Attempt: patch.Attempt, Output: "x"})
	if !client.IsStatus(err, http.StatusGone) {
		t.Fatalf("stale progress: %v", err)
	}
	// The Jobs page filters.
	_, body = e.b.get("/jobs?status=cancelled")
	if !strings.Contains(body, js[0].ID) || strings.Contains(body, patch.ID) {
		t.Fatal("status filter")
	}
}
