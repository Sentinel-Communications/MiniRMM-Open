package httpd_test

// Milestone 22: the node updates of several clusters. They take turns, and
// hold up only their own cluster.

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// machines is a server with standalone Proxmox machines, which are patched
// in place.
func machines(t *testing.T, names ...string) *m8env {
	t.Helper()
	e := setupM8(t, named("", names[0]))
	for _, n := range names[1:] {
		e.addNodes(t, named("", n))
	}
	e.round(t)
	e.saveNodePolicy(t, url.Values{"reboot": {"never"}})
	return e
}

// runsNow are the runs that aren't over, by cluster.
func (e *m8env) runsNow(t *testing.T) map[string]string {
	t.Helper()
	runs, err := e.ts.st.ListRuns(e.ctx, store.RunRunning, 20)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range runs {
		out[r.About] = r.ID
	}
	return out
}

// finish drives everything until no run is going.
func (e *m8env) finish(t *testing.T) {
	t.Helper()
	for range 100 {
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
		if len(e.runsNow(t)) == 0 {
			return
		}
		e.round(t)
	}
	t.Fatalf("still going: %v", e.runsNow(t))
}

// became says how runs ended: "alpha done: 1 done".
func (e *m8env) became(t *testing.T, runs map[string]string, names ...string) string {
	t.Helper()
	var out []string
	for _, n := range names {
		r, err := e.ts.st.GetRun(e.ctx, runs[n])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s: %s", n, r.State, r.Summary))
	}
	return strings.Join(out, "\n")
}

func (e *m8env) upgrades() string {
	var out []string
	for _, n := range e.nodes {
		out = append(out, fmt.Sprint(n.apt.upgrades))
	}
	return strings.Join(out, " ")
}

func (e *m8env) setCluster(t *testing.T, node string, updates bool) {
	t.Helper()
	form := url.Values{"retention_days": {"7"}, "relup_retention_days": {"7"}}
	if updates {
		form.Set("updates", "1")
	}
	if r, _ := e.b.post(e.clusterOf(t, e.node(t, node).id)+"/settings", form); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Fatal(flashOf(r))
	}
}

func TestNodeUpdatesTakeTurns(t *testing.T) {
	e := machines(t, "alpha", "beta", "gamma")
	all := []string{"alpha", "beta", "gamma"}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n%s\nwant\n%s", what, got, want)
		}
	}

	// One fails after it began to patch: the ones after it don't start.
	e.node(t, "beta").apt.fail = errors.New("dpkg returned an error")
	r, _ := e.b.post(fmt.Sprintf("/policies/%d/run", e.gid), url.Values{})
	check("the flash", flashOf(r), "Rolling node updates started, one after the other: alpha, beta, gamma.")
	runs := e.runsNow(t)
	e.finish(t)
	const notStarted = " stopped: not started: the update of beta before it stopped"
	if s := e.became(t, runs, all...); !strings.HasPrefix(s, "alpha done: 1 done\nbeta stopped: stopped at beta, step Patch (dist-upgrade): ") || !strings.HasSuffix(s, "\ngamma"+notStarted) {
		t.Errorf("after a failure:\n%s", s)
	}
	check("upgrades", e.upgrades(), "1 0 0")
	if a := latestAlert(t, e.ts, "node-run-stopped"); a.Title != "Rolling node update stopped at beta" || !strings.Contains(a.Body, "Not started: the updates of gamma, which would have come next.") {
		t.Errorf("alert: %+v", a)
	}
	if h := runHost(t, e.ts, runs["gamma"], e.node(t, "gamma").id); h.State != store.HostSkipped {
		t.Errorf("gamma: %s %s", h.State, h.Detail)
	}
	// Resumed, it goes on alone.
	e.node(t, "beta").apt.fail = nil
	if r, _ := e.b.post("/runs/"+runs["beta"]+"/resume", url.Values{}); flashOf(r) != "Run resumed." {
		t.Fatal(flashOf(r))
	}
	e.finish(t)
	check("resumed", e.became(t, runs, all...), "alpha done: 1 done\nbeta done: 1 done\ngamma"+notStarted)
	check("upgrades", e.upgrades(), "1 1 0")

	// If the first node doesn't pass its precheck, nothing was changed: the
	// next one begins.
	e.node(t, "alpha").hostJob = false
	e.start(t, e.node(t, "alpha"))
	e.startRolling(t)
	runs = e.runsNow(t)
	e.finish(t)
	if s := e.became(t, runs, all...); !strings.HasPrefix(s, "alpha stopped: stopped at alpha, step Precheck") || !strings.HasSuffix(s, "\nbeta done: 1 done\ngamma done: 1 done") {
		t.Errorf("a failed precheck:\n%s", s)
	}
	check("upgrades", e.upgrades(), "1 2 1")
	e.node(t, "alpha").hostJob = true
	e.start(t, e.node(t, "alpha"))

	// Stop, on the one that is going, stops them all: before it has a job,
	// and during one.
	for i, want := range []string{"Run stopped. The updates that waited for it don't start: beta, gamma.", "Run stopping: no new hosts start; 1 already patching or rebooting finish first."} {
		e.startRolling(t)
		runs = e.runsNow(t)
		if i == 1 {
			e.ts.srv.RunEngineOnce(e.ctx, time.Now())
		}
		r, _ = e.b.post("/runs/"+runs["alpha"]+"/stop", url.Values{})
		check("stop", flashOf(r), want)
		e.finish(t)
		if s := e.became(t, runs, all...); !strings.HasPrefix(s, "alpha stopped: ") || strings.Count(s, " stopped: not started: the update of alpha before it stopped") != 2 {
			t.Errorf("stopped:\n%s", s)
		}
	}
	check("upgrades", e.upgrades(), "1 2 1")

	// On one that waits: the others go on.
	e.startRolling(t)
	runs = e.runsNow(t)
	e.b.post("/runs/"+runs["beta"]+"/stop", url.Values{})
	e.finish(t)
	if s := e.became(t, runs, all...); !strings.HasPrefix(s, "alpha done: 1 done\nbeta stopped: run stopped by admin") || !strings.HasSuffix(s, "\ngamma done: 1 done") {
		t.Errorf("one that waited, stopped:\n%s", s)
	}
	check("upgrades", e.upgrades(), "2 2 2")

	// The window of one ends while it waits.
	e.startRolling(t)
	runs = e.runsNow(t)
	if _, err := e.ts.st.DB().Exec(`UPDATE runs SET window_end = ? WHERE id = ?`, time.Now().Add(-time.Minute).Unix(), runs["beta"]); err != nil {
		t.Fatal(err)
	}
	e.finish(t)
	check("a window that ended", e.became(t, runs, all...), "alpha done: 1 done\nbeta done: 1 skipped\ngamma done: 1 done")
	check("upgrades", e.upgrades(), "3 2 3")

	// The patch order, and node updates that are off.
	e.b.post("/hosts/"+e.node(t, "gamma").id+"/order", url.Values{"place": {"1"}})
	e.setCluster(t, "beta", false)
	r, _ = e.b.post(fmt.Sprintf("/policies/%d/run", e.gid), url.Values{})
	check("the flash", flashOf(r), "Rolling node updates started, one after the other: gamma, alpha.")
	// Again: each is busy. But not the one that was left out.
	if r, _ = e.b.post(fmt.Sprintf("/policies/%d/run", e.gid), url.Values{}); flashOf(r) != "Not started: a rolling node update is already running." || !strings.HasPrefix(r.Request.URL.Path, "/runs/") {
		t.Errorf("again: %s %s", r.Request.URL.Path, flashOf(r))
	}
	r, _ = e.b.post(e.clusterOf(t, e.node(t, "beta").id)+"/update", url.Values{})
	check("the flash", flashOf(r), "Rolling node update started.")
	e.finish(t)
	check("upgrades", e.upgrades(), "4 3 4")
	e.setCluster(t, "alpha", false)
	e.setCluster(t, "gamma", false)
	r, _ = e.b.post(fmt.Sprintf("/policies/%d/run", e.gid), url.Values{})
	check("the flash", flashOf(r), "Not started: node updates are off for every cluster (each has a setting for it).")
}

// A scheduled run that finds node updates off everywhere says so once.
func TestScheduledNodeUpdates(t *testing.T) {
	e := machines(t, "alpha", "beta")
	now := time.Now().UTC().Truncate(time.Minute)
	e.saveNodePolicy(t, url.Values{"reboot": {"never"}, "enabled": {"1"}, "day": {"1", "2", "4", "8", "16", "32", "64"}, "start_time": {now.Add(time.Minute).Format("15:04")}})
	slot := now.Add(time.Minute)
	e.setCluster(t, "beta", false)
	e.ts.srv.RunEngineOnce(e.ctx, slot.Add(10*time.Second))
	runs := e.runsNow(t)
	if len(runs) != 1 || runs["alpha"] == "" {
		t.Fatalf("runs: %v", runs)
	}
	e.finish(t)
	if got := e.upgrades(); got != "1 0" {
		t.Errorf("upgrades: %s", got)
	}
	e.setCluster(t, "alpha", false)
	next := slot.Add(24 * time.Hour)
	for i := range 3 {
		e.ts.srv.RunEngineOnce(e.ctx, next.Add(time.Duration(i+1)*20*time.Second))
	}
	if runs := e.runsNow(t); len(runs) != 0 {
		t.Errorf("runs: %v", runs)
	}
	as, err := e.ts.st.ListAlerts(e.ctx, store.AlertFilter{Type: "node-run-stopped"}, 10)
	if err != nil || len(as) != 1 || as[0].Title != "Scheduled rolling node update not started" || as[0].Body != "Node updates are off for every cluster (each has a setting for it)." {
		t.Errorf("alerts: %+v, %v", as, err)
	}
}

// A node whose agent is offline doesn't hold up a run without end, and
// doesn't start an old job when it comes back.
func TestNodeUpdateOfNodeThatIsOff(t *testing.T) {
	e := setupM8(t, named("homelab", "pve1", "pve2"))
	e.saveNodePolicy(t, nil)
	off := e.node(t, "pve2")
	off.off = true
	id := e.startRolling(t)
	rolling := func() *store.Rolling {
		t.Helper()
		ro, err := e.ts.st.GetRolling(e.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return ro
	}
	e.drive(t, id, func() bool { ro := rolling(); return ro.Idx == 1 && ro.JobID != "" })
	job, now := rolling().JobID, time.Now()
	e.ts.srv.RunEngineOnce(e.ctx, now.Add(14*time.Minute))
	if r, _ := e.ts.st.GetRun(e.ctx, id); r.State != store.RunRunning {
		t.Fatalf("after 14 minutes: %s %s", r.State, r.Summary)
	}
	e.ts.srv.RunEngineOnce(e.ctx, now.Add(16*time.Minute))
	if r, _ := e.ts.st.GetRun(e.ctx, id); r.State != store.RunStopped || !strings.Contains(r.Summary, "stopped at pve2, step Precheck: the agent on pve2 is offline and hasn't taken its job for 15 minutes") {
		t.Errorf("after 16 minutes: %s %s", r.State, r.Summary)
	}
	if j, _ := e.ts.st.GetJob(e.ctx, job); j.Status != store.JobCancelled {
		t.Errorf("its job is %s", j.Status)
	}
	off.off = false
	e.round(t)
	if off.apt.upgrades != 0 {
		t.Error("updated after the run had stopped")
	}
	if r, _ := e.b.post("/runs/"+id+"/resume", url.Values{}); flashOf(r) != "Run resumed." {
		t.Fatal(flashOf(r))
	}
	if r := e.drive(t, id, nil); r.State != store.RunDone || r.Summary != "2 done" || e.upgrades() != "1 1" {
		t.Errorf("resumed: %s %s, upgrades %s", r.State, r.Summary, e.upgrades())
	}
}

// A run that is resumed after its window goes on, for as long as a window.
func TestResumeAfterWindow(t *testing.T) {
	e := setupM8(t, named("homelab", "pve1", "pve2"))
	e.saveNodePolicy(t, nil)
	e.node(t, "pve1").apt.fail = errors.New("dpkg returned an error")
	id := e.startRolling(t)
	if r := e.drive(t, id, nil); r.State != store.RunStopped {
		t.Fatalf("%s %s", r.State, r.Summary)
	}
	if _, err := e.ts.st.DB().Exec(`UPDATE runs SET started_at = started_at - 100000, window_end = window_end - 100000 WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	e.node(t, "pve1").apt.fail = nil
	e.b.post("/runs/"+id+"/resume", url.Values{})
	if r := e.drive(t, id, nil); r.State != store.RunDone || r.Summary != "2 done" || e.upgrades() != "1 1" || time.Until(r.WindowEnd) < 200*time.Minute {
		t.Errorf("%s %s, upgrades %s, until %s\n%s", r.State, r.Summary, e.upgrades(), r.WindowEnd, events(t, e, id))
	}
}

// A patch run and a node update wait for each other only if they are about
// the same cluster.
func TestLocksPerCluster(t *testing.T) {
	e := machines(t, "alpha", "beta")
	e.nodes[0].cl.AddGuest(vm(100, "web", "alpha", "02:00:00:00:77:01"))
	e.nodes[1].cl.AddGuest(vm(100, "db", "beta", "02:00:00:00:77:02"))
	web := newFakeAgent(t, e.ts, "web", "0.21.0", "", "02:00:00:00:77:01")
	db := newFakeAgent(t, e.ts, "db", "0.21.0", "", "02:00:00:00:77:02")
	e.sync(t)
	groups := map[*fakeAgent]int64{}
	for a, want := range map[*fakeAgent]string{web: "100 alpha", db: "100 beta"} {
		if got := e.mapped(t, a.id); got != want {
			t.Fatalf("mapped to %s, want %s", got, want)
		}
		gid := createGroup(t, e.b, "of "+a.f.Hostname)
		_ = e.ts.st.SetAgentGroup(e.ctx, a.id, gid)
		savePolicy(t, e.b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}})
		groups[a] = gid
		a.scan(t)
	}
	patched := func(a *fakeAgent) {
		t.Helper()
		a.checkin()
		for _, j := range a.jobs {
			if err := a.c.SendResult(e.ctx, api.JobResult{JobID: j.ID, Attempt: j.Attempt, Status: api.JobDone, StartedAt: time.Now(), FinishedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
		a.jobs = nil
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	}
	state := func(run string, a *fakeAgent) string {
		t.Helper()
		h := runHost(t, e.ts, run, a.id)
		return h.State + ": " + h.Detail
	}
	button := func(node string) string {
		t.Helper()
		r, _ := e.b.post(e.clusterOf(t, e.node(t, node).id)+"/update", url.Values{})
		return strings.TrimPrefix(r.Request.URL.Path, "/runs/")
	}

	held := func(alpha, beta string) { // the update of the agent there
		t.Helper()
		for node, want := range map[string]string{"alpha": alpha, "beta": beta} {
			if got, err := e.ts.srv.NodeHeld(e.ctx, e.node(t, node).id); err != nil || got != want {
				t.Errorf("the agent of %s waits for %q, want %q, %v", node, got, want, err)
			}
		}
	}

	// A guest on alpha is being patched: alpha waits, beta doesn't.
	held("", "")
	webRun := runNow(t, e.b, groups[web])
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if s := state(webRun, web); !strings.HasPrefix(s, "patching") {
		t.Fatal(s)
	}
	held("guest patch run "+webRun+" is patching hosts", "")
	alpha := button("alpha")
	held("a rolling node update is running", "")
	beta := button("beta")
	if r := e.drive(t, beta, nil); r.State != store.RunDone || e.upgrades() != "0 1" {
		t.Errorf("beta: %s %s, upgrades %s", r.State, r.Summary, e.upgrades())
	}
	if log := events(t, e, alpha); !strings.Contains(log, "waiting: guest patch run "+webRun+" has hosts patching") {
		t.Errorf("alpha:\n%s", log)
	}
	// Alpha's update has begun, though it waits: no other guest there is
	// started, but one on beta is.
	dbRun := runNow(t, e.b, groups[db])
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if s := state(dbRun, db); !strings.HasPrefix(s, "patching") {
		t.Errorf("the guest on beta: %s", s)
	}
	patched(web)
	web.scan(t)
	webRun = runNow(t, e.b, groups[web])
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if s := state(webRun, web); s != "pending: waiting: a rolling Proxmox node update is running" {
		t.Errorf("the guest on alpha: %s", s)
	}
	if r := e.drive(t, alpha, nil); r.State != store.RunDone || e.upgrades() != "1 1" {
		t.Errorf("alpha: %s %s, upgrades %s", r.State, r.Summary, e.upgrades())
	}
	e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	if s := state(webRun, web); !strings.HasPrefix(s, "patching") {
		t.Errorf("the guest on alpha, afterwards: %s", s)
	}
}
