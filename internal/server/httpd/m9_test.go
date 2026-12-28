package httpd_test

// Milestone 9: protocol gating, agent update rollouts, GitHub release
// fetch.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// fakeAgent drives the agent API by hand: it checks in with chosen facts
// and answers update-agent jobs as a real agent's outcome would look.
type fakeAgent struct {
	t       *testing.T
	c       *client.Client
	id      string
	f       api.Facts
	jobs    []api.Job
	offline bool
}

func m9Setup(t *testing.T) (*testServer, *browser) {
	t.Helper()
	ts := startServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(serverCtx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	return ts, b
}

func newFakeAgent(t *testing.T, ts *testServer, name, version, role string, mac string) *fakeAgent {
	t.Helper()
	ctx := serverCtx
	tok, _, _ := ts.st.CreateEnrollToken(ctx, name, 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	f := testFacts(version)
	// Not the hardware ID of the machine the tests run on: it would be the
	// same for all of them.
	f.Hostname, f.Role, f.MACs, f.SMBIOSUUID = name, role, []string{mac}, ""
	if _, err := c.Enroll(ctx, tok, f); err != nil {
		t.Fatal(err)
	}
	a := &fakeAgent{t: t, c: c, id: c.Identity().AgentID, f: f}
	a.checkin()
	return a
}

func (a *fakeAgent) checkin() {
	a.t.Helper()
	if a.offline {
		return
	}
	a.f.AgentTime = time.Now()
	resp, err := a.c.Checkin(serverCtx, a.f)
	if err != nil {
		a.t.Fatalf("%s check-in: %v", a.f.Hostname, err)
	}
	a.jobs = resp.Jobs
}

// scan reports an update to install.
func (a *fakeAgent) scan(t *testing.T) {
	t.Helper()
	if err := a.c.SendScan(serverCtx, &api.ScanReport{Manager: "apt", ScannedAt: time.Now().UTC(), SecurityKnown: true, Packages: basePkgs()}); err != nil {
		t.Fatal(err)
	}
}

// update answers an update-agent job: ok installs it (the new version
// checks in, then the job is done), otherwise it rolls back.
func (a *fakeAgent) update(ok bool) bool {
	a.t.Helper()
	for _, j := range a.jobs {
		if j.Type != "update-agent" {
			continue
		}
		res := api.JobResult{JobID: j.ID, Attempt: j.Attempt, StartedAt: time.Now(), FinishedAt: time.Now()}
		if ok {
			a.f.AgentVersion = j.Params[api.ParamVersion]
			a.checkin()
			res.Status, res.Output = api.JobDone, "updated to "+a.f.AgentVersion
		} else {
			res.Status, res.Output = api.JobFailed, "rolled-back: the new agent did not check in within 5m0s"
		}
		if err := a.c.SendResult(serverCtx, res); err != nil {
			a.t.Fatal(err)
		}
		a.jobs = nil
		return true
	}
	return false
}

func importSigned(t *testing.T, b *browser, version string) {
	t.Helper()
	bin := fakeBinary(version)
	man, sig := signRelease(t, testReleasePriv, version, agent.Platform(), bin)
	r := b.upload("/updates/upload", map[string][]byte{"binary": bin, "manifest": man, "signature": sig})
	if f := flashOf(r); !strings.HasPrefix(f, "Imported "+version) {
		t.Fatalf("import %s: %s", version, f)
	}
}

func TestProtocolGating(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := serverCtx
	old := newFakeAgent(t, ts, "old", "0.9.0", api.RoleGuest, "02:00:00:00:00:01")

	// A newer agent than the server is refused with a clear message.
	client.Protocol = api.ProtocolVersion + 1
	_, err := old.c.Checkin(ctx, old.f)
	client.Protocol = api.ProtocolVersion
	if !client.IsCode(err, api.CodeServerTooOld) || !strings.Contains(err.Error(), "upgrade the server first") {
		t.Fatalf("newer agent: %v", err)
	}

	// The server moves two protocols ahead: the agent is now too old.
	defer httpd.SetServerProtocol(api.ProtocolVersion + 2)()
	scanID, _ := ts.st.QueueJob(ctx, old.id, "scan", nil, "test")
	old.checkin()
	if len(old.jobs) != 0 {
		t.Fatalf("held jobs delivered to an old agent: %+v", old.jobs)
	}
	a, _ := ts.st.GetAgent(ctx, old.id)
	if a.Protocol != api.ProtocolVersion {
		t.Fatalf("protocol stored %d", a.Protocol)
	}
	if _, body := b.get("/hosts/" + old.id); !strings.Contains(body, "update required") {
		t.Fatal("host page has no update-required tag")
	}
	if _, body := b.get("/hosts"); !strings.Contains(body, "update required") {
		t.Fatal("hosts list has no update-required tag")
	}
	al, _ := ts.st.ListAlerts(ctx, store.AlertFilter{Type: "agent-update-required"}, 10)
	if len(al) != 1 || !strings.Contains(al[0].Title, "old") {
		t.Fatalf("update-required alert: %+v", al)
	}
	old.checkin() // once per agent and protocol, not per check-in
	if al, _ := ts.st.ListAlerts(ctx, store.AlertFilter{Type: "agent-update-required"}, 10); len(al) != 1 || al[0].Count != 1 {
		t.Fatalf("alert repeated: %d", len(al))
	}
	// Only agent updates can be queued from the dashboard.
	r, _ := b.post("/hosts/"+old.id+"/jobs", url.Values{"action": {"scan"}})
	if f := flashOf(r); !strings.Contains(f, "too old for this server") {
		t.Fatalf("scan queued on an old agent: %s", f)
	}
	importSigned(t, b, "0.9.1")
	r, _ = b.post("/hosts/"+old.id+"/jobs", url.Values{"action": {"update-agent"}})
	if f := flashOf(r); !strings.Contains(f, "queued") {
		t.Fatalf("update refused on an old agent: %s", f)
	}
	old.checkin()
	if len(old.jobs) != 1 || old.jobs[0].Type != "update-agent" {
		t.Fatalf("old agent got %+v", old.jobs)
	}
	// The frozen update path still serves the old agent its binary.
	if _, _, err := old.c.DownloadUpdate(ctx, api.UpdateRequest{JobID: old.jobs[0].ID, Version: "0.9.1", Platform: agent.Platform()}, tempFile(t)); err != nil {
		t.Fatalf("download on the frozen path: %v", err)
	}

	// Back to the current protocol: the held scan is delivered.
	httpd.SetServerProtocol(api.ProtocolVersion)
	old.checkin()
	if !slices.ContainsFunc(old.jobs, func(j api.Job) bool { return j.ID == scanID }) {
		t.Fatalf("held scan not delivered: %+v", old.jobs)
	}
}

func TestRollout(t *testing.T) {
	needsServer(t, "agent rollouts")
	ts, b := m9Setup(t)
	ctx := serverCtx
	canaryGroup, _ := ts.st.CreateGroup(ctx, "canary")
	var guests []*fakeAgent
	for i := range 6 {
		guests = append(guests, newFakeAgent(t, ts, fmt.Sprintf("g%d", i), "0.9.0", api.RoleGuest, fmt.Sprintf("02:00:00:00:01:%02x", i)))
	}
	_ = ts.st.SetAgentGroup(ctx, guests[0].id, canaryGroup)
	node := newFakeAgent(t, ts, "pve1", "0.9.0", api.RolePVENode, "02:00:00:00:02:01")
	self := newFakeAgent(t, ts, "minirmm", "0.9.0", api.RoleGuest, "bc:24:11:00:09:09")
	ts.srv.SetServerMACs([]string{"bc:24:11:00:09:09"})
	importSigned(t, b, "0.9.1")
	// The engine runs on the real clock: with the default patch policies
	// (Sunday 03:00, 2 hours) it would start a real patch run in that window,
	// and the rollout would rightly wait for it. Patch policies off.
	groups, err := ts.st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		p := store.DefaultPolicy(g.ID)
		p.Enabled = false
		if err := ts.st.SavePolicy(ctx, p, "test"); err != nil {
			t.Fatal(err)
		}
	}

	// Policy: canary group, batches of 2, stop after 2 failures.
	r, _ := b.post("/updates/policy", url.Values{"trigger": {"manual"}, "day": {"1"}, "start_time": {"02:00"},
		"canary_group": {fmt.Sprint(canaryGroup)}, "soak_hours": {"24"}, "batch_size": {"2"}, "threshold": {"2"}})
	if f := flashOf(r); f != "Update policy saved." {
		t.Fatalf("policy: %s", f)
	}
	r, _ = b.post("/updates/rollout", url.Values{})
	f := flashOf(r)
	if !strings.HasPrefix(f, "Rollout started") {
		t.Fatalf("start: %s", f)
	}
	runID := strings.TrimPrefix(r.Request.URL.Path, "/runs/")
	if r, _ := b.post("/updates/rollout", url.Values{}); !strings.Contains(flashOf(r), "already open") {
		t.Fatal("second rollout started")
	}
	hosts, _ := ts.st.RunHosts(ctx, runID)
	if len(hosts) != 7 || slices.ContainsFunc(hosts, func(h *store.RunHost) bool { return h.AgentID == self.id }) {
		t.Fatalf("rollout hosts: %d (the server's own agent must be left out)", len(hosts))
	}
	all := append(append([]*fakeAgent{}, guests...), node, self)
	tick := func() {
		t.Helper()
		ts.srv.RunEngineOnce(ctx, time.Now())
		for _, a := range all {
			a.checkin()
		}
	}
	updating := func() (n []string) {
		for _, a := range all {
			if slices.ContainsFunc(a.jobs, func(j api.Job) bool { return j.Type == "update-agent" }) {
				n = append(n, a.f.Hostname)
			}
		}
		return n
	}

	// Canary first: only g0.
	tick()
	if u := updating(); !slices.Equal(u, []string{"g0"}) {
		t.Fatalf("canary phase updates %v", u)
	}
	guests[0].update(true)
	tick()
	ro, _ := ts.st.GetRollout(ctx, runID)
	if ro.Phase != "soak" || !ro.Waiting || len(updating()) != 0 {
		t.Fatalf("after the canary: phase %s waiting %t updating %v", ro.Phase, ro.Waiting, updating())
	}
	// A manual rollout waits for Continue.
	tick()
	if len(updating()) != 0 {
		t.Fatal("soak did not wait")
	}
	if _, body := b.get("/runs/" + runID); !strings.Contains(body, "Agent rollout: 0.9.1") || !strings.Contains(body, "Continue: update the rest") {
		t.Fatal("run page")
	}
	// g5 goes offline: it is updated later, while the rollout is open.
	guests[5].offline = true
	if err := ts.st.Flush(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.st.DB().ExecContext(ctx, `UPDATE agents SET last_seen = last_seen - 3600 WHERE id = ?`, guests[5].id); err != nil {
		t.Fatal(err)
	}
	r, _ = b.post("/runs/"+runID+"/continue", url.Values{})
	_ = r
	ro, _ = ts.st.GetRollout(ctx, runID)
	if ro.Phase != "soak" || ro.Waiting {
		t.Fatalf("continue: %s %t", ro.Phase, ro.Waiting)
	}
	tick() // soak -> guests
	tick()
	if u := updating(); len(u) != 2 || slices.Contains(u, "pve1") {
		t.Fatalf("first batch %v", u)
	}
	// Slots free as agents check in on the new version.
	for _, a := range guests[1:3] {
		a.update(true)
	}
	tick()
	if u := updating(); len(u) != 2 || u[0] != "g3" {
		t.Fatalf("second batch %v", u)
	}
	// The node agent waits while a guest patch run is busy: not tested
	// here (TestRollingGuidedAndLocks covers updateParams' locks).
	for _, a := range guests[3:5] {
		a.update(true)
	}
	tick() // guests done (g5 offline) -> nodes
	tick()
	if u := updating(); !slices.Equal(u, []string{"pve1"}) {
		hs, _ := ts.st.RunHosts(ctx, runID)
		for _, h := range hs {
			t.Logf("%s %s %s", h.Hostname, h.State, h.Detail)
		}
		ro, _ := ts.st.GetRollout(ctx, runID)
		t.Fatalf("node phase %v (%s)", u, ro.Phase)
	}
	node.update(true)
	tick()
	if run, _ := ts.st.GetRun(ctx, runID); run.State != store.RunRunning {
		t.Fatalf("rollout closed with an offline agent pending: %s", run.State)
	}
	// The offline agent comes back and gets its update.
	guests[5].offline = false
	tick()
	tick()
	if !guests[5].update(true) {
		t.Fatal("offline agent not updated when it came back")
	}
	tick()
	run, _ := ts.st.GetRun(ctx, runID)
	if run.State != store.RunDone || !strings.Contains(run.Summary, "7 done") {
		t.Fatalf("rollout end: %s %q", run.State, run.Summary)
	}
	if al, _ := ts.st.ListAlerts(ctx, store.AlertFilter{Type: "run-summary"}, 5); len(al) == 0 || !strings.Contains(al[0].Title, "Agent rollout finished") {
		t.Fatal("no summary alert")
	}
	if a, _ := ts.st.GetAgent(ctx, self.id); a.AgentVersion != "0.9.0" {
		t.Fatal("the server's own agent was updated")
	}

	// Failures: the canary rolls back, the rollout stops.
	importSigned(t, b, "0.9.2")
	r, _ = b.post("/updates/rollout", url.Values{})
	runID = strings.TrimPrefix(r.Request.URL.Path, "/runs/")
	tick()
	guests[0].update(false)
	tick()
	run, _ = ts.st.GetRun(ctx, runID)
	if run.State != store.RunStopped || !strings.Contains(run.Summary, "canary g0 failed or rolled back") {
		t.Fatalf("canary rollback: %s %q", run.State, run.Summary)
	}
	if u := updating(); len(u) != 0 {
		t.Fatalf("updates after the stop: %v", u)
	}

	// Threshold: no canary group (first batch is the canary), two
	// rollbacks stop it.
	_, _ = b.post("/updates/policy", url.Values{"trigger": {"manual"}, "day": {"1"}, "start_time": {"02:00"},
		"canary_group": {"0"}, "soak_hours": {"24"}, "batch_size": {"2"}, "threshold": {"2"}})
	importSigned(t, b, "0.9.3")
	r, _ = b.post("/updates/rollout", url.Values{})
	runID = strings.TrimPrefix(r.Request.URL.Path, "/runs/")
	tick()
	u := updating()
	if len(u) != 2 {
		t.Fatalf("first-batch canary %v", u)
	}
	for _, a := range all {
		if slices.Contains(u, a.f.Hostname) {
			a.update(false)
		}
	}
	tick()
	run, _ = ts.st.GetRun(ctx, runID)
	if run.State != store.RunStopped || !strings.Contains(run.Summary, "threshold of 2") && !strings.Contains(run.Summary, "canary") {
		t.Fatalf("threshold: %s %q", run.State, run.Summary)
	}
	if al, _ := ts.st.ListAlerts(ctx, store.AlertFilter{Type: "agent-update-failed"}, 10); !slices.ContainsFunc(al, func(a *store.Alert) bool { return strings.Contains(a.Title, "Agent rollout stopped") }) {
		t.Fatal("no rollout-stopped alert")
	}
}

func TestAutomaticRollout(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := serverCtx
	g := newFakeAgent(t, ts, "g", "0.9.0", api.RoleGuest, "02:00:00:00:03:01")
	importSigned(t, b, "0.9.1")
	// Automatic, every day, in a window that opened 10 minutes ago:
	// saving does not fire a window that has already started.
	start := time.Now().UTC().Add(-10 * time.Minute).Format("15:04")
	r, _ := b.post("/updates/policy", url.Values{"trigger": {"automatic"}, "day": {"1", "2", "4", "8", "16", "32", "64"},
		"start_time": {start}, "time_zone": {"UTC"}, "canary_group": {"0"}, "soak_hours": {"1"}, "batch_size": {"5"}, "threshold": {"2"}})
	if f := flashOf(r); f != "Update policy saved." {
		t.Fatalf("policy: %s", f)
	}
	ts.srv.RunEngineOnce(ctx, time.Now())
	if run, _ := ts.st.ActiveRollout(ctx); run != nil {
		t.Fatal("rollout started in a window that opened before the policy was saved")
	}
	// As if the window had opened after the save.
	raw, _ := ts.st.GetSetting(ctx, "updates.policy")
	var pol map[string]any
	_ = json.Unmarshal([]byte(raw), &pol)
	pol["last_slot"] = 0
	nb, _ := json.Marshal(pol)
	_ = ts.st.SetSetting(ctx, "updates.policy", string(nb))
	ts.srv.RunEngineOnce(ctx, time.Now())
	run, _ := ts.st.ActiveRollout(ctx)
	if run == nil || run.Trigger != "schedule" {
		t.Fatal("automatic rollout did not start in the window")
	}
	g.checkin()
	g.update(true)
	ts.srv.RunEngineOnce(ctx, time.Now())
	ro, _ := ts.st.GetRollout(ctx, run.ID)
	if ro.Phase != "soak" || ro.Waiting || ro.SoakUntil.IsZero() {
		t.Fatalf("automatic soak: %s %t %v", ro.Phase, ro.Waiting, ro.SoakUntil)
	}
	ts.srv.RunEngineOnce(ctx, ro.SoakUntil.Add(time.Minute))
	ts.srv.RunEngineOnce(ctx, ro.SoakUntil.Add(time.Minute))
	ts.srv.RunEngineOnce(ctx, ro.SoakUntil.Add(time.Minute))
	if run, _ := ts.st.GetRun(ctx, run.ID); run.State != store.RunDone {
		t.Fatalf("after the soak: %s %s", run.State, run.Summary)
	}
}

func TestGitHubFetch(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := serverCtx
	plat := strings.ReplaceAll(agent.Platform(), "/", "-")
	bin := fakeBinary("0.9.5")
	man, sig := signRelease(t, testReleasePriv, "0.9.5", agent.Platform(), bin)
	evil := fakeBinary("0.9.6")
	eman, esig := signRelease(t, testReleasePriv, "0.9.6", agent.Platform(), evil)
	evil = []byte("bin-0.9.6-evil") // swapped after signing
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asset := func(tag, name string, data []byte) map[string]any {
			return map[string]any{"name": name, "size": len(data), "browser_download_url": srv.URL + "/dl/" + tag + "/" + name}
		}
		files := map[string][]byte{
			"/dl/v0.9.5/minirmm-agent-" + plat:                    bin,
			"/dl/v0.9.5/minirmm-agent-" + plat + ".manifest.json": man,
			"/dl/v0.9.5/minirmm-agent-" + plat + ".sig":           sig,
			"/dl/v0.9.6/minirmm-agent-" + plat:                    evil,
			"/dl/v0.9.6/minirmm-agent-" + plat + ".manifest.json": eman,
			"/dl/v0.9.6/minirmm-agent-" + plat + ".sig":           esig,
		}
		switch {
		case r.URL.Path == "/repos/acme/minirmm/releases":
			rels := []map[string]any{{"tag_name": "v0.9.5", "assets": []any{
				asset("v0.9.5", "minirmm-agent-"+plat, bin), asset("v0.9.5", "minirmm-agent-"+plat+".manifest.json", man), asset("v0.9.5", "minirmm-agent-"+plat+".sig", sig)}}}
			if evilOn {
				rels = append([]map[string]any{{"tag_name": "v0.9.6", "assets": []any{
					asset("v0.9.6", "minirmm-agent-"+plat, evil), asset("v0.9.6", "minirmm-agent-"+plat+".manifest.json", eman), asset("v0.9.6", "minirmm-agent-"+plat+".sig", esig)}}}, rels...)
			}
			_ = json.NewEncoder(w).Encode(rels)
		case files[r.URL.Path] != nil:
			_, _ = w.Write(files[r.URL.Path])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ts.srv.SetGitHubClient(srv.Client())

	// Off by default; the repository is validated.
	if r, _ := b.post("/updates/github", url.Values{"enabled": {"1"}, "repo": {"not a repo"}}); !strings.Contains(flashOf(r), "owner/name") {
		t.Fatal("bad repo accepted")
	}
	if r, _ := b.post("/updates/github", url.Values{"enabled": {"1"}, "repo": {"acme/minirmm"}}); flashOf(r) != "GitHub release fetch saved." {
		t.Fatal("save")
	}
	ghSetAPI(t, ts, srv.URL)
	r, _ := b.post("/updates/github", url.Values{"check": {"1"}})
	if f := flashOf(r); !strings.Contains(f, "imported 0.9.5 "+agent.Platform()) {
		t.Fatalf("fetch: %s", f)
	}
	if rel, _ := ts.st.GetRelease(ctx, "0.9.5", agent.Platform()); rel == nil || rel.CreatedBy != "github" {
		t.Fatal("release not stored")
	}
	if r, _ := b.post("/updates/github", url.Values{"check": {"1"}}); !strings.Contains(flashOf(r), "nothing new") {
		t.Fatal("second fetch imported again")
	}
	// A binary that does not match its signed manifest is refused.
	evilOn = true
	defer func() { evilOn = false }()
	r, _ = b.post("/updates/github", url.Values{"check": {"1"}})
	if f := flashOf(r); !strings.Contains(f, "GitHub check failed") || !strings.Contains(f, "0.9.6") {
		t.Fatalf("tampered release: %s", f)
	}
	if rel, _ := ts.st.GetRelease(ctx, "0.9.6", agent.Platform()); rel != nil {
		t.Fatal("tampered release stored")
	}
	if _, body := b.get("/updates"); !strings.Contains(body, "GitHub check failed") && !strings.Contains(body, "Last check") {
		t.Fatal("updates page shows no check result")
	}
}

var evilOn bool

func tempFile(t *testing.T) *os.File {
	f, err := os.CreateTemp(t.TempDir(), "dl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// ghSetAPI points the GitHub fetch at the fake server.
func ghSetAPI(t *testing.T, ts *testServer, api string) {
	ctx := serverCtx
	raw, err := ts.st.GetSetting(ctx, "updates.github")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(raw), &m)
	m["api"] = api
	b, _ := json.Marshal(m)
	_ = ts.st.SetSetting(ctx, "updates.github", string(b))
}
