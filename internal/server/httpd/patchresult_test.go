package httpd_test

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

var tagged = regexp.MustCompile(`<span class="tag rh-[a-z-]+">([^<]+)</span>`)

// result is the first result of a run that a part of a page shows.
func result(part string) string {
	if m := tagged.FindStringSubmatch(part); m != nil {
		return m[1]
	}
	return ""
}

// TestPatchResults: a run tells hosts it patched from those that had nothing
// to install, and both show the run on their page.
func TestPatchResults(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	gid := createGroup(t, b, "servers")
	hosts := map[string]*fakeAgent{}
	for i, h := range []struct {
		name string
		pkgs []api.PackageUpdate
	}{
		{"behind", []api.PackageUpdate{{Name: "openssl", Current: "1", Available: "2", Security: true, Action: api.ActionUpgrade}}},
		{"current", nil},
		{"others", []api.PackageUpdate{{Name: "tzdata", Current: "1", Available: "2", Action: api.ActionUpgrade}}},
	} {
		a := newFakeAgent(t, ts, h.name, "0.22.0", api.RoleGuest, "02:00:00:00:05:0"+strconv.Itoa(i))
		if err := a.c.SendScan(ctx, &api.ScanReport{Manager: "apt", ScannedAt: time.Now(), SecurityKnown: true, Packages: h.pkgs}); err != nil {
			t.Fatal(err)
		}
		b.post("/hosts/"+a.id+"/group", url.Values{"group_id": {strconv.FormatInt(gid, 10)}})
		hosts[h.name] = a
	}
	if _, body := b.get("/hosts/" + hosts["current"].id + "?tab=jobs"); strings.Contains(body, "Patch runs") || !strings.Contains(body, "No jobs yet.<") {
		t.Error("runs on the page of a host that was in none")
	}
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "scope": {"security"}, "reboot": {"never"}})
	run := runNow(t, b, gid)
	ts.srv.RunEngineOnce(ctx, time.Now())
	if r, _ := ts.st.GetRun(ctx, run); r.Summary != "2 up to date, 1 patching" {
		t.Errorf("while it runs: %q", r.Summary)
	}
	a := hosts["behind"]
	a.checkin()
	if len(a.jobs) != 1 {
		t.Fatalf("jobs: %+v", a.jobs)
	}
	if err := a.c.SendResult(ctx, api.JobResult{JobID: a.jobs[0].ID, Attempt: a.jobs[0].Attempt, Status: api.JobDone, StartedAt: time.Now(), FinishedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	ts.srv.RunEngineOnce(ctx, time.Now())
	r, err := ts.st.GetRun(ctx, run)
	if err != nil || r.State != store.RunDone || r.Summary != "1 patched, 2 up to date" {
		t.Fatalf("%s %q (%v)", r.State, r.Summary, err)
	}

	_, page := b.get("/runs/" + run)
	var alert string
	if err := ts.st.DB().QueryRow(`SELECT body FROM alerts WHERE type = 'run-summary'`).Scan(&alert); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][2]string{
		"behind":  {"patched", "patched; reboots are off in this policy (1 updates in scope)"},
		"current": {"up to date", "nothing to install"},
		"others":  {"up to date", "no security updates pending; 1 other, which this policy leaves out"},
	} {
		if got := between(page, `">`+name+`</a>`, "</tr>"); result(got) != want[0] || !strings.Contains(got, want[1]) {
			t.Errorf("%s on the run's page: %s", name, got)
		}
		if !regexp.MustCompile(`(?m)^` + name + ` +` + want[0] + ` +` + regexp.QuoteMeta(want[1])).MatchString(alert) {
			t.Errorf("%s isn't %q in the alert:\n%s", name, want, alert)
		}
		_, body := b.get("/hosts/" + hosts[name].id + "?tab=jobs")
		if got := between(body, "<h2>Patch runs</h2>", "</section>"); result(got) != want[0] || !strings.Contains(got, want[1]) || !strings.Contains(got, `href="/runs/`+run+`"`) || !strings.Contains(got, "<td>servers</td>") {
			t.Errorf("%s, its runs: %s", name, got)
		}
		if hint := strings.Contains(body, "only if it has something to install"); hint != (name != "behind") {
			t.Errorf("%s: no jobs explained: %v", name, hint)
		}
		_, body = b.get("/hosts/" + hosts[name].id)
		if got := between(body, "<dt>Last patch run</dt>", "</dd>"); result(got) != want[0] || !strings.Contains(got, `href="/runs/`+run+`"`) {
			t.Errorf("%s, its last run: %s", name, got)
		}
	}

	// Rollouts of the agent and other kinds of runs: hosts are just done.
	for _, k := range []string{store.RunKindRollout, store.RunKindRolling} {
		if got := (store.RunHost{State: store.HostDone}).Result(k); got != "done" {
			t.Errorf("%s: %q", k, got)
		}
	}
	other := &store.Run{Kind: store.RunKindRollout, GroupName: "agent update", Trigger: "manual", CreatedBy: "test", StartedAt: time.Now().Add(time.Hour), WindowEnd: time.Now()}
	if err := ts.st.CreateRun(ctx, other, []store.RunHost{{AgentID: a.id, Hostname: "behind", State: store.HostDone}}); err != nil {
		t.Fatal(err)
	}
	if l, err := ts.st.HostRuns(ctx, a.id, 5); err != nil || len(l) != 1 || l[0].RunID != run {
		t.Errorf("runs of the host: %+v (%v)", l, err)
	}
}

// buttons are the decisions the approvals page and the host's page offer.
func (w *winEnv) buttons() string {
	w.Helper()
	form := regexp.MustCompile(`<form method="post" action="/approvals/` + w.a.id + `"[\s\S]*?name="kind" value="([a-z]+)"[\s\S]*?<button type="submit" class="small ([a-z]*)">([^<]+)</button>`)
	list := func(path string) string {
		_, body := w.b.get(path)
		var out []string
		for _, m := range form.FindAllStringSubmatch(body, -1) {
			out = append(out, m[1])
		}
		return strings.Join(out, " ")
	}
	a, b := list("/approvals"), list("/hosts/"+w.a.id)
	if a != b {
		w.Errorf("approvals page: %q, host page: %q", a, b)
	}
	return a
}

// TestApprovalButtons: a button that would change nothing isn't there.
func TestApprovalButtons(t *testing.T) {
	w := newWin(t)
	mode := func(extras ...string) {
		t.Helper()
		if f := w.policy(url.Values{"approval_mode": {"approve"}, "extra": extras, "day": {"1"}}); f != "Policy saved." {
			t.Fatal(f)
		}
	}
	want := func(what, buttons string) {
		t.Helper()
		if got := w.buttons(); got != buttons {
			t.Errorf("%s: %q, want %q", what, got, buttons)
		}
	}
	normal := api.PackageUpdate{Name: "KB2", Available: "b.1", Action: api.ActionUpgrade, Title: "Update", Channel: api.ChannelUpdate}
	pkgs := append([]api.PackageUpdate{secUpdate, normal}, allKinds...)
	mode()
	w.scan(pkgs...)
	want("undecided", "all security optional reject")
	w.decide("security")
	want("security approved", "all optional reject")
	w.decide("all")
	want("all approved", "optional reject")
	if _, body := w.b.get("/approvals"); !strings.Contains(body, "nothing to review · next run ") {
		t.Error("the page doesn't say that everything is decided")
	}
	// The policy takes drivers from now on: they are not in the approval.
	mode("driver")
	want("a new kind in the policy", "all optional reject")
	w.decide("all")
	want("approved again", "optional reject")
	w.decide("optional")
	want("everything approved", "reject")
	w.decide("reject")
	want("rejected", "all security optional")

	// Only optional updates that the policy leaves out: nothing for "all".
	mode()
	w.scan(allKinds...)
	want("only optional ones", "optional reject")
	w.scan(normal)
	want("no security updates", "all reject")

	// Pressed twice, it is still one decision.
	count := func() (n int) {
		if err := w.ts.st.DB().QueryRow(`SELECT count(*) FROM approvals`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	for _, kind := range []string{"all", "all", "reject", "reject", "all"} {
		w.decide(kind)
	}
	if n := count() - before; n != 3 {
		t.Errorf("%d decisions recorded, not 3", n)
	}

	// What pressing it says.
	_, body := w.b.get("/approvals")
	hash := url.Values{"kind": {"all"}, "hash": {between(body, `name="hash" value="`, `"`)}}
	r, _ := w.b.post("/approvals/"+w.a.id, hash)
	if f := flashOf(r); !regexp.MustCompile(`^Approved all pending packages on win\. The next run installs them, [A-Z][a-z]{2} \d{4}-\d\d-\d\d \d\d:\d\d\. `).MatchString(f) {
		t.Errorf("flash: %q", f)
	}
	savePolicy(t, w.b, w.gid, url.Values{"enabled": {""}})
	r, _ = w.b.post("/approvals/"+w.a.id, hash)
	if f := flashOf(r); !strings.Contains(f, "on win. No run is scheduled for this group") {
		t.Errorf("flash without a schedule: %q", f)
	}
	host := func() string { _, body := w.b.get("/hosts/" + w.a.id); return body }
	if body := host(); !strings.Contains(body, "No run is scheduled for windows.") {
		t.Error("the host page doesn't say that no run is scheduled")
	}

	// Runs in auto mode don't ask for an approval.
	savePolicy(t, w.b, w.gid, url.Values{"approval_mode": {"auto"}, "day": {"1"}})
	w.scan(normal, secUpdate)
	if body := host(); strings.Contains(body, "Approval:") || strings.Contains(body, `action="/approvals/`) {
		t.Error("approval buttons on the page of a host in auto mode")
	}
	// Auto-security does so only for the other updates.
	savePolicy(t, w.b, w.gid, url.Values{"approval_mode": {"auto-security"}, "day": {"1"}})
	r, _ = w.b.post("/approvals/"+w.a.id, url.Values{"kind": {"reject"}})
	if f := flashOf(r); f != "Rejected on win until its package list changes. Security updates install all the same (auto-security)." {
		t.Errorf("rejected in auto-security: %q", f)
	}
	if h, params, _ := w.run(); h.State != store.HostPatching || !slices.Equal(packageNames(params[api.ParamTransaction]), []string{"KB1"}) {
		t.Errorf("a run after that: %s %q %v", h.State, h.Detail, params)
	}
	w.answer(api.JobDone, "ok")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())

	savePolicy(t, w.b, w.gid, url.Values{"day": {"1"}})
	w.scan(normal, secUpdate, api.PackageUpdate{Name: "KB3", Available: "c.1", Action: api.ActionUpgrade, Channel: api.ChannelUpdate})
	if body := host(); !strings.Contains(body, "Next run of windows: ") || w.buttons() != "all security reject" {
		t.Errorf("back in approve mode: %q", w.buttons())
	}
}

// TestWrongClock: what the pages say about a host in the wrong time zone, and
// that its scans count.
func TestWrongClock(t *testing.T) {
	w := newWin(t)
	checkin := func(ahead time.Duration) {
		t.Helper()
		w.a.f.AgentTime = time.Now().Add(ahead)
		if _, err := w.a.c.Checkin(w.ctx, w.a.f); err != nil {
			t.Fatal(err)
		}
	}
	host := func(tab string) string {
		t.Helper()
		_, body := w.b.get("/hosts/" + w.a.id + tab)
		return strings.ReplaceAll(body, "&#39;", "'")
	}
	checkin(3 * time.Hour)
	w.send(time.Now().Add(3*time.Hour), secUpdate)
	const hint = "If it shows the right time anyway, its time zone is set wrong."
	body := host("")
	if !strings.Contains(body, "The host's clock is 3 hours ahead. "+hint) {
		t.Error("no notice about the clock")
	}
	if s := between(body, "<dt>Last scan</dt>", "</dd>"); !regexp.MustCompile(`\([0-9]s ago\)`).MatchString(s) {
		t.Errorf("last scan: %s", s)
	}
	if s := between(host("?tab=agent"), "<dt>Clock</dt>", "</dd>"); !strings.Contains(s, `class="warn">3 hours ahead`) || !strings.Contains(s, hint) {
		t.Errorf("agent tab: %s", s)
	}
	if _, body := w.b.get("/hosts"); !strings.Contains(body, "clock 3 hours ahead") {
		t.Error("not in the list of hosts")
	}

	// Somebody sets it right; the next scan finds nothing. The first one came
	// in more than two minutes ago.
	if _, err := w.ts.st.DB().Exec(`UPDATE scans SET received_at = received_at - 180`); err != nil {
		t.Fatal(err)
	}
	checkin(0)
	w.send(time.Now())
	body = host("")
	if strings.Contains(body, "The host's clock is") || !strings.Contains(body, "<dt>Pending</dt><dd>0,") {
		t.Errorf("after the correction: %s", between(body, "<dt>Last scan</dt>", "</dl>"))
	}
	if s := between(host("?tab=agent"), "<dt>Clock</dt>", "</dd>"); !strings.Contains(s, "the same as the server's") || strings.Contains(s, hint) {
		t.Errorf("agent tab: %s", s)
	}
}
