package httpd_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// winEnv is a Windows host in a group of its own.
type winEnv struct {
	*testing.T
	ts  *testServer
	b   *browser
	a   *fakeAgent
	gid int64
	ctx context.Context
	at  time.Time // of the last scan
}

func newWin(t *testing.T) *winEnv {
	ts, b := m9Setup(t)
	a := newFakeAgent(t, ts, "win", "0.22.0", api.RoleGuest, "bc:24:11:00:00:01")
	a.f.OSID, a.f.OSPretty, a.f.Arch = "windows", "Windows 11 Pro", "amd64"
	a.checkin()
	w := &winEnv{T: t, ts: ts, b: b, a: a, ctx: context.Background(), at: time.Now().Add(-time.Hour)}
	w.gid = createGroup(t, b, "windows")
	b.post("/hosts/"+a.id+"/group", url.Values{"group_id": {strconv.FormatInt(w.gid, 10)}})
	return w
}

func optionalUpdate(name, kind string) api.PackageUpdate {
	return api.PackageUpdate{Name: name, Available: name + ".1", Repo: "x", Action: api.ActionUpgrade, Title: "Optional " + name, Channel: api.ChannelOptional, Kind: kind}
}

func program(id, version string) api.PackageUpdate {
	return api.PackageUpdate{Name: id, Current: "1.0", Available: version, Repo: "winget", Action: api.ActionUpgrade, Title: "Program " + id, Channel: api.ChannelPrograms}
}

var (
	secUpdate = api.PackageUpdate{Name: "KB1", Available: "a.1", Repo: "x", Security: true, Action: api.ActionUpgrade, Title: "Security update", Channel: api.ChannelSecurity}
	allKinds  = []api.PackageUpdate{optionalUpdate("drv", api.KindDriver), optionalUpdate("prev", api.KindOther), optionalUpdate("26H2", api.KindFeature)}
)

func (w *winEnv) scan(pkgs ...api.PackageUpdate) {
	w.Helper()
	w.at = w.at.Add(time.Minute)
	w.send(w.at, pkgs...)
}

func (w *winEnv) send(at time.Time, pkgs ...api.PackageUpdate) {
	w.Helper()
	if err := w.a.c.SendScan(w.ctx, &api.ScanReport{Manager: "wua", ScannedAt: at.UTC(), SecurityKnown: true, Packages: pkgs}); err != nil {
		w.Fatal(err)
	}
}

func (w *winEnv) policy(v url.Values) string {
	w.Helper()
	v.Set("windows", "1")
	r, body := savePolicy(w.T, w.b, w.gid, v)
	if r.StatusCode != 200 {
		return body
	}
	return flashOf(r)
}

// run starts a run and returns the host in it, and the parameters of the
// patch job it got, if any.
func (w *winEnv) run() (*store.RunHost, map[string]string, string) {
	w.Helper()
	id := runNow(w.T, w.b, w.gid)
	w.a.checkin()
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
	h := runHost(w.T, w.ts, id, w.a.id)
	if h.PatchJob == "" {
		return h, nil, id
	}
	j, err := w.ts.st.GetJob(w.ctx, h.PatchJob)
	if err != nil {
		w.Fatal(err)
	}
	return h, j.Params, id
}

// answer finishes the host's patch job.
func (w *winEnv) answer(status, output string) {
	w.Helper()
	w.a.checkin()
	for _, j := range w.a.jobs {
		if j.Type == "patch" {
			if err := w.a.c.SendResult(w.ctx, api.JobResult{JobID: j.ID, Attempt: j.Attempt, Status: status, Output: output, StartedAt: time.Now(), FinishedAt: time.Now()}); err != nil {
				w.Fatal(err)
			}
			return
		}
	}
	w.Fatal("no patch job")
}

func (w *winEnv) status() string {
	w.Helper()
	_, body := w.b.get("/approvals")
	m := regexp.MustCompile(`class="tag ap-([a-z-]*)"`).FindStringSubmatch(body)
	if m == nil {
		return "-"
	}
	return m[1]
}

// decide presses a button on the approvals page.
func (w *winEnv) decide(kind string) {
	w.Helper()
	_, body := w.b.get("/approvals")
	m := regexp.MustCompile(`name="hash" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		w.Fatal("no form on the approvals page")
	}
	if r, _ := w.b.post("/approvals/"+w.a.id, url.Values{"kind": {kind}, "hash": {m[1]}, "back": {"/approvals"}}); !strings.HasPrefix(flashOf(r), map[bool]string{true: "Rejected", false: "Approved"}[kind == "reject"]) {
		w.Fatalf("decide %s: %q", kind, flashOf(r))
	}
}

func packageNames(tx string) []string {
	var l []api.PackageUpdate
	_ = json.Unmarshal([]byte(tx), &l)
	var out []string
	for _, p := range l {
		out = append(out, p.Name)
	}
	slices.Sort(out)
	return out
}

func TestWindowsPolicyForm(t *testing.T) {
	w := newWin(t)
	page := fmt.Sprintf("/policies/%d", w.gid)
	_, body := w.b.get(page)
	part := between(body, `<details class="more" open>`, "</details>")
	if strings.Contains(part, "checked") || !strings.Contains(part, "Google.Chrome*\nMicrosoft.Edge*\n") || !strings.Contains(part, "\nMongoDB.Server\n") {
		t.Errorf("at first nothing is ticked, and programs that update themselves and database servers are left alone:\n%s", part)
	}
	first := store.DefaultPolicy(w.gid)
	if err := policy.Validate(&first); err != nil {
		t.Errorf("the default can't be saved: %v", err)
	}
	for id, want := range map[string]bool{"MongoDB.Server": true, "MongoDB.Shell": false, "Microsoft.SQLServer.2022.Express": true,
		"Microsoft.SQLServer.OLEDBDriver.19": false, "PostgreSQL.PostgreSQL.17": false, "Microsoft.EdgeWebView2Runtime": true, "Notepad++.Notepad++": false} {
		if first.Skips(id) != want {
			t.Errorf("at first: Skips(%s) = %v", id, !want)
		}
	}
	// A group without Windows hosts has it closed.
	if _, body := w.b.get("/policies/1"); !strings.Contains(body, `<details class="more" >`) {
		t.Error("open without a Windows host")
	}
	if f := w.policy(url.Values{"extra": {"driver", "programs"}, "program_skip": {" Mozilla.*\r\n\r\nNotepad++.Notepad++ , 7zip.7zip\r\n"}}); f != "Policy saved." {
		t.Fatalf("save: %s", f)
	}
	p, err := w.ts.st.GetPolicy(w.ctx, w.gid)
	if err != nil || !slices.Equal(p.Extras, []string{"driver", "programs"}) || !slices.Equal(p.ProgramSkip, []string{"Mozilla.*", "Notepad++.Notepad++", "7zip.7zip"}) {
		t.Fatalf("saved: %v %+v", err, p)
	}
	for id, want := range map[string]bool{"Mozilla.Firefox": true, "mozilla.firefox.de": true, "MozillaX": false, "notepad++.notepad++": true, "7zip.7zip.x": false} {
		if p.Skips(id) != want {
			t.Errorf("Skips(%s) = %v", id, !want)
		}
	}
	_, body = w.b.get(page)
	part = html.UnescapeString(between(body, `<details class="more" open>`, "</details>"))
	if strings.Count(part, "checked") != 2 || !strings.Contains(part, `value="driver" checked`) || !strings.Contains(part, "Mozilla.*\nNotepad++.Notepad++\n7zip.7zip\n") {
		t.Errorf("the page shows something else:\n%s", part)
	}
	// Other forms don't touch it: a page from before the server's update.
	if r, _ := savePolicy(t, w.b, w.gid, url.Values{}); flashOf(r) != "Policy saved." {
		t.Fatal(flashOf(r))
	}
	if p, _ := w.ts.st.GetPolicy(w.ctx, w.gid); len(p.Extras) != 2 || len(p.ProgramSkip) != 3 {
		t.Errorf("lost: %v %v", p.Extras, p.ProgramSkip)
	}
	// Nothing ticked, nothing left alone.
	if f := w.policy(url.Values{"program_skip": {""}}); f != "Policy saved." {
		t.Fatal(f)
	}
	if p, _ := w.ts.st.GetPolicy(w.ctx, w.gid); len(p.Extras)+len(p.ProgramSkip) != 0 {
		t.Errorf("still there: %v %v", p.Extras, p.ProgramSkip)
	}
	for v, want := range map[string]url.Values{
		"unknown kind of Windows update":      {"extra": {"everything"}},
		"&#34;--all&#34; is not a program ID": {"program_skip": {"--all"}},
		"&#34;*&#34; is not a program ID":     {"program_skip": {"*"}},
		"at most 500 programs":                {"program_skip": {strings.Repeat("a.b\n", 501)}},
	} {
		if body := w.policy(want); !strings.Contains(body, "Not saved: ") || !strings.Contains(body, v) {
			t.Errorf("%v was not refused with %q", want, v)
		}
	}
	if es, _ := w.ts.st.ListAudit(w.ctx, "", 50); !slices.ContainsFunc(es, func(e store.AuditEntry) bool {
		return e.Action == "policy.save" && strings.HasSuffix(e.Detail, "windows=driver,programs leave_alone=Mozilla.*,Notepad++.Notepad++,7zip.7zip")
	}) {
		t.Error("not in the audit log")
	}
}

// TestWindowsAuto: in auto mode a run installs what the policy ticks
// besides the updates in scope.
func TestWindowsAuto(t *testing.T) {
	w := newWin(t)
	auto := func(scope, skip string, extras ...string) {
		t.Helper()
		if f := w.policy(url.Values{"approval_mode": {"auto"}, "scope": {scope}, "reboot": {"never"}, "extra": extras, "program_skip": {skip}}); f != "Policy saved." {
			t.Fatal(f)
		}
	}
	defs := api.PackageUpdate{Name: "KB2267602", Available: "d.1", Action: api.ActionUpgrade, Title: "Definitions", Channel: api.ChannelDefinitions}
	extra := append([]api.PackageUpdate{program("A.A", "2"), program("Self.Updating", "2"), defs}, allKinds...)
	for _, c := range []struct {
		name, scope     string
		pkgs            []api.PackageUpdate
		extras          []string
		state, detail   string
		params, updates string // extras and programs of the job
	}{
		{"nothing ticked", "all", extra, nil, store.HostDone, "nothing to install", "", ""},
		{"drivers", "security", extra, []string{"driver"}, store.HostPatching, "0 updates in scope, 1 optional", "driver", ""},
		{"kinds", "all", append(extra, secUpdate), []string{"feature", "other"}, store.HostPatching, "1 updates in scope, 2 optional", "feature,other", ""},
		{"programs", "all", append(extra, secUpdate), []string{"programs"}, store.HostPatching, "1 updates in scope, 1 program", "", `["A.A"]`},
		{"all of it", "security", append(extra, secUpdate, program("B.B", "3")), []string{"driver", "other", "feature", "programs"}, store.HostPatching,
			"1 updates in scope, 3 optional, 2 programs", "driver,other,feature", `["A.A","B.B"]`},
		{"only programs left alone", "all", []api.PackageUpdate{program("Self.Updating", "2")}, []string{"programs"}, store.HostDone, "nothing to install", "", ""},
		// An agent from before 0.22 doesn't say what an optional update is.
		{"no kinds", "all", []api.PackageUpdate{optionalUpdate("x", "")}, []string{"driver", "other", "feature"}, store.HostDone, "nothing to install", "", ""},
	} {
		auto(c.scope, "Self.*", c.extras...)
		w.scan(c.pkgs...)
		h, params, _ := w.run()
		if h.State != c.state || h.Detail != c.detail || params[api.ParamExtras] != c.params || params[api.ParamPrograms] != c.updates {
			t.Errorf("%s: %s %q, %v", c.name, h.State, h.Detail, params)
		}
		if c.state == store.HostPatching {
			if params[api.ParamScope] != c.scope {
				t.Errorf("%s: scope %q", c.name, params[api.ParamScope])
			}
			w.answer(api.JobDone, "ok")
			w.ts.srv.RunEngineOnce(w.ctx, time.Now())
		}
	}

	// A program that couldn't be updated is named, and the host is done.
	auto("all", "", "programs")
	w.scan(secUpdate, program("A.A", "2"), program("B.B", "2"))
	_, _, run := w.run()
	w.answer(api.JobDone, "lots of output\n1 upgraded, 1 of 2 programs updated\nprograms not updated: Program A.A (the program is open (0x8A150101))\nafter patching: wua: 0 pending")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
	h := runHost(t, w.ts, run, w.a.id)
	if want := "patched; reboots are off in this policy (1 updates in scope, 2 programs; programs not updated: Program A.A (the program is open (0x8A150101)))"; h.State != store.HostDone || h.Detail != want {
		t.Errorf("%s %q\nwant %q", h.State, h.Detail, want)
	}
	if _, body := w.b.get("/jobs"); !strings.Contains(html.UnescapeString(body), "patch (all) + 2 programs") {
		t.Error("jobs list doesn't mention the programs")
	}
}

// TestWindowsApprove: what the policy ticks waits for an approval together
// with the updates.
func TestWindowsApprove(t *testing.T) {
	w := newWin(t)
	mode := func(extras ...string) {
		t.Helper()
		if f := w.policy(url.Values{"approval_mode": {"approve"}, "reboot": {"never"}, "extra": extras, "program_skip": {"Self.*"}}); f != "Policy saved." {
			t.Fatal(f)
		}
	}
	status := func(what, want string) {
		t.Helper()
		if got := w.status(); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	// Without the ticks, programs are nobody's business here.
	mode()
	w.scan(secUpdate)
	w.decide("all")
	w.scan(secUpdate, program("A.A", "2"))
	status("a program, not in the policy", "approved")
	if _, body := w.b.get("/approvals"); strings.Contains(body, "Program A.A") {
		t.Error("the program is on the approvals page")
	}

	mode("driver", "programs")
	status("now the policy has programs", "changed")
	// What was approved before that still installs, and nothing else.
	if h, params, _ := w.run(); !slices.Equal(packageNames(params[api.ParamTransaction]), []string{"KB1"}) {
		t.Errorf("approved before: %q, %v", h.Detail, params)
	}
	w.answer(api.JobDone, "ok")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
	pkgs := append([]api.PackageUpdate{secUpdate, program("A.A", "2"), program("B.B", "2"), program("Self.Updating", "2")}, allKinds...)
	w.scan(pkgs...)
	_, body := w.b.get("/approvals")
	if !strings.Contains(body, `<td class="num">4 <span class="muted small">2 programs</span> <span class="muted small" title="optional Windows updates that the group's policy leaves out: only with Approve all + optional">+2 optional</span></td>`) {
		t.Errorf("counts: %s", between(body, "<tbody>", "</tbody>"))
	}
	if !strings.Contains(body, `<td class="mono">A.A</td><td>Program A.A</td><td class="mono">1.0</td><td class="mono">2</td>`) || strings.Contains(body, "Self.Updating") {
		t.Error("programs aren't listed right")
	}
	if h, _, _ := w.run(); h.State != store.HostWaitingApproval || h.Detail != "4 updates pending approval" {
		t.Errorf("not approved: %s %q", h.State, h.Detail)
	}
	w.decide("all")
	status("approved", "approved")
	// For programs an approval holds whatever the version.
	pkgs[1].Available = "2.1"
	w.scan(pkgs...)
	status("newer version of a program", "approved")
	w.scan(append(pkgs, program("C.C", "1"))...)
	status("another program", "changed")
	w.scan(pkgs...)
	h, params, run := w.run()
	if got := packageNames(params[api.ParamTransaction]); !slices.Equal(got, []string{"A.A", "B.B", "KB1", "drv"}) || params[api.ParamPrograms] != "" || params[api.ParamExtras] != "" {
		t.Errorf("approved: %s %q, %v", h.State, h.Detail, params)
	}
	// Two weren't updated. The scan the job makes at its end comes first.
	w.scan(pkgs[1:]...)
	w.answer(api.JobDone, "2 upgraded, 0 of 2 programs updated\nprograms not updated: Program A.A (x); Program B.B (y)\nafter patching: ok")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
	if h := runHost(t, w.ts, run, w.a.id); h.State != store.HostDone || !strings.HasSuffix(h.Detail, "; programs not updated: Program A.A (x); Program B.B (y))") {
		t.Errorf("not updated: %s %q", h.State, h.Detail)
	}
	status("two are left", "needs-approval")

	// All that was approved is still there: it shows with the next scan.
	mode("programs")
	w.scan(program("A.A", "2"))
	w.decide("all")
	w.run()
	w.scan(program("A.A", "2"))
	w.answer(api.JobDone, "0 of 1 programs updated\nprograms not updated: Program A.A (x)")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
	status("just used", "-")
	if _, err := w.ts.st.DB().Exec(`UPDATE approvals SET updated_at = updated_at - 60`); err != nil { // a minute later
		t.Fatal(err)
	}
	w.send(time.Now(), program("A.A", "2"))
	status("still there", "needs-approval")

	// A rejection is for this version.
	w.at = time.Now().Add(2 * time.Minute)
	w.scan(program("A.A", "2"))
	w.decide("reject")
	status("rejected", "rejected")
	w.scan(program("A.A", "3"))
	status("newer than rejected", "needs-approval")

	// The policy stops updating programs after they were approved.
	w.scan(secUpdate, program("A.A", "3"))
	w.decide("all")
	mode()
	if _, params, _ := w.run(); !slices.Equal(packageNames(params[api.ParamTransaction]), []string{"KB1"}) {
		t.Errorf("programs unticked since: %v", params)
	}
	w.answer(api.JobDone, "ok")
	w.ts.srv.RunEngineOnce(w.ctx, time.Now())
}

// TestProgramsByHand: updating programs from the host's page and for
// several hosts.
func TestProgramsByHand(t *testing.T) {
	w := newWin(t)
	page := "/hosts/" + w.a.id
	if f := w.policy(url.Values{"program_skip": {"Self.*"}}); f != "Policy saved." {
		t.Fatal(f)
	}
	w.scan(secUpdate)
	if _, body := w.b.get(page); strings.Contains(body, "winget ID") || strings.Contains(body, `value="patch-programs"`) {
		t.Error("programs on the page of a host without updates for them")
	}
	jobs := func(form url.Values) (string, string) {
		t.Helper()
		path := page + "/programs"
		if form.Has("action") {
			path = "/hosts/bulk"
			form.Set("id", w.a.id)
		}
		r, _ := w.b.post(path, form)
		w.a.checkin()
		for _, j := range w.a.jobs {
			if j.Type == "patch" && j.Params[api.ParamScope] == "programs" {
				w.answer(api.JobDone, "ok")
				return j.Params[api.ParamPrograms], flashOf(r)
			}
		}
		return "", flashOf(r)
	}
	if got, f := jobs(url.Values{"action": {"patch-programs"}}); got != "" || !strings.Contains(f, "its latest scan found no update for a program") {
		t.Errorf("none: %q %q", got, f)
	}
	w.scan(append([]api.PackageUpdate{secUpdate, program("A.A", "2"), program("Self.Updating", "2"), program("B.B", "2")}, allKinds...)...)
	_, body := w.b.get(page)
	part := between(body, "3 other programs with an update", "</section>")
	for _, s := range []string{`value="A.A" aria-label="Update Program A.A" checked>`, `value="Self.Updating" aria-label="Update Program Self.Updating" >`,
		`Program Self.Updating <span class="muted">(left alone by the policy)</span>`, "The group's policy doesn't update other programs in its patch runs."} {
		if !strings.Contains(part, s) {
			t.Errorf("host page lacks %q:\n%s", s, part)
		}
	}
	list := between(body, "4 packages in the latest scan", "</section>")
	for _, s := range []string{`<span class="tag">driver</span>`, `<span class="tag" title="a new version of Windows">new Windows</span>`, `<span class="tag">optional</span>`} {
		if !strings.Contains(list, s) {
			t.Errorf("package list lacks %q:\n%s", s, list)
		}
	}
	if got, f := jobs(url.Values{"program": {"Self.Updating", "Evil.Program"}}); got != `["Self.Updating"]` || !strings.HasPrefix(f, "Update programs queued") {
		t.Errorf("ticked: %q %q", got, f)
	}
	if got, f := jobs(url.Values{}); got != "" || f != "Tick at least one program." {
		t.Errorf("nothing ticked: %q %q", got, f)
	}
	if got, f := jobs(url.Values{"program": {"Evil.Program"}}); got != "" || f != "Not queued: its latest scan found no update for these programs." {
		t.Errorf("not in the scan: %q %q", got, f)
	}
	if got, f := jobs(url.Values{"action": {"patch-programs"}}); got != `["A.A","B.B"]` {
		t.Errorf("bulk: %q %q", got, f)
	}
	if _, body := w.b.get("/jobs"); !strings.Contains(body, "update Self.Updating") || !strings.Contains(body, "update 2 programs") {
		t.Errorf("jobs list doesn't say what was updated:\n%s", between(body, "<tbody>", "</tbody>"))
	}
	w.scan(program("Self.Updating", "2"))
	if got, f := jobs(url.Values{"action": {"patch-programs"}}); got != "" || !strings.Contains(f, "leaves alone the programs with updates") {
		t.Errorf("only programs left alone: %q %q", got, f)
	}
	// What is wrong with winget is on the page, not among the warnings.
	w.at = w.at.Add(time.Minute)
	if err := w.a.c.SendScan(w.ctx, &api.ScanReport{Manager: "wua", ScannedAt: w.at.UTC(), SecurityKnown: true, ProgramNotes: []string{"winget isn't installed here"}}); err != nil {
		t.Fatal(err)
	}
	if _, body := w.b.get(page); !strings.Contains(body, `<dt>Other programs</dt><dd class="muted"><div>winget isn&#39;t installed here</div></dd>`) {
		t.Error("the note isn't on the host's page")
	}
	// Not on Linux.
	lin := newFakeAgent(t, w.ts, "lin", "0.22.0", api.RoleGuest, "bc:24:11:00:00:02")
	if r, _ := w.b.post("/hosts/"+lin.id+"/programs", url.Values{"program": {"A.A"}}); !strings.Contains(flashOf(r), "that is for Windows") {
		t.Errorf("on Linux: %q", flashOf(r))
	}
}
