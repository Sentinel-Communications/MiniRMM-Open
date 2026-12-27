package httpd_test

// Milestone 3: package scans from the agent's scanner to the dashboard.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/scan"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
)

// fakePatcher stands in for apt.
type fakePatcher struct {
	pkgs   []api.PackageUpdate
	reboot bool
	err    error
}

func (f *fakePatcher) Name() string                  { return "apt" }
func (f *fakePatcher) Refresh(context.Context) error { return nil }
func (f *fakePatcher) Scan(context.Context) (patcher.Result, error) {
	return patcher.Result{Packages: f.pkgs, SecurityKnown: true, Held: []string{"linux-image-amd64"}}, f.err
}
func (f *fakePatcher) Simulate(context.Context, []string) ([]api.PackageUpdate, error) {
	return nil, nil
}
func (f *fakePatcher) Apply(context.Context, []string, bool, io.Writer) error { return nil }
func (f *fakePatcher) RebootRequired(context.Context) (patcher.Reboot, error) {
	return patcher.Reboot{Required: f.reboot, Reasons: []string{"/run/reboot-required is present (libc6)"}, Services: []string{"ssh.service"}}, nil
}

func TestScanFlow(t *testing.T) {
	ts := startServer(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")

	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID

	fp := &fakePatcher{reboot: true, pkgs: []api.PackageUpdate{
		{Name: "openssl", Arch: "amd64", Current: "3.0.1", Available: "3.0.2", Repo: "Debian-Security:13/stable-security", Security: true, Action: api.ActionUpgrade},
		{Name: "<script>alert(1)</script>", Arch: "amd64", Current: "1", Available: "2", Action: api.ActionUpgrade},
		{Name: "tzdata", Arch: "all", Current: "2025b", Available: "2026f", Action: api.ActionUpgrade},
		{Name: "linux-image-6.12.10", Arch: "amd64", Available: "6.12.10-1", Action: api.ActionInstall},
		{Name: "oldpkg", Current: "1.0", Action: api.ActionRemove},
	}}
	stateDir := stateDirOf(t, c)
	sc := scan.New(stateDir, func(context.Context) (patcher.Patcher, error) { return fp, nil })

	// Before any scan: the host shows "–" and the hint.
	if _, body := b.get("/hosts/" + id); !strings.Contains(body, "No scan reported yet") {
		t.Fatal("no-scan hint missing")
	}

	// Check-in tells the agent the scan interval.
	resp, err := c.Checkin(ctx, testFacts("test"))
	if err != nil || resp.ScanIntervalSec != 6*3600 {
		t.Fatalf("scan interval: %v %+v", err, resp)
	}

	// A scheduled scan: saved unreported, sent, marked reported.
	rep, err := sc.Run(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(stateDir, "scan.json")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("scan.json: %v", err)
	}
	if p, _ := sc.Pending(); p == nil {
		t.Fatal("not pending before send")
	}
	if err := c.SendScan(ctx, rep); err != nil {
		t.Fatal(err)
	}
	_ = sc.MarkReported(rep.ScannedAt)
	if _, err := sc.Pending(); !errors.Is(err, scan.ErrNoReport) {
		t.Fatal("still pending after send")
	}

	s, err := ts.st.GetScan(ctx, id)
	if err != nil || s.Pending != 4 || s.Security != 1 || s.Removals != 1 || !s.RebootRequired || len(s.Held) != 1 || s.ServicesRestart[0] != "ssh.service" {
		t.Fatalf("stored scan: %v %+v", err, s)
	}
	pk, _ := ts.st.ListPackages(ctx, id)
	if len(pk) != 5 || pk[0].Name != "openssl" || pk[len(pk)-1].Action != "remove" {
		t.Fatalf("package order: %+v", pk)
	}

	// Hosts page: counts and reboot tag; package names are escaped.
	_, body := b.get("/hosts")
	for _, want := range []string{"4 updates pending, 1 security", "Reboot <b>1</b>", "1 sec</span>", ">reboot</a>"} {
		if !strings.Contains(body, want) {
			t.Errorf("hosts page lacks %q", want)
		}
	}
	_, body = b.get("/hosts/" + id)
	if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("package name not escaped")
	}
	for _, want := range []string{"openssl", "Debian-Security:13/stable-security", ">new</span>", ">remove</span>", "/run/reboot-required is present (libc6)", "linux-image-amd64", "ssh.service"} {
		if !strings.Contains(body, want) {
			t.Errorf("host page lacks %q", want)
		}
	}

	// Scan now: queues one job (twice → still one), audit entry.
	r, _ := b.post("/hosts/"+id+"/scan", url.Values{})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Request.URL.RawQuery, "Scan+queued") {
		t.Fatalf("scan now: %d %s", r.StatusCode, r.Request.URL)
	}
	r, body = b.post("/hosts/"+id+"/scan", url.Values{})
	if !strings.Contains(r.Request.URL.RawQuery, "already+queued") || !strings.Contains(body, "Scan queued") {
		t.Fatalf("second scan now: %s", r.Request.URL)
	}
	resp, err = c.Checkin(ctx, testFacts("test"))
	if err != nil || len(resp.Jobs) != 1 || resp.Jobs[0].Type != "scan" {
		t.Fatalf("job delivery: %v %+v", err, resp)
	}
	job := resp.Jobs[0]

	// The agent runs the job: this time the scan fails (broken repo). The
	// previous package list is kept and the error shown.
	fp.err = errors.New("apt-get -s dist-upgrade exited 100: E: broken packages")
	rep2, _ := sc.Run(ctx, job.ID)
	if err := c.SendScan(ctx, rep2); err != nil {
		t.Fatal(err)
	}
	if err := c.SendResult(ctx, api.JobResult{JobID: job.ID, Attempt: job.Attempt, Status: api.JobFailed, Output: scan.Summary(rep2), StartedAt: time.Now(), FinishedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s, _ = ts.st.GetScan(ctx, id)
	if s.Error == "" || s.Pending != 4 || s.ScannedAt.IsZero() {
		t.Fatalf("failed scan must keep the old list: %+v", s)
	}
	if pk, _ := ts.st.ListPackages(ctx, id); len(pk) != 5 {
		t.Fatal("package list dropped on failed scan")
	}
	_, body = b.get("/hosts/" + id)
	// (Since milestone 4 job output is on the job's own page.)
	if !strings.Contains(body, "broken packages") || !strings.Contains(body, `js-failed">failed`) || !strings.Contains(body, "Scan now") {
		t.Fatal("host page does not show the failed scan or job")
	}

	// A delayed resend of the older report is accepted but ignored.
	if err := c.SendScan(ctx, rep); err != nil {
		t.Fatalf("stale resend: %v", err)
	}
	if s2, _ := ts.st.GetScan(ctx, id); s2.Error == "" {
		t.Fatal("stale report overwrote the newer one")
	}

	// A good scan with no updates clears the list.
	fp.err, fp.pkgs, fp.reboot = nil, nil, false
	rep3, _ := sc.Run(ctx, "")
	if err := c.SendScan(ctx, rep3); err != nil {
		t.Fatal(err)
	}
	if s, _ := ts.st.GetScan(ctx, id); s.Pending != 0 || s.RebootRequired || s.Error != "" {
		t.Fatalf("%+v", s)
	}

	// Scan reports need agent auth like everything else.
	req, _ := http.NewRequest(http.MethodPost, ts.tunnelOrigin+"/api/agent/scan", strings.NewReader(`{"scanned_at":"2026-01-01T00:00:00Z","packages":[]}`))
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthenticated scan: %v %d", err, r.StatusCode)
	}
	// Scan state survives a restart of the scanner (agent restart).
	sc2 := scan.New(stateDir, nil)
	if l := sc2.Latest(); l == nil || !l.Report.ScannedAt.Equal(rep3.ScannedAt) {
		t.Fatal("scan.json not reloaded")
	}
}

func TestScanDue(t *testing.T) {
	dir := t.TempDir()
	sc := scan.New(dir, func(context.Context) (patcher.Patcher, error) { return &fakePatcher{}, nil })
	noJitter := func(d time.Duration) time.Duration { return d }
	if !sc.Due(time.Now(), time.Hour, noJitter) {
		t.Fatal("first scan not due")
	}
	rep, _ := sc.Run(context.Background(), "")
	if sc.Due(time.Now(), time.Hour, noJitter) {
		t.Fatal("due right after a scan")
	}
	if !sc.Due(rep.ScannedAt.Add(61*time.Minute), time.Hour, noJitter) {
		t.Fatal("not due after the interval")
	}
	// The clock was set back: the last scan is from the future.
	if !sc.Due(rep.ScannedAt.Add(-3*time.Hour), time.Hour, noJitter) {
		t.Fatal("not due after the clock was set back")
	}
	if sc.Due(rep.ScannedAt.Add(-10*time.Second), time.Hour, noJitter) {
		t.Fatal("due after a small correction of the clock")
	}
	// The same an hour after the system booted: by the wrong clock it did so
	// after the first scan by the right one.
	boot := time.Now().Add(2 * time.Hour)
	sc.SetBoot(func() time.Time { return boot })
	if !sc.StaleSinceBoot() {
		t.Fatal("a scan from before the boot isn't stale")
	}
	if boot = time.Now().Add(-time.Hour); sc.Due(time.Now(), time.Hour, noJitter) {
		t.Fatal("goes by when the system seemed to have booted before the clock was set back")
	}
	// No package manager: the report says so.
	sc3 := scan.New(t.TempDir(), func(context.Context) (patcher.Patcher, error) { return nil, patcher.ErrNoManager })
	r, _ := sc3.Run(context.Background(), "")
	if r.Manager != "none" || !strings.Contains(r.Error, "no supported package manager") {
		t.Fatalf("%+v", r)
	}
}
