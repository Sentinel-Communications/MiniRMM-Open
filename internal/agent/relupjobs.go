package agent

// Milestone 12: release upgrades. release-precheck checks and plans;
// release-upgrade repeats the precheck, rewrites the apt sources and
// starts the upgrade in a transient systemd unit, which reboots the host
// when it is done. The agent follows the unit from its loop and finishes
// the job after the reboot.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/agent/relup"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// precheckMaxAge: an upgrade must follow a passing precheck within the hour.
const precheckMaxAge = time.Hour

func (a *Agent) relupDir() string { return filepath.Join(a.cfg.StateDir, "relup") }

func (a *Agent) checker() *relup.Checker {
	c := &relup.Checker{
		Env:      patcher.SystemEnv(facts.InContainer()),
		WorkDir:  a.relupDir(),
		Statfs:   relup.Statfs,
		Disabled: !a.cfg.ReleaseUpgrades,
		Scan: func(ctx context.Context) (*api.ScanReport, error) {
			rep, err := a.scanner.Run(ctx, "")
			a.flushScan(ctx)
			return rep, err
		},
	}
	if a.relupEnv != nil {
		a.relupEnv(c)
	}
	return c
}

func (a *Agent) registerRelup(r *jobs.Runner) {
	r.Register(jobs.TypeRelPrecheck, 30*time.Minute, a.relPrecheckJob)
	r.Register(jobs.TypeRelUpgrade, 30*time.Minute, a.relUpgradeJob) // the preparation; the unit has its own limit
}

// relPrecheckJob: run the checks, keep the report for the upgrade job.
func (a *Agent) relPrecheckJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	rep := a.checker().Precheck(ctx, job.ID, out)
	if b, err := json.Marshal(rep); err == nil {
		_ = os.MkdirAll(a.relupDir(), 0o700)
		_ = os.WriteFile(filepath.Join(a.relupDir(), "precheck-"+job.ID+".json"), b, 0o600)
	}
	marker := relup.Encode(api.PrecheckMarker, rep)
	if !rep.Pass {
		var failed []string
		for _, c := range rep.Checks {
			if c.Status == api.CheckFail {
				failed = append(failed, c.Name)
			}
		}
		return api.JobFailed, "precheck failed: " + strings.Join(failed, ", ") + "\n" + marker
	}
	return api.JobDone, fmt.Sprintf("precheck passed: %s → %s\n%s", rep.From, rep.To, marker)
}

func loadPrecheck(dir, id string) (*api.ReleasePrecheck, error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid precheck ID")
	}
	b, err := os.ReadFile(filepath.Join(dir, "precheck-"+id+".json"))
	if err != nil {
		return nil, err
	}
	var r api.ReleasePrecheck
	return &r, json.Unmarshal(b, &r)
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// planChanges says how the new precheck differs from the one the admin
// approved: target, removals, or what happens to the sources.
func planChanges(old, cur *api.ReleasePrecheck) []string {
	var d []string
	if old.To != cur.To {
		d = append(d, fmt.Sprintf("target %s, was %s", cur.To, old.To))
	}
	removed := func(r *api.ReleasePrecheck) []string {
		if r.DryRun == nil {
			return nil
		}
		return r.DryRun.Removed
	}
	if o, c := removed(old), removed(cur); !slices.Equal(o, c) {
		d = append(d, fmt.Sprintf("removals now %s, were %s", listOrNone(c), listOrNone(o)))
	}
	key := func(p api.SourcePlan) string {
		return p.File + " " + p.URI + " " + p.Suite + " " + p.Action + " " + p.NewSuite
	}
	var o, c []string
	for _, p := range old.Sources {
		o = append(o, key(p))
	}
	for _, p := range cur.Sources {
		c = append(c, key(p))
	}
	slices.Sort(o)
	slices.Sort(c)
	if !slices.Equal(o, c) {
		d = append(d, "the apt sources plan changed")
	}
	return d
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// relUpgradeJob prepares and starts the upgrade unit.
func (a *Agent) relUpgradeJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	if !a.cfg.ReleaseUpgrades {
		return api.JobFailed, "refused: release_upgrades: false in /etc/minirmm/agent.yaml"
	}
	if active, _ := a.journal.Detached(); len(active) > 0 {
		return api.JobFailed, "refused: release upgrade " + active[0].Job.ID + " is still running"
	}
	if _, err := exec.LookPath("systemd-run"); err != nil && a.relupStart == nil {
		return api.JobFailed, "refused: release upgrades need systemd (systemd-run not found)"
	}
	old, err := loadPrecheck(a.relupDir(), job.Params[api.ParamPrecheck])
	if err != nil {
		return api.JobFailed, api.RecheckPrefix + "the precheck this upgrade was approved on is not on this host (" + err.Error() + "); run the precheck again"
	}
	if at, err := time.Parse(time.RFC3339, old.At); err != nil || time.Since(at) > precheckMaxAge {
		return api.JobFailed, api.RecheckPrefix + "the precheck is more than an hour old; run it again"
	}
	if !old.Pass || old.To.Version != job.Params[api.ParamTarget] {
		return api.JobFailed, api.RecheckPrefix + "the precheck did not pass for target " + job.Params[api.ParamTarget]
	}

	out.Printf("Checking again before changing anything...\n")
	c := a.checker()
	cur := c.Precheck(ctx, job.ID, out)
	if !cur.Pass {
		var failed []string
		for _, ch := range cur.Checks {
			if ch.Status == api.CheckFail {
				failed = append(failed, ch.Name+": "+ch.Detail)
			}
		}
		return api.JobFailed, api.RecheckPrefix + "a check fails now: " + strings.Join(failed, "; ") + "\n" + relup.Encode(api.PrecheckMarker, cur)
	}
	if d := planChanges(old, cur); len(d) > 0 {
		return api.JobFailed, api.RecheckPrefix + "the plan changed since the precheck: " + strings.Join(d, "; ") + "; review the new precheck\n" + relup.Encode(api.PrecheckMarker, cur)
	}

	root := c.Env.Root
	if root == "" {
		root = "/"
	}
	dir := filepath.Join(a.relupDir(), job.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return api.JobFailed, err.Error()
	}
	if err := relup.BackupSources(root, dir); err != nil {
		return api.JobFailed, "backing up the apt sources failed; nothing changed: " + err.Error()
	}
	out.Printf("\nApt sources backed up to %s/etc-apt", dir)
	st := &relup.State{Job: job.ID, From: cur.From, To: cur.To, Phase: relup.PhaseStarting, Started: time.Now().UTC()}
	if cur.From.Distro == "debian" {
		files, err := relup.Rewrite(root, cur.Sources, cur.From, cur.To)
		if err == nil {
			err = relup.ApplySources(root, files)
		}
		if err != nil {
			_ = relup.RestoreSources(root, dir)
			return api.JobFailed, "rewriting the apt sources failed; they were put back: " + err.Error()
		}
		for _, p := range cur.Sources {
			if p.Action == api.SourceDisable {
				st.Disabled = append(st.Disabled, p.URI+" "+p.Suite+" ("+p.File+")")
			}
		}
		out.Printf("Apt sources moved to %s (%d files)", cur.To.Codename, len(files))
	}
	if err := relup.WriteState(dir, st); err != nil {
		_ = relup.RestoreSources(root, dir)
		return api.JobFailed, "writing the upgrade state failed: " + err.Error()
	}
	if err := a.startRelupUnit(ctx, job.ID, dir); err != nil {
		_ = relup.RestoreSources(root, dir)
		return api.JobFailed, "starting the upgrade unit failed; the apt sources were put back: " + err.Error()
	}
	out.Printf("Upgrade started in systemd unit %s; it reboots the host when done.\n", relup.UnitName(job.ID))
	if err := a.journal.MarkDetached(job.ID, out.String()); err != nil {
		a.log.Error("journal write failed", "job", job.ID, "err", err)
	}
	return jobs.StatusDetached, ""
}

func (a *Agent) startRelupUnit(ctx context.Context, jobID, dir string) error {
	if a.relupStart != nil {
		return a.relupStart(ctx, jobID, dir)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	o, err := exec.CommandContext(ctx, "systemd-run", "--unit="+relup.UnitName(jobID), "--collect",
		"--description=MiniRMM release upgrade (job "+jobID+")",
		"--property=TimeoutStopSec=30min",
		self, "release-upgrade-exec", dir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(o)))
	}
	return nil
}

func unitActive(ctx context.Context, jobID string) bool {
	o, _ := exec.CommandContext(ctx, "systemctl", "is-active", relup.UnitName(jobID)).Output()
	s := strings.TrimSpace(string(o))
	return s == "active" || s == "activating" || s == "reloading"
}

// followRelups moves detached release upgrades on: progress while the unit
// runs, the result after the reboot. It returns true while one is active
// (no other jobs and no scheduled scans then).
func (a *Agent) followRelups(ctx context.Context) bool {
	entries, err := a.journal.Detached()
	if err != nil || len(entries) == 0 {
		return false
	}
	active := false
	for _, e := range entries {
		if a.followRelup(ctx, e) {
			active = true
		}
	}
	if !active {
		_ = a.flushResults(ctx)
	}
	return active
}

func (a *Agent) followRelup(ctx context.Context, e *journal.Entry) bool {
	dir := filepath.Join(a.relupDir(), e.Job.ID)
	prep := ""
	if e.Result != nil {
		prep = e.Result.Output
	}
	logTail := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "log"))
		if len(b) > 48<<10 {
			b = append([]byte("[...]\n"), b[len(b)-48<<10:]...)
		}
		return string(b)
	}
	finish := func(status, summary string) bool {
		out := prep + "\n" + logTail() + "\n" + summary
		a.log.Info("release upgrade finished", "job", e.Job.ID, "status", status)
		if err := a.journal.Finish(e.Job.ID, status, out); err != nil {
			a.log.Error("journal write failed", "job", e.Job.ID, "err", err)
		}
		return false
	}
	st, err := relup.ReadState(dir)
	if err != nil {
		return finish(api.JobFailed, "release upgrade failed: its state file is unreadable: "+err.Error())
	}
	boot := journal.BootID()
	unitGone := func() bool { return !a.relupUnitActive(ctx, e.Job.ID) }
	switch st.Phase {
	case relup.PhaseFailed:
		return finish(api.JobFailed, "release upgrade failed at "+st.Step+": "+st.Error)
	case relup.PhaseRebooting:
		if boot != "" && boot != st.BootID {
			c := a.checker()
			root := c.Env.Root
			if root == "" {
				root = "/"
			}
			res := relup.Inspect(ctx, c.Env.Run, root, st)
			status, line := relup.Summary(res, st.To)
			// The dashboard should show the new release and its updates now.
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
			if _, err := a.scanner.Run(sctx, ""); err != nil {
				a.log.Warn("scan after release upgrade", "err", err)
			}
			a.flushScan(sctx)
			cancel()
			return finish(status, line+"\n"+relup.Encode(api.ResultMarker, res))
		}
		if time.Since(st.Updated) > relup.BootTimeout {
			return finish(api.JobFailed, "release upgrade done, but the host did not reboot within "+relup.BootTimeout.String()+"; reboot it to finish")
		}
	default: // starting, upgrading
		if e.BootID != "" && boot != "" && boot != e.BootID {
			return finish(api.JobFailed, "release upgrade failed: the host rebooted during "+st.Step+"; it may be part-way between releases: restore the snapshot")
		}
		if unitGone() {
			if st2, err := relup.ReadState(dir); err == nil && st2.Phase != st.Phase {
				return a.followRelup(ctx, e) // it finished just now
			}
			return finish(api.JobFailed, "release upgrade failed: the upgrade unit stopped during "+st.Step+" without a result (journalctl -u "+relup.UnitName(e.Job.ID)+")")
		}
		if time.Since(st.Started) > relup.UpgradeTimeout {
			return finish(api.JobFailed, fmt.Sprintf("release upgrade failed: still running after %s (unit %s left running; check it on the host)", relup.UpgradeTimeout, relup.UnitName(e.Job.ID)))
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_ = a.client.SendProgress(pctx, api.JobProgress{JobID: e.Job.ID, Attempt: e.Job.Attempt, Output: tailString(prep+"\n"+logTail(), 64<<10),
		Rebooting: st.Phase == relup.PhaseRebooting})
	return true
}

func tailString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func (a *Agent) relupUnitActive(ctx context.Context, id string) bool {
	if a.relupActive != nil {
		return a.relupActive(id)
	}
	return unitActive(ctx, id)
}

// WithRelup replaces the system for release upgrades (tests): env adjusts
// the checker (fake root, commands, free space); start replaces
// systemd-run; active replaces systemctl is-active.
func WithRelup(env func(*relup.Checker), start func(ctx context.Context, job, dir string) error, active func(job string) bool) Option {
	return func(a *Agent) { a.relupEnv, a.relupStart, a.relupActive = env, start, active }
}
