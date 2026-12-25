package agent

// The update-agent job and the agent's side of an update after restart.
// See internal/agent/selfupdate for the whole sequence.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
)

// Updater holds what the update-agent job needs from the system. Tests
// replace the parts.
type Updater struct {
	PublicKey  string                                                 // base64 keys, comma-separated; default release.PublicKey
	Exe        string                                                 // the agent binary; default os.Executable
	Service    string                                                 // systemd, openrc; default detected
	StartGuard func(st *selfupdate.State) error                       // default selfupdate.StartGuard
	Smoke      func(ctx context.Context, path string) (string, error) // runs `path version`
}

// WithUpdater replaces parts of the self-update system interface.
func WithUpdater(u Updater) Option { return func(a *Agent) { a.upd = u } }

// Platform is this binary's GOOS/GOARCH.
func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }

// staleUpdate is how long the old binary waits for a guard that has
// evidently died before it restores itself.
var staleUpdate = 15 * time.Minute

func (a *Agent) updateDefaults() {
	if a.upd.PublicKey == "" {
		a.upd.PublicKey = release.PublicKey
	}
	if a.upd.StartGuard == nil {
		dir := a.cfg.StateDir
		a.upd.StartGuard = func(st *selfupdate.State) error { return selfupdate.StartGuard(st, dir) }
	}
	if a.upd.Smoke == nil {
		a.upd.Smoke = func(ctx context.Context, path string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			out, err := command.New(ctx, path, "version").CombinedOutput()
			return strings.TrimSpace(string(out)), command.OK(err)
		}
	}
}

func (a *Agent) updateJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	ver, plat := job.Params[api.ParamVersion], job.Params[api.ParamPlatform]
	switch {
	case plat != Platform():
		return api.JobFailed, fmt.Sprintf("refused: the release is for %s, this agent is %s", plat, Platform())
	case !release.Valid(ver):
		return api.JobFailed, fmt.Sprintf("refused: %q is not a release version", ver)
	case release.Valid(a.version) && release.Compare(ver, a.version) <= 0:
		return api.JobFailed, fmt.Sprintf("refused: %s is not newer than the running %s (no downgrades through the server)", ver, a.version)
	case a.upd.PublicKey == "":
		return api.JobFailed, "refused: this agent was built without a release key, so it cannot verify updates; re-run the install one-liner with a signed build"
	}
	keys, err := release.ParsePublicKeys(a.upd.PublicKey)
	if err != nil {
		return api.JobFailed, "refused: " + err.Error()
	}
	service := a.upd.Service
	if service == "" {
		service = selfupdate.DetectService()
	}
	if service == "" {
		return api.JobFailed, "refused: the agent does not run as a systemd, OpenRC or Windows service, so nothing would restart it; update it by hand"
	}
	exe := a.upd.Exe
	if exe == "" {
		if exe, err = os.Executable(); err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			return api.JobFailed, "cannot find the agent binary: " + err.Error()
		}
	}
	if st, err := selfupdate.Load(a.cfg.StateDir); err == nil && st != nil && st.State == selfupdate.StatePending {
		return api.JobFailed, fmt.Sprintf("refused: an update to %s (job %s) is still in progress", st.To, st.JobID)
	}

	newPath := exe + ".new"
	_ = os.Remove(newPath)
	f, err := os.OpenFile(newPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return api.JobFailed, "cannot write next to the agent binary: " + err.Error()
	}
	installed := false
	defer func() {
		f.Close()
		if !installed {
			os.Remove(newPath)
		}
	}()
	out.Printf("downloading agent %s for %s\n", ver, plat)
	man, sig, err := a.client.DownloadUpdate(ctx, api.UpdateRequest{JobID: job.ID, Version: ver, Platform: plat}, f)
	if err != nil {
		return api.JobFailed, "download failed: " + err.Error()
	}
	m, err := release.VerifyAny(keys, man, sig)
	if err != nil {
		return api.JobFailed, "refused: " + err.Error()
	}
	if m.Version != ver || m.Platform != plat {
		return api.JobFailed, fmt.Sprintf("refused: the signed manifest is for %s %s, the job asked for %s %s", m.Version, m.Platform, ver, plat)
	}
	if _, err := f.Seek(0, 0); err != nil {
		return api.JobFailed, err.Error()
	}
	if err := m.CheckBinary(f); err != nil {
		return api.JobFailed, "refused: " + err.Error()
	}
	if err := f.Close(); err != nil {
		return api.JobFailed, err.Error()
	}
	if err := os.Chmod(newPath, 0o755); err != nil {
		return api.JobFailed, err.Error()
	}
	out.Printf("signature OK; sha256 %s, %d bytes, protocol %d\n", m.SHA256, m.Size, m.Protocol)
	v, err := a.upd.Smoke(ctx, newPath)
	if err != nil || !strings.HasSuffix(v, " "+ver) {
		return api.JobFailed, fmt.Sprintf("refused: the new binary does not run here (`version` said %q, err %v)", v, err)
	}
	out.Printf("new binary runs: %s\n", v)

	out.Printf("installing; the agent restarts and the new one has %s to check in, or %s is restored\n", selfupdate.RollbackAfter, a.version)
	if err := a.journal.MarkUpdating(job.ID, out.String()); err != nil {
		return api.JobFailed, "journal: " + err.Error()
	}
	st := selfupdate.State{JobID: job.ID, Attempt: job.Attempt, From: a.version, To: ver, Exe: exe, Service: service}
	if err := selfupdate.Install(a.cfg.StateDir, st, newPath, a.upd.StartGuard); err != nil {
		return api.JobFailed, "not installed: " + err.Error()
	}
	installed = true
	a.updating = true
	a.updateWatch = true // in case the guard rolls back without restarting us
	a.log.Info("agent update installed; waiting for the restart", "from", a.version, "to", ver)
	return jobs.StatusUpdating, ""
}

// resolveUpdate settles update-agent jobs left in the journal by a
// restart. It returns whether an update is still waiting (to check again
// next round).
func (a *Agent) resolveUpdate(ctx context.Context) bool {
	entries, err := a.journal.Updating()
	if err != nil || len(entries) == 0 {
		return false
	}
	dir := a.cfg.StateDir
	st, err := selfupdate.Load(dir)
	if err != nil {
		a.log.Error("reading update state", "err", err)
		return true
	}
	waiting := false
	for _, e := range entries {
		prev := ""
		if e.Result != nil {
			prev = e.Result.Output
		}
		finish := func(status, msg string) {
			if err := a.journal.Finish(e.Job.ID, status, strings.TrimRight(prev, "\n")+"\n"+msg); err != nil {
				a.log.Error("journal write failed", "job", e.Job.ID, "err", err)
				return
			}
			if r, _ := a.journal.Get(e.Job.ID); r != nil && r.Result != nil {
				a.send(ctx, *r.Result)
			}
		}
		if st == nil || st.JobID != e.Job.ID {
			finish(api.JobFailed, "interrupted: the agent restarted before the new binary was installed; still on "+a.version)
			continue
		}
		switch {
		case st.State == selfupdate.StateRolledBack && a.version != st.To:
			a.log.Warn("agent update rolled back", "to", st.To, "detail", st.Detail)
			finish(api.JobFailed, "rolled-back: "+st.Detail)
			_ = selfupdate.Done(dir)
		case st.State == selfupdate.StateConfirmed && a.version == st.To:
			finish(api.JobDone, fmt.Sprintf("updated from %s to %s", st.From, st.To))
			_ = selfupdate.Done(dir)
		case st.State == selfupdate.StatePending && a.version == st.To:
			a.confirmJob = e.Job.ID // after the first successful check-in
			waiting = true
		case st.State == selfupdate.StatePending && time.Since(st.Started) > selfupdate.RollbackAfter+staleUpdate:
			// Still the old binary long after the swap: the guard never
			// restarted it. Put the old binary back on disk too.
			if _, ok, err := selfupdate.Restore(dir, "the update guard did not restart the agent"); err != nil {
				a.log.Error("restoring the previous agent binary failed", "err", err)
				waiting = true
			} else if ok {
				finish(api.JobFailed, "rolled-back: the update guard did not restart the agent; the previous binary is back in place")
				_ = selfupdate.Done(dir)
			}
		default:
			waiting = true // the guard is restarting us
		}
	}
	return waiting
}

// confirmUpdate is called after a successful check-in by a new binary.
func (a *Agent) confirmUpdate(ctx context.Context) {
	id := a.confirmJob
	a.confirmJob = ""
	st, ok, err := selfupdate.Confirm(a.cfg.StateDir, a.version)
	if err != nil {
		a.log.Error("confirming the agent update failed", "err", err)
		a.confirmJob = id
		return
	}
	if !ok {
		a.log.Warn("agent update not confirmed: the update guard already rolled back")
		return
	}
	a.log.Info("agent update confirmed", "from", st.From, "to", st.To)
	a.resolveUpdate(ctx)
}
