package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/health"
	"github.com/sentinel-communications/minirmm-open/internal/agent/inventory"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// scriptsAllowed: the host's own config says on, or leaves it to the
// server, which allows scripts on all hosts.
func (a *Agent) scriptsAllowed() (bool, string) {
	switch a.cfg.Scripts.Mode() {
	case api.ScriptsOn:
		return true, ""
	case api.ScriptsOff:
		return false, "refused: saved scripts are off in this host's config (minirmm-agent scripts on to allow them)"
	}
	if a.scriptsAllHosts.Load() {
		return true, ""
	}
	return false, "refused: this host's config leaves saved scripts to the server, and the server doesn't allow them on all hosts (over the tunnel, this host's own config must: minirmm-agent scripts on)"
}

// scriptJob runs a saved script: /bin/sh on Linux, PowerShell on Windows,
// as the agent's own account (root or SYSTEM).
func (a *Agent) scriptJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	if ok, why := a.scriptsAllowed(); !ok {
		return api.JobFailed, why
	}
	lang, body := job.Params[api.ParamScriptLang], job.Params[api.ParamScriptBody]
	want := api.LangShell
	if runtime.GOOS == "windows" {
		want = api.LangPowerShell
	}
	switch {
	case lang != want:
		return api.JobFailed, fmt.Sprintf("refused: a %s script can't run on %s", lang, runtime.GOOS)
	case len(body) > api.MaxScriptBytes:
		return api.JobFailed, fmt.Sprintf("refused: the script is longer than %d KiB", api.MaxScriptBytes>>10)
	case strings.TrimSpace(body) == "":
		return api.JobFailed, "refused: the script is empty"
	}
	timeout := api.MaxScriptTimeout
	if n, err := strconv.Atoi(job.Params[api.ParamTimeoutSec]); err == nil && n > 0 {
		timeout = min(time.Duration(n)*time.Second, api.MaxScriptTimeout)
	}
	dir := filepath.Join(a.cfg.StateDir, "scripts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return api.JobFailed, "agent error: " + err.Error()
	}
	path := filepath.Join(dir, job.ID+scriptExt)
	if err := os.WriteFile(path, scriptBytes(body), 0o700); err != nil {
		return api.JobFailed, "agent error: " + err.Error()
	}
	defer os.Remove(path)
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := scriptCommand(sctx, path)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(scriptEnv(), "MINIRMM_JOB="+job.ID, "MINIRMM_SCRIPT="+job.Params[api.ParamScriptName])
	cmd.WaitDelay = 10 * time.Second
	a.log.Info("running saved script", "job", job.ID, "script", job.Params[api.ParamScriptName], "timeout", timeout)
	start := time.Now()
	err := command.OK(cmd.Run()) // what it left in the background doesn't make it a failure
	took := time.Since(start).Round(100 * time.Millisecond)
	var ee *exec.ExitError
	switch {
	case sctx.Err() == context.DeadlineExceeded:
		return api.JobFailed, fmt.Sprintf("stopped: the script ran longer than its %s timeout", timeout)
	case errors.As(err, &ee):
		return api.JobFailed, fmt.Sprintf("exit code %d after %s", ee.ExitCode(), took)
	case err != nil:
		return api.JobFailed, "could not run the script: " + err.Error()
	}
	return api.JobDone, fmt.Sprintf("exit code 0 after %s", took)
}

// inventoryJob sends the inventory now.
func (a *Agent) inventoryJob(ctx context.Context, _ api.Job, _ *jobs.Output) (string, string) {
	inv := a.collectInventory(ctx)
	if err := a.sendInventory(ctx, inv); err != nil {
		return api.JobFailed, "inventory not sent: " + err.Error()
	}
	if inv.Error != "" {
		return api.JobDone, fmt.Sprintf("inventory sent: %d programs; software list: %s", len(inv.Software), inv.Error)
	}
	return api.JobDone, fmt.Sprintf("inventory sent: %d programs", len(inv.Software))
}

func (a *Agent) sendInventory(ctx context.Context, inv api.Inventory) error {
	if err := a.client.SendInventory(ctx, &inv); err != nil {
		return err
	}
	return inventory.SaveState(a.cfg.StateDir, inventory.State{SentAt: time.Now(), Hash: inventory.Hash(inv), Containers: inventory.ContainersHash(inv.Containers)})
}

// containersEvery is how often the agent looks whether containers changed.
const containersEvery = 10 * time.Minute

// scheduledInventory sends the inventory once a day. A failure waits an
// hour (an older server doesn't take it).
func (a *Agent) scheduledInventory(ctx context.Context) {
	now := time.Now()
	if now.Before(a.inventoryRetry) {
		return
	}
	if !inventory.LoadState(a.cfg.StateDir).Due(now) {
		// Updated containers show soon, not only the next day.
		if now.Sub(a.containersAt) < containersEvery {
			return
		}
		a.containersAt = now
		if !inventory.ContainersChanged(ctx, a.cfg.StateDir) {
			return
		}
	}
	ictx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := a.sendInventory(ictx, a.collectInventory(ictx)); err != nil {
		a.inventoryRetry = now.Add(time.Hour)
		a.log.Warn("inventory not sent; will retry", "err", err)
	}
}

// smartEvery is how often disk health is read.
const smartEvery = 6 * time.Hour

// smart reads disk health every few hours on physical Linux machines and
// returns the last reading for the facts.
func (a *Agent) smart(ctx context.Context, f *api.Facts) *api.SMARTReport {
	if a.smartRun == nil || f.Container || (f.Virt != "none" && f.Virt != "") {
		return nil
	}
	if a.smartLast == nil || time.Since(a.smartLast.At) >= smartEvery {
		sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		r := health.Read(sctx, a.smartRun, time.Now())
		a.smartLast = &r
	}
	return a.smartLast
}

// protection reads what protects a Windows machine at the start and about
// once an hour, and returns the last reading for the facts. Windows can take
// minutes to answer, above all right after it started, so the check-in
// doesn't wait: the next one has the answer.
func (a *Agent) protection(ctx context.Context) *api.Protection {
	if a.protectionRun == nil {
		return nil
	}
	due := false
	if a.protectionNew == nil {
		// Until then, what was known before the agent started: otherwise
		// problems would look solved for a moment.
		a.protectionNew, due = make(chan *api.Protection, 1), true
		a.protectionLast = health.LastProtection(a.cfg.StateDir)
	}
	select {
	case a.protectionLast = <-a.protectionNew:
		a.protectionBusy = false
		if err := health.SaveProtection(a.cfg.StateDir, a.protectionLast); err != nil {
			a.log.Warn("saving the reading of antivirus and encryption", "err", err)
		}
	default:
	}
	if last := a.protectionLast; !due && last != nil {
		age := time.Since(last.At)
		due = age >= health.ProtectionEvery(last) || age < 0
	}
	if (due || a.protectionLast == nil) && !a.protectionBusy {
		a.protectionBusy = true
		go func() {
			ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			a.protectionNew <- health.Protection(ctx, a.protectionRun, time.Now())
		}()
	}
	return a.protectionLast
}
