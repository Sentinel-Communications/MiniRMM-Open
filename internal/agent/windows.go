package agent

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/agent/wuctl"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// setupWindows, on Windows only, deletes binaries earlier updates moved
// aside, and refuses release upgrades (Linux only) with a plain answer
// instead of a Linux tool failing.
func (a *Agent) setupWindows(r *jobs.Runner) {
	if runtime.GOOS != "windows" {
		return
	}
	// Binaries earlier updates moved aside (see selfupdate.replaceFile).
	if exe, err := os.Executable(); err == nil {
		selfupdate.CleanupOld(exe)
	}
	refuse := func(why string) jobs.Handler {
		return func(context.Context, api.Job, *jobs.Output) (string, string) { return api.JobFailed, "refused: " + why }
	}
	// Windows Update: "download, don't install" from the start, not only
	// from the first scan.
	if a.cfg.WindowsUpdateControl {
		if st := wuctl.Ensure(a.cfg.StateDir); st.Conflict != "" {
			a.log.Warn("Windows Update control", "conflict", st.Conflict)
		}
	}
	// The restart after cumulative updates can take 10 minutes or more.
	rebootWait = 45 * time.Minute
	relup := refuse("release upgrades are not available on Windows")
	r.Register(jobs.TypeRelPrecheck, time.Minute, relup)
	r.Register(jobs.TypeRelUpgrade, time.Minute, relup)
}
