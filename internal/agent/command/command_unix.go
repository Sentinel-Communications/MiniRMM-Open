//go:build !windows

package command

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// Quiet is how long a program run by Finish may print nothing before it is
// taken for stuck. (Building kernel modules or an initramfs takes many
// minutes on a slow machine, without a word.)
var Quiet = time.Hour

// ownGroup: the end of the context kills what the program started too.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}

// ownSession: a Ctrl-C meant for the agent does not reach the program.
func ownSession(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func systemd() bool {
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

// diesWithAgent: systemd kills everything in a service that it stops.
var diesWithAgent = systemd

// apart is the start of the command line that puts a program in a scope of
// its own, outside the agent's service: systemd then leaves it alone when
// the agent is stopped. Nil where that does not work (no systemd, no
// permission).
var apart = func() []string {
	if !systemd() {
		return nil
	}
	path, err := exec.LookPath("systemd-run")
	if err != nil {
		return nil
	}
	argv := []string{path, "--scope", "--quiet", "--collect", "--no-ask-password", "--description=Started by the MiniRMM agent", "--"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if New(ctx, path, append(append([]string(nil), argv[1:]...), "true")...).Run() != nil {
		return nil
	}
	return argv
}
