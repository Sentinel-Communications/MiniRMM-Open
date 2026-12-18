//go:build !windows

package agent

import (
	"context"
	"os/exec"
	"syscall"
)

const scriptExt = ".sh"

func scriptBytes(body string) []byte { return []byte(body) }

// scriptCommand runs the script in its own process group, so a timeout
// stops what it started too.
func scriptCommand(ctx context.Context, path string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/bin/sh", path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd
}

func scriptEnv() []string {
	return []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8",
		"DEBIAN_FRONTEND=noninteractive", "TERM=dumb"}
}
