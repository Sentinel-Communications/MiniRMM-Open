//go:build !windows

package selfupdate

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func fileLock(f *os.File) (func(), error) {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
}

// detach starts cmd in its own session, so it outlives the agent's
// service when OpenRC stops it.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// replaceFile renames src over dst; on Linux that works even while dst runs.
func replaceFile(src, dst string) error { return os.Rename(src, dst) }

func windowsService() bool { return false }

func restartWindowsService(context.Context) error {
	return errors.New("not a Windows service")
}

// CleanupOld has nothing to do on Linux.
func CleanupOld(string) {}
