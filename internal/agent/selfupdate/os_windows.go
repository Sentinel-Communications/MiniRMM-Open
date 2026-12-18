//go:build windows

package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func fileLock(f *os.File) (func(), error) {
	h := windows.Handle(f.Fd())
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, ol) }, nil
}

// detach starts cmd outside the agent's console and process group.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS}
}

// replaceFile puts src in dst's place. Windows refuses to overwrite a
// program that is running, but allows renaming it: dst is moved aside to
// <dst>.old-<time> first, and CleanupOld deletes it later.
func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if _, err := os.Stat(dst); err == nil {
		aside := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
		if err := os.Rename(dst, aside); err != nil {
			return fmt.Errorf("moving the running %s aside: %w", filepath.Base(dst), err)
		}
		if err := os.Rename(src, dst); err != nil {
			_ = os.Rename(aside, dst) // put it back
			return err
		}
		return nil
	}
	return os.Rename(src, dst)
}

// CleanupOld deletes the <exe>.old-* files earlier updates left; the ones
// still running are skipped and go next time.
func CleanupOld(exe string) {
	olds, _ := filepath.Glob(exe + ".old-*")
	for _, o := range olds {
		_ = os.Remove(o)
	}
}

func windowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// restartWindowsService stops the agent's service, waits for it to stop,
// and starts it again (from whatever binary is in place now).
func restartWindowsService(ctx context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("opening the %s service: %w", ServiceName, err)
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil || !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		if err != nil {
			return fmt.Errorf("stopping the service: %w", err)
		}
		for st.State != svc.Stopped {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
			if st, err = s.Query(); err != nil {
				return err
			}
		}
	}
	// The service manager may still be finishing the stop; retry briefly.
	for i := 0; ; i++ {
		err := s.Start()
		if err == nil || errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		if i == 10 {
			return fmt.Errorf("starting the service: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
