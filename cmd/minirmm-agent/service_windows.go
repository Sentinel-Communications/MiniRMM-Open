//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/agent/selfupdate"
	"github.com/sentinel-communications/minirmm-open/internal/agent/wuctl"
)

const (
	serviceDisplay = "MiniRMM Agent"
	serviceDesc    = "Reports this computer's health and updates to the MiniRMM server, and runs the jobs an admin starts there."
	logMaxSize     = 10 << 20
)

const serviceUsage = `  service  install | uninstall | start | stop | status
           (Windows) install copies this program to Program Files\MiniRMM
           and registers it as the "MiniRMM Agent" service (LocalSystem,
           automatic start, restarted after a failure)
`

// installDir is where the service's binary lives: under Program Files,
// which only administrators can write, because the service runs as SYSTEM.
func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "MiniRMM")
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: minirmm-agent service install | uninstall | start | stop | status")
	}
	if !osutil.IsAdmin() {
		return errors.New("run this from an elevated PowerShell or command prompt (Run as administrator)")
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ExitOnError)
		cfgPath := fs.String("config", config.DefaultPath, "config file (must be the default)")
		_ = fs.Parse(args[1:])
		return serviceInstall(m, *cfgPath)
	case "uninstall":
		s, err := m.OpenService(selfupdate.ServiceName)
		if err != nil {
			return fmt.Errorf("the %s service is not installed", serviceDisplay)
		}
		defer s.Close()
		_ = stopService(s)
		if err := s.Delete(); err != nil {
			return err
		}
		stateDir := osutil.StateDir
		if c, err := config.Load(config.DefaultPath); err == nil && c.StateDir != "" {
			stateDir = c.StateDir
		}
		if err := wuctl.Restore(stateDir); err != nil {
			fmt.Printf("warning: could not restore the Windows Update settings from before MiniRMM: %v\n", err)
		} else {
			fmt.Println("Windows Update settings restored to what they were before MiniRMM.")
		}
		fmt.Printf("%s service removed. Its files are left in %s and %s.\n", serviceDisplay, installDir(), filepath.Dir(config.DefaultPath))
		return nil
	case "start", "stop", "status":
		s, err := m.OpenService(selfupdate.ServiceName)
		if err != nil {
			return fmt.Errorf("the %s service is not installed", serviceDisplay)
		}
		defer s.Close()
		switch args[0] {
		case "start":
			if err := s.Start(); err != nil {
				return err
			}
		case "stop":
			if err := stopService(s); err != nil {
				return err
			}
		}
		st, err := s.Query()
		if err != nil {
			return err
		}
		fmt.Printf("%s: %s\n", serviceDisplay, stateName(st.State))
		return nil
	}
	return fmt.Errorf("unknown service command %q", args[0])
}

func serviceInstall(m *mgr.Mgr, cfgPath string) error {
	// The 32-bit agent would miss installed programs and pending restarts.
	if osutil.Emulated() {
		return errors.New("this is the agent for 32-bit Windows, and this Windows is 64-bit: use minirmm-agent-windows-amd64.exe")
	}
	// The service runs as SYSTEM and trusts its config: it must be the one
	// in the admin-only ProgramData folder, never a path users can write.
	if !strings.EqualFold(filepath.Clean(cfgPath), filepath.Clean(config.DefaultPath)) {
		return fmt.Errorf("the service uses %s only (the folder only administrators can change)", config.DefaultPath)
	}
	if _, err := config.Load(cfgPath); err != nil {
		return fmt.Errorf("enroll first (minirmm-agent enroll ...): %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir := installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	exe := filepath.Join(dir, "minirmm-agent.exe")
	if s, err := m.OpenService(selfupdate.ServiceName); err == nil {
		s.Close()
		return fmt.Errorf("the %s service is already installed; to replace it, run: minirmm-agent service uninstall", serviceDisplay)
	}
	if !strings.EqualFold(filepath.Clean(self), exe) {
		if err := copyExe(self, exe); err != nil {
			return fmt.Errorf("copying the agent to %s: %w", exe, err)
		}
	}
	s, err := m.CreateService(selfupdate.ServiceName, exe, mgr.Config{
		DisplayName:      serviceDisplay,
		Description:      serviceDesc,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}, "run", "--config", cfgPath)
	if err != nil {
		return err
	}
	defer s.Close()
	// Restart after a crash or an error exit: 10 s, 30 s, then every 60 s;
	// the count resets after a day without failures.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 24*60*60); err != nil {
		return err
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but it did not start: %w", err)
	}
	fmt.Printf("%s installed as %s and started.\nLog: %s\n", serviceDisplay, exe, logPath(cfgPath))
	return nil
}

func copyExe(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func stopService(s *mgr.Service) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return err
	}
	for deadline := time.Now().Add(30 * time.Second); st.State != svc.Stopped; {
		if time.Now().After(deadline) {
			return errors.New("the service did not stop within 30 seconds")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	}
	return fmt.Sprintf("state %d", s)
}

// tidyLog: the service's log file keeps itself small.
func tidyLog(context.Context, *slog.Logger) {}

func logPath(cfgPath string) string { return filepath.Join(filepath.Dir(cfgPath), "agent.log") }

// runAsService runs the agent under the service manager when Windows
// started it as a service; otherwise it returns false and `run` goes on in
// the console.
func runAsService(cfgPath string) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	return true, svc.Run(selfupdate.ServiceName, &service{cfgPath: cfgPath})
}

type service struct{ cfgPath string }

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	lf, err := openLogFile(logPath(s.cfgPath), logMaxSize)
	if err != nil {
		return false, 2
	}
	defer lf.Close()
	cfg, err := config.Load(s.cfgPath)
	if err != nil {
		slog.New(slog.NewTextHandler(lf, nil)).Error("agent cannot start", "err", err)
		return false, 1
	}
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	log := slog.New(slog.NewTextHandler(lf, &slog.HandlerOptions{Level: level}))
	a, err := agent.New(cfg, log, version)
	if err != nil {
		log.Error("agent cannot start", "err", err)
		return false, 3
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Info("service started", "version", version)
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				log.Error("agent stopped", "err", err)
				return false, 4 // non-zero: the recovery actions restart it
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
					log.Warn("agent did not stop within 20 seconds")
				}
				log.Info("service stopped")
				return false, 0
			}
		}
	}
}
