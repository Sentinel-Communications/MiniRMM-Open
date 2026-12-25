// Package selfupdate swaps the agent binary for a verified new release and
// rolls back if the new binary does not check in.
//
// On Windows a running program's file can't be replaced, only renamed:
// replaceFile moves it aside (<exe>.old-*) first, and the leftovers are
// removed once nothing runs them (CleanupOld).
//
// Sequence (update-agent job, old binary):
//  1. The job handler downloads the binary to <exe>.new, verifies the
//     signed manifest and smoke-tests it (`<exe>.new version`).
//  2. Install copies the running binary to <exe>.prev, writes update.json
//     (state "pending"), renames <exe>.new over <exe> and starts the
//     update guard from <exe>.prev, outside the agent's service.
//  3. The guard restarts the service and waits up to RollbackAfter.
//  4. The new binary, after its first successful check-in, sets the state
//     to "confirmed" and reports the job done.
//  5. Otherwise the guard restores <exe>.prev, sets "rolled-back" and
//     restarts the service; the old binary reports the job failed.
//
// The guard is the old binary on purpose: a new binary that cannot start
// cannot break its own rollback.
//
// FROZEN: update.json is written by one agent version and read by the
// next. Its fields and states are additive only.
package selfupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
)

// States in update.json.
const (
	StatePending    = "pending"
	StateConfirmed  = "confirmed"
	StateRolledBack = "rolled-back"
)

// Service managers the guard can restart the agent with.
const (
	ServiceSystemd = "systemd"
	ServiceOpenRC  = "openrc"
	ServiceWindows = "windows" // the Windows service manager
)

// ServiceName is the agent's service in systemd, OpenRC and Windows.
const ServiceName = "minirmm-agent"

// RollbackAfter is how long the new binary has to check in.
var RollbackAfter = 5 * time.Minute

// State is update.json.
type State struct {
	Format   int       `json:"format"` // 1
	JobID    string    `json:"job_id"`
	Attempt  int       `json:"attempt"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Exe      string    `json:"exe"`
	Prev     string    `json:"prev"`
	Service  string    `json:"service"`
	State    string    `json:"state"`
	Detail   string    `json:"detail,omitempty"`
	Started  time.Time `json:"started"`
	Deadline time.Time `json:"deadline,omitzero"`
	Updated  time.Time `json:"updated"`
}

func statePath(dir string) string { return filepath.Join(dir, "update.json") }

// LastPath is where a finished update's state is kept for diagnostics.
func LastPath(dir string) string { return filepath.Join(dir, "update-last.json") }

// Load returns the current update state, or nil if none.
func Load(dir string) (*State, error) {
	b, err := os.ReadFile(statePath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("update state: %w", err)
	}
	return &s, nil
}

// Change applies fn to the state under a lock shared with the guard. fn
// returning an error leaves the state unchanged.
func Change(dir string, fn func(*State) error) (*State, error) {
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := Load(dir)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, nil
	}
	if err := fn(s); err != nil {
		return s, err
	}
	return s, save(dir, s)
}

// Done moves a resolved update's state aside, so the next update starts
// clean.
func Done(dir string) error {
	err := os.Rename(statePath(dir), LastPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// lock takes the update lock (fileLock is per OS).
func lock(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "update.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	unlock, err := fileLock(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { unlock(); f.Close() }, nil
}

func save(dir string, s *State) error {
	s.Updated = time.Now().UTC()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(statePath(dir), b, 0o600)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// copyFile copies src over dst atomically, as an executable.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-"+filepath.Base(dst)+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return replaceFile(tmp.Name(), dst)
}

// DetectService reports how the agent runs as a service ("" if none).
func DetectService() string {
	if windowsService() {
		return ServiceWindows
	}
	if fi, err := os.Stat("/run/systemd/system"); err == nil && fi.IsDir() {
		return ServiceSystemd
	}
	if _, err := os.Stat("/etc/init.d/" + ServiceName); err == nil {
		if _, err := exec.LookPath("rc-service"); err == nil {
			return ServiceOpenRC
		}
	}
	return ""
}

// Install swaps the verified binary at newPath in for exe and starts the
// guard. On error nothing is left swapped.
func Install(dir string, st State, newPath string, startGuard func(*State) error) error {
	if cur, err := Load(dir); err != nil {
		return err
	} else if cur != nil && cur.State == StatePending {
		return fmt.Errorf("another update (job %s, to %s) is still in progress", cur.JobID, cur.To)
	}
	st.Format, st.State, st.Started = 1, StatePending, time.Now().UTC()
	if st.Prev == "" {
		st.Prev = st.Exe + ".prev"
	}
	if err := copyFile(st.Exe, st.Prev); err != nil {
		return fmt.Errorf("keeping the running binary as %s: %w", st.Prev, err)
	}
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	err = save(dir, &st)
	unlock()
	if err != nil {
		return err
	}
	if err := replaceFile(newPath, st.Exe); err != nil {
		_ = Done(dir)
		return fmt.Errorf("replacing %s: %w", st.Exe, err)
	}
	if err := startGuard(&st); err != nil {
		// No guard, no update: put the old binary back.
		rerr := copyFile(st.Prev, st.Exe)
		_ = Done(dir)
		if rerr != nil {
			return fmt.Errorf("starting the update guard: %v; restoring %s also failed: %v", err, st.Exe, rerr)
		}
		return fmt.Errorf("starting the update guard: %w (the old binary is back in place)", err)
	}
	return nil
}

// StartGuard runs `<prev> update-guard -state DIR` outside the agent's
// service, so restarting the service does not kill it: a transient
// systemd unit, a new session under OpenRC, or a detached process on
// Windows (the service manager doesn't stop a service's children).
func StartGuard(st *State, dir string) error {
	args := []string{"update-guard", "-state", dir}
	switch st.Service {
	case ServiceSystemd:
		unit := fmt.Sprintf("%s-update-guard-%s", ServiceName, st.JobID)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out, err := command.New(ctx, "systemd-run", append([]string{"--unit", unit, "--collect", "--quiet", "--", st.Prev}, args...)...).CombinedOutput()
		if err = command.OK(err); err != nil {
			return fmt.Errorf("systemd-run: %v: %s", err, out)
		}
		return nil
	case ServiceOpenRC, ServiceWindows:
		cmd := exec.Command(st.Prev, args...)
		detach(cmd)
		devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer devnull.Close()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, devnull, devnull
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	return errors.New("no systemd, OpenRC or Windows service to restart the agent with")
}

// RestartService restarts the agent's service.
func RestartService(ctx context.Context, service string) error {
	var cmd *exec.Cmd
	switch service {
	case ServiceSystemd:
		cmd = command.New(ctx, "systemctl", "restart", ServiceName)
	case ServiceOpenRC:
		cmd = command.New(ctx, "rc-service", ServiceName, "restart")
	case ServiceWindows:
		return restartWindowsService(ctx)
	default:
		return errors.New("no service manager")
	}
	out, err := cmd.CombinedOutput()
	if err = command.OK(err); err != nil {
		return fmt.Errorf("%s: %v: %s", cmd.String(), err, out)
	}
	return nil
}

// Guard restarts the agent into the new binary and rolls back unless the
// new binary confirms within RollbackAfter. poll is how often it looks.
func Guard(ctx context.Context, dir string, log *slog.Logger, restart func(context.Context, string) error, poll time.Duration) error {
	st, err := Change(dir, func(s *State) error {
		if s.State != StatePending {
			return fmt.Errorf("nothing to guard: update state is %q", s.State)
		}
		s.Deadline = time.Now().Add(RollbackAfter).UTC()
		return nil
	})
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("nothing to guard: no update in progress")
	}
	log.Info("update guard: restarting the agent into the new binary", "job", st.JobID, "from", st.From, "to", st.To, "rollback_after", RollbackAfter)
	if err := restart(ctx, st.Service); err != nil {
		log.Error("update guard: restart failed; rolling back", "err", err)
		return rollback(ctx, dir, log, restart, "restarting the agent failed: "+err.Error())
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		cur, err := Load(dir)
		if err != nil {
			log.Warn("update guard: reading state", "err", err)
			continue
		}
		if cur == nil || cur.State != StatePending {
			log.Info("update guard: the new agent confirmed; done", "to", st.To)
			return nil
		}
		if time.Now().After(cur.Deadline) {
			return rollback(ctx, dir, log, restart, fmt.Sprintf("the new agent %s did not check in within %s", st.To, RollbackAfter))
		}
	}
}

// Restore puts the previous binary back for a pending update and marks it
// rolled back. It returns errAlreadyResolved (ok=false) if the update is
// no longer pending.
func Restore(dir, why string) (*State, bool, error) {
	st, err := Change(dir, func(s *State) error {
		if s.State != StatePending {
			return errAlreadyResolved
		}
		if err := copyFile(s.Prev, s.Exe); err != nil {
			return fmt.Errorf("restoring %s from %s: %w", s.Exe, s.Prev, err)
		}
		s.State = StateRolledBack
		s.Detail = why + "; restored " + s.From
		return nil
	})
	if errors.Is(err, errAlreadyResolved) {
		return st, false, nil
	}
	return st, err == nil, err
}

func rollback(ctx context.Context, dir string, log *slog.Logger, restart func(context.Context, string) error, why string) error {
	st, ok, err := Restore(dir, why)
	if err == nil && !ok {
		log.Info("update guard: the new agent confirmed just in time")
		return nil
	}
	if err != nil {
		log.Error("update guard: ROLLBACK FAILED", "err", err)
		return err
	}
	log.Warn("update guard: rolled back", "why", why, "restored", st.From)
	if err := restart(ctx, st.Service); err != nil {
		log.Error("update guard: restarting the restored agent failed", "err", err)
		return err
	}
	return nil
}

var errAlreadyResolved = errors.New("already resolved")

// Confirm is called by a new binary after a successful check-in. It
// reports whether this binary is the one an update is waiting on, and
// confirms it unless the guard has already rolled back.
func Confirm(dir, version string) (*State, bool, error) {
	confirmed := false
	st, err := Change(dir, func(s *State) error {
		if s.State != StatePending || s.To != version {
			return errAlreadyResolved
		}
		s.State = StateConfirmed
		confirmed = true
		return nil
	})
	if errors.Is(err, errAlreadyResolved) {
		err = nil
	}
	return st, confirmed, err
}
