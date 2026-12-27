// Package patcher wraps the system package managers (apt, dnf, apk) behind
// one interface: refresh, scan, reboot check (milestone 3), and simulate and
// apply (milestone 4). The limits on what a patch may do are in limits.go.
//
// Every command runs with LANG=C so output can be parsed, and the scan
// never takes the package manager's lock (apt runs its simulation with
// Debug::NoLocking), so a scan cannot block unattended-upgrades or a patch.
// Refreshing the lists does need the lock; when it is held the patcher waits
// up to LockWait, then reports the scan as failed with a lock message.
package patcher

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Patcher is one package manager.
type Patcher interface {
	// Name is apt, dnf, dnf5 or apk.
	Name() string
	// Refresh updates the package lists. A non-nil error is a warning: the
	// scan goes on with the lists on disk.
	Refresh(ctx context.Context) error
	// Scan simulates a full upgrade and lists what it would do.
	Scan(ctx context.Context) (Result, error)
	// RebootRequired reports whether the host needs a reboot and why, and
	// which services need a restart (where the manager can tell).
	RebootRequired(ctx context.Context) (Reboot, error)
	// Simulate lists what upgrading exactly these packages would do,
	// dependencies included, without changing anything.
	Simulate(ctx context.Context, names []string) ([]api.PackageUpdate, error)
	// Apply upgrades exactly these packages (and what they depend on),
	// writing the package manager's output to out. Unless allowRemove is
	// set, the package manager is told to refuse removals where it can.
	Apply(ctx context.Context, names []string, allowRemove bool, out io.Writer) error
}

// Result is a scan's package list.
type Result struct {
	Packages      []api.PackageUpdate
	Held          []string
	SecurityKnown bool
	Notes         []string // how the host gets its updates (Windows)
	ProgramNotes  []string // about the updates of other programs (Windows)
}

// Reboot is the reboot check's answer.
type Reboot struct {
	Required bool
	Reasons  []string
	Services []string
}

// LockWait is how long Refresh waits for a held package manager lock.
var LockWait = 10 * time.Minute

// lockRetry is how often a locked command is retried.
var lockRetry = 10 * time.Second

// Runner runs a command and returns its output and exit code. err is set
// only when the command could not run at all (not found, killed by the
// context); a non-zero exit is reported in code.
type Runner func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, code int, err error)

// ExecRunner runs real commands with a fixed, parseable environment.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	return execRun(ctx, execEnv(), name, args)
}

func execRun(ctx context.Context, env []string, name string, args []string) ([]byte, []byte, int, error) {
	cmd := command.New(ctx, name, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	// An empty stdin rather than /dev/null: nothing here reads input, and it
	// keeps working where /dev is missing (a bare chroot).
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := command.OK(cmd.Run())
	var ee *exec.ExitError
	if errors.As(err, &ee) && ctx.Err() == nil {
		return out.Bytes(), errb.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return out.Bytes(), errb.Bytes(), -1, err
	}
	return out.Bytes(), errb.Bytes(), 0, nil
}

// StreamRunner runs a command that installs packages, with its output
// written to w as it comes. It returns the end of the output (for lock
// detection). The command is never cut off: when ctx ends, err says that it
// goes on.
type StreamRunner func(ctx context.Context, w io.Writer, name string, args ...string) (last []byte, code int, err error)

// ExecStream is the real StreamRunner.
func ExecStream(ctx context.Context, w io.Writer, name string, args ...string) ([]byte, int, error) {
	return execStream(ctx, execEnv(), w, name, args)
}

func execStream(ctx context.Context, env []string, w io.Writer, name string, args []string) ([]byte, int, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = env
	return command.Finish(ctx, cmd, w)
}

// ExecWith returns the real runners for programs that need other environment
// variables ("NAME=value").
func ExecWith(vars ...string) (Runner, StreamRunner) {
	env := append(execEnv(), vars...)
	return func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
			return execRun(ctx, env, name, args)
		}, func(ctx context.Context, w io.Writer, name string, args ...string) ([]byte, int, error) {
			return execStream(ctx, env, w, name, args)
		}
}

func execEnv() []string {
	return append(os.Environ(),
		"LANG=C", "LC_ALL=C", "LANGUAGE=C",
		"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none",
		"NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1")
}

// Env is what the patchers need from the system; tests replace it.
type Env struct {
	Run       Runner
	Stream    StreamRunner
	Root      string // filesystem root for file checks ("" = /)
	Container bool   // kernel belongs to the host: skip kernel checks
	// RunningKernel returns `uname -r`.
	RunningKernel func() string
	LookPath      func(string) (string, error)
	// WorkDir is a private directory for the Windows Update scripts and
	// their output ("" = the agent's default state directory).
	WorkDir string
	// WUControl (Windows) sets Windows Update to "download, don't
	// install" and says whether that holds (see package wuctl); nil when
	// the host's config turns it off.
	WUControl func() (controlled bool, conflict string)
	// BootID changes on every boot (Windows: to notice an update that a
	// restart undid); nil or "" when unknown.
	BootID func() string
	// BootTime is when the system started; nil or zero when unknown.
	BootTime func() time.Time
	// Programs (Windows): list and update other programs too, with winget.
	Programs bool
	// With, Getenv and Now are ExecWith, os.Getenv and time.Now when nil.
	With   func(vars ...string) (Runner, StreamRunner)
	Getenv func(string) string
	Now    func() time.Time
}

// SystemEnv is the real system.
func SystemEnv(container bool) Env {
	return Env{
		Run:       ExecRunner,
		Stream:    ExecStream,
		Container: container,
		RunningKernel: func() string {
			b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
			return strings.TrimSpace(string(b))
		},
		LookPath: exec.LookPath,
	}
}

func (e Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e Env) has(cmd string) bool {
	_, err := e.LookPath(cmd)
	return err == nil
}

// ErrNoManager means no supported package manager was found.
var ErrNoManager = errors.New("no supported package manager found (apt, dnf or apk)")

// Detect picks the package manager for this system.
func Detect(ctx context.Context, env Env) (Patcher, error) {
	if runtime.GOOS == "windows" {
		return &Wua{env: env}, nil
	}
	switch {
	case env.has("apt-get") && env.has("dpkg"):
		return &Apt{env: env}, nil
	case env.has("dnf"):
		d := &Dnf{env: env}
		out, _, _, err := env.Run(ctx, "dnf", "--version")
		if err == nil && isDnf5(string(out)) {
			d.five = true
		}
		return d, nil
	case env.has("apk"):
		return &Apk{env: env}, nil
	}
	return nil, ErrNoManager
}

// Scan runs a full scan: refresh, simulate, reboot check.
func Scan(ctx context.Context, p Patcher) *api.ScanReport {
	r := &api.ScanReport{Manager: p.Name(), Packages: []api.PackageUpdate{}}
	if err := p.Refresh(ctx); err != nil {
		if ctx.Err() != nil {
			r.Error = "scan cancelled: " + ctx.Err().Error()
			r.ScannedAt = time.Now().UTC()
			return r
		}
		r.RefreshWarnings = err.Error()
	}
	res, err := p.Scan(ctx)
	if err != nil {
		r.Error = err.Error()
	} else {
		r.Packages, r.Held, r.SecurityKnown, r.Notes, r.ProgramNotes = res.Packages, res.Held, res.SecurityKnown, res.Notes, res.ProgramNotes
		sort.Slice(r.Packages, func(i, j int) bool {
			a, b := r.Packages[i], r.Packages[j]
			if a.Security != b.Security {
				return a.Security
			}
			return a.Name < b.Name
		})
	}
	if rb, err := p.RebootRequired(ctx); err == nil {
		r.RebootRequired, r.RebootReasons, r.ServicesRestart = rb.Required, rb.Reasons, rb.Services
	} else if r.Error == "" {
		r.RebootReasons = []string{"reboot check failed: " + err.Error()}
	}
	r.ScannedAt = time.Now().UTC()
	return r
}

// withLock retries f while locked(stderr) says the lock is held.
func withLock(ctx context.Context, what string, locked func(out string) bool, f func() (stdout, stderr []byte, code int, err error)) ([]byte, []byte, int, error) {
	deadline := time.Now().Add(LockWait)
	for {
		out, errb, code, err := f()
		if err != nil || code == 0 || !locked(string(out)+string(errb)) {
			return out, errb, code, err
		}
		if time.Now().After(deadline) {
			return out, errb, code, fmt.Errorf("%s: the package manager lock is still held after %s (another update is running, for example unattended-upgrades)", what, LockWait)
		}
		select {
		case <-ctx.Done():
			return out, errb, code, ctx.Err()
		case <-time.After(lockRetry):
		}
	}
}

// --- kernel check shared by all managers ---

// kernelReboot compares the running kernel with the newest one installed
// under /lib/modules. Skipped in containers.
func kernelReboot(env Env) (bool, string) {
	if env.Container || env.RunningKernel == nil {
		return false, ""
	}
	running := env.RunningKernel()
	ents, err := os.ReadDir(env.path("/lib/modules"))
	if err != nil || running == "" {
		return false, ""
	}
	var installed []string
	for _, e := range ents {
		if e.IsDir() {
			installed = append(installed, e.Name())
		}
	}
	if len(installed) == 0 {
		return false, ""
	}
	sort.Slice(installed, func(i, j int) bool { return CompareVersions(installed[i], installed[j]) < 0 })
	newest := installed[len(installed)-1]
	if newest != running && CompareVersions(newest, running) > 0 {
		return true, fmt.Sprintf("kernel %s is installed; running %s", newest, running)
	}
	return false, ""
}

func lines(b []byte) []string {
	return strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
}

func firstLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = append(ls[:n], "…")
	}
	return strings.Join(ls, "\n")
}

// streamWithLock runs a streaming command, retrying while the package
// manager lock is held (a locked command fails before changing anything).
func streamWithLock(ctx context.Context, env Env, out io.Writer, what string, locked func(string) bool, name string, args ...string) (int, error) {
	_, _, code, err := withLock(ctx, what, locked, func() ([]byte, []byte, int, error) {
		all, code, err := env.Stream(ctx, out, name, args...)
		if code != 0 && err == nil && locked(string(all)) {
			fmt.Fprintf(out, "[package manager lock held; retrying in %s]\n", lockRetry)
		}
		return all, nil, code, err
	})
	return code, err
}
