package relup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Phases of an upgrade, in its state file.
const (
	PhaseStarting  = "starting"  // sources rewritten, unit being started
	PhaseUpgrading = "upgrading" // the unit runs apt / do-release-upgrade
	PhaseRebooting = "rebooting" // upgrade done; the unit asked for a reboot
	PhaseFailed    = "failed"
)

// Timeouts (the plan: 3 hours to upgrade, 20 minutes to come back).
var (
	UpgradeTimeout = 3 * time.Hour
	BootTimeout    = 20 * time.Minute
)

// State is an upgrade's state file, written by the agent (starting) and
// the unit (the rest).
type State struct {
	Job     string      `json:"job"`
	From    api.Release `json:"from"`
	To      api.Release `json:"to"`
	Phase   string      `json:"phase"`
	Step    string      `json:"step,omitempty"`
	Error   string      `json:"error,omitempty"`
	Started time.Time   `json:"started"`
	Updated time.Time   `json:"updated"`
	BootID  string      `json:"boot_id,omitempty"` // when rebooting
	// Disabled lists the third-party sources commented out for the upgrade.
	Disabled []string `json:"disabled,omitempty"`
}

// UnitName is the transient systemd unit of a job.
func UnitName(job string) string { return "minirmm-relup-" + job }

// ReadState reads dir/state.json.
func ReadState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// WriteState writes dir/state.json atomically.
func WriteState(dir string, s *State) error {
	s.Updated = time.Now().UTC()
	b, _ := json.MarshalIndent(s, "", "  ")
	return writeAtomic(filepath.Join(dir, "state.json"), b, 0o600)
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// BackupSources copies the apt source files to dir/etc-apt.
func BackupSources(root, dir string) error {
	for _, f := range SourceFiles(root) {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, "etc-apt", f)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// RestoreSources puts the backed-up source files back.
func RestoreSources(root, dir string) error {
	bk := filepath.Join(dir, "etc-apt")
	var errs []error
	for _, f := range SourceFiles(bk) {
		b, err := os.ReadFile(filepath.Join(bk, f))
		if err == nil {
			err = writeAtomic(filepath.Join(root, f), b, 0o644)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ApplySources writes the rewritten source files.
func ApplySources(root string, files map[string]string) error {
	for f, c := range files {
		mode := os.FileMode(0o644)
		if st, err := os.Stat(filepath.Join(root, f)); err == nil {
			mode = st.Mode().Perm()
		}
		if err := writeAtomic(filepath.Join(root, f), []byte(c), mode); err != nil {
			return err
		}
	}
	return nil
}

// --- the unit ---

// Env is the environment of the upgrade commands: no questions, keep the
// local version of changed config files, restart services automatically.
func Env() []string {
	return append(os.Environ(),
		"LANG=C.UTF-8", "LC_ALL=C.UTF-8",
		"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "APT_LISTBUGS_FRONTEND=none",
		"NEEDRESTART_MODE=a", "UCF_FORCE_CONFFOLD=1")
}

// Cmd runs a command with output to w and returns its exit code; err only
// when it could not run.
type Cmd func(ctx context.Context, w io.Writer, name string, args ...string) (int, error)

// ExecCmd is the real Cmd.
func ExecCmd(ctx context.Context, w io.Writer, name string, args ...string) (int, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = Env()
	c.Stdin = strings.NewReader("")
	c.Stdout, c.Stderr = w, w
	c.WaitDelay = command.Linger
	err := command.OK(c.Run())
	var ee *exec.ExitError
	if errors.As(err, &ee) && ctx.Err() == nil {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

var aptArgs = []string{"-y", "-q", "-o", "DPkg::Lock::Timeout=600",
	"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

// Runner is the unit's side: it runs the steps and reboots.
type Runner struct {
	Dir    string
	Root   string
	Cmd    Cmd
	Reboot func(ctx context.Context) error
	BootID func() string
}

// Run carries out the upgrade recorded in Dir/state.json, logging to
// Dir/log. It returns only on failure (or in tests): success ends in a
// reboot.
func (r *Runner) Run(ctx context.Context) error {
	st, err := ReadState(r.Dir)
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(r.Dir, "log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	fail := func(step, why string) error {
		fmt.Fprintf(logf, "\n== FAILED: %s\n", why)
		st.Phase, st.Step, st.Error = PhaseFailed, step, why
		return errors.Join(errors.New(why), WriteState(r.Dir, st))
	}
	step := func(name string) {
		st.Phase, st.Step = PhaseUpgrading, name
		_ = WriteState(r.Dir, st)
		fmt.Fprintf(logf, "\n== %s (%s)\n", name, time.Now().Format(time.TimeOnly))
	}
	run := func(name string, args ...string) (int, error) {
		fmt.Fprintf(logf, "$ %s %s\n", name, strings.Join(args, " "))
		return r.Cmd(ctx, logf, name, args...)
	}
	fmt.Fprintf(logf, "Release upgrade %s → %s, job %s\n", st.From, st.To, st.Job)

	switch st.From.Distro {
	case "debian":
		step("apt-get update")
		if code, err := run("apt-get", "-q", "-o", "DPkg::Lock::Timeout=600", "update"); err != nil || code != 0 {
			why := fmt.Sprintf("apt-get update failed (exit %d, %v)", code, err)
			if rerr := RestoreSources(r.Root, r.Dir); rerr != nil {
				return fail("apt-get update", why+"; putting the apt sources back also failed: "+rerr.Error())
			}
			return fail("apt-get update", why+"; nothing was installed and the apt sources were put back")
		}
		for _, s := range [][]string{{"upgrade", "--without-new-pkgs"}, {"full-upgrade"}} {
			name := "apt-get " + strings.Join(s, " ")
			step(name)
			code, err := run("apt-get", append(append([]string{}, aptArgs...), s...)...)
			if err == nil && code == 0 {
				continue
			}
			fmt.Fprintf(logf, "\n%s failed (exit %d, %v); repairing and trying once more\n", name, code, err)
			_, _ = run("dpkg", "--configure", "-a", "--force-confdef", "--force-confold")
			_, _ = run("apt-get", append(append([]string{}, aptArgs...), "-f", "install")...)
			code, err = run("apt-get", append(append([]string{}, aptArgs...), s...)...)
			if err != nil || code != 0 {
				return fail(name, fmt.Sprintf("%s failed twice (exit %d, %v); the host is part-way between releases: restore the snapshot, or finish by hand", name, code, err))
			}
		}
	case "ubuntu":
		step("do-release-upgrade")
		code, err := run("do-release-upgrade", "-f", "DistUpgradeViewNonInteractive")
		if err != nil || code != 0 {
			return fail("do-release-upgrade", fmt.Sprintf("do-release-upgrade failed (exit %d, %v); see /var/log/dist-upgrade/ on the host; restore the snapshot if it is part-way", code, err))
		}
	default:
		return fail("start", "unsupported distribution "+st.From.Distro)
	}

	// Did it land? A do-release-upgrade that found nothing to do exits 0.
	if cur, err := Current(r.Root); err != nil || cur.Version != st.To.Version {
		return fail("check", fmt.Sprintf("the upgrade commands succeeded but os-release says %s %s, not %s", cur.Distro, cur.Version, st.To.Version))
	}
	fmt.Fprintf(logf, "\n== upgrade done; rebooting (%s)\n", time.Now().Format(time.TimeOnly))
	st.Phase, st.Step, st.BootID = PhaseRebooting, "reboot", r.BootID()
	if err := WriteState(r.Dir, st); err != nil {
		return err
	}
	logf.Sync()
	if err := r.Reboot(ctx); err != nil {
		return fail("reboot", "the upgrade finished but the reboot command failed: "+err.Error()+"; reboot the host to finish")
	}
	return nil
}

// --- after the reboot ---

// Inspect reads the host after the reboot: release, failed units and
// installed packages no longer in any repository.
func Inspect(ctx context.Context, run patcher.Runner, root string, st *State) api.ReleaseResult {
	res := api.ReleaseResult{From: st.From, Disabled: st.Disabled}
	res.Now, _ = Current(root)
	if o, _, code, err := run(ctx, "systemctl", "list-units", "--failed", "--plain", "--no-legend", "--no-pager"); err == nil && code == 0 {
		for _, l := range strings.Split(string(o), "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				res.FailedUnits = append(res.FailedUnits, f[0])
			}
		}
	}
	if o, _, code, err := run(ctx, "apt", "list", "--installed", "?obsolete"); err == nil && code == 0 {
		res.Obsolete = ParseAptList(o)
	}
	return res
}

// ParseAptList reads package names from `apt list` output.
func ParseAptList(o []byte) []string {
	var names []string
	for _, l := range bytes.Split(o, []byte("\n")) {
		s := string(bytes.TrimSpace(l))
		if s == "" || strings.HasPrefix(s, "Listing") || strings.HasPrefix(s, "WARNING") {
			continue
		}
		if name, _, ok := strings.Cut(s, "/"); ok && !strings.Contains(name, " ") {
			names = append(names, name)
		}
	}
	return names
}

// Summary is the result line: done, done with warnings, or failed.
func Summary(res api.ReleaseResult, to api.Release) (status, line string) {
	if res.Now.Version != to.Version {
		return api.JobFailed, fmt.Sprintf("release upgrade failed: the host came back on %s, not %s", res.Now, to)
	}
	var warn []string
	if n := len(res.FailedUnits); n > 0 {
		warn = append(warn, fmt.Sprintf("%d failed units (%s)", n, strings.Join(res.FailedUnits, ", ")))
	}
	if n := len(res.Obsolete); n > 0 {
		warn = append(warn, fmt.Sprintf("%d obsolete packages", n))
	}
	if n := len(res.Disabled); n > 0 {
		warn = append(warn, fmt.Sprintf("%d third-party sources left disabled", n))
	}
	if len(warn) > 0 {
		return api.JobDone, fmt.Sprintf("release upgrade done with warnings: now %s; %s", res.Now, strings.Join(warn, "; "))
	}
	return api.JobDone, "release upgrade done: now " + res.Now.String()
}
