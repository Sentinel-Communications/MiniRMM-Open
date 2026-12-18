package relup

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

type fakeCmds struct {
	root    string
	fail    map[string]int // command line substring → times to fail
	upgrade string         // os-release written on full-upgrade / do-release-upgrade
	ran     []string
}

func (f *fakeCmds) cmd(ctx context.Context, w io.Writer, name string, args ...string) (int, error) {
	line := name + " " + strings.Join(args, " ")
	f.ran = append(f.ran, line)
	fmt.Fprintln(w, "output of", line)
	for k, n := range f.fail {
		if strings.Contains(line, k) && n > 0 {
			f.fail[k] = n - 1
			return 100, nil
		}
	}
	if strings.HasSuffix(line, "full-upgrade") || strings.HasPrefix(line, "do-release-upgrade") {
		os.WriteFile(filepath.Join(f.root, "etc/os-release"), []byte(f.upgrade), 0o644)
	}
	return 0, nil
}

func startRun(t *testing.T, from, to api.Release, osr string, f *fakeCmds) (*Runner, string, *bool) {
	root := writeTree(t, map[string]string{"etc/os-release": osr, "etc/apt/sources.list": "deb http://deb.debian.org/debian bookworm main\n"})
	f.root = root
	dir := t.TempDir()
	if err := BackupSources(root, dir); err != nil {
		t.Fatal(err)
	}
	if err := ApplySources(root, map[string]string{"etc/apt/sources.list": "deb http://deb.debian.org/debian trixie main\n"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteState(dir, &State{Job: "j1", From: from, To: to, Phase: PhaseStarting}); err != nil {
		t.Fatal(err)
	}
	rebooted := new(bool)
	return &Runner{Dir: dir, Root: root, Cmd: f.cmd, BootID: func() string { return "boot-1" },
		Reboot: func(context.Context) error { *rebooted = true; return nil }}, dir, rebooted
}

const osTrixie = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"

func TestRunnerDebian(t *testing.T) {
	f := &fakeCmds{upgrade: osTrixie, fail: map[string]int{"full-upgrade": 1}}
	r, dir, rebooted := startRun(t, bookworm, trixie, osBookworm, f)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, _ := ReadState(dir)
	if st.Phase != PhaseRebooting || st.BootID != "boot-1" || !*rebooted {
		t.Fatalf("%+v rebooted=%v", st, *rebooted)
	}
	all := strings.Join(f.ran, "\n")
	for _, w := range []string{"apt-get -q -o DPkg::Lock::Timeout=600 update", "upgrade --without-new-pkgs", "dpkg --configure -a", "-f install", "--force-confold"} {
		if !strings.Contains(all, w) {
			t.Errorf("did not run %q:\n%s", w, all)
		}
	}
	if n := strings.Count(all, "full-upgrade"); n != 2 {
		t.Errorf("full-upgrade ran %d times", n)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "log"))
	if !strings.Contains(string(log), "trying once more") || !strings.Contains(string(log), "rebooting") {
		t.Errorf("log:\n%s", log)
	}
}

func TestRunnerFailures(t *testing.T) {
	// apt-get update fails: nothing installed, sources put back, no reboot.
	f := &fakeCmds{fail: map[string]int{" update": 1}}
	r, dir, rebooted := startRun(t, bookworm, trixie, osBookworm, f)
	if err := r.Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	st, _ := ReadState(dir)
	if st.Phase != PhaseFailed || !strings.Contains(st.Error, "put back") || *rebooted {
		t.Errorf("%+v", st)
	}
	if b, _ := os.ReadFile(filepath.Join(r.Root, "etc/apt/sources.list")); !strings.Contains(string(b), "bookworm") {
		t.Errorf("sources not restored: %s", b)
	}
	// full-upgrade fails twice: failed, part-way, sources left as they are.
	f = &fakeCmds{fail: map[string]int{"full-upgrade": 2}}
	r, dir, rebooted = startRun(t, bookworm, trixie, osBookworm, f)
	_ = r.Run(context.Background())
	st, _ = ReadState(dir)
	if st.Phase != PhaseFailed || st.Step != "apt-get full-upgrade" || !strings.Contains(st.Error, "part-way") || *rebooted {
		t.Errorf("%+v", st)
	}
	// Commands succeed but the release did not change.
	f = &fakeCmds{upgrade: osBookworm}
	r, dir, _ = startRun(t, bookworm, trixie, osBookworm, f)
	_ = r.Run(context.Background())
	if st, _ = ReadState(dir); st.Phase != PhaseFailed || !strings.Contains(st.Error, "os-release says debian 12") {
		t.Errorf("%+v", st)
	}
}

func TestRunnerUbuntu(t *testing.T) {
	jammy := api.Release{Distro: "ubuntu", Version: "22.04", Codename: "jammy"}
	_, to, _ := api.NextRelease("ubuntu", "22.04")
	f := &fakeCmds{upgrade: "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"}
	r, dir, rebooted := startRun(t, jammy, to, "ID=ubuntu\nVERSION_ID=\"22.04\"\n", f)
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, _ := ReadState(dir); st.Phase != PhaseRebooting || !*rebooted {
		t.Errorf("%+v", st)
	}
	if len(f.ran) != 1 || f.ran[0] != "do-release-upgrade -f DistUpgradeViewNonInteractive" {
		t.Errorf("%v", f.ran)
	}
}

func TestInspectAndSummary(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/os-release": osTrixie})
	run := func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
		if name == "systemctl" {
			return []byte("foo.service loaded failed failed Foo\n"), nil, 0, nil
		}
		return []byte("Listing...\nlibold1/now 1.0-1 amd64 [installed,local]\n"), nil, 0, nil
	}
	res := Inspect(context.Background(), run, root, &State{From: bookworm, To: trixie})
	if res.Now.Version != "13" || len(res.FailedUnits) != 1 || res.Obsolete[0] != "libold1" {
		t.Fatalf("%+v", res)
	}
	st, line := Summary(res, trixie)
	if st != api.JobDone || !strings.Contains(line, "with warnings") || !strings.Contains(line, "foo.service") {
		t.Error(st, line)
	}
	if st, line = Summary(api.ReleaseResult{Now: trixie}, trixie); st != api.JobDone || strings.Contains(line, "warn") {
		t.Error(line)
	}
	if st, _ = Summary(api.ReleaseResult{Now: bookworm}, trixie); st != api.JobFailed {
		t.Error(st)
	}
}
