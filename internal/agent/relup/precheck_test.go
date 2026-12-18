package relup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// fakeApt answers the commands the precheck runs. published lists the
// "uri suite" pairs whose Release files apt-get update "downloads".
type fakeApt struct {
	published map[string]string // "uri suite" → Suite field
	audit     string
	simulate  string
	calls     []string
}

func optValue(args []string, key string) string {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, key+"="); ok {
			return v
		}
	}
	return ""
}

func (f *fakeApt) run(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, name+" "+args[len(args)-1])
	switch {
	case name == "dpkg":
		return []byte(f.audit), nil, 0, nil
	case name == "apt-get" && args[len(args)-1] == "update":
		lists := optValue(args, "Dir::State::Lists")
		srcDir := filepath.Dir(optValue(args, "Dir::Etc::SourceList"))
		root := filepath.Dir(filepath.Dir(srcDir))
		entries, err := ReadEntries(root)
		if err != nil {
			return nil, nil, -1, err
		}
		code := 0
		for _, e := range entries {
			for _, u := range e.URIs {
				for _, s := range e.Suites {
					suite, ok := f.published[u+" "+s]
					if !ok {
						code = 100
						continue
					}
					p := filepath.Join(lists, listPrefix(u)+"_dists_"+s+"_InRelease")
					os.WriteFile(p, []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nSuite: "+suite+"\nCodename: "+s+"\n"), 0o600)
				}
			}
		}
		return nil, []byte("E: some suites missing"), code, nil
	case name == "apt-get" && args[len(args)-1] == "dist-upgrade":
		for _, a := range args {
			if a == "--print-uris" {
				return []byte("'http://deb.debian.org/a.deb' a.deb 1048576 SHA256:x\n'http://deb.debian.org/b.deb' b.deb 2097152 SHA256:y\n"), nil, 0, nil
			}
		}
		return []byte(f.simulate), nil, 0, nil
	}
	return nil, nil, -1, errors.New("unexpected command " + name)
}

const osBookworm = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"

func checker(t *testing.T, root string, f *fakeApt, sc *api.ScanReport) *Checker {
	return &Checker{
		Env:        patcher.Env{Run: f.run, Root: root, LookPath: func(string) (string, error) { return "", errors.New("no") }},
		WorkDir:    t.TempDir(),
		TreeParent: t.TempDir(),
		Statfs:     func(string) (uint64, error) { return 20 << 30, nil },
		Scan:       func(context.Context) (*api.ScanReport, error) { return sc, nil },
	}
}

func status(r *api.ReleasePrecheck) map[string]string {
	m := map[string]string{}
	for _, c := range r.Checks {
		m[c.Name] = c.Status + " " + c.Detail
	}
	return m
}

func TestDebianPrecheck(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":                         osBookworm,
		"etc/apt/sources.list":                   listFile,
		"etc/apt/sources.list.d/example.sources": deb822File,
		"etc/apt/sources.list.d/gone.list":       goneFile,
	})
	f := &fakeApt{
		published: map[string]string{
			"http://deb.debian.org/debian trixie":                        "stable",
			"http://deb.debian.org/debian trixie-updates":                "stable-updates",
			"http://security.debian.org/debian-security trixie-security": "stable-security",
			"http://mirror.example.net/debian trixie":                    "stable",
			"https://repo.example.com/apt trixie":                        "trixie",
		},
		simulate: "Inst libc6 [2.36-9] (2.41-12 Debian:13/stable [amd64])\nInst newpkg (1.0 Debian:13/stable [amd64])\nRemv oldlib [1.2]\n",
	}
	c := checker(t, root, f, &api.ScanReport{})
	r := c.Precheck(context.Background(), "job1", &strings.Builder{})
	st := status(r)
	if !r.Pass {
		t.Fatalf("precheck failed: %v", st)
	}
	if r.From.Codename != "bookworm" || r.To.Codename != "trixie" {
		t.Errorf("from %v to %v", r.From, r.To)
	}
	if !strings.HasPrefix(st["Target release"], "pass") || !strings.HasPrefix(st["Third-party sources"], "warn") ||
		!strings.Contains(st["Third-party sources"], "gone.example.org") {
		t.Errorf("checks: %v", st)
	}
	if d := r.DryRun; d == nil || d.Upgrade != 1 || d.New != 1 || d.Remove != 1 || d.Removed[0] != "oldlib" || d.DownloadBytes != 3<<20 {
		t.Errorf("dry run %+v", r.DryRun)
	}
	// The temp tree is gone; the host's sources are untouched.
	if b, _ := os.ReadFile(filepath.Join(root, "etc/apt/sources.list")); string(b) != listFile {
		t.Error("host sources changed")
	}
	if left, _ := os.ReadDir(c.TreeParent); len(left) > 0 {
		t.Error("temp tree left behind")
	}
}

func TestDebianPrecheckFailures(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/os-release": osBookworm, "etc/apt/sources.list": listFile})
	f := &fakeApt{published: map[string]string{"http://deb.debian.org/debian trixie": "testing"}, audit: "The following packages are only half configured:\n foo\n"}
	sc := &api.ScanReport{Packages: []api.PackageUpdate{{Name: "x", Action: api.ActionUpgrade}}, Held: []string{"docker-ce"}, RebootRequired: true, RebootReasons: []string{"kernel"}}
	c := checker(t, root, f, sc)
	c.Statfs = func(p string) (uint64, error) { return 100 << 20, nil }
	r := c.Precheck(context.Background(), "job2", &strings.Builder{})
	st := status(r)
	for _, n := range []string{"Fully patched", "No held packages", "No reboot pending", "dpkg state", "Target release", "Free space on /", "Free space on /boot"} {
		if !strings.HasPrefix(st[n], "fail") {
			t.Errorf("%s: %q", n, st[n])
		}
	}
	if r.Pass {
		t.Error("passed")
	}
	if !strings.Contains(st["Target release"], "not released") {
		t.Error(st["Target release"])
	}
}

func TestPrecheckRefusals(t *testing.T) {
	root := writeTree(t, map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n"})
	c := checker(t, root, &fakeApt{}, &api.ScanReport{})
	c.Disabled = true
	if r := c.Precheck(context.Background(), "j", &strings.Builder{}); r.Pass || !strings.Contains(r.Checks[0].Detail, "release_upgrades: false") {
		t.Errorf("%+v", r)
	}
	root = writeTree(t, map[string]string{"etc/os-release": "ID=rocky\nVERSION_ID=\"9\"\n"})
	if r := checker(t, root, &fakeApt{}, &api.ScanReport{}).Precheck(context.Background(), "j", &strings.Builder{}); r.Pass {
		t.Error("rocky passed")
	}
}

func TestUbuntuPrecheck(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/os-release":                      "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n",
		"etc/update-manager/release-upgrades": "[DEFAULT]\nPrompt=lts\n",
		"etc/apt/sources.list":                "deb http://archive.ubuntu.com/ubuntu jammy main\ndeb https://download.docker.com/linux/ubuntu jammy stable\n",
	})
	offer := "Checking for a new Ubuntu release\nNew release '24.04.3 LTS' available.\nRun 'do-release-upgrade' to upgrade to it.\n"
	run := func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
		switch name {
		case "dpkg":
			return nil, nil, 0, nil
		case "do-release-upgrade":
			return []byte(offer), nil, 0, nil
		}
		return nil, nil, -1, errors.New("unexpected " + name)
	}
	c := checker(t, root, nil, &api.ScanReport{})
	c.Env.Run = run
	c.Env.LookPath = func(string) (string, error) { return "/usr/bin/do-release-upgrade", nil }
	r := c.Precheck(context.Background(), "j", &strings.Builder{})
	st := status(r)
	if !r.Pass || r.To.Version != "24.04" || !strings.Contains(st["Third-party sources"], "docker") {
		t.Fatalf("%v %+v", st, r.To)
	}
	offer = "Checking for a new Ubuntu release\nNo new release found.\n"
	if r := c.Precheck(context.Background(), "j", &strings.Builder{}); r.Pass {
		t.Error("passed without an offer")
	}
}
