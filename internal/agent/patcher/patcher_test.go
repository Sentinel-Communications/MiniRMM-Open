package patcher

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func find(pkgs []api.PackageUpdate, name string) *api.PackageUpdate {
	for i := range pkgs {
		if pkgs[i].Name == name {
			return &pkgs[i]
		}
	}
	return nil
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1:1.0", "2.0", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0", "1.0+deb13u1", -1},
		{"13.8+deb13u1", "13.8+deb13u8", -1},
		{"257.8-1~deb13u2", "257.13-1~deb13u1", -1},
		{"6.12.8-1-pve", "6.12.10-1-pve", -1},
		{"6.8.0-52-generic", "6.8.0-31-generic", 1},
		{"6.6.14-0-lts", "6.6.15-0-lts", -1},
		{"1.0a", "1.0", 1},
		{"00012345678901234567890", "12345678901234567891", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// Real output from this Debian 13 container (Dec 2026).
func TestParseAptDebian(t *testing.T) {
	pkgs := ParseAptSimulate(fixture(t, "apt-debian13-simulate.txt"))
	if len(pkgs) != 97 {
		t.Fatalf("got %d packages, want 97", len(pkgs))
	}
	sec := 0
	for _, p := range pkgs {
		if p.Action != api.ActionUpgrade || p.Current == "" || p.Available == "" || p.Arch == "" {
			t.Errorf("incomplete: %+v", p)
		}
		if p.Security {
			sec++
		}
	}
	if sec == 0 || sec == len(pkgs) {
		t.Fatalf("security count %d of %d", sec, len(pkgs))
	}
	b := find(pkgs, "bsdutils")
	if b == nil || !b.Security || b.Current != "1:2.41-5" || b.Available != "1:2.41.5-0+deb13u1" || !strings.Contains(b.Repo, "Debian-Security:13/stable-security") {
		t.Fatalf("bsdutils: %+v", b)
	}
	if bf := find(pkgs, "base-files"); bf == nil || bf.Security || bf.Repo != "Debian:13.8/stable" {
		t.Fatalf("base-files: %+v", bf)
	}
	// Lines with trailing dependency brackets parse too.
	if sd := find(pkgs, "libsystemd-shared"); sd == nil || sd.Available != "257.13-1~deb13u1" || sd.Arch != "amd64" {
		t.Fatalf("libsystemd-shared: %+v", sd)
	}
}

func TestParseAptUbuntu(t *testing.T) {
	pkgs := ParseAptSimulate(fixture(t, "apt-ubuntu-simulate.txt"))
	if len(pkgs) != 5 {
		t.Fatalf("got %d", len(pkgs))
	}
	if p := find(pkgs, "openssl"); !p.Security {
		t.Fatal("noble-security not detected")
	}
	if p := find(pkgs, "snapd"); p.Security {
		t.Fatal("noble-updates marked security")
	}
	if p := find(pkgs, "linux-image-6.8.0-52-generic"); p.Action != api.ActionInstall || p.Current != "" {
		t.Fatalf("new kernel: %+v", p)
	}
	if p := find(pkgs, "linux-image-6.8.0-31-generic"); p.Action != api.ActionRemove || p.Current != "6.8.0-31.31" {
		t.Fatalf("removal: %+v", p)
	}
	r := api.ScanReport{Packages: pkgs}
	if pend, sec := r.Counts(); pend != 4 || sec != 3 {
		t.Fatalf("counts %d %d", pend, sec)
	}
}

func TestParseNeedrestart(t *testing.T) {
	ksta, svc := ParseNeedrestart(fixture(t, "needrestart-b.txt"))
	if ksta != 3 || len(svc) != 2 || svc[0] != "ssh.service" {
		t.Fatalf("%d %v", ksta, svc)
	}
}

func TestParseDnf4(t *testing.T) {
	pkgs := ParseDnfCheckUpdate(fixture(t, "dnf4-check-update.txt"))
	if len(pkgs) != 6 {
		t.Fatalf("got %d: %+v", len(pkgs), pkgs)
	}
	if p := find(pkgs, "a-very-long-package-name-that-wraps-the-columns"); p == nil || p.Available != "2.0-1.el9" || p.Repo != "appstream" {
		t.Fatalf("wrapped line: %+v", p)
	}
	if find(pkgs, "grub2-tools") != nil {
		t.Fatal("obsoletes section parsed as updates")
	}
	sec := ParseDnfSecurity(fixture(t, "dnf4-updateinfo-security.txt"))
	for _, na := range []string{"openssl.x86_64", "openssl-libs.x86_64", "kernel.x86_64"} {
		if !sec[na] {
			t.Errorf("security missing %s: %v", na, sec)
		}
	}
	if sec["NetworkManager.x86_64"] {
		t.Fatal("false security")
	}
	inst := ParseRPMList(fixture(t, "rpm-qa.txt"))
	if inst["python3-requests.noarch"] != "2.25.1-8.el9" || inst["openssl.x86_64"] != "1:3.2.2-6.el9_5" {
		t.Fatalf("rpm list: %v", inst)
	}
}

func TestParseDnf5(t *testing.T) {
	if !isDnf5("dnf5 version 5.2.8.1\n") || !isDnf5("5.2.8.1\n") || isDnf5("4.14.0\n  Installed: dnf-0:4.14.0") {
		t.Fatal("dnf5 detection")
	}
	pkgs := ParseDnfCheckUpdate(fixture(t, "dnf5-check-update.txt"))
	if len(pkgs) != 3 || pkgs[2].Name != "vim-minimal" || pkgs[2].Available != "2:9.1.866-1.fc41" {
		t.Fatalf("%+v", pkgs)
	}
	sec := ParseDnfSecurity(fixture(t, "dnf5-updateinfo-security.txt"))
	if !sec["curl.x86_64"] || !sec["libcurl.x86_64"] || len(sec) != 2 {
		t.Fatalf("%v", sec)
	}
}

// Real output from Alpine 3.25 (apk-tools 3.0.11) in a chroot, Dec 2026:
// same format as apk 2, with a trailing space.
func TestParseApk3Real(t *testing.T) {
	pkgs := ParseApkVersion(fixture(t, "apk3-version-real.txt"))
	if len(pkgs) != 2 || pkgs[0].Name != "apk-tools" || pkgs[0].Current != "3.0.11-r0" || pkgs[0].Available != "3.0.12-r0" || pkgs[1].Name != "libapk" {
		t.Fatalf("%+v", pkgs)
	}
}

func TestParseApk(t *testing.T) {
	pkgs := ParseApkVersion(fixture(t, "apk-version.txt"))
	if len(pkgs) != 5 {
		t.Fatalf("got %d", len(pkgs))
	}
	if p := find(pkgs, "busybox-binsh"); p == nil || p.Current != "1.37.0-r12" || p.Available != "1.37.0-r14" {
		t.Fatalf("%+v", p)
	}
	if p := find(pkgs, "py3-cryptography"); p == nil || p.Current != "44.0.0-r0" {
		t.Fatalf("%+v", p)
	}
}

// --- whole patchers against a fake system ---

type fakeCmd struct {
	out, errb string
	code      int
}

type fakeSys struct {
	cmds  map[string][]fakeCmd // "name arg..." -> responses in order
	calls []string
	paths map[string]bool
}

func (f *fakeSys) run(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.calls = append(f.calls, key)
	rs, ok := f.cmds[key]
	if !ok || len(rs) == 0 {
		return nil, []byte("not found"), -1, errors.New("exec: not found: " + key)
	}
	r := rs[0]
	if len(rs) > 1 {
		f.cmds[key] = rs[1:]
	}
	return []byte(r.out), []byte(r.errb), r.code, nil
}

func (f *fakeSys) env(root string, container bool, kernel string) Env {
	return Env{
		Run: f.run, Root: root, Container: container,
		Stream: func(ctx context.Context, w io.Writer, name string, args ...string) ([]byte, int, error) {
			out, errb, code, err := f.run(ctx, name, args...)
			all := append(out, errb...)
			w.Write(all)
			return all, code, err
		},
		RunningKernel: func() string { return kernel },
		LookPath: func(p string) (string, error) {
			if f.paths[p] {
				return "/usr/bin/" + p, nil
			}
			return "", errors.New("not found")
		},
	}
}

func TestAptScanAndReboot(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "lib/modules/6.12.8-1-pve"), 0o755)
	os.MkdirAll(filepath.Join(root, "lib/modules/6.12.10-1-pve"), 0o755)
	f := &fakeSys{
		paths: map[string]bool{"apt-get": true, "dpkg": true, "apt-mark": true},
		cmds: map[string][]fakeCmd{
			"apt-get update -q": {{out: "Hit:1 http://deb.debian.org/debian trixie InRelease\nW: Failed to fetch http://mirror.example/dists/x/InRelease  Could not resolve 'mirror.example'\n"}},
			"apt-get -s -q -o Debug::NoLocking=1 dist-upgrade": {{out: string(fixture(t, "apt-ubuntu-simulate.txt"))}},
			"apt-mark showhold": {{out: "linux-image-amd64\n"}},
		},
	}
	p, err := Detect(context.Background(), f.env(root, false, "6.12.8-1-pve"))
	if err != nil || p.Name() != "apt" {
		t.Fatal(p, err)
	}
	r := Scan(context.Background(), p)
	if r.Error != "" || len(r.Packages) != 5 || !r.SecurityKnown {
		t.Fatalf("%+v", r)
	}
	if !r.Packages[0].Security {
		t.Fatal("security updates not sorted first")
	}
	if !strings.Contains(r.RefreshWarnings, "mirror.example") {
		t.Fatalf("refresh warning: %q", r.RefreshWarnings)
	}
	if len(r.Held) != 1 || r.Held[0] != "linux-image-amd64" {
		t.Fatalf("held: %v", r.Held)
	}
	if !r.RebootRequired || !strings.Contains(r.RebootReasons[0], "6.12.10-1-pve is installed; running 6.12.8-1-pve") {
		t.Fatalf("kernel reboot: %v", r.RebootReasons)
	}

	// /run/reboot-required wins and lists packages.
	os.MkdirAll(filepath.Join(root, "run"), 0o755)
	os.WriteFile(filepath.Join(root, "run/reboot-required"), nil, 0o644)
	os.WriteFile(filepath.Join(root, "run/reboot-required.pkgs"), []byte("libc6\nlibc6\ndbus\n"), 0o644)
	rb, _ := p.RebootRequired(context.Background())
	if !rb.Required || rb.Reasons[0] != "/run/reboot-required is present (libc6, dbus)" {
		t.Fatalf("%+v", rb)
	}

	// In a container the kernel is ignored.
	os.Remove(filepath.Join(root, "run/reboot-required"))
	pc, _ := Detect(context.Background(), f.env(root, true, "6.12.8-1-pve"))
	if rb, _ := pc.RebootRequired(context.Background()); rb.Required {
		t.Fatalf("container kernel check: %+v", rb)
	}
}

func TestAptLockWait(t *testing.T) {
	LockWait, lockRetry = 50*time.Millisecond, 10*time.Millisecond
	defer func() { LockWait, lockRetry = 10*time.Minute, 10*time.Second }()
	locked := fakeCmd{errb: "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1234 (apt-get)", code: 100}
	f := &fakeSys{
		paths: map[string]bool{"apt-get": true, "dpkg": true},
		cmds:  map[string][]fakeCmd{"apt-get update -q": {locked, locked, {out: "Hit:1 x\n"}}},
	}
	a := &Apt{env: f.env("", false, "")}
	if err := a.Refresh(context.Background()); err != nil {
		t.Fatalf("lock released after retries: %v", err)
	}
	f.cmds["apt-get update -q"] = []fakeCmd{locked}
	err := a.Refresh(context.Background())
	if err == nil || !strings.Contains(err.Error(), "lock is still held") {
		t.Fatalf("lock timeout: %v", err)
	}
}

func TestDnfScan(t *testing.T) {
	f := &fakeSys{
		paths: map[string]bool{"dnf": true, "needs-restarting": true},
		cmds: map[string][]fakeCmd{
			"dnf --version":       {{out: "4.14.0\n"}},
			"dnf -q makecache":    {{}},
			"dnf -q check-update": {{out: string(fixture(t, "dnf4-check-update.txt")), code: 100}},
			`rpm -qa --qf %{NAME}.%{ARCH}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n`: {{out: string(fixture(t, "rpm-qa.txt"))}},
			"dnf -q updateinfo list --security --updates":                    {{out: string(fixture(t, "dnf4-updateinfo-security.txt"))}},
			"needs-restarting -r": {{out: "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n", code: 1}},
		},
	}
	p, err := Detect(context.Background(), f.env("", false, ""))
	if err != nil || p.Name() != "dnf" {
		t.Fatal(p, err)
	}
	r := Scan(context.Background(), p)
	if r.Error != "" || len(r.Packages) != 6 {
		t.Fatalf("%+v", r)
	}
	if pend, sec := r.Counts(); pend != 6 || sec != 3 {
		t.Fatalf("counts %d %d", pend, sec)
	}
	if o := find(r.Packages, "openssl"); o.Current != "1:3.2.2-6.el9_5" || !o.Security {
		t.Fatalf("%+v", o)
	}
	if w := find(r.Packages, "a-very-long-package-name-that-wraps-the-columns"); w.Action != api.ActionInstall {
		t.Fatalf("not installed per rpm → install: %+v", w)
	}
	if !r.RebootRequired || !strings.Contains(r.RebootReasons[0], "kernel") {
		t.Fatalf("reboot: %v", r.RebootReasons)
	}

	// No updates: exit 0, nothing else needed.
	f.cmds["dnf -q makecache"] = []fakeCmd{{}}
	f.cmds["dnf -q check-update"] = []fakeCmd{{code: 0}}
	f.cmds["needs-restarting -r"] = []fakeCmd{{out: "No core libraries or services have been updated since boot-up.\n"}}
	r = Scan(context.Background(), p)
	if r.Error != "" || len(r.Packages) != 0 || r.RebootRequired {
		t.Fatalf("%+v", r)
	}
	// A broken repo: exit 1 is an error, the scan reports it.
	f.cmds["dnf -q makecache"] = []fakeCmd{{code: 1, errb: "Error: Failed to download metadata for repo 'x'"}}
	f.cmds["dnf -q check-update"] = []fakeCmd{{code: 1, errb: "Error: Failed to download metadata for repo 'x'"}}
	f.cmds["needs-restarting -r"] = []fakeCmd{{}}
	r = Scan(context.Background(), p)
	if !strings.Contains(r.Error, "Failed to download metadata") || !strings.Contains(r.RefreshWarnings, "makecache") {
		t.Fatalf("%+v", r)
	}
}

func TestApkScan(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "lib/modules/6.12.11-0-lts"), 0o755)
	f := &fakeSys{
		paths: map[string]bool{"apk": true},
		cmds: map[string][]fakeCmd{
			"apk update -q":    {{}},
			"apk version -l <": {{out: string(fixture(t, "apk-version.txt"))}},
		},
	}
	p, err := Detect(context.Background(), f.env(root, false, "6.12.10-0-lts"))
	if err != nil || p.Name() != "apk" {
		t.Fatal(p, err)
	}
	r := Scan(context.Background(), p)
	if r.Error != "" || len(r.Packages) != 5 || r.SecurityKnown {
		t.Fatalf("%+v", r)
	}
	if !r.RebootRequired {
		t.Fatal("kernel check on Alpine")
	}
}

func TestDetectNone(t *testing.T) {
	f := &fakeSys{paths: map[string]bool{}}
	if _, err := Detect(context.Background(), f.env("", false, "")); !errors.Is(err, ErrNoManager) {
		t.Fatal(err)
	}
}
