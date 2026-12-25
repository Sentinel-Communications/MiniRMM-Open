//go:build !windows

// Package installtest runs deploy/install-server.sh and deploy/proxmox-lxc.sh
// in throwaway folders, with a test release key and fake release files.
// Nothing outside the test's folders is touched: the scripts' test mode
// writes under MINIRMM_INSTALL_ROOT and only lists the system commands.
package installtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/config"
)

func needOpenSSL(t *testing.T) {
	t.Helper()
	if out, err := exec.Command("openssl", "list", "-public-key-algorithms").CombinedOutput(); err != nil || !bytes.Contains(bytes.ToLower(out), []byte("ed25519")) {
		t.Skip("openssl 3 with ed25519 not available")
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
}

func arch(t *testing.T) string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	}
	t.Skip("amd64 or arm64 only")
	return ""
}

// The agents of a pretend release: without the 32-bit Windows one, which
// releases before 0.21.1 don't have.
var fakeAgents = []string{"minirmm-agent-linux-amd64", "minirmm-agent-linux-arm64", "minirmm-agent-windows-amd64.exe"}

// fakeRelease writes a release to a new folder: a pretend server that
// prints its version, agents, installers and a SHA256SUMS signed with key.
// extra files (such as install-server.sh) are added and listed in SHA256SUMS.
func fakeRelease(t *testing.T, version string, key ed25519.PrivateKey, extra ...map[string]string) string {
	t.Helper()
	return fakeReleaseOf(t, version, key, fakeAgents, extra...)
}

func fakeReleaseOf(t *testing.T, version string, key ed25519.PrivateKey, agents []string, extra ...map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"minirmm-server-linux-" + arch(t): "#!/bin/sh\necho minirmm-server " + version + "\n",
		"install.sh":                      "# agent installer\n",
		"install.ps1":                     "# agent installer\n",
	}
	for _, a := range agents {
		files[a] = "agent " + a + " " + version
		man, _ := release.Build(strings.NewReader(files[a]), version, "linux/amd64", 1)
		files[a+".manifest.json"] = string(man)
		files[a+".sig"] = string(release.Sign(key, man))
	}
	listed := append([]string{"minirmm-server-linux-" + arch(t), "install.sh", "install.ps1"}, agents...)
	for _, x := range extra {
		for name, body := range x {
			files[name] = body
			listed = append(listed, name)
		}
	}
	var sums strings.Builder
	for _, name := range listed {
		sum := sha256.Sum256([]byte(files[name]))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	files["SHA256SUMS"] = sums.String()
	files["SHA256SUMS.sig"] = string(release.SignSums(key, []byte(files["SHA256SUMS"])))
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// script returns deploy/NAME with the release keys filled in, as make dist does.
func script(t *testing.T, name string, keys ...ed25519.PublicKey) string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, k := range keys {
		list = append(list, base64.StdEncoding.EncodeToString(k))
	}
	s := strings.Replace(string(b), "\nRELEASE_PUB=\"\"\n", "\nRELEASE_PUB=\""+strings.Join(list, ",")+"\"\n", 1)
	if len(keys) > 0 && s == string(b) {
		t.Fatalf("no RELEASE_PUB line in %s", name)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func runInstaller(t *testing.T, path, root string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{path}, args...)...)
	cmd.Env = append(os.Environ(), "MINIRMM_INSTALL_ROOT="+root)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestServerInstaller(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	rel := fakeRelease(t, "1.2.3", priv)
	sh := script(t, "install-server.sh", other, pub)
	root := t.TempDir()

	out, err := runInstaller(t, sh, root, "--yes", "--force", "--base-url", "file://"+rel, "--dns", "rmm.example.org", "--ip", "192.0.2.10,192.0.2.11", "--admin-port", "9443")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, w := range []string{"Release signature OK", "MiniRMM server 1.2.3 is running", "https://rmm.example.org:9443/"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, "usr/local/bin/minirmm-server")); !strings.Contains(string(b), "1.2.3") {
		t.Error("server binary not installed")
	}
	cfg, err := config.Load(filepath.Join(root, "etc/minirmm/server.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminListen != ":9443" || cfg.AgentListen != ":8444" || strings.Join(cfg.DNSNames, ",") != "rmm.example.org" || strings.Join(cfg.IPs, ",") != "192.0.2.10,192.0.2.11" {
		t.Errorf("config: %+v", cfg)
	}
	for _, f := range []string{"minirmm-agent-linux-arm64", "minirmm-agent-linux-arm64.sig", "minirmm-agent-windows-amd64.exe.manifest.json", "install.sh", "install.ps1", "SHA256SUMS", "SHA256SUMS.sig"} {
		if _, err := os.Stat(filepath.Join(root, "var/lib/minirmm/dl", f)); err != nil {
			t.Errorf("download %s: %v", f, err)
		}
	}
	// The download folder holds what agents need, not the server.
	if _, err := os.Stat(filepath.Join(root, "var/lib/minirmm/dl/minirmm-server-linux-"+arch(t))); err == nil {
		t.Error("the server binary was copied to the download folder")
	}
	// The units it writes are the ones in deploy/systemd.
	for _, u := range []string{"minirmm-server.service", "minirmm-backup.service", "minirmm-backup.timer"} {
		want, _ := os.ReadFile("../../deploy/systemd/" + u)
		got, err := os.ReadFile(filepath.Join(root, "etc/systemd/system", u))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s differs from deploy/systemd/%s (%v)", u, u, err)
		}
	}
	cmds, _ := os.ReadFile(filepath.Join(root, "commands.log"))
	for _, w := range []string{"systemctl enable --now minirmm-server", "release import /var/lib/minirmm/dl", "admin setup-link"} {
		if !strings.Contains(string(cmds), w) {
			t.Errorf("commands lack %q:\n%s", w, cmds)
		}
	}
	// A release without its install-server.sh: no upgrades from the dashboard.
	if !strings.Contains(out, "upgrades from the dashboard need") || strings.Contains(string(cmds), "minirmm-upgrade") {
		t.Errorf("dashboard upgrades set up without a helper:\n%s", out)
	}
	if strings.Contains(string(cmds), "minirmm-backup.timer") {
		t.Error("backup timer enabled without a backup key")
	}

	// The same version again: nothing to do.
	if out, err := runInstaller(t, sh, root, "--yes", "--base-url", "file://"+rel); err != nil || !strings.Contains(out, "already installed") {
		t.Errorf("same version: %v\n%s", err, out)
	}
	// A newer one: refused without a backup, then upgraded with --no-backup.
	rel2 := fakeRelease(t, "1.2.4", priv)
	if out, err := runInstaller(t, sh, root, "--yes", "--base-url", "file://"+rel2); err == nil || !strings.Contains(out, "no encrypted backup is configured") {
		t.Errorf("upgrade without a backup: %v\n%s", err, out)
	}
	out, err = runInstaller(t, sh, root, "--yes", "--no-backup", "--base-url", "file://"+rel2)
	if err != nil || !strings.Contains(out, "Upgraded to MiniRMM server 1.2.4") || !strings.Contains(out, "Installed: 1.2.3") {
		t.Errorf("upgrade: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "usr/local/bin/minirmm-server")); !strings.Contains(string(b), "1.2.4") {
		t.Error("server binary not upgraded")
	}
	if c, _ := os.ReadFile(filepath.Join(root, "etc/minirmm/server.yaml")); !strings.Contains(string(c), "9443") {
		t.Error("the config was changed by the upgrade")
	}
	cmds, _ = os.ReadFile(filepath.Join(root, "commands.log"))
	if !strings.Contains(string(cmds), "systemctl restart minirmm-server") {
		t.Errorf("no restart:\n%s", cmds)
	}
}

// An older release, though genuinely signed, is not installed in place of a
// newer one, nor one other than the version asked for.
func TestServerInstallerNoDowngrade(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sh := script(t, "install-server.sh", pub)
	root := t.TempDir()
	newer, older := fakeRelease(t, "1.2.10", priv), fakeRelease(t, "1.2.9", priv)
	if out, err := runInstaller(t, sh, root, "--yes", "--force", "--version", "1.2.10", "--base-url", "file://"+older, "--ip", "192.0.2.10"); err == nil || !strings.Contains(out, "holds server 1.2.9") {
		t.Errorf("another version than asked for: %v\n%s", err, out)
	}
	if out, err := runInstaller(t, sh, root, "--yes", "--force", "--base-url", "file://"+newer, "--ip", "192.0.2.10"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := runInstaller(t, sh, root, "--yes", "--no-backup", "--base-url", "file://"+older); err == nil || !strings.Contains(out, "older than the installed 1.2.10") {
		t.Errorf("older release: %v\n%s", err, out)
	}
	if out, err := runInstaller(t, sh, root, "--yes", "--no-backup", "--force", "--base-url", "file://"+older); err != nil {
		t.Errorf("older release with --force: %v\n%s", err, out)
	}
}

// Which agents a release has is up to its signed list: an upgrade from the
// dashboard is run by the release before it, and going back by the newer one.
func TestServerInstallerAgents(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sh, root := script(t, "install-server.sh", pub), t.TempDir()
	install := func(rel string) string {
		t.Helper()
		out, err := runInstaller(t, sh, root, "--yes", "--force", "--no-backup", "--base-url", "file://"+rel, "--ip", "192.0.2.10")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	dl := filepath.Join(root, "var/lib/minirmm/dl")
	offered := func(rel string, agents ...string) {
		t.Helper()
		for _, a := range agents {
			for _, f := range []string{a, a + ".manifest.json", a + ".sig"} {
				if got := readFile(t, filepath.Join(dl, f)); got == "" || got != readFile(t, filepath.Join(rel, f)) {
					t.Errorf("%s is not the release's", f)
				}
			}
		}
		left, _ := filepath.Glob(filepath.Join(dl, "minirmm-agent-*"))
		if len(left) != 3*len(agents) {
			t.Errorf("want %d agents, got %q", len(agents), left)
		}
	}
	old := fakeRelease(t, "1.2.3", priv)
	install(old)
	offered(old, fakeAgents...)
	more := append([]string{"minirmm-agent-windows-386.exe", "minirmm-agent-plan9-riscv64"}, fakeAgents...)
	next := fakeReleaseOf(t, "1.2.4", priv, more)
	install(next)
	offered(next, more...)
	install(old)
	offered(old, fakeAgents...)

	// Every one of them is checked, and a list without any is no release.
	bad := fakeReleaseOf(t, "1.2.5", priv, more)
	if err := os.WriteFile(filepath.Join(bad, "minirmm-agent-windows-386.exe"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	for want, rel := range map[string]string{
		"checksum mismatch for minirmm-agent-windows-386.exe": bad,
		"SHA256SUMS lists no agents":                          fakeReleaseOf(t, "1.2.5", priv, nil),
	} {
		if out, err := runInstaller(t, sh, root, "--yes", "--no-backup", "--base-url", "file://"+rel); err == nil || !strings.Contains(out, want) {
			t.Errorf("want %q: %v\n%s", want, err, out)
		}
	}
	offered(old, fakeAgents...)
}

// The server's account owns the data folder: a link it puts in place of the
// download folder must not make root hand it, or write to, another folder.
func TestServerInstallerDataLinks(t *testing.T) {
	needOpenSSL(t)
	nobody, err := user.Lookup("nobody")
	if _, rerr := exec.LookPath("runuser"); os.Geteuid() != 0 || err != nil || rerr != nil {
		t.Skip("needs root, runuser and the nobody account")
	}
	uid, _ := strconv.Atoi(nobody.Uid)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sh, rel := script(t, "install-server.sh", pub), fakeRelease(t, "1.2.3", priv)
	root, err := os.MkdirTemp("/var/tmp", "minirmm-installtest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	data, victim := filepath.Join(root, "var/lib/minirmm"), filepath.Join(root, "victim")
	for _, err := range []error{os.Chmod(root, 0o755), os.MkdirAll(data, 0o755), os.Chown(data, uid, -1), os.Mkdir(victim, 0o700)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("MINIRMM_INSTALL_USER", "nobody")
	args := []string{"--yes", "--force", "--base-url", "file://" + rel, "--ip", "192.0.2.10"}
	link := filepath.Join(data, "dl")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if out, err := runInstaller(t, sh, root, args...); err == nil || !strings.Contains(out, "could not create") {
		t.Errorf("a linked download folder: %v\n%s", err, out)
	}
	fi, _ := os.Stat(victim)
	if left, _ := os.ReadDir(victim); fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() != 0o700 || len(left) != 0 {
		t.Errorf("root followed the link: mode %v, %d files", fi.Mode(), len(left))
	}
	// Without the link it installs, and the files belong to the account.
	_ = os.Remove(link)
	if out, err := runInstaller(t, sh, root, args...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	fi, err = os.Stat(filepath.Join(link, "install.sh"))
	if err != nil || int(fi.Sys().(*syscall.Stat_t).Uid) != uid || fi.Mode().Perm() != 0o644 {
		t.Errorf("download: %v %v", fi, err)
	}
}

func TestServerInstallerRefuses(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	tamper := func(dir, name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name, want string
		prep       func(dir string)
		keys       []ed25519.PublicKey
	}{
		{"wrong key", "SIGNATURE CHECK FAILED", func(dir string) {
			s, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			tamper(dir, "SHA256SUMS.sig", string(release.SignSums(otherPriv, s)))
		}, []ed25519.PublicKey{pub}},
		{"changed checksums", "SIGNATURE CHECK FAILED", func(dir string) {
			s, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			tamper(dir, "SHA256SUMS", string(s)+"0000  extra\n")
		}, []ed25519.PublicKey{pub}},
		{"changed binary", "checksum mismatch for minirmm-server", func(dir string) {
			tamper(dir, "minirmm-server-linux-"+arch(t), "#!/bin/sh\necho evil\n")
		}, []ed25519.PublicKey{pub}},
		{"manifest signature as sums signature", "SIGNATURE CHECK FAILED", func(dir string) {
			s, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
			tamper(dir, "SHA256SUMS.sig", string(release.Sign(priv, s)))
		}, []ed25519.PublicKey{pub}},
		{"no keys in the script", "has no release keys", func(string) {}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rel := fakeRelease(t, "1.2.3", priv)
			c.prep(rel)
			root := t.TempDir()
			out, err := runInstaller(t, script(t, "install-server.sh", c.keys...), root, "--yes", "--base-url", "file://"+rel, "--ip", "192.0.2.10")
			if err == nil || !strings.Contains(out, c.want) {
				t.Fatalf("want failure %q, got %v:\n%s", c.want, err, out)
			}
			if _, err := os.Stat(filepath.Join(root, "usr/local/bin/minirmm-server")); err == nil {
				t.Error("installed anyway")
			}
		})
	}
	// A missing SHA256SUMS.sig is a failure, not a reason to skip the check.
	rel := fakeRelease(t, "1.2.3", priv)
	_ = os.Remove(filepath.Join(rel, "SHA256SUMS.sig"))
	if out, err := runInstaller(t, script(t, "install-server.sh", pub), t.TempDir(), "--yes", "--base-url", "file://"+rel); err == nil {
		t.Errorf("installed without SHA256SUMS.sig:\n%s", out)
	}
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(p)
	return string(b)
}

// An upgrade asked for in the dashboard: the root-owned copy of the
// installer reads the version the server wrote, and only upgrades to a
// newer, signed release.
func TestUpgradeFromDashboard(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sh := script(t, "install-server.sh", pub)
	shBody := readFile(t, sh)
	rel := fakeRelease(t, "1.2.3", priv, map[string]string{"install-server.sh": shBody})
	root := t.TempDir()
	if out, err := runInstaller(t, sh, root, "--yes", "--force", "--base-url", "file://"+rel, "--ip", "192.0.2.10"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	helper := filepath.Join(root, "usr/local/lib/minirmm/install-server.sh")
	if readFile(t, helper) != shBody {
		t.Fatal("the release's install-server.sh was not kept for dashboard upgrades")
	}
	for _, u := range []string{"minirmm-upgrade.path", "minirmm-upgrade.service"} {
		if readFile(t, filepath.Join(root, "etc/systemd/system", u)) != readFile(t, "../../deploy/systemd/"+u) {
			t.Errorf("%s differs from deploy/systemd/%s", u, u)
		}
	}
	if !strings.Contains(readFile(t, filepath.Join(root, "commands.log")), "systemctl enable --now minirmm-upgrade.path") {
		t.Error("the upgrade path unit was not enabled")
	}
	req := filepath.Join(root, "var/lib/minirmm/upgrade-request")
	statusFile := filepath.Join(root, "var/lib/minirmm-upgrade/status")
	conf := filepath.Join(root, "etc/minirmm/server.yaml")
	rel2 := fakeRelease(t, "1.2.4", priv, map[string]string{"install-server.sh": shBody + "# 1.2.4\n"})
	ask := func(what string) (string, string) {
		t.Helper()
		if what != "" {
			if err := os.WriteFile(req, []byte(what), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, _ := runInstaller(t, helper, root, "--from-dashboard", "--base-url", "file://"+rel2)
		if _, err := os.Lstat(req); err == nil {
			t.Errorf("%q: the request was left behind", what)
		}
		return readFile(t, statusFile), out
	}
	server := func() string { return readFile(t, filepath.Join(root, "usr/local/bin/minirmm-server")) }

	// Nothing asked: nothing done.
	if st, out := ask(""); st != "" || out != "" {
		t.Errorf("no request: %q %q", st, out)
	}
	for _, c := range []struct{ req, want string }{
		{"1.2.3\n", "1.2.3 is not newer than the installed 1.2.3"},
		{"1.2.2", "not newer"},
		{"1.2.4; rm -rf /", "not a version number"},
		{"../../x", "not a version number"},
		{"1.2.4\n", "no encrypted backup is configured"}, // never --no-backup from the dashboard
	} {
		if st, out := ask(c.req); !strings.Contains(st, "state=failed") || !strings.Contains(st, c.want) {
			t.Errorf("%q: status %q\n%s", c.req, st, out)
		}
		if !strings.Contains(server(), "1.2.3") {
			t.Fatalf("%q changed the server", c.req)
		}
	}
	// A request that is a link (to a file root can read) is refused unread.
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("1.2.4"), 0o600)
	if err := os.Symlink(secret, req); err != nil {
		t.Fatal(err)
	}
	if st, _ := ask(""); !strings.Contains(st, "not a plain file") {
		t.Errorf("symlink: %q", st)
	}
	if readFile(t, secret) != "1.2.4" {
		t.Error("the link's target was touched")
	}
	// With backups set up, it upgrades.
	if err := os.WriteFile(conf, []byte(readFile(t, conf)+"backup_recipient: age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	st, out := ask("1.2.4\n")
	if !strings.Contains(st, "state=ok") || !strings.Contains(st, "version=1.2.4") || !strings.Contains(st, "upgraded from 1.2.3 to 1.2.4") {
		t.Errorf("upgrade: status %q\n%s", st, out)
	}
	if !strings.Contains(server(), "1.2.4") {
		t.Error("server not upgraded")
	}
	if !strings.HasSuffix(readFile(t, helper), "# 1.2.4\n") {
		t.Error("the helper was not replaced by the new release's")
	}
	cmds := readFile(t, filepath.Join(root, "commands.log"))
	if !strings.Contains(cmds, "backup -config") || !strings.Contains(cmds, "systemctl restart minirmm-server") {
		t.Errorf("commands:\n%s", cmds)
	}
	// A release whose server isn't the version asked for is refused.
	rel3 := fakeRelease(t, "1.2.4", priv)
	os.WriteFile(req, []byte("1.2.9"), 0o600)
	runInstaller(t, helper, root, "--from-dashboard", "--base-url", "file://"+rel3)
	if st := readFile(t, statusFile); !strings.Contains(st, "holds server 1.2.4") {
		t.Errorf("mismatched release: %q", st)
	}
}
