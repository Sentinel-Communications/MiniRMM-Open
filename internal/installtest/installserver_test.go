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
	"path/filepath"
	"runtime"
	"strings"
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

// fakeRelease writes a release to a new folder: a pretend server that
// prints its version, agents, installers and a SHA256SUMS signed with key.
func fakeRelease(t *testing.T, version string, key ed25519.PrivateKey) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"minirmm-server-linux-" + arch(t): "#!/bin/sh\necho minirmm-server " + version + "\n",
		"install.sh":                      "# agent installer\n",
		"install.ps1":                     "# agent installer\n",
	}
	for _, a := range []string{"minirmm-agent-linux-amd64", "minirmm-agent-linux-arm64", "minirmm-agent-windows-amd64.exe"} {
		files[a] = "agent " + a + " " + version
		man, _ := release.Build(strings.NewReader(files[a]), version, "linux/amd64", 1)
		files[a+".manifest.json"] = string(man)
		files[a+".sig"] = string(release.Sign(key, man))
	}
	var sums strings.Builder
	for _, name := range []string{"minirmm-server-linux-" + arch(t), "install.sh", "install.ps1",
		"minirmm-agent-linux-amd64", "minirmm-agent-linux-arm64", "minirmm-agent-windows-amd64.exe"} {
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
