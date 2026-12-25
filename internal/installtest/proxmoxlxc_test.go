//go:build !windows

package installtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/release"
)

// fakeProxmox puts stand-ins for pct, pveam, pvesh and pvesm on PATH. They
// record their arguments in log and answer like a node with local-lvm and
// no template downloaded yet.
func fakeProxmox(t *testing.T) (bin, log string) {
	t.Helper()
	bin = t.TempDir()
	log = filepath.Join(t.TempDir(), "proxmox.log")
	stubs := map[string]string{
		"pvesh": `echo 105`,
		"pvesm": `printf 'Name Type Status Total Used Available %%\nlocal dir active 1 1 1 1\nlocal-lvm lvmthin active 1 1 1 1\n'`,
		"pveam": `case "$1" in
available) printf 'system          debian-12-standard_12.7-1_amd64.tar.zst\nsystem          debian-13-standard_13.1-1_amd64.tar.zst\nsystem          debian-13-standard_13.1-2_amd64.tar.zst\nsystem          ubuntu-24.04-standard_24.04-2_amd64.tar.zst\n' ;;
esac`,
		"pct": `case "$1" in
status) exit 2 ;;
exec) case "$*" in *install-server.sh*) echo "MiniRMM server 1.2.3 is running." ;; esac ;;
esac`,
	}
	for name, body := range stubs {
		s := "#!/bin/sh\necho \"" + name + " $*\" >> '" + log + "'\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin, log
}

func runLXC(t *testing.T, path, bin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("sh", append([]string{path, "--yes"}, args...)...)
	cmd.Env = append(os.Environ(), "MINIRMM_LXC_TEST=1", "PATH="+bin+":"+os.Getenv("PATH"))
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func addInstaller(t *testing.T, rel string, key ed25519.PrivateKey, body string) {
	t.Helper()
	sums, _ := os.ReadFile(filepath.Join(rel, "SHA256SUMS"))
	sums = append(sums, []byte(sha(body)+"  install-server.sh\n")...)
	_ = os.WriteFile(filepath.Join(rel, "install-server.sh"), []byte(body), 0o755)
	_ = os.WriteFile(filepath.Join(rel, "SHA256SUMS"), sums, 0o644)
	_ = os.WriteFile(filepath.Join(rel, "SHA256SUMS.sig"), release.SignSums(key, sums), 0o644)
}

func TestProxmoxLXC(t *testing.T) {
	needOpenSSL(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	rel := fakeRelease(t, "1.2.3", priv)
	addInstaller(t, rel, priv, "#!/bin/sh\necho installer\n")
	bin, log := fakeProxmox(t)
	sh := script(t, "proxmox-lxc.sh", pub)

	out, err := runLXC(t, sh, bin, "--base-url", "file://"+rel, "--dns", "rmm.example.org", "--ip", "192.0.2.20/24", "--gw", "192.0.2.1", "--vlan", "30")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls, _ := os.ReadFile(log)
	c := string(calls)
	for _, w := range []string{
		"pveam download local debian-13-standard_13.1-2_amd64.tar.zst",
		"pct create 105 local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst --hostname minirmm --cores 1 --memory 512 --swap 512 --rootfs local-lvm:8 --net0 name=eth0,bridge=vmbr0,ip=192.0.2.20/24,gw=192.0.2.1,tag=30 --unprivileged 1 --features nesting=1 --onboot 1",
		"pct start 105",
		"pct push 105 ",
		"pct exec 105 -- sh /root/install-server.sh --yes --base-url file://" + rel + " --dns rmm.example.org --ip 192.0.2.20",
	} {
		if !strings.Contains(c, w) {
			t.Errorf("no call %q in\n%s", w, c)
		}
	}
	if !strings.Contains(out, "Release signature OK") || !strings.Contains(out, "MiniRMM server 1.2.3 is running") || !strings.Contains(out, "Container 105 (minirmm) is ready") {
		t.Errorf("output:\n%s", out)
	}

	// An installer that doesn't match the signed list: nothing is created.
	_ = os.WriteFile(filepath.Join(rel, "install-server.sh"), []byte("#!/bin/sh\necho evil\n"), 0o755)
	bin2, log2 := fakeProxmox(t)
	if out, err := runLXC(t, sh, bin2, "--base-url", "file://"+rel); err == nil || !strings.Contains(out, "doesn't match the signed SHA256SUMS") {
		t.Errorf("changed installer: %v\n%s", err, out)
	}
	if calls, _ := os.ReadFile(log2); strings.Contains(string(calls), "pct create") {
		t.Error("created a container anyway")
	}
	// Signed by another key: nothing is created.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if out, err := runLXC(t, script(t, "proxmox-lxc.sh", other), bin2, "--base-url", "file://"+rel); err == nil || !strings.Contains(out, "SIGNATURE CHECK FAILED") {
		t.Errorf("wrong key: %v\n%s", err, out)
	}
	// Bad options are refused before anything happens.
	for _, args := range [][]string{{"--hostname", "a;b"}, {"--ip", "192.0.2.5"}, {"--gw", "192.0.2.1"}, {"--storage", "x y"}} {
		if out, err := runLXC(t, sh, bin2, args...); err == nil {
			t.Errorf("%v accepted:\n%s", args, out)
		}
	}
}
