//go:build windows

package installtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/release"
)

// stubAgent stands in for the agent and notes how it is called.
const stubAgent = `package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

func main() {
	f, err := os.OpenFile(os.Getenv("STUB_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(9)
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s token=%s in %s\n", runtime.GOARCH, strings.Join(os.Args[1:], " "), os.Getenv("MINIRMM_ENROLL_TOKEN"), os.Getenv("ProgramFiles"))
	if os.Args[1] == "version" {
		fmt.Println("minirmm-agent 1.2.3")
	}
}
`

// TestWindowsInstaller runs deploy/install.ps1 on a real Windows, against a
// small server with pretend agents. It needs administrator rights, and is
// meant for throwaway machines (test.yml).
func TestWindowsInstaller(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("run by the 64-bit tests, which start every PowerShell there is")
	}
	if os.Getenv("CI") == "" {
		t.Skip("only on a throwaway machine")
	}
	root := os.Getenv("SystemRoot")
	shell64 := filepath.Join(root, `System32\WindowsPowerShell\v1.0\powershell.exe`)
	shell32 := filepath.Join(root, `SysWOW64\WindowsPowerShell\v1.0\powershell.exe`)

	dl := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dl, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	unused, _, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(stubAgent), 0o600); err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	for _, arch := range []string{"amd64", "386"} {
		name := release.BinaryName("windows/" + arch)
		c := exec.Command("go", "build", "-o", filepath.Join(dl, name), "main.go")
		c.Dir, c.Env = src, append(os.Environ(), "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		bin, err := os.ReadFile(filepath.Join(dl, name))
		if err != nil {
			t.Fatal(err)
		}
		man, err := release.Build(bytes.NewReader(bin), "1.2.3", "windows/"+arch, 1)
		if err != nil {
			t.Fatal(err)
		}
		write(name+".manifest.json", man)
		write(name+".sig", release.Sign(key, man))
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(bin), name)
	}
	write("SHA256SUMS", []byte(sums.String()))
	srv := httptest.NewTLSServer(http.StripPrefix("/dl/", http.FileServer(http.Dir(dl))))
	defer srv.Close()
	spki := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)

	b, err := os.ReadFile("../../deploy/install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	trusted := base64.StdEncoding.EncodeToString(unused) + "," + base64.StdEncoding.EncodeToString(pub)
	signed := strings.Replace(string(b), "$ReleasePub = ''", "$ReleasePub = '"+trusted+"'", 1)
	if signed == string(b) {
		t.Fatal("no place for the release key in install.ps1")
	}
	write("install.ps1", []byte(signed))
	run := func(shell, command string) (out string, calls []string, err error) {
		log := filepath.Join(t.TempDir(), "calls")
		c := exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command)
		c.Env = append(os.Environ(), "STUB_LOG="+log)
		start := time.Now()
		o, err := c.CombinedOutput()
		if b, rerr := os.ReadFile(log); rerr == nil {
			calls = strings.Split(strings.TrimSpace(string(b)), "\n")
		}
		return fmt.Sprintf("%s(%.1f s)", o, time.Since(start).Seconds()), calls, err
	}

	pin := base64.StdEncoding.EncodeToString(spki[:])
	// The commands of the Enroll page (winInstall in internal/server/httpd).
	loop := fmt.Sprintf(`curl.exe -fsSk --pinnedpubkey "sha256//%[1]s" -o "$env:ProgramFiles\minirmm-install.ps1" %[2]s/dl/install.ps1; `+
		`powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\minirmm-install.ps1" -BaseUrl %[2]s/dl -Pin "sha256//%[1]s" -Server 192.0.2.1:8444 -CaFp abcd`, pin, srv.URL)
	oneLiner := loop + " -Token mre_test"
	// What a 32-bit PowerShell sees on a Windows that is 32-bit itself.
	only32 := fmt.Sprintf(`$env:PROCESSOR_ARCHITEW6432 = $null; & '%s' -BaseUrl %s/dl -Pin 'sha256//%s' -Server 192.0.2.1:8444 -CaFp abcd -Token mre_test; exit $LASTEXITCODE`,
		filepath.Join(dl, "install.ps1"), srv.URL, pin)
	for _, c := range []struct{ name, shell, command, arch string }{
		{"64-bit Windows", shell64, oneLiner, "amd64"},
		{"the loop for many hosts", shell64, "$env:MINIRMM_ENROLL_TOKEN = 'mre_test'; " + loop, "amd64"},
		{"32-bit PowerShell on it", shell32, oneLiner, "amd64"},
		{"32-bit Windows", shell32, only32, "386"},
	} {
		out, calls, err := run(c.shell, c.command)
		t.Logf("%s:\n%s\n%s", c.name, out, strings.Join(calls, "\n"))
		if err != nil || !strings.Contains(out, "Release signature OK (1.2.3)") || !strings.Contains(out, "Agent: minirmm-agent 1.2.3") || !strings.Contains(out, "Done.") {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(calls) != 3 || !strings.HasPrefix(calls[0], c.arch+" version token=") ||
			!strings.HasPrefix(calls[1], c.arch+" enroll --server 192.0.2.1:8444 --ca-fp abcd token=mre_test ") ||
			!strings.HasPrefix(calls[2], c.arch+" service install token= ") {
			t.Errorf("%s: the agent was called like this: %q", c.name, calls)
		}
		// The 64-bit agent goes to the 64-bit Program Files, whoever starts it.
		if c.arch == "amd64" && !strings.HasSuffix(strings.TrimSpace(calls[len(calls)-1]), " in "+os.Getenv("ProgramFiles")) {
			t.Errorf("%s: wrong Program Files: %q", c.name, calls)
		}
	}

	// Nothing the script can't check is started.
	name := release.BinaryName("windows/386")
	refused := func(want string) {
		t.Helper()
		out, calls, err := run(shell32, only32)
		if err == nil || !strings.Contains(strings.Join(strings.Fields(out), " "), want) || len(calls) != 0 {
			t.Errorf("want %q: %v, %q\n%s", want, err, calls, out)
		}
	}
	man, _ := os.ReadFile(filepath.Join(dl, name+".manifest.json"))
	write(name+".sig", release.Sign(other, man))
	refused("release signature check FAILED")
	write(name+".manifest.json", []byte("{nonsense"))
	write(name+".sig", release.Sign(key, []byte("{nonsense")))
	refused("minirmm install: unexpected error in line")
	bin, _ := os.ReadFile(filepath.Join(dl, name))
	write(name, append(bin, 0))
	refused("checksum mismatch")
	if err := os.Remove(filepath.Join(dl, name)); err != nil {
		t.Fatal(err)
	}
	refused("doesn't offer the agent for 32-bit Windows")

	for _, dir := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if left, _ := filepath.Glob(filepath.Join(dir, "minirmm-install*")); len(left) > 0 {
			t.Errorf("left behind: %q", left)
		}
	}
}
