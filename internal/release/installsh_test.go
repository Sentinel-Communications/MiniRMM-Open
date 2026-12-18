package release

// Runs the release-signature section of deploy/install.sh (cut out of the
// real script) against signed and tampered files. Needs sh and openssl 3.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallShSignatureCheck(t *testing.T) {
	if out, err := exec.Command("openssl", "list", "-public-key-algorithms").CombinedOutput(); err != nil || !bytes.Contains(bytes.ToLower(out), []byte("ed25519")) {
		t.Skip("openssl 3 with ed25519 not available")
	}
	src, err := os.ReadFile("../../deploy/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "ed_pem() {")
	j := strings.Index(s, "\tverify_release\nfi\n")
	if i < 0 || j < 0 {
		t.Fatal("signature section not found in install.sh")
	}
	section := s[i : j+len("\tverify_release\nfi\n")]

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	const name = "minirmm-agent-linux-amd64"
	bin := []byte("pretend agent binary")

	run := func(t *testing.T, key ed25519.PrivateKey, binary []byte, withSig bool, extra string) (string, error) {
		t.Helper()
		srcDir, tmp := t.TempDir(), t.TempDir()
		man, _ := Build(bytes.NewReader(bin), "1.2.3", "linux/amd64", 1)
		if withSig {
			_ = os.WriteFile(filepath.Join(srcDir, name+".manifest.json"), man, 0o644)
			_ = os.WriteFile(filepath.Join(srcDir, name+".sig"), Sign(key, man), 0o644)
		}
		_ = os.WriteFile(filepath.Join(tmp, name), binary, 0o644)
		sum := sha256.Sum256(binary)
		script := "set -eu\n" +
			"die() { echo \"DIE: $*\"; exit 1; }\n" +
			"fetch() { cp \"$SRC/$(basename \"$1\")\" \"$2\" 2>/dev/null; }\n" +
			"BASE_URL=https://x; SKIP_SIG=\"\"\n" + extra + "\n" + section
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "SRC="+srcDir, "TMP="+tmp, "NAME="+name, "GOT="+hex.EncodeToString(sum[:]),
			"RELEASE_PUB="+base64.StdEncoding.EncodeToString(pub))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// OpenSSL 1.1.1 (Debian 11, Ubuntu 20.04) lists ed25519 but has no
	// pkeyutl -rawin. It must be reported as too old, not as a bad signature.
	fakeDir := t.TempDir()
	fake := "#!/bin/sh\n" +
		"case \"$1\" in version) echo 'OpenSSL 1.1.1w  11 Sep 2023';;\n" +
		"list) echo 'ED25519';;\n" +
		"*) for a; do [ \"$a\" = -rawin ] && { echo 'pkeyutl: Unknown option: -rawin' >&2; exit 1; }; done; exit 1;; esac\n"
	if err := os.WriteFile(filepath.Join(fakeDir, "openssl"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := run(t, priv, bin, true, "PATH=\""+fakeDir+":$PATH\""); err == nil ||
		!strings.Contains(out, "can't verify ed25519 signatures") || !strings.Contains(out, "OpenSSL 1.1.1w") || strings.Contains(out, "signature check FAILED") {
		t.Fatalf("old openssl: %v\n%s", err, out)
	}

	if out, err := run(t, priv, bin, true, ""); err != nil || !strings.Contains(out, "Release signature OK (1.2.3)") {
		t.Fatalf("good release: %v\n%s", err, out)
	}
	if out, err := run(t, otherPriv, bin, true, ""); err == nil || !strings.Contains(out, "signature check FAILED") || !strings.Contains(out, "openssl: ") {
		t.Fatalf("other key: %v\n%s", err, out)
	}
	if out, err := run(t, priv, []byte("pretend agent binarY"), true, ""); err == nil || !strings.Contains(out, "does not match its signed manifest") {
		t.Fatalf("swapped binary: %v\n%s", err, out)
	}
	if out, err := run(t, priv, bin, false, ""); err == nil || !strings.Contains(out, "could not download "+name+".manifest.json") {
		t.Fatalf("missing signature: %v\n%s", err, out)
	}
	if out, err := run(t, priv, bin, false, "SKIP_SIG=1"); err != nil || !strings.Contains(out, "--skip-signature given") {
		t.Fatalf("skip: %v\n%s", err, out)
	}
	if out, err := run(t, priv, bin, false, "RELEASE_PUB=\"\""); err != nil || !strings.Contains(out, "Development build") {
		t.Fatalf("dev build: %v\n%s", err, out)
	}

	// Several trusted keys (0.17): a signature by any of them passes.
	otherPub := base64.StdEncoding.EncodeToString(otherPriv.Public().(ed25519.PublicKey))
	thirdPub, _, _ := ed25519.GenerateKey(rand.Reader)
	third := base64.StdEncoding.EncodeToString(thirdPub)
	both := "RELEASE_PUB=\"" + otherPub + "," + base64.StdEncoding.EncodeToString(pub) + "\""
	if out, err := run(t, priv, bin, true, both); err != nil || !strings.Contains(out, "Release signature OK (1.2.3)") {
		t.Fatalf("second of two keys: %v\n%s", err, out)
	}
	if out, err := run(t, otherPriv, bin, true, both); err != nil || !strings.Contains(out, "Release signature OK (1.2.3)") {
		t.Fatalf("first of two keys: %v\n%s", err, out)
	}
	if out, err := run(t, priv, bin, true, "RELEASE_PUB=\""+otherPub+","+third+"\""); err == nil || !strings.Contains(out, "signature check FAILED") || !strings.Contains(out, "(tried 2)") {
		t.Fatalf("signed by neither key: %v\n%s", err, out)
	}
	if out, err := run(t, priv, bin, true, "RELEASE_PUB=\"notakey,"+base64.StdEncoding.EncodeToString(pub)+"\""); err == nil || !strings.Contains(out, "bad release key 1") {
		t.Fatalf("broken key in the list: %v\n%s", err, out)
	}
}
