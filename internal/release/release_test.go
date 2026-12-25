package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	order := []string{"0.5.9", "0.6.0-rc.1", "0.6.0-rc.2", "0.6.0-rc.10", "0.6.0", "0.6.1", "0.10.0", "1.0.0"}
	for i := range order {
		for j := range order {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := Compare(order[i], order[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
	if Compare("0.6.0+abc", "0.6.0") != 0 || Compare("v0.6.0", "0.6.0") != 0 {
		t.Error("build metadata or v prefix changed the order")
	}
	if Compare("47c91c2-dirty", "0.0.1") != -1 || Compare("dev", "0.0.1") != -1 || Valid("dev") {
		t.Error("pre-semver builds must sort first")
	}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	bin := []byte("\x7fELF fake agent")
	man, err := Build(bytes.NewReader(bin), "0.6.1", "linux/amd64", 1)
	if err != nil {
		t.Fatal(err)
	}
	sig := Sign(priv, man)
	m, err := Verify(pub, man, sig)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "0.6.1" || m.Platform != "linux/amd64" || m.CheckBinary(bytes.NewReader(bin)) != nil {
		t.Fatalf("manifest %+v", m)
	}
	if m.CheckBinary(bytes.NewReader(append(bin, 0))) == nil {
		t.Error("changed binary accepted")
	}
	// Tampered manifest, other key.
	bad := bytes.Replace(man, []byte("0.6.1"), []byte("9.9.9"), 1)
	if _, err := Verify(pub, bad, sig); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Errorf("tampered manifest: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(other, man, sig); err == nil {
		t.Error("other key accepted")
	}
	if _, err := Build(bytes.NewReader(bin), "47c91c2", "linux/amd64", 1); err == nil {
		t.Error("non-semver version accepted")
	}
	// Key encodings.
	if k, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(priv.Seed())); err != nil || !k.Equal(priv) {
		t.Error("seed key")
	}
	if k, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub)); err != nil || !k.Equal(pub) {
		t.Error("public key")
	}
}

func TestBinaryName(t *testing.T) {
	for pl, want := range map[string]string{
		"linux/amd64":   "minirmm-agent-linux-amd64",
		"linux/arm64":   "minirmm-agent-linux-arm64",
		"windows/amd64": "minirmm-agent-windows-amd64.exe",
		"windows/386":   "minirmm-agent-windows-386.exe",
	} {
		if got := BinaryName(pl); got != want {
			t.Errorf("%s: %s, want %s", pl, got, want)
		}
	}
}

func TestSeveralKeys(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	_, privC, _ := ed25519.GenerateKey(rand.Reader)
	a, b := base64.StdEncoding.EncodeToString(pubA), base64.StdEncoding.EncodeToString(pubB)

	for _, s := range []string{a + "," + b, a + ", " + b, a + "\n" + b + "\n", " " + a + "\r\n" + b, a + "," + b + "," + a} {
		keys, err := ParsePublicKeys(s)
		if err != nil || len(keys) != 2 || !keys[0].Equal(pubA) || !keys[1].Equal(pubB) {
			t.Errorf("ParsePublicKeys(%q) = %d keys, %v", s, len(keys), err)
		}
	}
	if keys, err := ParsePublicKeys(a); err != nil || len(keys) != 1 {
		t.Errorf("one key (every agent before 0.17 is built this way): %v", err)
	}
	for _, s := range []string{"", " , ", a + ",notakey", "AAAA," + a} {
		if _, err := ParsePublicKeys(s); err == nil {
			t.Errorf("ParsePublicKeys(%q) accepted", s)
		}
	}
	var many []string
	for i := 0; i <= MaxKeys; i++ {
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		many = append(many, base64.StdEncoding.EncodeToString(p))
	}
	if _, err := ParsePublicKeys(strings.Join(many, ",")); err == nil {
		t.Error("more than MaxKeys accepted")
	}

	man, _ := Build(bytes.NewReader([]byte("bin")), "1.2.3", "linux/amd64", 1)
	keys, _ := ParsePublicKeys(a + "," + b)
	for name, priv := range map[string]ed25519.PrivateKey{"first": privA, "second": privB} {
		if m, err := VerifyAny(keys, man, Sign(priv, man)); err != nil || m.Version != "1.2.3" {
			t.Errorf("signed by the %s key: %v", name, err)
		}
	}
	if _, err := VerifyAny(keys, man, Sign(privC, man)); err == nil || !strings.Contains(err.Error(), "any of this installation's 2 release keys") {
		t.Errorf("signed by neither: %v", err)
	}
	if _, err := VerifyAny(keys, man, []byte("garbage")); err == nil || !strings.Contains(err.Error(), "malformed signature") {
		t.Errorf("malformed signature: %v", err)
	}
	one, _ := ParsePublicKeys(a)
	if _, err := VerifyAny(one, man, Sign(privC, man)); err == nil || err.Error() != errBadSignature.Error() {
		t.Errorf("one key keeps the old message: %v", err)
	}
	if _, err := VerifyAny(nil, man, Sign(privA, man)); err == nil {
		t.Error("no keys accepted a release")
	}
	// A key list never changes what a single-key agent (before 0.17) checks:
	// Verify with one key over the same bytes.
	if _, err := Verify(pubB, man, Sign(privB, man)); err != nil {
		t.Errorf("single-key Verify: %v", err)
	}
}

func TestSignedSums(t *testing.T) {
	_, k1, _ := ed25519.GenerateKey(nil)
	_, k2, _ := ed25519.GenerateKey(nil)
	keys := Keys{k2.Public().(ed25519.PublicKey), k1.Public().(ed25519.PublicKey)}
	sums := []byte("0123  minirmm-server-linux-amd64\n")
	sig := SignSums(k1, sums)
	if err := VerifySums(keys, sums, sig); err != nil {
		t.Fatal(err)
	}
	if err := VerifySums(keys[:1], sums, sig); err == nil {
		t.Error("accepted with the wrong key")
	}
	if err := VerifySums(keys, append(sums, 'x'), sig); err == nil {
		t.Error("accepted a changed file")
	}
	// A manifest signature is no SHA256SUMS signature, and the other way round.
	if err := VerifySums(keys, sums, Sign(k1, sums)); err == nil {
		t.Error("a plain signature passed as a SHA256SUMS signature")
	}
	if _, err := VerifyAny(keys, append([]byte(SumsPrefix), sums...), sig); err == nil {
		t.Error("a SHA256SUMS signature passed as a manifest signature")
	}
	if err := VerifySums(nil, sums, sig); err == nil {
		t.Error("accepted with no keys")
	}
}
