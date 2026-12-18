package auth

import (
	"bytes"
	"encoding/base32"
	"image/png"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B vectors (SHA-1, 8 digits) truncated to 6 digits: the
// last six digits of the 8-digit values.
func TestTOTPRFC6238(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{
		59:          "287082", // 94287082
		1111111109:  "081804", // 07081804
		1111111111:  "050471", // 14050471
		1234567890:  "005924", // 89005924
		2000000000:  "279037", // 69279037
		20000000000: "353130", // 65353130
	}
	for ts, want := range cases {
		got, err := TOTPCode(secret, TOTPStep(time.Unix(ts, 0)))
		if err != nil || got != want {
			t.Errorf("t=%d: got %s, want %s (%v)", ts, got, want, err)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	prev, _ := TOTPCode(secret, step-1)
	cur, _ := TOTPCode(secret, step)
	old, _ := TOTPCode(secret, step-3)

	if s, ok := VerifyTOTP(secret, cur, now, 0); !ok || s != step {
		t.Fatal("current code rejected")
	}
	if _, ok := VerifyTOTP(secret, prev, now, 0); !ok {
		t.Fatal("previous-step code rejected (clock skew)")
	}
	if _, ok := VerifyTOTP(secret, old, now, 0); ok {
		t.Fatal("code three steps old accepted")
	}
	// Replay: once step is used, the same code fails.
	if _, ok := VerifyTOTP(secret, cur, now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes()
	if len(codes) != RecoveryCodeCount {
		t.Fatal(len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 19 || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
	}
	c := codes[0]
	if HashRecoveryCode(strings.ToUpper(strings.ReplaceAll(c, "-", " "))) != HashRecoveryCode(c) {
		t.Fatal("normalization failed")
	}
}

func TestTOTPURIAndQR(t *testing.T) {
	u := TOTPURI("MiniRMM", "alice", "JBSWY3DPEHPK3PXP")
	if !strings.HasPrefix(u, "otpauth://totp/MiniRMM:alice?") || !strings.Contains(u, "secret=JBSWY3DPEHPK3PXP") {
		t.Fatal(u)
	}
	png, err := QRPNG(u)
	if err != nil || len(png) < 100 || string(png[1:4]) != "PNG" {
		t.Fatalf("qr: %v", err)
	}
}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := CheckPassword(h, "correct horse battery"); !ok {
		t.Fatal("right password rejected")
	}
	if ok, _ := CheckPassword(h, "wrong horse battery"); ok {
		t.Fatal("wrong password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
}

// The QR code must fill its image: a 4-module white border, then the code
// at qrScale pixels per module. (rsc.io/qr's own Image drew it at one pixel
// per module in the corner of a large white square, which phones could not
// scan from the setup page.)
func TestQRPNGFillsImage(t *testing.T) {
	b, err := QRPNG(TOTPURI("MiniRMM", "someone", "FOT2AKNK5MINFKQOS45QOLZTCDEMCENL"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	d := img.Bounds().Dx()
	dark := func(x, y int) bool { r, _, _, _ := img.At(x, y).RGBA(); return r < 0x8000 }
	minX, maxX := d, -1
	for y := 0; y < d; y++ {
		for x := 0; x < d; x++ {
			if dark(x, y) {
				minX, maxX = min(minX, x), max(maxX, x)
			}
		}
	}
	margin := qrQuiet * qrScale
	if minX != margin || maxX != d-margin-1 {
		t.Fatalf("image %dpx: dark from x=%d to %d, want %d to %d", d, minX, maxX, margin, d-margin-1)
	}
	// Top-left finder pattern: a 7-module dark square outline, so pixel
	// rows inside its first module are dark across 7 modules.
	for x := margin; x < margin+7*qrScale; x++ {
		if !dark(x, margin) {
			t.Fatalf("finder pattern not drawn at scale (x=%d)", x)
		}
	}
	if dark(margin+7*qrScale, margin) {
		t.Fatal("finder pattern wider than 7 modules")
	}
}
