package agecrypt

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestBech32Vectors(t *testing.T) {
	// Valid strings from BIP 173.
	for _, s := range []string{"A12UEL5L", "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
		"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w"} {
		if _, _, err := bech32Decode(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"A12UEL5l", "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx", "1qzzfhee", "x1b4n0q5v"} {
		if _, _, err := bech32Decode(s); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}

func TestKeysRoundTrip(t *testing.T) {
	id, _ := GenerateIdentity()
	s := id.String()
	if !strings.HasPrefix(s, "AGE-SECRET-KEY-1") || len(s) != 74 {
		t.Fatalf("identity %q", s)
	}
	r := id.Recipient().String()
	if !strings.HasPrefix(r, "age1") || len(r) != 62 {
		t.Fatalf("recipient %q", r)
	}
	ids, err := ParseIdentities(strings.NewReader("# created: now\n# public key: " + r + "\n" + s + "\n"))
	if err != nil || ids[0].Recipient().String() != r {
		t.Fatalf("parse identity: %v", err)
	}
	if rr, err := ParseRecipient(r); err != nil || rr.String() != r {
		t.Fatalf("parse recipient: %v", err)
	}
	if _, err := ParseRecipient(s); err == nil {
		t.Fatal("identity accepted as recipient")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	id, _ := GenerateIdentity()
	other, _ := GenerateIdentity()
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize, 3*chunkSize + 17} {
		pt := make([]byte, n)
		_, _ = rand.Read(pt)
		var ct bytes.Buffer
		if err := Encrypt(&ct, bytes.NewReader(pt), other.Recipient(), id.Recipient()); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(ct.Bytes(), []byte("age-encryption.org/v1\n-> X25519 ")) {
			t.Fatalf("header: %q", ct.Bytes()[:40])
		}
		var out bytes.Buffer
		if err := Decrypt(&out, bytes.NewReader(ct.Bytes()), id); err != nil || !bytes.Equal(out.Bytes(), pt) {
			t.Fatalf("size %d: %v (got %d bytes)", n, err, out.Len())
		}
		stranger, _ := GenerateIdentity()
		if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(ct.Bytes()), stranger); err == nil {
			t.Fatalf("size %d: decrypted with the wrong key", n)
		}
		// Truncating the last chunk away must fail, not yield a prefix.
		if n > chunkSize {
			cut := ct.Bytes()[:ct.Len()-(n%chunkSize+16)]
			if n%chunkSize == 0 {
				cut = ct.Bytes()[:ct.Len()-(chunkSize+16)]
			}
			if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(cut), id); err == nil {
				t.Fatalf("size %d: truncated file accepted", n)
			}
		}
		// Flip one payload byte and one header byte.
		b := append([]byte{}, ct.Bytes()...)
		b[len(b)-1] ^= 1
		if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(b), id); err == nil {
			t.Fatalf("size %d: tampered payload accepted", n)
		}
		b = append([]byte{}, ct.Bytes()...)
		i := bytes.Index(b, []byte("\n---"))
		b[i-1] ^= 1
		if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(b), id); err == nil {
			t.Fatalf("size %d: tampered header accepted", n)
		}
	}
}
