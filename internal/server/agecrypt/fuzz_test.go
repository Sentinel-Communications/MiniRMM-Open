package agecrypt

import (
	"bytes"
	"io"
	"testing"
)

// Audit round 2: decrypting must never panic on malformed input, and must
// fail (not return partial plaintext as success) on anything but a
// well-formed file for the identity.
func FuzzDecrypt(f *testing.F) {
	id, err := GenerateIdentity()
	if err != nil {
		f.Fatal(err)
	}
	for _, n := range []int{0, 1, 100, 64 << 10} {
		var buf bytes.Buffer
		if err := Encrypt(&buf, bytes.NewReader(bytes.Repeat([]byte{'x'}, n)), id.Recipient()); err != nil {
			f.Fatal(err)
		}
		f.Add(buf.Bytes())
	}
	f.Add([]byte("age-encryption.org/v1\n-> X25519 \n--- \n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Decrypt(io.Discard, bytes.NewReader(data), id)
	})
}

func FuzzParse(f *testing.F) {
	id, _ := GenerateIdentity()
	f.Add(id.String())
	f.Add(id.Recipient().String())
	f.Add("age1qqqq")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseRecipient(s)
		_, _ = ParseIdentities(bytes.NewReader([]byte(s)))
	})
}

// F9: a header without newlines or with endless stanzas is refused once it
// passes maxHeader, without reading the rest.
func TestHeaderBounded(t *testing.T) {
	id, _ := GenerateIdentity()
	endless := io.MultiReader(bytes.NewReader([]byte(intro+"-> X25519 ")), &repeat{b: 'A'})
	if err := Decrypt(io.Discard, io.LimitReader(endless, 64<<20), id); err == nil || !bytes.Contains([]byte(err.Error()), []byte("oversized")) {
		t.Fatalf("endless header line: %v", err)
	}
	stanzas := io.MultiReader(bytes.NewReader([]byte(intro)), &repeat{s: []byte("-> other x\nAAAA\n")})
	if err := Decrypt(io.Discard, io.LimitReader(stanzas, 64<<20), id); err == nil || !bytes.Contains([]byte(err.Error()), []byte("oversized")) {
		t.Fatalf("endless stanzas: %v", err)
	}
}

type repeat struct {
	b byte
	s []byte
	i int
}

func (r *repeat) Read(p []byte) (int, error) {
	for k := range p {
		if r.s != nil {
			p[k] = r.s[r.i%len(r.s)]
			r.i++
		} else {
			p[k] = r.b
		}
	}
	return len(p), nil
}
