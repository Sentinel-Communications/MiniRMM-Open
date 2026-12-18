package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// Audit round 2: manifest and signature checks never panic, and never
// accept a manifest that is not exactly the signed bytes.
func FuzzVerify(f *testing.F) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	man := []byte(`{"format":1,"version":"1.2.3","platform":"linux/amd64","protocol":2,"sha256":"` +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `","size":10}`)
	sig := Sign(key, man)
	f.Add(man, sig)
	f.Add([]byte("{}"), []byte("x"))
	f.Fuzz(func(t *testing.T, m, s []byte) {
		if _, err := Verify(pub, m, s); err == nil && string(m) != string(man) {
			t.Fatalf("accepted a manifest that was not signed: %q", m)
		}
		_ = Valid(string(m))
		_ = Compare(string(m), string(s))
	})
}
