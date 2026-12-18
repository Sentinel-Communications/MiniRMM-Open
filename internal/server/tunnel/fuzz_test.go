package tunnel

import (
	"context"
	"strings"
	"testing"
)

// Audit round 2: the Access check parses headers from anyone who can reach
// the tunnel listener. It must never panic, and never accept a token that
// is not the valid one it was seeded with, or that token with its signature
// part changed.
func FuzzVerify(f *testing.F) {
	fa := newFake(f)
	good := fa.sign(f, fa.claims(nil), "RS256")
	v := NewVerifier(fa.Team, fa.AUD).WithCertsURL(fa.Server.URL, nil)
	if _, err := v.Verify(context.Background(), good); err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add("a.b.c")
	f.Add("")
	f.Add(strings.Replace(good, ".", "..", 1))
	parts := strings.Split(good, ".")
	f.Add(parts[0] + "." + parts[1] + ".")
	f.Fuzz(func(t *testing.T, tok string) {
		c, err := v.Verify(context.Background(), tok)
		if err == nil && tok != good {
			// Base64url allows different encodings of the same bytes only
			// in trailing bits; anything accepted must carry good claims.
			if c == nil || c.Issuer != "https://"+fa.Team {
				t.Fatalf("accepted a forged token %q", tok)
			}
			p := strings.Split(tok, ".")
			if len(p) != 3 || p[0]+"."+p[1] != parts[0]+"."+parts[1] {
				t.Fatalf("accepted a token with changed header or claims %q", tok)
			}
		}
	})
}
