package tunnel

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// FakeAccess stands in for Cloudflare: it serves a JWKS and signs tokens.
type FakeAccess struct {
	Key    *rsa.PrivateKey
	Kid    string
	Team   string
	AUD    string
	Server *httptest.Server
}

func newFake(t testing.TB) *FakeAccess {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &FakeAccess{Key: k, Kid: "kid1", Team: "team.example.com", AUD: "aud-tag"}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e := big.NewInt(int64(k.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": f.Kid, "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	}))
	t.Cleanup(f.Server.Close)
	return f
}

func (f *FakeAccess) sign(t testing.TB, claims map[string]any, alg string) string {
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": f.Kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.Key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *FakeAccess) claims(mod func(map[string]any)) map[string]any {
	now := time.Now().Unix()
	c := map[string]any{"iss": "https://" + f.Team, "aud": []string{f.AUD}, "exp": now + 300, "nbf": now - 10, "iat": now - 10,
		"common_name": "client.access", "type": "app"}
	if mod != nil {
		mod(c)
	}
	return c
}

func TestVerify(t *testing.T) {
	f := newFake(t)
	v := NewVerifier(f.Team, f.AUD).WithCertsURL(f.Server.URL, nil)
	ctx := context.Background()

	c, err := v.Verify(ctx, f.sign(t, f.claims(nil), "RS256"))
	if err != nil || c.CommonName != "client.access" {
		t.Fatalf("valid token: %v %+v", err, c)
	}
	// aud as a plain string works too.
	if _, err := v.Verify(ctx, f.sign(t, f.claims(func(c map[string]any) { c["aud"] = f.AUD }), "RS256")); err != nil {
		t.Fatalf("string aud: %v", err)
	}

	bad := map[string]string{
		"expired":    f.sign(t, f.claims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), "RS256"),
		"wrong aud":  f.sign(t, f.claims(func(c map[string]any) { c["aud"] = []string{"other"} }), "RS256"),
		"wrong iss":  f.sign(t, f.claims(func(c map[string]any) { c["iss"] = "https://evil.example.com" }), "RS256"),
		"future nbf": f.sign(t, f.claims(func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }), "RS256"),
		"alg none":   f.sign(t, f.claims(nil), "none"),
		"garbage":    "a.b",
		"tampered":   f.sign(t, f.claims(nil), "RS256") + "x",
		"wrong key": func() string {
			other := *f
			other.Key, _ = rsa.GenerateKey(rand.Reader, 2048)
			return other.sign(t, f.claims(nil), "RS256")
		}(),
	}
	for name, tok := range bad {
		if _, err := v.Verify(ctx, tok); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v, want ErrDenied", name, err)
		}
	}
}
