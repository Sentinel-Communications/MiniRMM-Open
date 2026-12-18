// Package tunneltest emulates Cloudflare in front of the tunnel listener for
// tests: it checks the Access service token headers at the "edge", and
// forwards allowed requests with a signed Cf-Access-Jwt-Assertion, the way
// cloudflared delivers them to the origin.
package tunneltest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/tunnel"
)

// Cloudflare is a fake Access team plus edge.
type Cloudflare struct {
	Team string
	AUD  string
	key  *rsa.PrivateKey
	kid  string

	certs *httptest.Server

	mu     sync.Mutex
	tokens map[string]string // client ID -> secret
}

// New starts the fake team's key endpoint.
func New() *Cloudflare {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	cf := &Cloudflare{Team: "team.example.com", AUD: "test-aud", key: k, kid: "k1", tokens: map[string]string{}}
	cf.certs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": cf.kid, "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}}})
	}))
	return cf
}

// Close stops the key endpoint.
func (cf *Cloudflare) Close() { cf.certs.Close() }

// Verifier returns a verifier wired to this fake team.
func (cf *Cloudflare) Verifier() *tunnel.Verifier {
	return tunnel.NewVerifier(cf.Team, cf.AUD).WithCertsURL(cf.certs.URL, nil)
}

// AllowToken adds a service token the edge accepts.
func (cf *Cloudflare) AllowToken(id, secret string) {
	cf.mu.Lock()
	cf.tokens[id] = secret
	cf.mu.Unlock()
}

// RevokeToken removes a service token.
func (cf *Cloudflare) RevokeToken(id string) {
	cf.mu.Lock()
	delete(cf.tokens, id)
	cf.mu.Unlock()
}

// Sign returns an Access token for this team and AUD.
func (cf *Cloudflare) Sign(commonName string) string {
	now := time.Now().Unix()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": cf.kid, "typ": "JWT"})
	p, _ := json.Marshal(map[string]any{
		"iss": "https://" + cf.Team, "aud": []string{cf.AUD}, "exp": now + 300, "nbf": now - 5, "iat": now - 5,
		"common_name": commonName, "type": "app", "sub": "",
	})
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, cf.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Edge wraps the origin handler the way Cloudflare Access plus cloudflared
// would: a request without an allowed service token is refused at the edge
// (403, HTML, never reaches the origin); an allowed one reaches the origin
// with the service token headers stripped and a signed token added. Any
// Cf-Access-Jwt-Assertion the client sent is replaced.
func (cf *Cloudflare) Edge(origin http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, sec := r.Header.Get("CF-Access-Client-Id"), r.Header.Get("CF-Access-Client-Secret")
		cf.mu.Lock()
		want, ok := cf.tokens[id]
		cf.mu.Unlock()
		if !ok || want != sec || sec == "" {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<html>Forbidden (Cloudflare Access)</html>"))
			return
		}
		r.Header.Del("CF-Access-Client-Id")
		r.Header.Del("CF-Access-Client-Secret")
		r.Header.Set(tunnel.Header, cf.Sign(id))
		r.Header.Set("Cf-Connecting-Ip", "203.0.113.7")
		origin.ServeHTTP(w, r)
	})
}
