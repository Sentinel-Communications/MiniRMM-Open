// Package tunnel verifies Cloudflare Access tokens on the tunnel listener.
//
// Every request that passes a Cloudflare Access policy reaches the origin
// with a Cf-Access-Jwt-Assertion header: an RS256 JWT signed with the team's
// keys (published at https://<team>/cdn-cgi/access/certs), whose aud is the
// Access application's AUD tag. Checking it on the server means a process on
// the server LXC that can reach 127.0.0.1:8080 still cannot use the agent API
// with only a stolen agent token: it would also need a token Cloudflare
// signed for this application.
package tunnel

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Header is the request header Cloudflare Access adds.
const Header = "Cf-Access-Jwt-Assertion"

const leeway = time.Minute

// Claims are the fields MiniRMM reads from an Access token.
type Claims struct {
	Issuer     string    `json:"iss"`
	Subject    string    `json:"sub"`
	CommonName string    `json:"common_name"` // service token client ID
	Type       string    `json:"type"`
	Audience   audience  `json:"aud"`
	ExpiresAt  numericTS `json:"exp"`
	NotBefore  numericTS `json:"nbf"`
	IssuedAt   numericTS `json:"iat"`
}

// audience accepts a string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type numericTS int64

func (n numericTS) Time() time.Time { return time.Unix(int64(n), 0) }

// Verifier checks Access tokens against a team's published keys.
type Verifier struct {
	certsURL string
	issuer   string
	aud      string
	client   *http.Client
	now      func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
}

// NewVerifier builds a verifier for a team domain (myteam.cloudflareaccess.com)
// and an application AUD tag.
func NewVerifier(teamDomain, aud string) *Verifier {
	return &Verifier{
		certsURL: "https://" + teamDomain + "/cdn-cgi/access/certs",
		issuer:   "https://" + teamDomain,
		aud:      aud,
		client:   &http.Client{Timeout: 10 * time.Second},
		now:      time.Now,
	}
}

// WithCertsURL overrides where keys are fetched from (tests).
func (v *Verifier) WithCertsURL(u string, client *http.Client) *Verifier {
	v.certsURL = u
	if client != nil {
		v.client = client
	}
	return v
}

// ErrDenied is wrapped by every verification failure.
var ErrDenied = errors.New("cloudflare access token rejected")

func deny(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDenied, fmt.Sprintf(format, a...))
}

// Verify checks a token and returns its claims.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, deny("not a JWT")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return nil, deny("bad header")
	}
	if hdr.Alg != "RS256" {
		return nil, deny("unexpected algorithm %q", hdr.Alg)
	}
	key, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, deny("bad signature encoding")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, deny("bad signature")
	}
	var c Claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return nil, deny("bad claims")
	}
	now := v.now()
	if c.Issuer != v.issuer {
		return nil, deny("issuer %q, want %q", c.Issuer, v.issuer)
	}
	okAud := false
	for _, a := range c.Audience {
		if a == v.aud {
			okAud = true
		}
	}
	if !okAud {
		return nil, deny("token is for another Access application")
	}
	if c.ExpiresAt == 0 || now.After(c.ExpiresAt.Time().Add(leeway)) {
		return nil, deny("expired")
	}
	if c.NotBefore != 0 && now.Add(leeway).Before(c.NotBefore.Time()) {
		return nil, deny("not valid yet")
	}
	return &c, nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// key returns the public key for kid, fetching the team's keys when they
// are older than an hour or kid is unknown (at most every 30 seconds, so a
// flood of bad kids cannot hammer Cloudflare).
func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	k, ok := v.keys[kid]
	stale := now.Sub(v.fetchedAt) > time.Hour
	if (ok && !stale) || now.Sub(v.lastAttempt) < 30*time.Second {
		if ok {
			return k, nil
		}
		return nil, deny("unknown signing key %q", kid)
	}
	v.lastAttempt = now
	keys, err := v.fetch(ctx)
	if err != nil {
		if ok { // keep using a known key if Cloudflare is briefly unreachable
			return k, nil
		}
		return nil, fmt.Errorf("%w: fetching Access keys: %v", ErrDenied, err)
	}
	v.keys, v.fetchedAt = keys, now
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, deny("unknown signing key %q", kid)
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.certsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", v.certsURL, resp.Status)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			continue
		}
		eInt := 0
		for _, b := range e {
			eInt = eInt<<8 | int(b)
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: eInt}
	}
	if len(out) == 0 {
		return nil, errors.New("no RSA keys in the Access certs")
	}
	return out, nil
}
