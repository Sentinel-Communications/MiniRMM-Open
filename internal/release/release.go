// Package release is the signed agent release format, shared by the release
// tool (signs), the server (checks at intake) and the agent (checks again
// before installing).
//
// FROZEN: the manifest fields and their meaning, the signature (ed25519 over
// the exact manifest bytes) and version comparison must keep working for
// every agent ever released. Changes are additive only.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PublicKey holds the trusted release signing public keys (base64,
// separated by commas), built in with
// -ldflags "-X github.com/sentinel-communications/minirmm-open/internal/release.PublicKey=...".
// A release signed by any of them is accepted; agents before 0.17 hold a
// single key. Empty: this build cannot verify releases, so it refuses all
// updates.
var PublicKey = ""

// Keys is a set of trusted release public keys.
type Keys []ed25519.PublicKey

// MaxKeys limits how many keys a build or server may trust.
const MaxKeys = 8

// ParsePublicKeys decodes one or more base64 ed25519 public keys separated
// by commas, spaces or line breaks. Every entry must be a valid key, and
// repeats are dropped; an empty string is an error.
func ParsePublicKeys(s string) (Keys, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	if len(fields) == 0 {
		return nil, errors.New("release: no public key")
	}
	var keys Keys
	for i, f := range fields {
		k, err := ParsePublicKey(f)
		if err != nil {
			return nil, fmt.Errorf("release: key %d of %d is not a base64 ed25519 key", i+1, len(fields))
		}
		if !slices.ContainsFunc(keys, func(x ed25519.PublicKey) bool { return x.Equal(k) }) {
			keys = append(keys, k)
		}
	}
	if len(keys) > MaxKeys {
		return nil, fmt.Errorf("release: %d keys; at most %d", len(keys), MaxKeys)
	}
	return keys, nil
}

// VerifyAny is Verify with a set of keys: the signature must match one.
func VerifyAny(keys Keys, manifest, sig []byte) (*Manifest, error) {
	if len(keys) == 0 {
		return nil, errors.New("release: no release key to check against")
	}
	var err error
	for _, k := range keys {
		var m *Manifest
		if m, err = Verify(k, manifest, sig); err == nil {
			return m, nil
		}
		if err != errBadSignature {
			return nil, err
		}
	}
	if len(keys) == 1 {
		return nil, err
	}
	return nil, fmt.Errorf("release: bad signature (not signed by any of this installation's %d release keys)", len(keys))
}

var errBadSignature = errors.New("release: bad signature (not signed by this installation's release key)")

// Manifest describes one signed agent binary.
type Manifest struct {
	Format   int    `json:"format"`   // 1
	Version  string `json:"version"`  // semver, e.g. 0.6.1
	Platform string `json:"platform"` // GOOS/GOARCH, e.g. linux/amd64
	Protocol int    `json:"protocol"` // agent protocol version of the binary
	SHA256   string `json:"sha256"`   // hex
	Size     int64  `json:"size"`
}

// Platforms MiniRMM builds agents for.
var Platforms = []string{"linux/amd64", "linux/arm64", "windows/amd64", "windows/386"}

// BinaryName is the agent's file name for a platform, as make dist and
// GitHub releases name it: minirmm-agent-linux-amd64,
// minirmm-agent-windows-amd64.exe.
func BinaryName(platform string) string {
	n := "minirmm-agent-" + strings.ReplaceAll(platform, "/", "-")
	if strings.HasPrefix(platform, "windows/") {
		n += ".exe"
	}
	return n
}

// ParsePublicKey decodes a base64 ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("release: the public key is not a base64 ed25519 key")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a base64 ed25519 private key (seed or full key).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("release: the private key is not base64")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(b), nil
	}
	return nil, errors.New("release: the private key is not an ed25519 key")
}

// Build hashes a binary and returns its manifest bytes.
func Build(r io.Reader, version, platform string, protocol int) ([]byte, error) {
	if !Valid(version) {
		return nil, fmt.Errorf("release: version %q is not semver (MAJOR.MINOR.PATCH)", version)
	}
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return nil, err
	}
	m := Manifest{Format: 1, Version: version, Platform: platform, Protocol: protocol, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}
	return json.MarshalIndent(m, "", "  ")
}

// Sign signs manifest bytes.
func Sign(key ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)) + "\n")
}

// Verify checks a signature (base64) over manifest bytes and parses them.
func Verify(pub ed25519.PublicKey, manifest, sig []byte) (*Manifest, error) {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(s) != ed25519.SignatureSize {
		return nil, errors.New("release: malformed signature")
	}
	if !ed25519.Verify(pub, manifest, s) {
		return nil, errBadSignature
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("release: manifest: %w", err)
	}
	if m.Format != 1 || !Valid(m.Version) || m.Platform == "" || len(m.SHA256) != 64 || m.Size <= 0 {
		return nil, errors.New("release: incomplete manifest")
	}
	return &m, nil
}

// SumsPrefix starts the message a SHA256SUMS signature covers, so that a
// signature over a checksum list can never pass as one over a manifest, or
// the other way round.
const SumsPrefix = "MiniRMM SHA256SUMS v1\n"

// SignSums signs a release's SHA256SUMS file. The installers check it
// before trusting any checksum in it: it covers the server binaries and the
// installers themselves, which have no manifests.
func SignSums(key ed25519.PrivateKey, sums []byte) []byte {
	return Sign(key, append([]byte(SumsPrefix), sums...))
}

// VerifySums checks a SHA256SUMS signature against a set of keys.
func VerifySums(keys Keys, sums, sig []byte) error {
	if len(keys) == 0 {
		return errors.New("release: no release key to check against")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(s) != ed25519.SignatureSize {
		return errors.New("release: malformed signature")
	}
	msg := append([]byte(SumsPrefix), sums...)
	for _, k := range keys {
		if ed25519.Verify(k, msg, s) {
			return nil
		}
	}
	return fmt.Errorf("release: SHA256SUMS is not signed by any of this installation's %d release key(s)", len(keys))
}

// CheckBinary compares a binary with its manifest.
func (m *Manifest) CheckBinary(r io.Reader) error {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	if n != m.Size {
		return fmt.Errorf("release: binary is %d bytes, manifest says %d", n, m.Size)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("release: binary does not match the manifest's SHA-256")
	}
	return nil
}

var semverRE = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// Valid reports whether v is a semantic version. Builds from before
// self-update used git hashes ("47c91c2-dirty"), which are not.
func Valid(v string) bool { return semverRE.MatchString(v) }

// Compare orders two semantic versions (-1, 0, 1); build metadata is
// ignored and a pre-release sorts before its release. Invalid versions
// sort before every valid one.
func Compare(a, b string) int {
	ma, mb := semverRE.FindStringSubmatch(a), semverRE.FindStringSubmatch(b)
	switch {
	case ma == nil && mb == nil:
		return 0
	case ma == nil:
		return -1
	case mb == nil:
		return 1
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.ParseUint(ma[i], 10, 64)
		y, _ := strconv.ParseUint(mb[i], 10, 64)
		if x != y {
			return cmp(x < y)
		}
	}
	pa, pb := ma[4], mb[4]
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	xa, xb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(xa) && i < len(xb); i++ {
		if xa[i] == xb[i] {
			continue
		}
		na, ea := strconv.ParseUint(xa[i], 10, 64)
		nb, eb := strconv.ParseUint(xb[i], 10, 64)
		switch {
		case ea == nil && eb == nil:
			return cmp(na < nb)
		case ea == nil:
			return -1 // numeric identifiers sort first
		case eb == nil:
			return 1
		}
		return cmp(xa[i] < xb[i])
	}
	return cmp(len(xa) < len(xb))
}

func cmp(less bool) int {
	if less {
		return -1
	}
	return 1
}
