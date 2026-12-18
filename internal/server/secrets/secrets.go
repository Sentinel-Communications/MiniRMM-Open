// Package secrets encrypts values stored in the database (TOTP secrets, the
// Cloudflare service token, and later SMTP, ntfy and PVE credentials) with
// the server's secret key (<data_dir>/secret.key, 32 bytes, 0600).
//
// Values are sealed with AES-256-GCM. The associated data names what the value
// is and who it belongs to (for example "totp:alice"), so a sealed value
// copied into another row or field fails to open.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// prefix marks the format so it can change later.
const prefix = "v1:"

// Box seals and opens values.
type Box struct {
	aead cipher.AEAD
}

// Load reads a 32-byte key file.
func Load(path string) (*Box, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return New(key)
}

// New builds a box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secrets: key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext bound to purpose.
func (b *Box) Seal(plaintext, purpose string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plaintext), []byte(purpose))
	return prefix + base64.RawStdEncoding.EncodeToString(ct), nil
}

// ErrOpen is returned for values that fail to decrypt: wrong key, wrong
// purpose, or tampering.
var ErrOpen = errors.New("secrets: cannot decrypt value (wrong key, wrong field, or tampered)")

// Open decrypts a value sealed for purpose.
func (b *Box) Open(sealed, purpose string) (string, error) {
	enc, ok := strings.CutPrefix(sealed, prefix)
	if !ok {
		return "", ErrOpen
	}
	raw, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", ErrOpen
	}
	n := b.aead.NonceSize()
	pt, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(purpose))
	if err != nil {
		return "", ErrOpen
	}
	return string(pt), nil
}
