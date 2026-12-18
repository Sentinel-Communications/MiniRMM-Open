// Package agecrypt encrypts backups in the age v1 file format
// (https://age-encryption.org/v1) to X25519 recipients, so a backup can be
// decrypted with the standard `age` tool or with `minirmm-server backup
// decrypt`. Only what MiniRMM needs is implemented: X25519 recipients and
// identities, no passphrases, no armor, no plugins.
//
// It is written on the Go standard library (crypto/ecdh, crypto/hkdf,
// crypto/hmac) and golang.org/x/crypto/chacha20poly1305 because the
// reference implementation (filippo.io/age) was not available offline.
package agecrypt

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	intro      = "age-encryption.org/v1\n"
	x25519Info = "age-encryption.org/v1/X25519"
	chunkSize  = 64 * 1024
	fileKeyLen = 16
	recHRP     = "age"
	idHRP      = "AGE-SECRET-KEY-"
)

var b64 = base64.RawStdEncoding.Strict()

// Identity is an X25519 secret key.
type Identity struct{ k *ecdh.PrivateKey }

// Recipient is an X25519 public key.
type Recipient struct{ k *ecdh.PublicKey }

// GenerateIdentity creates a new key pair.
func GenerateIdentity() (*Identity, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{k}, nil
}

// String is the identity as AGE-SECRET-KEY-1….
func (i *Identity) String() string {
	return strings.ToUpper(bech32Encode(strings.ToLower(idHRP), i.k.Bytes()))
}

// Recipient is the identity's public key.
func (i *Identity) Recipient() *Recipient { return &Recipient{i.k.PublicKey()} }

// String is the recipient as age1….
func (r *Recipient) String() string { return bech32Encode(recHRP, r.k.Bytes()) }

// ParseRecipient decodes an age1… recipient.
func ParseRecipient(s string) (*Recipient, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("age recipient: %w", err)
	}
	if hrp != recHRP || len(data) != 32 {
		return nil, errors.New("age recipient: not an age1… X25519 recipient")
	}
	k, err := ecdh.X25519().NewPublicKey(data)
	if err != nil {
		return nil, err
	}
	return &Recipient{k}, nil
}

// ParseIdentities reads AGE-SECRET-KEY-1… lines (comments and blank lines
// are ignored), as in an age identity file.
func ParseIdentities(r io.Reader) ([]*Identity, error) {
	var ids []*Identity
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hrp, data, err := bech32Decode(line)
		if err != nil {
			return nil, fmt.Errorf("age identity: %w", err)
		}
		if hrp != strings.ToLower(idHRP) || len(data) != 32 {
			return nil, errors.New("age identity: not an AGE-SECRET-KEY-1… X25519 identity")
		}
		k, err := ecdh.X25519().NewPrivateKey(data)
		if err != nil {
			return nil, err
		}
		ids = append(ids, &Identity{k})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, errors.New("age identity: no AGE-SECRET-KEY-1… line found")
	}
	return ids, nil
}

// Encrypt writes the age encryption of src to dst for the recipients.
func Encrypt(dst io.Writer, src io.Reader, recipients ...*Recipient) error {
	if len(recipients) == 0 {
		return errors.New("age: no recipients")
	}
	fileKey := make([]byte, fileKeyLen)
	if _, err := rand.Read(fileKey); err != nil {
		return err
	}
	var hdr bytes.Buffer
	hdr.WriteString(intro)
	for _, r := range recipients {
		eph, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		shared, err := eph.ECDH(r.k)
		if err != nil {
			return err
		}
		epub := eph.PublicKey().Bytes()
		wrapKey, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, epub...), r.k.Bytes()...), x25519Info, 32)
		if err != nil {
			return err
		}
		body, err := aeadSeal(wrapKey, make([]byte, chacha20poly1305.NonceSize), fileKey)
		if err != nil {
			return err
		}
		hdr.WriteString("-> X25519 " + b64.EncodeToString(epub) + "\n")
		writeWrapped(&hdr, b64.EncodeToString(body))
	}
	hdr.WriteString("---")
	mac, err := headerMAC(fileKey, hdr.Bytes())
	if err != nil {
		return err
	}
	hdr.WriteString(" " + b64.EncodeToString(mac) + "\n")
	if _, err := dst.Write(hdr.Bytes()); err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	if _, err := dst.Write(nonce); err != nil {
		return err
	}
	payloadKey, err := hkdf.Key(sha256.New, fileKey, nonce, "payload", 32)
	if err != nil {
		return err
	}
	return streamSeal(dst, src, payloadKey)
}

// Decrypt reads an age file encrypted to one of the identities.
// maxHeader bounds the header a file may have (age headers are a few
// hundred bytes per recipient), so a crafted file cannot use unbounded
// memory before it is rejected.
const maxHeader = 1 << 20

func Decrypt(dst io.Writer, src io.Reader, ids ...*Identity) error {
	br := bufio.NewReader(src)
	readLine := func(hdrSoFar []byte) (string, error) {
		var sb strings.Builder
		for {
			b, err := br.ReadByte()
			if err != nil {
				return "", err
			}
			sb.WriteByte(b)
			if b == '\n' {
				return sb.String(), nil
			}
			if len(hdrSoFar)+sb.Len() > maxHeader {
				return "", errors.New("age: header too large")
			}
		}
	}
	line, err := readLine(nil)
	if err != nil || line != intro {
		return errors.New("age: not an age v1 file")
	}
	hdr := []byte(line)
	var fileKey []byte
	for {
		line, err := readLine(hdr)
		if err != nil {
			return errors.New("age: truncated or oversized header")
		}
		if strings.HasPrefix(line, "--- ") {
			hdr = append(hdr, "---"...)
			if fileKey == nil {
				return errors.New("age: no identity matched any recipient")
			}
			mac, err := b64.DecodeString(strings.TrimSuffix(line[4:], "\n"))
			if err != nil {
				return errors.New("age: bad header MAC encoding")
			}
			want, err := headerMAC(fileKey, hdr)
			if err != nil {
				return err
			}
			if !hmac.Equal(mac, want) {
				return errors.New("age: header MAC mismatch (corrupt or tampered file)")
			}
			break
		}
		if !strings.HasPrefix(line, "-> ") {
			return errors.New("age: malformed header")
		}
		hdr = append(hdr, line...)
		args := strings.Fields(strings.TrimSuffix(line[3:], "\n"))
		// The stanza body: base64 lines, the last one shorter than 64.
		var body strings.Builder
		for {
			l, err := readLine(hdr)
			if err != nil {
				return errors.New("age: truncated or oversized stanza")
			}
			hdr = append(hdr, l...)
			l = strings.TrimSuffix(l, "\n")
			body.WriteString(l)
			if len(l) < 64 {
				break
			}
		}
		if len(args) != 2 || args[0] != "X25519" || fileKey != nil {
			continue // another recipient type, or already unwrapped
		}
		epubB, err := b64.DecodeString(args[1])
		if err != nil || len(epubB) != 32 {
			return errors.New("age: malformed X25519 stanza")
		}
		wrapped, err := b64.DecodeString(body.String())
		if err != nil {
			return errors.New("age: malformed X25519 stanza body")
		}
		epub, err := ecdh.X25519().NewPublicKey(epubB)
		if err != nil {
			return err
		}
		for _, id := range ids {
			shared, err := id.k.ECDH(epub)
			if err != nil {
				continue
			}
			wrapKey, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, epubB...), id.k.PublicKey().Bytes()...), x25519Info, 32)
			if err != nil {
				return err
			}
			if k, err := aeadOpen(wrapKey, make([]byte, chacha20poly1305.NonceSize), wrapped); err == nil && len(k) == fileKeyLen {
				fileKey = k
				break
			}
		}
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(br, nonce); err != nil {
		return errors.New("age: truncated payload")
	}
	payloadKey, err := hkdf.Key(sha256.New, fileKey, nonce, "payload", 32)
	if err != nil {
		return err
	}
	return streamOpen(dst, br, payloadKey)
}

func writeWrapped(b *bytes.Buffer, s string) {
	for len(s) >= 64 {
		b.WriteString(s[:64] + "\n")
		s = s[64:]
	}
	b.WriteString(s + "\n") // the last line is shorter than 64 (may be empty)
}

func headerMAC(fileKey, hdr []byte) ([]byte, error) {
	k, err := hkdf.Key(sha256.New, fileKey, nil, "header", 32)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, k)
	h.Write(hdr)
	return h.Sum(nil), nil
}

func aeadSeal(key, nonce, pt []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nonce, pt, nil), nil
}

func aeadOpen(key, nonce, ct []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nonce, ct, nil)
}

// streamNonce is the STREAM nonce: an 11-byte big-endian chunk counter and
// a final-chunk flag.
func streamNonce(n uint64, last bool) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	for i := 10; i >= 3; i-- {
		nonce[i] = byte(n)
		n >>= 8
	}
	if last {
		nonce[11] = 1
	}
	return nonce
}

func streamSeal(dst io.Writer, src io.Reader, key []byte) error {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	cur := make([]byte, chunkSize)
	next := make([]byte, chunkSize)
	n, err := io.ReadFull(src, cur)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return err
	}
	var ctr uint64
	for {
		// Look ahead: a chunk is last when nothing follows it.
		last := n < chunkSize
		m := 0
		if !last {
			m, err = io.ReadFull(src, next)
			if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
				return err
			}
			last = m == 0
		}
		if _, err := dst.Write(a.Seal(nil, streamNonce(ctr, last), cur[:n], nil)); err != nil {
			return err
		}
		if last {
			return nil
		}
		ctr++
		cur, next, n = next, cur, m
	}
}

func streamOpen(dst io.Writer, src io.Reader, key []byte) error {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	const encChunk = chunkSize + chacha20poly1305.Overhead
	buf := make([]byte, encChunk+1) // one byte of look-ahead
	n, err := io.ReadFull(src, buf)
	if err != nil && err != io.ErrUnexpectedEOF {
		return errors.New("age: truncated payload")
	}
	var ctr uint64
	for {
		last := n <= encChunk
		chunk := buf[:min(n, encChunk)]
		pt, err := a.Open(nil, streamNonce(ctr, last), chunk, nil)
		if err != nil {
			return errors.New("age: payload authentication failed (corrupt, truncated or tampered file)")
		}
		if !last && len(pt) != chunkSize {
			return errors.New("age: short non-final chunk")
		}
		if last && len(pt) == 0 && ctr > 0 {
			return errors.New("age: empty final chunk")
		}
		if _, err := dst.Write(pt); err != nil {
			return err
		}
		if last {
			return nil
		}
		// Keep the look-ahead byte, read the rest of the next chunk.
		buf[0] = buf[encChunk]
		m, err := io.ReadFull(src, buf[1:])
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return err
		}
		n = 1 + m
		ctr++
	}
}

// --- bech32 (BIP 173), as age uses it: no length limit ---

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(v []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, b := range v {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(b)
		for i := range 5 {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	var v []byte
	for i := 0; i < len(hrp); i++ {
		v = append(v, hrp[i]>>5)
	}
	v = append(v, 0)
	for i := 0; i < len(hrp); i++ {
		v = append(v, hrp[i]&31)
	}
	return v
}

func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	var out []byte
	maxv := uint32(1)<<to - 1
	for _, b := range data {
		if uint32(b)>>from != 0 {
			return nil, errors.New("bech32: invalid data")
		}
		acc = acc<<from | uint32(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(acc<<(to-bits)&maxv))
		}
	} else if bits >= from || acc<<(to-bits)&maxv != 0 {
		return nil, errors.New("bech32: invalid padding")
	}
	return out, nil
}

func bech32Encode(hrp string, data []byte) string {
	d, _ := convertBits(data, 8, 5, true)
	v := append(hrpExpand(hrp), d...)
	v = append(v, 0, 0, 0, 0, 0, 0)
	mod := polymod(v) ^ 1
	var b strings.Builder
	b.WriteString(hrp + "1")
	for _, x := range d {
		b.WriteByte(charset[x])
	}
	for i := range 6 {
		b.WriteByte(charset[(mod>>(5*(5-i)))&31])
	}
	return b.String()
}

func bech32Decode(s string) (string, []byte, error) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", nil, errors.New("bech32: malformed")
	}
	hrp := s[:pos]
	var d []byte
	for i := pos + 1; i < len(s); i++ {
		c := strings.IndexByte(charset, s[i])
		if c < 0 {
			return "", nil, errors.New("bech32: invalid character")
		}
		d = append(d, byte(c))
	}
	if polymod(append(hrpExpand(hrp), d...)) != 1 {
		return "", nil, errors.New("bech32: bad checksum")
	}
	data, err := convertBits(d[:len(d)-6], 5, 8, false)
	return hrp, data, err
}
