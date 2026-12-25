// Package auth holds admin password hashing.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters. 64 MiB and 3 passes take roughly a quarter second on
// one core of a small LXC, which is acceptable for a login.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 1
	argonKeyLen  = 32
	saltLen      = 16
)

// hashSlots bounds how many argon2 runs happen at once. Each takes 64 MiB,
// and the login rate limit is per address, so without a bound a burst of
// logins from many addresses could run the server out of memory. Extra
// requests wait their turn.
var hashSlots = make(chan struct{}, 4)

// maxWaiting bounds the turn-takers: each run takes about a quarter
// second, so nobody waits longer than a few seconds.
const maxWaiting = 32

// ErrBusy: too many others are waiting for their password check.
var ErrBusy = errors.New("auth: too many password checks at once")

// hashPeak records the most concurrent runs seen (tests).
var hashInFlight, hashPeak, hashWaiting atomic.Int32

func idKey(password, salt []byte, t, m uint32, p uint8, n uint32) ([]byte, error) {
	if hashWaiting.Add(1) > maxWaiting+int32(cap(hashSlots)) {
		hashWaiting.Add(-1)
		return nil, ErrBusy
	}
	defer hashWaiting.Add(-1)
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	v := hashInFlight.Add(1)
	for old := hashPeak.Load(); v > old && !hashPeak.CompareAndSwap(old, v); old = hashPeak.Load() {
	}
	defer hashInFlight.Add(-1)
	return argon2.IDKey(password, salt, t, m, p, n), nil
}

// MinPasswordLen is enforced when setting a password.
const MinPasswordLen = 12

// HashPassword returns a PHC-style argon2id hash string.
func HashPassword(password string) (string, error) {
	if len(password) < MinPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := idKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	return phc(salt, key), nil
}

func phc(salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// CheckPassword verifies a password against a hash from HashPassword.
func CheckPassword(hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("auth: unknown hash format")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errors.New("auth: unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, errors.New("auth: bad argon2 parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got, err := idKey([]byte(password), salt, t, m, p, uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is checked when a username does not exist, so a login for an
// unknown user takes as long as one for a known user. No password has it.
var dummyHash = phc(make([]byte, saltLen), make([]byte, argonKeyLen))

// CheckDummy burns the same time as a real check. The error is ErrBusy.
func CheckDummy(password string) error {
	_, err := CheckPassword(dummyHash, password)
	return err
}

// RandomPassword returns a 20-character password from an unambiguous alphabet.
func RandomPassword() string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, 0, 20)
	buf := make([]byte, 1)
	limit := 256 - 256%len(alphabet) // rejection sampling: no modulo bias
	for len(out) < 20 {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		if int(buf[0]) < limit {
			out = append(out, alphabet[int(buf[0])%len(alphabet)])
		}
	}
	return string(out)
}
