package secrets

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := b.Seal("hunter2", "totp:alice")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open(s, "totp:alice"); err != nil || got != "hunter2" {
		t.Fatalf("open: %q %v", got, err)
	}
	// Bound to purpose: a value moved to another user fails.
	if _, err := b.Open(s, "totp:bob"); err != ErrOpen {
		t.Fatalf("wrong purpose: %v", err)
	}
	// Different key fails.
	other, _ := New(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open(s, "totp:alice"); err != ErrOpen {
		t.Fatalf("wrong key: %v", err)
	}
	// Tampering fails.
	tampered := s[:len(s)-2] + "AA"
	if _, err := b.Open(tampered, "totp:alice"); err != ErrOpen {
		t.Fatalf("tampered: %v", err)
	}
	// Two seals of the same value differ (random nonce).
	s2, _ := b.Seal("hunter2", "totp:alice")
	if s2 == s {
		t.Fatal("nonce reuse")
	}
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}
