package auth

import (
	"sync"
	"testing"
)

// Audit F4: password hashing runs at most cap(hashSlots) at a time.
func TestHashConcurrencyBounded(t *testing.T) {
	h, err := HashPassword("a long enough password")
	if err != nil {
		t.Fatal(err)
	}
	hashPeak.Store(0)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = CheckPassword(h, "wrong password here")
		}()
	}
	wg.Wait()
	if p := hashPeak.Load(); p > int32(cap(hashSlots)) || p == 0 {
		t.Fatalf("peak concurrent argon2 runs %d, limit %d", p, cap(hashSlots))
	}
}
