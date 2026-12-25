//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrimLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	step := func(add, now, old string) {
		t.Helper()
		if _, err := f.WriteString(add); err != nil {
			t.Fatal(err)
		}
		if err := trimLog(f, 10); err != nil {
			t.Fatal(err)
		}
		cur, _ := os.ReadFile(p)
		prev, _ := os.ReadFile(p + ".1")
		if string(cur) != now || string(prev) != old {
			t.Errorf("after %q: %q and %q, not %q and %q", add, cur, prev, now, old)
		}
	}
	step("0123456789", "0123456789", "")
	step("a", "", "0123456789a")
	step("next", "next", "0123456789a")
	step("0123456789012345678901234567890", "", "12345678901234567890")
	// Not opened for appending: left alone.
	g, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := g.WriteString("0123456789 more"); err != nil {
		t.Fatal(err)
	}
	if err := trimLog(g, 10); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "0123456789 more" {
		t.Errorf("trimmed a file that isn't appended to: %q", b)
	}
}
