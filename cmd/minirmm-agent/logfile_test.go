package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogFileRotates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	l, err := openLogFile(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 39) + "\n" // 40 bytes
	for i := 0; i < 7; i++ {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	cur, _ := os.ReadFile(p)
	old, _ := os.ReadFile(p + ".1")
	if len(cur) > 100 || len(old) > 100 || len(cur)+len(old) == 0 {
		t.Fatalf("sizes: current %d, old %d", len(cur), len(old))
	}
	if len(cur) != 40 || len(old) != 80 {
		t.Errorf("want 40 and 80 bytes, got %d and %d", len(cur), len(old))
	}
	// Reopening a full file starts a new one.
	os.WriteFile(p, []byte(strings.Repeat("y", 150)), 0o600)
	l, err = openLogFile(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if fi, _ := os.Stat(p); fi.Size() != 0 {
		t.Errorf("full log not rotated at open: %d bytes", fi.Size())
	}
}
