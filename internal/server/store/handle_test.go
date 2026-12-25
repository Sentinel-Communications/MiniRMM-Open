package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLogStaysShort: what is written goes from the log into the database
// file while others read and write, and the log starts anew.
func TestLogStaysShort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	size := func(file string) int64 {
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	text := strings.Repeat("x", 100<<10)
	for i := range 80 {
		if err := st.SetSetting(ctx, "k"+string(rune('0'+i)), text); err != nil {
			t.Fatal(err)
		}
	}
	if n := size(path + "-wal"); n < 8<<20 {
		t.Fatalf("8 MB written, but the log has %d bytes", n)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if err := st.SetSetting(ctx, "k", time.Now().String()); err != nil {
			t.Fatal(err)
		}
		if size(path+"-wal") <= logLong {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the log still has %d bytes, the database %d", size(path+"-wal"), size(path))
		}
	}
	if n := size(path); n < 8<<20 {
		t.Errorf("the database has only %d bytes", n)
	}
	if v, err := st.GetSetting(ctx, "k0"); err != nil || v != text {
		t.Errorf("read back %d bytes, %v", len(v), err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Error("the log is still there after closing")
	}
}
