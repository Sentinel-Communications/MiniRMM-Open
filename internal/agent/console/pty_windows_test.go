//go:build windows

package console

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// TestWindowsConsole: PowerShell on a pseudo console takes what is typed,
// shows its answer, and ends with its exit code.
func TestWindowsConsole(t *testing.T) {
	term, err := startShell("", 100, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var out strings.Builder
	shown := func() string {
		mu.Lock()
		defer mu.Unlock()
		return out.String()
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := term.Read(buf)
			mu.Lock()
			out.Write(buf[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	until := func(what string) {
		t.Helper()
		for end := time.Now().Add(time.Minute); !strings.Contains(shown(), what); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				term.Close()
				t.Fatalf("no %q in:\n%q", what, shown())
			}
		}
	}
	until("PS ")
	if err := term.Resize(120, 40); err != nil {
		t.Error(err)
	}
	if _, err := term.Write([]byte("'mini' + 'rmm' * 2\r")); err != nil {
		t.Fatal(err)
	}
	until("minirmmrmm")
	if _, err := term.Write([]byte("exit 5\r")); err != nil {
		t.Fatal(err)
	}
	code := make(chan int, 1)
	go func() { code <- term.Wait() }()
	select {
	case c := <-code:
		if c != 5 {
			t.Errorf("exit code %d, want 5", c)
		}
	case <-time.After(time.Minute):
		t.Errorf("PowerShell did not end:\n%q", shown())
	}
	term.Close()
}
