//go:build !windows

package console

import (
	"io"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// me is an account this test may run a shell as.
func me(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if f, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0); err != nil {
		t.Skip("no pseudo terminals here: ", err)
	} else {
		f.Close()
	}
	return u.Username
}

func TestShell(t *testing.T) {
	t.Setenv("LANG", "C")
	s, err := startShell(me(t), 100, 40, "session-1")
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan string, 1)
	go func() { b, _ := io.ReadAll(s); out <- string(b) }()
	if err := s.Resize(91, 33); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(s, "stty size; tty; echo id=$MINIRMM_CONSOLE-$((40+2)) term=$TERM $LANG; exit 3\n"); err != nil {
		t.Fatal(err)
	}
	if code := s.Wait(); code != 3 {
		t.Errorf("exit code %d", code)
	}
	time.Sleep(100 * time.Millisecond)
	s.Close()
	s.Close() // twice is fine
	got := <-out
	for _, w := range []string{"33 91", "/dev/pts/", "id=session-1-42", "term=xterm-256color C.UTF-8"} {
		if !strings.Contains(got, w) {
			t.Errorf("output lacks %q:\n%s", w, got)
		}
	}
}

// Closing ends a shell that ignores the hangup, and what runs in it.
func TestCloseStubborn(t *testing.T) {
	s, err := startShell(me(t), 80, 24, "session-2")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		var all string
		buf := make([]byte, 1024)
		for {
			n, err := s.Read(buf)
			all += string(buf[:n])
			if strings.Contains(all, "ready-2") {
				close(ready)
				all = ""
				_, _ = io.Copy(io.Discard, s)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	_, _ = io.WriteString(s, "trap '' HUP TERM; echo ready-$((1+1)); while :; do sleep 1; done\n")
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("shell not ready")
	}
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("close hangs")
	}
	if code := s.Wait(); code == 0 {
		t.Error("exit code 0 for a killed shell")
	}
}

// bash now and then writes the old size back at a prompt.
func TestResizeUndone(t *testing.T) {
	s, err := startShell(me(t), 80, 24, "session-3")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { _, _ = io.Copy(io.Discard, s) }()
	p := s.(*unixPTY)
	if err := s.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if err := p.setSize(80<<16 | 24); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	_ = control(p.master, func(fd int) error {
		if w, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); err != nil || w.Col != 120 || w.Row != 40 {
			t.Errorf("size %+v %v", w, err)
		}
		return nil
	})
}

func TestLookup(t *testing.T) {
	a, err := lookup("root")
	if err != nil || a.uid != 0 || a.shell == "" {
		t.Errorf("root: %+v %v", a, err)
	}
	for _, n := range []string{"", "no-such-user", "root:x", "*"} {
		if _, err := lookup(n); err == nil {
			t.Errorf("%q found", n)
		}
	}
	if got := clean("a\x1b[31m\r\nb\u009bc"); got != "a[31mbc" {
		t.Errorf("clean: %q", got)
	}
}
