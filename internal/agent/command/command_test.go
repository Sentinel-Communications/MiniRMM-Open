//go:build !windows

package command

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// buffer is a bytes.Buffer that can be read while it is written.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: still running after %s", what, d)
	}
}

// inService: as in a service that systemd stops, or on a host without
// systemd.
func inService(t *testing.T, scope []string, dies bool) {
	a, d, q := apart, diesWithAgent, Quiet
	t.Cleanup(func() { apart, diesWithAgent, Quiet = a, d, q })
	apart = func() []string { return scope }
	diesWithAgent = func() bool { return dies }
}

// A program that ends but leaves something behind that holds its output
// is not waited for, and its success counts.
func TestNewLinger(t *testing.T) {
	l := Linger
	t.Cleanup(func() { Linger = l })
	Linger = 300 * time.Millisecond
	within(t, 10*time.Second, "lingering output", func() {
		out, err := New(t.Context(), "sh", "-c", "sleep 30 & echo done").Output()
		if OK(err) != nil || string(out) != "done\n" {
			t.Errorf("%q %v", out, err)
		}
		_, err = New(t.Context(), "sh", "-c", "sleep 30 & exit 3").Output()
		var ee *exec.ExitError
		if !errors.As(OK(err), &ee) || ee.ExitCode() != 3 {
			t.Errorf("exit code lost: %v", err)
		}
	})
}

// The time limit ends the program and what it started.
func TestNewTimeLimit(t *testing.T) {
	pid := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	within(t, 4*time.Second, "time limit", func() {
		if _, err := New(ctx, "sh", "-c", "sleep 30 & echo $! > "+pid+"; wait").Output(); err == nil {
			t.Error("no error")
		}
	})
	b, err := os.ReadFile(pid)
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		if exec.Command("kill", "-0", strings.TrimSpace(string(b))).Run() != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the program it started is still running")
}

func TestFinish(t *testing.T) {
	inService(t, nil, true)
	var w buffer
	within(t, 5*time.Second, "Finish", func() {
		last, code, err := Finish(t.Context(), exec.Command("sh", "-c", "echo one; echo two >&2; sleep 30 & exit 7"), &w)
		if err != nil || code != 7 || string(last) != "one\ntwo\n" || w.String() != "one\ntwo\n" {
			t.Errorf("%q %q %d %v", last, w.String(), code, err)
		}
	})
	if _, _, err := Finish(t.Context(), exec.Command("minirmm-no-such-program"), &w); err == nil {
		t.Error("a missing program ran")
	}
	// Output is passed on as it comes, and only its end is returned.
	w = buffer{}
	done := make(chan []byte)
	go func() {
		last, _, _ := Finish(context.Background(), exec.Command("sh", "-c", "echo early; sleep 1; head -c 200000 /dev/zero | tr '\\0' x; echo late"), &w)
		done <- last
	}()
	for i := 0; !strings.Contains(w.String(), "early"); i++ {
		if i > 80 {
			t.Fatal("no output while it runs")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if last := <-done; len(last) != keepLast || !bytes.HasSuffix(last, []byte("xlate\n")) || len(w.String()) != 200011 {
		t.Errorf("end %d bytes, all %d", len(last), len(w.String()))
	}
}

// package manager: finishes only if nobody stops it.
func installer(t *testing.T, seconds string) (cmd *exec.Cmd, finished func() bool) {
	mark := filepath.Join(t.TempDir(), "finished")
	return exec.Command("sh", "-c", "echo unpacking; sleep "+seconds+"; echo configuring; touch "+mark), func() bool {
		for range 60 {
			if _, err := os.Stat(mark); err == nil {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
}

// Neither the time limit nor the agent's end cut an installation off.
func TestFinishNeverKills(t *testing.T) {
	env, err := exec.LookPath("env") // runs what follows, as systemd-run does
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		scope []string
		dies  bool
		end   func(context.Context) (context.Context, context.CancelFunc)
		why   string // "" = waited for
	}{
		{"time limit", nil, true, func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, 400*time.Millisecond)
		}, "the time limit was reached"},
		{"agent stops, own scope", []string{env}, true, stopSoon, "the agent was stopped"},
		{"agent stops, no systemd", nil, false, stopSoon, "the agent was stopped"},
		{"agent stops, would die with it", nil, true, stopSoon, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			inService(t, c.scope, c.dies)
			cmd, finished := installer(t, "1.2")
			ctx, cancel := c.end(t.Context())
			defer cancel()
			var w buffer
			start := time.Now()
			_, code, err := Finish(ctx, cmd, &w)
			var l *LeftRunning
			switch {
			case c.why == "" && (err != nil || code != 0 || !strings.Contains(w.String(), "configuring")):
				t.Errorf("not waited for: %d %v %q", code, err, w.String())
			case c.why != "" && (!errors.As(err, &l) || l.Why != c.why || l.Name != "sh" || l.PID == 0):
				t.Errorf("got %v", err)
			case c.why != "" && time.Since(start) > time.Second:
				t.Errorf("came back after %s", time.Since(start))
			}
			if !finished() {
				t.Error("the installation was cut off")
			}
		})
	}
	t.Run("silent", func(t *testing.T) {
		inService(t, nil, true)
		Quiet = 500 * time.Millisecond
		cmd, finished := installer(t, "1.5")
		var l *LeftRunning
		if _, _, err := Finish(t.Context(), cmd, &buffer{}); !errors.As(err, &l) || !strings.HasPrefix(l.Why, "no output") {
			t.Errorf("got %v", err)
		}
		if !finished() {
			t.Error("the installation was cut off")
		}
	})
}

func stopSoon(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(400*time.Millisecond, cancel)
	return ctx, cancel
}

// The file on disk works like the one in memory.
func TestDiskOutput(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	o, err := diskOutput()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "echo one; echo two >&2; echo three > /dev/stdout")
	cmd.Stdout, cmd.Stderr = o.w, o.w
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	var w buffer
	if !o.copy(&w) || !strings.HasSuffix(w.String(), "three\n") || o.copy(&w) {
		t.Errorf("%q", w.String())
	}
	o.close()
	if left, _ := os.ReadDir(os.TempDir()); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// On a machine with systemd, the program runs outside the agent's service.
func TestApart(t *testing.T) {
	if syscall.Geteuid() != 0 || !systemd() {
		t.Skip("needs root and systemd")
	}
	if apart() == nil {
		t.Skip("systemd-run --scope does not work here")
	}
	var w buffer
	if _, code, err := Finish(t.Context(), exec.Command("cat", "/proc/self/cgroup"), &w); err != nil || code != 0 || !strings.Contains(w.String(), ".scope") {
		t.Errorf("%d %v %q", code, err, w.String())
	}
}
