package selfupdate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	dir, exe, newBin string
}

func setup(t *testing.T) fixture {
	t.Helper()
	d := t.TempDir()
	f := fixture{dir: d, exe: filepath.Join(d, "minirmm-agent"), newBin: filepath.Join(d, "minirmm-agent.new")}
	if err := os.WriteFile(f.exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.newBin, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func install(t *testing.T, f fixture) {
	t.Helper()
	st := State{JobID: "j1", Attempt: 1, From: "0.6.0", To: "0.6.1", Exe: f.exe, Service: ServiceSystemd}
	if err := Install(f.dir, st, f.newBin, func(*State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if read(t, f.exe) != "new" || read(t, f.exe+".prev") != "old" {
		t.Fatal("not swapped")
	}
}

func TestConfirm(t *testing.T) {
	f := setup(t)
	install(t, f)
	// A second update while one is pending is refused.
	os.WriteFile(f.newBin, []byte("newer"), 0o755)
	if err := Install(f.dir, State{JobID: "j2", Exe: f.exe}, f.newBin, func(*State) error { return nil }); err == nil {
		t.Fatal("second update accepted")
	}
	old := RollbackAfter
	RollbackAfter = time.Minute
	t.Cleanup(func() { RollbackAfter = old })
	var restarts int
	var mu sync.Mutex
	restart := func(context.Context, string) error {
		mu.Lock()
		defer mu.Unlock()
		restarts++
		// The new binary comes up and confirms.
		go func() {
			if _, ok, err := Confirm(f.dir, "0.6.1"); !ok || err != nil {
				t.Errorf("confirm: %v %v", ok, err)
			}
		}()
		return nil
	}
	if err := Guard(context.Background(), f.dir, quiet, restart, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	st, _ := Load(f.dir)
	if st.State != StateConfirmed || restarts != 1 || read(t, f.exe) != "new" {
		t.Fatalf("state %s, restarts %d", st.State, restarts)
	}
	// The old version does not confirm someone else's update.
	if _, ok, _ := Confirm(f.dir, "0.6.0"); ok {
		t.Error("wrong version confirmed")
	}
}

func TestRollback(t *testing.T) {
	f := setup(t)
	install(t, f)
	old := RollbackAfter
	RollbackAfter = 50 * time.Millisecond
	t.Cleanup(func() { RollbackAfter = old })
	restarts := 0
	if err := Guard(context.Background(), f.dir, quiet, func(context.Context, string) error { restarts++; return nil }, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	st, _ := Load(f.dir)
	if st.State != StateRolledBack || !strings.Contains(st.Detail, "did not check in") || read(t, f.exe) != "old" || restarts != 2 {
		t.Fatalf("state %s %q exe %q restarts %d", st.State, st.Detail, read(t, f.exe), restarts)
	}
	// Too late: the new binary must not confirm after a rollback.
	if _, ok, _ := Confirm(f.dir, "0.6.1"); ok {
		t.Error("confirmed after rollback")
	}
	if err := Done(f.dir); err != nil {
		t.Fatal(err)
	}
	if st, _ := Load(f.dir); st != nil {
		t.Error("state not cleared")
	}
}

func TestRestartFailureRollsBack(t *testing.T) {
	f := setup(t)
	install(t, f)
	n := 0
	err := Guard(context.Background(), f.dir, quiet, func(context.Context, string) error {
		n++
		if n == 1 {
			return errors.New("unit not found")
		}
		return nil
	}, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := Load(f.dir); st.State != StateRolledBack || read(t, f.exe) != "old" {
		t.Fatalf("state %s", st.State)
	}
}

func TestGuardStartFailureRestores(t *testing.T) {
	f := setup(t)
	err := Install(f.dir, State{JobID: "j1", From: "0.6.0", To: "0.6.1", Exe: f.exe}, f.newBin, func(*State) error { return errors.New("no systemd-run") })
	if err == nil || read(t, f.exe) != "old" {
		t.Fatalf("err %v, exe %q", err, read(t, f.exe))
	}
	if st, _ := Load(f.dir); st != nil {
		t.Error("state left behind")
	}
}
