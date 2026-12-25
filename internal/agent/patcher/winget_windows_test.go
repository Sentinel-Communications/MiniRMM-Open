//go:build windows

package patcher

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

var asSystem = flag.String("as-system", "", "TestWindowsWinget: this is the part that runs as SYSTEM, with its files in this folder")

// TestWindowsWinget lists and updates a program with the real winget, as
// SYSTEM like the agent. Microsoft doesn't support winget there, so a new
// version may break it. It installs a program: only for throwaway machines
// (test.yml).
func TestWindowsWinget(t *testing.T) {
	if *asSystem != "" {
		wingetAsSystem(t, *asSystem)
		return
	}
	if os.Getenv("CI") == "" {
		t.Skip("only on a throwaway machine")
	}
	if osutil.Emulated() {
		t.Skip("run by the 64-bit tests")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script, output, done := filepath.Join(dir, "run.cmd"), filepath.Join(dir, "output.txt"), filepath.Join(dir, "done.txt")
	if err := os.WriteFile(script, fmt.Appendf(nil, "@\"%s\" \"-test.run=^TestWindowsWinget$\" -test.v \"-as-system=%s\" > \"%s\" 2>&1\r\n@echo done > \"%s\"\r\n",
		exe, dir, output, done), 0o600); err != nil {
		t.Fatal(err)
	}
	// The way to run something as SYSTEM that every Windows has.
	const task = "MiniRMM test of winget"
	schtasks := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("schtasks.exe", args...).CombinedOutput(); err != nil {
			t.Fatalf("schtasks %v: %v\n%s", args, err, out)
		}
	}
	schtasks("/Create", "/F", "/TN", task, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/TR", `"`+script+`"`)
	defer func() { _ = exec.Command("schtasks.exe", "/Delete", "/F", "/TN", task).Run() }()
	schtasks("/Run", "/TN", task)
	for start := time.Now(); ; time.Sleep(time.Second) {
		if _, err := os.Stat(done); err == nil {
			break
		}
		if time.Since(start) > 8*time.Minute {
			_ = exec.Command("schtasks.exe", "/End", "/TN", task).Run()
			t.Error("it takes more than 8 minutes")
			break
		}
	}
	b, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("as SYSTEM:\n%s", b)
	if os.Getenv("GITHUB_ACTIONS") == "true" { // for everybody to read
		var notes []string
		for l := range strings.Lines(string(b)) {
			if _, note, ok := strings.Cut(l, "NOTE "); ok {
				notes = append(notes, strings.ReplaceAll(strings.TrimSpace(note), "%", "%25"))
			}
		}
		fmt.Printf("::notice title=winget as SYSTEM::%s\n", strings.Join(notes, "%0A"))
	}
	if !strings.Contains(string(b), "--- PASS: TestWindowsWinget") && !strings.Contains(string(b), "--- SKIP: TestWindowsWinget") {
		t.Error("failed as SYSTEM")
	}
}

func wingetAsSystem(t *testing.T, dir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	start := time.Now()
	note := func(format string, v ...any) {
		t.Helper()
		t.Logf("NOTE %s: "+format, append([]any{time.Since(start).Round(time.Second)}, v...)...)
	}
	env := SystemEnv(false)
	env.WorkDir, env.Programs, env.BootID = filepath.Join(dir, "state"), true, func() string { return "1" }
	fresh := func() *Wua {
		w := &Wua{env: env}
		w.Fresh()
		return w
	}

	g := fresh().winget()
	if err := g.open(env); errors.Is(err, errNoWinget) {
		note("%v", err)
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	defer g.close()
	out, _, code, err := g.run(ctx, g.exe, "--version")
	note("%s: %s (%d, %v)", g.exe, strings.TrimSpace(string(out)), code, err)
	if code != 0 || err != nil {
		t.Fatal("it doesn't start")
	}

	// An older version of a program that is installed for all users and comes
	// from GitHub's own servers.
	const id = "Notepad++.Notepad++"
	args := []string{"--id", id, "--exact", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"}
	out, _, code, err = g.run(ctx, g.exe, append([]string{"show", "--versions"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	var versions []string
	for _, l := range lines(out) {
		if l = wingetLine(l); regexp.MustCompile(`^\d+(\.\d+)+$`).MatchString(l) {
			versions = append(versions, l)
		}
	}
	if len(versions) < 4 {
		t.Fatalf("versions: %v", wingetError(code, out))
	}
	old := versions[3]
	if last, code, err := g.stream(ctx, t.Output(), g.exe, append([]string{"install", "--version", old, "--silent", "--accept-package-agreements"}, args...)...); err != nil || code != 0 {
		t.Fatalf("installing %s %s: %v %v", id, old, err, wingetError(code, last))
	}
	note("%s %s installed", id, old)

	find := func(list []api.PackageUpdate) *api.PackageUpdate {
		i := slices.IndexFunc(list, func(p api.PackageUpdate) bool { return p.Name == id })
		if i < 0 {
			return nil
		}
		return &list[i]
	}
	list, notes := fresh().programs(ctx)
	for _, p := range list {
		note("%s (%s): %s -> %s", p.Title, p.Name, p.Current, p.Available)
	}
	p := find(list)
	if p == nil || len(notes) > 0 {
		// The job's log needs an account at GitHub, the notes don't.
		for _, cmd := range [][]string{{"list", "--id", id}, {"upgrade", "--source", "winget"}} {
			out, _, code, err := g.run(ctx, g.exe, append(cmd, "--accept-source-agreements", "--disable-interactivity")...)
			note("winget %s: 0x%08X, %v", strings.Join(cmd, " "), uint32(code), err)
			for _, l := range lines(out) {
				if l = wingetLine(l); !drawing(l) {
					note("| %s", l)
				}
			}
		}
		t.Fatalf("%d programs listed, but not %s: %q", len(list), id, notes)
	}
	if p.Current != old || CompareVersions(p.Available, old) <= 0 || !strings.HasPrefix(p.Title, "Notepad++") {
		t.Errorf("listed as %+v", *p)
	}

	w := fresh()
	if failed := w.UpdatePrograms(ctx, []api.PackageUpdate{*p}, t.Output()); len(failed) > 0 {
		t.Fatalf("not updated: %q", failed)
	}
	list, notes = fresh().programs(ctx)
	note("updated; then %d programs, %q", len(list), notes)
	if find(list) != nil || slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "Notepad++") }) {
		t.Errorf("still offered: %+v %q", find(list), notes)
	}
	if left, _ := filepath.Glob(filepath.Join(env.WorkDir, "winget", tempPrefix+"*")); len(left) > 1 { // g's own is still there
		t.Errorf("left behind: %q", left)
	}
}
