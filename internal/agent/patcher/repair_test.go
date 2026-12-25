//go:build !windows

package patcher

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
)

const (
	qState  = "dpkg-query -W -f ${db:Status-Abbrev}\n"
	qConf   = "dpkg --force-confdef --force-confold --configure -a"
	qFix    = "apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --no-remove -f install"
	qDist   = "apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade"
	healthy = "ii \nii \nrc \nhi \n"
)

func TestHalfInstalled(t *testing.T) {
	for s, want := range map[string]bool{
		healthy: false, "": false, "un \nii \n": false,
		"ii \niU \n": true, "iF \n": true, "iH \n": true, "it \n": true, "iW \n": true, "iiR\n": true, "rH \n": true,
	} {
		if halfInstalled([]byte(s)) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// An installation that was cut off is finished before the next one.
func TestRepair(t *testing.T) {
	broken := fakeCmd{out: "ii \niU \niF \n"}
	key := strings.TrimSpace(qState)
	for _, c := range []struct {
		name    string
		journal bool // dpkg's own journal says so
		cmds    map[string][]fakeCmd
		calls   []string // after the first look at the packages
		out     string
	}{
		{"nothing to do", false, map[string][]fakeCmd{key: {{out: healthy}}}, nil, ""},
		{"configure is enough", false, map[string][]fakeCmd{key: {broken, {out: healthy}}, qConf: {{out: "Setting up x ...\n"}}},
			[]string{qConf}, "Setting up x"},
		{"dependency missing", false, map[string][]fakeCmd{key: {broken}, qConf: {{errb: "dependency problems\n", code: 1}}, qFix: {{out: "Setting up y ...\n"}}},
			[]string{qConf, qFix}, "Setting up y"},
		{"a broken package keeps nobody from updating", false, map[string][]fakeCmd{key: {broken}, qConf: {{code: 1}}, qFix: {{code: 100}}},
			[]string{qConf, qFix}, "need a repair on the host"},
		{"journal", true, map[string][]fakeCmd{key: {{out: healthy}}, qConf: {{}}, qFix: {{}}},
			[]string{qConf, qFix}, "did not finish"}, // the fake dpkg leaves its journal: a second try
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "var/lib/dpkg/updates")
			_ = os.MkdirAll(dir, 0o755)
			_ = os.WriteFile(filepath.Join(dir, "tmp.i"), nil, 0o644) // not its journal
			if c.journal {
				_ = os.WriteFile(filepath.Join(dir, "0003"), nil, 0o644)
			}
			c.cmds[qDist] = []fakeCmd{{out: "0 upgraded"}}
			f := &fakeSys{cmds: c.cmds}
			a := &Apt{env: f.env(root, false, "")}
			var out bytes.Buffer
			if err := a.DistUpgrade(context.Background(), &out); err != nil {
				t.Fatal(err)
			}
			var calls []string
			for _, k := range f.calls {
				if k != key {
					calls = append(calls, k)
				}
			}
			if strings.Join(calls, "|") != strings.Join(append(c.calls, qDist), "|") || !strings.Contains(out.String(), c.out) {
				t.Errorf("ran %q\noutput %q", calls, out.String())
			}
		})
	}
}

func TestDpkgLocked(t *testing.T) {
	for s, want := range map[string]bool{
		"dpkg: error: dpkg frontend lock was locked by another process with pid 812\nNote: removing the lock file is always wrong": true,
		"dpkg: error: dpkg database lock was locked by apt-get process with pid 77\n":                                              true,
		"dpkg: error: dpkg status database is locked by another process\n":                                                         true,
		"E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 12 (apt)":                                        true,
		"dpkg: error processing package x (--configure):\n installed x package post-installation script subprocess returned error": false,
	} {
		if aptLocked(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}

// The end of the patch job's time does not end the installation.
func TestStreamNeverKills(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "finished")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	_, _, err := ExecStream(ctx, &out, "sh", "-c", "echo unpacking; sleep 1; touch "+mark)
	var left *command.LeftRunning
	if !errors.As(err, &left) || out.String() != "unpacking\n" {
		t.Fatalf("%v %q", err, out.String())
	}
	for range 60 {
		if _, err := os.Stat(mark); err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("cut off")
}

// Installing sees the locks of dpkg and rpm (fcntl) and apk (flock).
func TestInstalling(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 to hold a lock in another process")
	}
	for _, c := range []struct{ path, lock string }{
		{"/var/lib/dpkg/lock-frontend", "lockf"},
		{"/var/lib/rpm/.rpm.lock", "lockf"},
		{"/lib/apk/db/lock", "flock"},
	} {
		root := t.TempDir()
		if s := installing(root); s != "" {
			t.Errorf("no locks: %s", s)
		}
		path := root + c.path
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if s := installing(root); s != "" {
			t.Errorf("%s: nobody holds it: %s", c.path, s)
		}
		cmd := exec.Command("python3", "-c", "import fcntl,sys\nf=open(sys.argv[1],'w')\nfcntl."+c.lock+"(f,fcntl.LOCK_EX)\nprint('held',flush=True)\nsys.stdin.read()", path)
		in, _ := cmd.StdinPipe()
		o, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_, _ = o.Read(make([]byte, 8))
		s := installing(root)
		if !strings.Contains(s, "is installing packages") || c.lock == "lockf" && !strings.Contains(s, "python3 (process ") {
			t.Errorf("%s held: %q", c.path, s)
		}
		in.Close()
		_ = cmd.Wait()
		if s := installing(root); s != "" {
			t.Errorf("%s released: %s", c.path, s)
		}
	}
}
