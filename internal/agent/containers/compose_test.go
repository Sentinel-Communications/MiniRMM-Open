package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeDocker is a Compose project "arr" with a VPN container, an app and a
// service that was stopped on purpose.
type fakeDocker struct {
	dir   string
	image map[string]string // by service
	state map[string]string
	calls []string
	fail  string // the docker compose command that fails
	warn  string // what "config" prints
	pull  map[string]string
}

func (f *fakeDocker) labels(s string) map[string]string {
	return map[string]string{labelProject: "arr", labelService: s, labelDir: f.dir, labelFiles: filepath.Join(f.dir, "compose.yaml")}
}

func (f *fakeDocker) id(s string) string { return fmt.Sprintf("%064x", s+f.image[s]) }

func (f *fakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/containers/json" {
		var l []map[string]any
		for s := range f.image {
			l = append(l, map[string]any{"Id": f.id(s)[:64], "Names": []string{"/" + s}, "State": f.state[s], "Labels": f.labels(s)})
		}
		_ = json.NewEncoder(w).Encode(l)
		return
	}
	for s, img := range f.image {
		if r.URL.Path == "/containers/"+f.id(s)[:64]+"/json" {
			fmt.Fprintf(w, `{"Image":%q,"Config":{"Image":%q}}`, img, s+":latest")
			return
		}
	}
	w.WriteHeader(404)
}

// runToEnd: only what replaces containers must not be cut off.
func (f *fakeDocker) runToEnd(ctx context.Context, w io.Writer, dir string, args ...string) error {
	if !slices.Contains(args, "up") {
		return errors.New("only up runs to its end")
	}
	return f.docker(ctx, w, dir, args...)
}

func (f *fakeDocker) run(ctx context.Context, w io.Writer, dir string, args ...string) error {
	if slices.Contains(args, "up") {
		return errors.New("up can be cut off")
	}
	return f.docker(ctx, w, dir, args...)
}

func (f *fakeDocker) docker(_ context.Context, w io.Writer, dir string, args ...string) error {
	f.calls = append(f.calls, strings.Join(args, " "))
	cmd := ""
	for _, c := range []string{"config", "pull", "up"} {
		if slices.Contains(args, c) {
			cmd = c
		}
	}
	if cmd == "config" {
		fmt.Fprint(w, f.warn)
	}
	if cmd == f.fail {
		return errors.New("exit status 1")
	}
	if cmd == "up" {
		for s, img := range f.pull {
			f.image[s] = img
		}
	}
	return nil
}

func setup(t *testing.T) *fakeDocker {
	t.Helper()
	oldS, oldR, oldE, oldT := Sockets, Run, RunToEnd, Settle
	t.Cleanup(func() { Sockets, Run, RunToEnd, Settle = oldS, oldR, oldE, oldT })
	f := &fakeDocker{dir: t.TempDir(), image: map[string]string{"gluetun": "sha256:" + strings.Repeat("1", 64), "sonarr": "sha256:" + strings.Repeat("2", 64), "old": "sha256:" + strings.Repeat("3", 64)},
		state: map[string]string{"gluetun": "running", "sonarr": "running", "old": "exited"}}
	if err := os.WriteFile(filepath.Join(f.dir, "compose.yaml"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	Sockets, Run, RunToEnd, Settle = []string{sock}, f.run, f.runToEnd, time.Millisecond
	return f
}

func update(name string) (string, error) {
	var b bytes.Buffer
	err := Update(context.Background(), name, &b)
	return b.String(), err
}

func TestUpdate(t *testing.T) {
	f := setup(t)
	f.pull = map[string]string{"sonarr": "sha256:" + strings.Repeat("9", 64)}
	out, err := update("arr")
	if err != nil || !strings.Contains(out, "sonarr: new image") || !strings.Contains(out, "1 updated, all running") {
		t.Fatalf("%v\n%s", err, out)
	}
	pre := "compose --project-name arr --project-directory " + f.dir + " --file " + f.dir + "/compose.yaml "
	want := []string{pre + "config --quiet", pre + "pull --ignore-buildable gluetun sonarr", pre + "up --detach gluetun sonarr"}
	if !slices.Equal(f.calls, want) {
		t.Errorf("ran %q", f.calls) // the stopped service is not started
	}
	if out, err := update("arr"); err != nil || !strings.Contains(out, "already had the newest") {
		t.Errorf("nothing new: %v\n%s", err, out)
	}
}

func TestUpdateRefuses(t *testing.T) {
	for _, c := range []struct {
		name, project, want string
		prep                func(f *fakeDocker)
		calls               int
	}{
		{"another project", "other", "no Compose project other", nil, 0},
		{"an option as name", "--file=/x", "not a Compose project name", nil, 0},
		{"a missing variable", "arr", "misses a variable", func(f *fakeDocker) {
			f.warn = `level=warning msg="The \"TOKEN\" variable is not set. Defaulting to a blank string."`
		}, 1},
		{"broken files", "arr", "doesn't accept", func(f *fakeDocker) { f.fail = "config" }, 1},
		{"a failed pull", "arr", "nothing was changed", func(f *fakeDocker) { f.fail = "pull" }, 2},
		{"a failed start", "arr", "partly updated", func(f *fakeDocker) { f.fail = "up" }, 3},
		{"files that aren't here", "arr", "isn't on this host", func(f *fakeDocker) { os.Remove(filepath.Join(f.dir, "compose.yaml")) }, 0},
		{"files anyone may write", "arr", "any account may write", func(f *fakeDocker) { os.Chmod(filepath.Join(f.dir, "compose.yaml"), 0o666) }, 0},
		{"nothing running", "arr", "none of its containers is running", func(f *fakeDocker) { clear(f.state) }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			if c.prep != nil {
				c.prep(f)
			}
			if _, err := update(c.project); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v", err)
			}
			if len(f.calls) != c.calls {
				t.Errorf("ran %q", f.calls)
			}
		})
	}
}

// A container that doesn't stay up after the update makes the job fail.
func TestUpdateNotRunning(t *testing.T) {
	f := setup(t)
	run := RunToEnd
	RunToEnd = func(ctx context.Context, w io.Writer, dir string, args ...string) error {
		if slices.Contains(args, "up") {
			f.state["sonarr"] = "exited"
		}
		return run(ctx, w, dir, args...)
	}
	if _, err := update("arr"); err == nil || !strings.Contains(err.Error(), "sonarr isn't running") {
		t.Errorf("%v", err)
	}
}
