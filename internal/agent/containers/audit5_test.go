package containers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Updates run as root: nothing they read may be writable by any account.
func TestUpdateFilesOthersMayWrite(t *testing.T) {
	put := func(f, s string, m os.FileMode) {
		t.Helper()
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, m); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, compose string
		prep          func(dir string)
		want          string // "" = updated
	}{
		{"open folder", "", func(d string) { os.Chmod(d, 0o777) }, "write to its folder"},
		{"open .env", "", func(d string) { put(d+"/.env", "", 0o666) }, "write to its file"},
		{"closed .env", "", func(d string) { put(d+"/.env", "", 0o600) }, ""},
		{"folder behind a link", "", func(d string) {
			open := d + "/open"
			os.Mkdir(open, 0o755)
			os.Rename(d+"/compose.yaml", open+"/compose.yaml")
			os.Symlink(open+"/compose.yaml", d+"/compose.yaml")
			os.Chmod(open, 0o777)
		}, "write to its folder"},
		{"include", "include: [more.yaml]", func(d string) { put(d+"/more.yaml", "", 0o666) }, "write to its file"},
		{"include in long form", "include:\n  - path: [more.yaml]\n    env_file: x.env", func(d string) { put(d+"/more.yaml", "", 0o644); put(d+"/x.env", "", 0o666) }, "write to its file"},
		{"include of an include", "include: [a.yaml]", func(d string) { put(d+"/a.yaml", "include: b.yaml", 0o644); put(d+"/b.yaml", "", 0o666) }, "b.yaml"},
		{"extends", "services: {a: {extends: {file: base.yaml, service: a}}}", func(d string) { put(d+"/base.yaml", "", 0o666) }, "write to its file"},
		{"env_file", "services: {a: {env_file: a.env}}", func(d string) { put(d+"/a.env", "", 0o666) }, "write to its file"},
		{"env_file by merge", "x: &x {env_file: [{path: a.env, required: false}]}\nservices: {a: {<<: *x}}", func(d string) { put(d+"/a.env", "", 0o666) }, "write to its file"},
		{"all closed", "include: [$MORE, https://example.com/x.git, gone.yaml, more.yaml]\nservices: {a: {environment: !reset null, env_file: a.env}}",
			func(d string) { put(d+"/a.env", "", 0o644); put(d+"/more.yaml", "include: compose.yaml", 0o644) }, ""},
		{"circular merge", "services: {a: &a {<<: {<<: *a}}}", nil, ""},
		{"not YAML", "a: [", nil, "valid YAML"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			put(filepath.Join(f.dir, "compose.yaml"), c.compose, 0o644)
			if c.prep != nil {
				c.prep(f.dir)
			}
			_, err := update("arr")
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || len(f.calls) > 0) {
				t.Errorf("%v, ran %q", err, f.calls)
			}
		})
	}
}
