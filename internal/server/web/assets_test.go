package web

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Every static file a page names must be there, and the third-party ones
// must be the reviewed copies.
func TestStaticFiles(t *testing.T) {
	ref := regexp.MustCompile(`"/(static/[^"]+)"`)
	names, _ := fs.Glob(files, "templates/*.html")
	n := 0
	for _, name := range names {
		b, _ := fs.ReadFile(files, name)
		for _, m := range ref.FindAllStringSubmatch(string(b), -1) {
			n++
			if _, err := fs.Stat(files, m[1]); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	if n < 5 {
		t.Errorf("only %d references found", n)
	}
	const dir = "static/vendor/xterm/"
	sums, err := fs.ReadFile(files, dir+"SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		f := strings.Fields(l)
		b, err := fs.ReadFile(files, dir+strings.TrimPrefix(f[1], "*"))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != f[0] {
			t.Errorf("%s: changed or missing (%v)", f[1], err)
		}
	}
}
