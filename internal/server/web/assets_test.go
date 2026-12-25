package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Every static file a page names must be there, and the third-party ones
// must be the reviewed copies.
func TestStaticFiles(t *testing.T) {
	ref := regexp.MustCompile(`"\{\{static "([^"]+)"\}\}"`)
	names, _ := fs.Glob(files, "templates/*.html")
	n := 0
	for _, name := range names {
		b, _ := fs.ReadFile(files, name)
		for _, m := range ref.FindAllStringSubmatch(string(b), -1) {
			n++
			if _, err := fs.Stat(files, "static/"+m[1]); err != nil {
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

// TestServeStatic: files are sent compressed, and asked for once.
func TestServeStatic(t *testing.T) {
	ui, err := New()
	if err != nil {
		t.Fatal(err)
	}
	get := func(url string, h ...string) *http.Response {
		r := httptest.NewRequest("GET", url, nil)
		for i := 0; i < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		w := httptest.NewRecorder()
		ui.Static().ServeHTTP(w, r)
		return w.Result()
	}
	plain, _ := fs.ReadFile(files, "static/app.js")
	url, err := ui.staticURL("app.js")
	if err != nil {
		t.Fatal(err)
	}
	r := get(url, "Accept-Encoding", "gzip, br")
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(z)
	if !bytes.Equal(b, plain) || r.ContentLength >= int64(len(plain)) || !strings.Contains(r.Header.Get("Cache-Control"), "immutable") ||
		!strings.HasPrefix(r.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("compressed: %d of %d bytes, %v", r.ContentLength, len(plain), r.Header)
	}
	r = get("/static/app.js")
	if b, _ = io.ReadAll(r.Body); !bytes.Equal(b, plain) || r.Header.Get("Content-Encoding") != "" || r.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("plain: %v", r.Header)
	}
	if again := get("/static/app.js", "If-None-Match", r.Header.Get("ETag")); again.StatusCode != http.StatusNotModified {
		t.Errorf("unchanged: %d", again.StatusCode)
	}
	for _, p := range []string{"/static/", "/static/vendor", "/static/nope.js", "/static/../web.go"} {
		if r := get(p); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
}
