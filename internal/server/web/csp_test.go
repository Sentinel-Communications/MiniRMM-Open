package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// TestNoInlineStylesOrScripts: the pages are served with default-src 'self',
// which blocks style attributes, <style> and inline scripts.
func TestNoInlineStylesOrScripts(t *testing.T) {
	names, _ := fs.Glob(files, "templates/*.html")
	bad := regexp.MustCompile(`\sstyle=|<style|<script>|\son[a-z]+=`)
	for _, n := range names {
		b, _ := fs.ReadFile(files, n)
		for i, line := range strings.Split(string(b), "\n") {
			if bad.MatchString(line) {
				t.Errorf("%s:%d: %s", n, i+1, strings.TrimSpace(line))
			}
		}
	}
}
