package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	for _, s := range []string{"", "a", "plain text", "éééé", "a€b€c", "x🙂y🙂z"} {
		for n := range len(s) + 2 {
			a, b := Clip(s, n), ClipStart(s, n)
			if len(a) > n || !strings.HasPrefix(s, a) || !utf8.ValidString(a) || len(a) < min(n, len(s))-3 {
				t.Errorf("Clip(%q, %d) = %q", s, n, a)
			}
			if len(b) > n || !strings.HasSuffix(s, b) || !utf8.ValidString(b) || len(b) < min(n, len(s))-3 {
				t.Errorf("ClipStart(%q, %d) = %q", s, n, b)
			}
		}
	}
	// Text that isn't UTF-8 loses a few bytes at most.
	bad := strings.Repeat("\x80", 100)
	if a, b := Clip(bad, 50), ClipStart(bad, 50); len(a) < 47 || len(b) < 47 {
		t.Errorf("%d and %d bytes left of 50", len(a), len(b))
	}
}
