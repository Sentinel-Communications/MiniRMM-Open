package web

import (
	"io/fs"
	"strings"
	"testing"
)

// TestTablesFitPhones: a table outside a scroll box makes the whole page
// wider than the screen. Tables without headings get no labels on a phone,
// so they must be "flow" tables.
func TestTablesFitPhones(t *testing.T) {
	names, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(names) == 0 {
		t.Fatalf("templates: %v %v", names, err)
	}
	for _, name := range names {
		b, err := fs.ReadFile(files, name)
		if err != nil {
			t.Fatal(err)
		}
		prev, depth := "", 0
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "{{define \"partial\"}}") || strings.TrimSpace(line) == "" {
				continue
			}
			if strings.Contains(line, "<table") {
				if depth == 0 && !strings.Contains(prev, `class="scroll"`) {
					t.Errorf("%s:%d: table outside a scroll box", name, i+1)
				}
				if depth > 0 && !strings.Contains(line, "flow") {
					t.Errorf("%s:%d: nested table without the flow class", name, i+1)
				}
				depth++
			}
			depth -= strings.Count(line, "</table>")
			prev = line
		}
	}
}
