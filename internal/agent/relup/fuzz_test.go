package relup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// FuzzRewrite: any sources.list or .sources content parses and rewrites
// without a panic, and a rewritten file never names the old codename in an
// enabled entry that was planned as a switch.
func FuzzRewrite(f *testing.F) {
	f.Add(listFile, deb822File)
	f.Add("deb [arch=amd64 signed-by=/k] http://deb.debian.org/debian bookworm main # c\n", "Types: deb\nURIs: x\n  y\nSuites: bookworm\n")
	f.Add("deb [x#y] u s\n#deb u s\n", "Enabled: no\nURIs: a\nSuites: b\n\n\n")
	f.Fuzz(func(t *testing.T, list, d822 string) {
		root := t.TempDir()
		_ = os.MkdirAll(filepath.Join(root, "etc/apt/sources.list.d"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "etc/apt/sources.list"), []byte(list), 0o644)
		_ = os.WriteFile(filepath.Join(root, "etc/apt/sources.list.d/f.sources"), []byte(d822), 0o644)
		e, err := ReadEntries(root)
		if err != nil {
			return
		}
		plans := Plan(e, bookworm, trixie, func(string, string) (bool, error) { return true, nil })
		files, err := Rewrite(root, plans, bookworm, trixie)
		if err != nil {
			return
		}
		root2 := t.TempDir()
		for p, c := range files {
			_ = os.MkdirAll(filepath.Dir(filepath.Join(root2, p)), 0o755)
			_ = os.WriteFile(filepath.Join(root2, p), []byte(c), 0o644)
		}
		e2, _ := ReadEntries(root2)
		for _, x := range e2 {
			for _, s := range x.Suites {
				for _, u := range x.URIs {
					if p, ok := planFor(plans, x.File, u, s); ok && p.Action == api.SourceSwitch && strings.Contains(s, "bookworm") && p.NewSuite != s {
						t.Fatalf("still switchable after rewrite: %s %s", u, s)
					}
				}
			}
		}
	})
}
