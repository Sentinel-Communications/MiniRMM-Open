package relup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

var (
	bookworm = api.Release{Distro: "debian", Version: "12", Codename: "bookworm"}
	trixie   = api.Release{Distro: "debian", Version: "13", Codename: "trixie"}
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const listFile = `# main archive
deb http://deb.debian.org/debian bookworm main contrib non-free-firmware
deb http://deb.debian.org/debian bookworm-updates main
deb [arch=amd64] http://security.debian.org/debian-security bookworm-security main # sec
deb-src http://mirror.example.net/debian bookworm main
`

const deb822File = `# third-party
Types: deb
URIs: https://repo.example.com/apt
Suites: bookworm
Components: main
Signed-By: /usr/share/keyrings/example.gpg
`

const goneFile = `deb https://gone.example.org/debian bookworm stable
`

const flatFile = `deb [signed-by=/k.gpg] https://flat.example.org/repo/ ./
deb https://nocode.example.org/apt stable main
`

func TestPlanAndRewrite(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/apt/sources.list":                   listFile,
		"etc/apt/sources.list.d/example.sources": deb822File,
		"etc/apt/sources.list.d/gone.list":       goneFile,
		"etc/apt/sources.list.d/flat.list":       flatFile,
		"etc/apt/sources.list.d/notes.txt":       "ignored",
		"etc/apt/sources.list.d/debian.sources":  "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main\n\nTypes: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm-backports\nComponents: main\nEnabled: no\n",
	})
	entries, err := ReadEntries(root)
	if err != nil {
		t.Fatal(err)
	}
	has := func(uri, suite string) (bool, error) {
		switch uri {
		case "https://repo.example.com/apt":
			return suite == "trixie", nil
		case "https://gone.example.org/debian":
			return false, nil
		}
		return false, errors.New("unexpected check " + uri)
	}
	plans := Plan(entries, bookworm, trixie, has)
	got := map[string]string{}
	for _, p := range plans {
		got[p.URI+" "+p.Suite] = p.Action + " " + p.NewSuite
	}
	want := map[string]string{
		"http://deb.debian.org/debian bookworm":                        "switch trixie",
		"http://deb.debian.org/debian bookworm-updates":                "switch trixie-updates",
		"http://security.debian.org/debian-security bookworm-security": "switch trixie-security",
		"http://mirror.example.net/debian bookworm":                    "switch trixie",
		"https://repo.example.com/apt bookworm":                        "switch trixie",
		"https://gone.example.org/debian bookworm":                     "disable ",
		"https://flat.example.org/repo/ ./":                            "keep ",
		"https://nocode.example.org/apt stable":                        "keep ",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["http://deb.debian.org/debian bookworm-backports"]; ok {
		t.Error("a disabled deb822 stanza was planned")
	}

	files, err := Rewrite(root, plans, bookworm, trixie)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["etc/apt/sources.list.d/flat.list"]; ok {
		t.Error("flat.list changed")
	}
	sl := files["etc/apt/sources.list"]
	for _, w := range []string{
		"# main archive\n",
		"deb http://deb.debian.org/debian trixie main contrib non-free-firmware\n",
		"deb http://deb.debian.org/debian trixie-updates main\n",
		"deb [arch=amd64] http://security.debian.org/debian-security trixie-security main # sec\n",
		"deb-src http://mirror.example.net/debian trixie main\n",
	} {
		if !strings.Contains(sl, w) {
			t.Errorf("sources.list lacks %q:\n%s", w, sl)
		}
	}
	if !strings.Contains(files["etc/apt/sources.list.d/example.sources"], "Suites: trixie\n") ||
		!strings.Contains(files["etc/apt/sources.list.d/example.sources"], "Signed-By: /usr/share/keyrings/example.gpg") {
		t.Errorf("example.sources:\n%s", files["etc/apt/sources.list.d/example.sources"])
	}
	g := files["etc/apt/sources.list.d/gone.list"]
	if !strings.HasPrefix(g, DisabledMarker) || !strings.Contains(g, "deb https://gone.example.org/debian bookworm stable") {
		t.Errorf("gone.list: %q", g)
	}
	d := files["etc/apt/sources.list.d/debian.sources"]
	if !strings.Contains(d, "Suites: trixie trixie-updates\n") || !strings.Contains(d, "Suites: bookworm-backports\n") || !strings.Contains(d, "Enabled: no") {
		t.Errorf("debian.sources:\n%s", d)
	}
	// The rewritten tree plans nothing more to switch.
	root2 := writeTree(t, files)
	e2, _ := ReadEntries(root2)
	for _, p := range Plan(e2, trixie, api.Release{Distro: "debian", Version: "14", Codename: "forky"}, func(string, string) (bool, error) { return true, nil }) {
		if p.URI == "https://gone.example.org/debian" {
			t.Error("disabled entry still read")
		}
	}
}

func TestBullseyeFirmware(t *testing.T) {
	bullseye := api.Release{Distro: "debian", Version: "11", Codename: "bullseye"}
	root := writeTree(t, map[string]string{"etc/apt/sources.list": "deb http://deb.debian.org/debian bullseye main contrib non-free\n"})
	e, _ := ReadEntries(root)
	files, _ := Rewrite(root, Plan(e, bullseye, bookworm, nil), bullseye, bookworm)
	if files["etc/apt/sources.list"] != "deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware\n" {
		t.Errorf("%q", files["etc/apt/sources.list"])
	}
}

func TestSwitchSuite(t *testing.T) {
	for in, want := range map[string]string{"bookworm": "trixie", "bookworm-security": "trixie-security", "bookworm/updates": "trixie/updates", "stable": "", "bookwormish": ""} {
		got, ok := switchSuite(in, "bookworm", "trixie")
		if (want == "") == ok || (ok && got != want) {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
}

func TestUbuntuPlanKeepsAll(t *testing.T) {
	noble := api.Release{Distro: "ubuntu", Version: "24.04", Codename: "noble"}
	root := writeTree(t, map[string]string{"etc/apt/sources.list.d/ubuntu.sources": "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble noble-updates\nComponents: main\n"})
	e, _ := ReadEntries(root)
	_, to, _ := api.NextRelease("ubuntu", "24.04")
	for _, p := range Plan(e, noble, to, nil) {
		if p.Action != api.SourceUbuntu || !p.Official {
			t.Errorf("%+v", p)
		}
	}
}
