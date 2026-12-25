package patcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// What winget 1.29 writes to a file: its progress first, on one line, then
// the tables.
const wingetTable = "\r   - \r   \\ \r                                        \r" +
	`Name                                      Id                           Version       Available     Source` + "\r\n" +
	`--------------------------------------------------------------------------------------------------------` + "\r\n" +
	`7-Zip 23.01 (x64)                         7zip.7zip                    23.01         24.07         winget` + "\r\n" +
	`Microsoft Visual C++ 2015-2022 (x64)      Microsoft.VCRedist.2015+.x64 14.38.33130.0 14.40.33810.0 winget` + "\r\n" +
	`Google Chrome                             Google.Chrome                128.0.1       129.0.2       winget` + "\r\n" +
	`Mystery                                   Not.Installed                1.0           2.0           winget` + "\r\n" +
	`4 upgrades available.` + "\r\n" +
	`1 package(s) have version numbers that cannot be determined. Use --include-unknown to see all results.` + "\r\n" +
	"\r\n" +
	`The following packages have an upgrade available, but require explicit targeting for upgrade:` + "\r\n" +
	`Name    Id              Version Available Source` + "\r\n" +
	`------------------------------------------------` + "\r\n" +
	`Discord Discord.Discord 1.0.9   1.0.10    winget` + "\r\n"

var wingetIDs = []string{"7zip.7zip", "Microsoft.VCRedist.2015+.x64", "Google.Chrome", "Discord.Discord", "VideoLAN.VLC"}

func idSet(ids ...string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func showPrograms(list []api.PackageUpdate) string {
	var out []string
	for _, p := range list {
		out = append(out, p.Title+"|"+p.Name+"|"+p.Current+"|"+p.Available)
	}
	return strings.Join(out, "\n")
}

// TestWingetTable reads the table of updates in the forms that different
// versions and languages give it.
func TestWingetTable(t *testing.T) {
	for _, c := range []struct {
		name, out string
		ids       []string
		want      string
	}{
		{"1.29", wingetTable, wingetIDs, "7-Zip 23.01 (x64)|7zip.7zip|23.01|24.07\n" +
			"Microsoft Visual C++ 2015-2022 (x64)|Microsoft.VCRedist.2015+.x64|14.38.33130.0|14.40.33810.0\nGoogle Chrome|Google.Chrome|128.0.1|129.0.2"},
		// Older versions cut names and IDs to fit 120 columns.
		{"cut", `Name                               Id                             Version       Available     Source
------------------------------------------------------------------------------------------------
Microsoft Visual C++ 2015-2022 Re… Microsoft.VCRedist.2015+.x… 14.38.33130.0 14.40.33810.0 winget
Something with two candidates      Google.C…                      1.0           2.0           winget
2 upgrades available.
`, []string{"Microsoft.VCRedist.2015+.x64", "Google.Chrome", "Google.ChromeRemoteDesktop"},
			"Microsoft Visual C++ 2015-2022 Re…|Microsoft.VCRedist.2015+.x64|14.38.33130.0|14.40.33810.0"},
		// German; a version winget can only narrow down; a name that is also
		// the ID; no source.
		{"german", `Name       ID         Version   Verfügbar
-----------------------------------------
Über-Paint paint.net  < 5.0.13  5.1
Foo.Bar    Foo.Bar    1.0       1.1
2 Aktualisierungen verfügbar.

Für die folgenden Pakete ist ein Upgrade verfügbar, sie müssen aber ausdrücklich angegeben werden:
Name  ID       Version Verfügbar
--------------------------------
Slack Slack.S  1       2
`, []string{"paint.net", "Foo.Bar", "Slack.S"}, "Über-Paint|paint.net|< 5.0.13|5.1\nFoo.Bar|Foo.Bar|1.0|1.1"},
		// Characters two columns wide: positions in the header mean nothing.
		{"japanese", "名前                 ID              バージョン 利用可能 ソース\n" +
			"--------------------------------------------------------------\n" +
			"秀丸エディタ (64bit) Hidemaru.Editor 9.35       9.36     winget\n" +
			"1 アップグレードを利用できます。\n" +
			"次のパッケージには使用可能なアップグレードがありますが、明示的なターゲットが必要です：\n" +
			"名前 ID  バージョン 利用可能 ソース\n-----------------------------------\nX    X.Y 1          2        winget\n",
			[]string{"Hidemaru.Editor", "X.Y"}, "秀丸エディタ (64bit)|Hidemaru.Editor|9.35|9.36"},
		{"colors", "\x1b[1mName  Id        Version Available\x1b[0m\n---------------------------------\n\x1b[96mA\x1b[0m     Some.App  1       2\n", []string{"Some.App"}, "A|Some.App|1|2"},
		{"twice", "Name Id Version Available\n-------------------------\nA Some.App 1 2\nA Some.App 1 2\n", []string{"Some.App"}, "A|Some.App|1|2"},
		{"odd ID", "Name Id Version Available\n-------------------------\nA --all.App 1 2\n", []string{"--all.App"}, ""},
		{"no name", "Name Id Version Available\n-------------------------\nSome.App 1 2\n", []string{"Some.App"}, "Some.App|Some.App|1|2"},
		{"nothing", "\r   - \rNo installed package found matching input criteria.\r\n", wingetIDs, ""},
		{"no table", "7zip.7zip 1 2 winget\n", wingetIDs, ""},
		{"empty", "", wingetIDs, ""},
	} {
		if got := showPrograms(upgradeTable([]byte(c.out), idSet(c.ids...))); got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
	}
}

// fakeWinget is a machine with winget: it answers the two questions of a
// scan and "updates" programs.
type fakeWinget struct {
	*fakeWindows
	apps    string // WindowsApps
	vars    map[string]string
	ids     []string
	table   string
	code    int            // of `winget upgrade` without an ID
	results map[string]any // by ID: exit code, or error
	says    map[string]string
	calls   []string
	envs    []string
	boot    string
	now     time.Time
	temps   []string // what TEMP was, while an installer ran
}

// exit is an exit code as Go gives it: on 32-bit Windows, the large ones
// are negative.
func exit(code uint32) int { return int(int32(code)) }

func newFakeWinget(t *testing.T) *fakeWinget {
	f := &fakeWinget{fakeWindows: &fakeWindows{t: t, scan: `{"language":"FullLanguage","updates":[]}`}, vars: map[string]string{}, ids: wingetIDs, table: wingetTable,
		results: map[string]any{}, says: map[string]string{}, boot: "1", now: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)}
	root := t.TempDir()
	f.vars["ProgramFiles"], f.vars["PROCESSOR_ARCHITECTURE"], f.vars["PATH"] = root, "AMD64", "/usr/bin"
	f.apps = filepath.Join(root, "WindowsApps")
	f.install("Microsoft.DesktopAppInstaller_1.29.380.0_x64__8wekyb3d8bbwe", "winget.exe")
	return f
}

func (f *fakeWinget) install(dir, file string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Join(f.apps, dir), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if file != "" {
		if err := os.WriteFile(filepath.Join(f.apps, dir, file), nil, 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fakeWinget) wua(dir string) *Wua {
	env := f.fakeWindows.env()
	env.WorkDir, env.Programs = dir, true
	env.BootID = func() string { return f.boot }
	env.Now = func() time.Time { return f.now }
	env.Getenv = func(n string) string { return f.vars[n] }
	env.With = func(vars ...string) (Runner, StreamRunner) {
		f.envs = vars
		return func(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
				f.calls = append(f.calls, args[0])
				if filepath.Base(name) != "winget.exe" || !strings.HasPrefix(name, f.apps) {
					f.t.Errorf("ran %s", name)
				}
				if args[0] == "upgrade" {
					return []byte(f.table), nil, f.code, nil
				}
				type pkg struct{ PackageIdentifier, Version string }
				var l []pkg
				for _, id := range f.ids {
					l = append(l, pkg{id, "1"})
				}
				b, _ := json.Marshal(map[string]any{"Sources": []any{map[string]any{"Packages": l, "SourceDetails": map[string]string{"Name": "winget"}}}})
				if f.ids != nil {
					if err := os.WriteFile(args[2], b, 0o600); err != nil {
						f.t.Fatal(err)
					}
				}
				return []byte("Some package is not available from any source: X\r\n"), nil, 0, nil
			}, func(_ context.Context, w io.Writer, name string, args ...string) ([]byte, int, error) {
				if got := strings.Join(args[3:], " "); args[0] != "upgrade" || args[1] != "--id" ||
					got != "--exact --source winget --silent --accept-package-agreements --accept-source-agreements --disable-interactivity" {
					f.t.Errorf("ran %v", args)
				}
				id := args[2]
				f.calls = append(f.calls, id)
				temp := strings.TrimPrefix(vars[0], "TEMP=")
				f.temps = append(f.temps, temp)
				if err := os.WriteFile(filepath.Join(temp, "installer.exe"), nil, 0o600); err != nil {
					f.t.Error(err)
				}
				says := "\r   - \r   | \rFound " + id + "\r\n  ██████▒▒▒▒  1.2 MB / 3 MB\r  ██████████  3 MB / 3 MB\r\n" + f.says[id]
				for _, part := range []string{says[:20], says[20:]} { // as it comes
					fmt.Fprint(w, part)
				}
				switch r := f.results[id].(type) {
				case int:
					return []byte(says), r, nil
				case error:
					return []byte(says), -1, r
				}
				return []byte(says), 0, nil
			}
	}
	return &Wua{env: env}
}

func (f *fakeWinget) names(r *api.ScanReport) string {
	var l []string
	for _, p := range r.Packages {
		if p.Channel == api.ChannelPrograms {
			l = append(l, p.Name)
		}
	}
	return strings.Join(l, " ")
}

const allPrograms = "7zip.7zip Google.Chrome Microsoft.VCRedist.2015+.x64"

func TestWingetScan(t *testing.T) {
	f, dir, ctx := newFakeWinget(t), t.TempDir(), context.Background()
	f.install("Microsoft.VCLibs.140.00.UWPDesktop_14.0.33519.0_x64__8wekyb3d8bbwe", "")
	f.install("Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0_x64__8wekyb3d8bbwe", "")
	f.install("Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0_x86__8wekyb3d8bbwe", "")
	r := Scan(ctx, f.wua(dir))
	if r.Error != "" || len(r.ProgramNotes) != 0 || f.names(r) != allPrograms {
		t.Fatalf("scan: %q %v %q", r.Error, r.ProgramNotes, f.names(r))
	}
	if p := r.Packages[0]; p.Repo != "winget" || p.Action != api.ActionUpgrade || p.Security {
		t.Errorf("program: %+v", p)
	}
	if pend, sec := r.Counts(); pend != 0 || sec != 0 || r.Programs() != 3 {
		t.Errorf("counts: %d pending, %d security, %d programs", pend, sec, r.Programs())
	}
	// Its own temporary folder, not the one that every user can write to,
	// and gone when it is done; the C++ runtime for its architecture.
	temp := strings.TrimPrefix(f.envs[0], "TEMP=")
	if !strings.HasPrefix(temp, filepath.Join(dir, "winget")) || f.envs[1] != "TMP="+temp {
		t.Errorf("environment: %v", f.envs)
	}
	if _, err := os.Stat(temp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary folder left behind: %v", err)
	}
	if want := "PATH=" + filepath.Join(f.apps, "Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0_x64__8wekyb3d8bbwe") + string(os.PathListSeparator) + "/usr/bin"; f.envs[2] != want {
		t.Errorf("%s\nwant %s", f.envs[2], want)
	}

	// The list is good for some hours, unless somebody asks.
	f.calls = nil
	f.now = f.now.Add(19 * time.Hour)
	if r := Scan(ctx, f.wua(dir)); f.names(r) != allPrograms || len(f.calls) != 0 {
		t.Errorf("list used again: %q after %v", f.names(r), f.calls)
	}
	w := f.wua(dir)
	w.Fresh()
	if Scan(ctx, w); !slices.Equal(f.calls, []string{"export", "upgrade"}) {
		t.Errorf("fresh scan ran %v", f.calls)
	}
	f.calls = nil
	f.now = f.now.Add(21 * time.Hour)
	if Scan(ctx, f.wua(dir)); len(f.calls) != 2 {
		t.Errorf("next day ran %v", f.calls)
	}
	// Without an answer the last list stays, for a week.
	f.code, f.table = exit(0x8A150045), "\r - \rFailed when opening source(s)\r\n"
	f.now = f.now.Add(24 * time.Hour)
	if r := Scan(ctx, f.wua(dir)); f.names(r) != allPrograms || len(r.ProgramNotes) != 1 ||
		r.ProgramNotes[0] != "winget couldn't look for updates of programs: winget's list of programs can't be opened (0x8A150045)" {
		t.Errorf("source can't be opened: %q %q", f.names(r), r.ProgramNotes)
	}
	f.now = f.now.Add(7 * 24 * time.Hour)
	if r := Scan(ctx, f.wua(dir)); f.names(r) != "" || len(r.ProgramNotes) != 1 || r.Error != "" {
		t.Errorf("a week later: %q %q %q", f.names(r), r.ProgramNotes, r.Error)
	}
	// Nothing to update, and nothing winget knows.
	for _, code := range []int{0, exit(0x8A15002B), exit(0x8A150014)} {
		f.code, f.table = code, "No applicable upgrade found.\r\n"
		w := f.wua(dir)
		w.Fresh()
		if r := Scan(ctx, w); f.names(r) != "" || len(r.ProgramNotes) != 0 {
			t.Errorf("nothing (%d): %q %q", code, f.names(r), r.ProgramNotes)
		}
	}
	// An error nobody has thought of, in its own words.
	f.ids, f.code = nil, 0
	w = f.wua(dir)
	w.Fresh()
	if r := Scan(ctx, w); len(r.ProgramNotes) != 1 || !strings.HasSuffix(r.ProgramNotes[0], "Some package is not available from any source: X (0x00000000)") {
		t.Errorf("no export: %q", r.ProgramNotes)
	}
	// Turned off in agent.yaml.
	f.calls = nil
	w = f.wua(t.TempDir())
	w.env.Programs = false
	if r := Scan(ctx, w); len(f.calls)+len(r.Packages)+len(r.ProgramNotes) != 0 {
		t.Errorf("turned off: ran %v, %+v", f.calls, r)
	}
}

func TestFindWinget(t *testing.T) {
	f := newFakeWinget(t)
	get := func(n string) string { return f.vars[n] }
	base := func() string {
		exe, _, err := findWinget(get)
		if err != nil {
			return err.Error()
		}
		return filepath.Base(filepath.Dir(exe))
	}
	const pub = "__8wekyb3d8bbwe"
	f.install("Microsoft.DesktopAppInstaller_1.9.25200.0_x64"+pub, "winget.exe")
	f.install("Microsoft.DesktopAppInstaller_1.29.380.0_arm64"+pub, "winget.exe")
	f.install("Microsoft.DesktopAppInstaller_1.30.320.0_x64"+pub, "") // only staged
	f.install("Microsoft.DesktopAppInstaller_1.29.380.0_neutral_~_8wekyb3d8bbwe", "")
	f.install("Microsoft.DesktopAppInstaller_9.0.0.0_x64__somebodyelse1", "winget.exe")
	if got := base(); got != "Microsoft.DesktopAppInstaller_1.29.380.0_x64"+pub {
		t.Errorf("x64: %s", got)
	}
	f.vars["PROCESSOR_ARCHITECTURE"] = "ARM64"
	if got := base(); got != "Microsoft.DesktopAppInstaller_1.29.380.0_arm64"+pub {
		t.Errorf("arm64: %s", got)
	}
	// A 32-bit agent on 64-bit Windows.
	f.vars["ProgramW6432"], f.vars["ProgramFiles"] = f.vars["ProgramFiles"], filepath.Join(t.TempDir(), "Program Files (x86)")
	f.vars["PROCESSOR_ARCHITECTURE"], f.vars["PROCESSOR_ARCHITEW6432"] = "x86", "AMD64"
	if got := base(); got != "Microsoft.DesktopAppInstaller_1.29.380.0_x64"+pub {
		t.Errorf("32-bit agent: %s", got)
	}
	delete(f.vars, "ProgramW6432")
	if got := base(); got != errNoWinget.Error() {
		t.Errorf("without WindowsApps: %s", got)
	}
	// Server 2022: said once, and the scan goes on.
	if r := Scan(context.Background(), f.wua(t.TempDir())); r.Error != "" || !slices.Equal(r.ProgramNotes, []string{errNoWinget.Error()}) {
		t.Errorf("scan without winget: %q %q", r.Error, r.ProgramNotes)
	}
}

func TestWingetUpdate(t *testing.T) {
	f, dir, ctx := newFakeWinget(t), t.TempDir(), context.Background()
	w := f.wua(dir)
	latest := Scan(ctx, w)
	f.calls = nil
	f.results["Google.Chrome"] = exit(0x8A150006)
	f.says["Google.Chrome"] = "Starting package install...\r\nInstaller failed with exit code: 1603\r\n"
	f.results["Microsoft.VCRedist.2015+.x64"] = exit(wingetRestart)
	var out strings.Builder
	// Only what the scan listed, whatever is asked for.
	req := PatchRequest{Scope: ScopeAll, Programs: []string{"Google.Chrome", "7zip.7zip", "Evil.Program", "Microsoft.VCRedist.2015+.x64", "--all"}}
	o, err := Patch(ctx, w, latest, req, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if want := []string{"7zip.7zip", "Google.Chrome", "Microsoft.VCRedist.2015+.x64"}; !slices.Equal(f.calls, want) {
		t.Errorf("updated %v, want %v", f.calls, want)
	}
	const failed = "programs not updated: Google Chrome (Installer failed with exit code: 1603 (0x8A150006))"
	if got := SummaryLine(o); got != "2 of 3 programs updated\n"+failed {
		t.Errorf("summary: %s", got)
	}
	for _, s := range []string{"\n7-Zip 23.01 (x64) (7zip.7zip): 23.01 -> 24.07\n  Found 7zip.7zip\n  updated\n", "  updated; Windows needs a restart to finish it\n",
		"  Starting package install...\n  Installer failed with exit code: 1603\n  not updated: Installer failed"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	if strings.ContainsAny(out.String(), "█▒\r") {
		t.Errorf("progress in the output:\n%q", out.String())
	}
	if _, err := os.Stat(f.temps[0]); !errors.Is(err, os.ErrNotExist) || f.temps[0] != f.temps[2] {
		t.Errorf("downloads left behind: %v %v", f.temps, err)
	}

	// The scan after it: 7-Zip is offered again although it was installed,
	// the C++ runtime waits for a restart.
	scan := func() *api.ScanReport {
		f.now = f.now.Add(time.Minute)
		w := f.wua(dir)
		w.Fresh()
		return Scan(ctx, w)
	}
	r := scan()
	if f.names(r) != "Google.Chrome" || len(r.ProgramNotes) != 1 || !strings.HasPrefix(r.ProgramNotes[0], "7-Zip 23.01 (x64) was updated to 24.07 without an error, but winget still offers that.") {
		t.Errorf("after the update: %q %q", f.names(r), r.ProgramNotes)
	}
	if !r.RebootRequired || !slices.Equal(r.RebootReasons, []string{"to finish the update of Microsoft Visual C++ 2015-2022 (x64)"}) {
		t.Errorf("restart: %v %q", r.RebootRequired, r.RebootReasons)
	}
	// Restarted, and the runtime is really updated.
	f.boot = "2"
	whole := f.table
	f.table = strings.Replace(whole, "14.38.33130.0 14.40.33810.0", "14.38.33130.0 14.50.00000.0", 1)
	if r = scan(); r.RebootRequired || f.names(r) != "Google.Chrome Microsoft.VCRedist.2015+.x64" || len(r.ProgramNotes) != 1 {
		t.Errorf("after the restart: %q %q %q", f.names(r), r.ProgramNotes, r.RebootReasons)
	}
	// A newer version of 7-Zip, or a month later.
	f.table = strings.Replace(whole, "23.01         24.07", "23.01         24.08", 1)
	if r = scan(); !strings.Contains(f.names(r), "7zip.7zip") || len(r.ProgramNotes) != 0 {
		t.Errorf("newer version: %q %q", f.names(r), r.ProgramNotes)
	}
	f.table = whole
	if _, err := Patch(ctx, f.wua(dir), scan(), PatchRequest{Scope: ScopePrograms, Programs: []string{"7zip.7zip"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if r = scan(); strings.Contains(f.names(r), "7zip.7zip") {
		t.Errorf("offered at once: %q", f.names(r))
	}
	f.now = f.now.Add(31 * 24 * time.Hour)
	if r = scan(); !strings.Contains(f.names(r), "7zip.7zip") || len(r.ProgramNotes) != 0 {
		t.Errorf("a month later: %q %q", f.names(r), r.ProgramNotes)
	}
	// The record waits for the next list that winget makes.
	f.code = exit(0x8A150107)
	if _, err := Patch(ctx, f.wua(dir), r, PatchRequest{Scope: ScopePrograms, Programs: []string{"7zip.7zip"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if r = scan(); strings.Contains(f.names(r), "7zip.7zip") || !strings.Contains(strings.Join(r.ProgramNotes, " "), "no network connection") {
		t.Errorf("no new list: %q %q", f.names(r), r.ProgramNotes)
	}
	f.code = 0
	if r = scan(); strings.Contains(f.names(r), "7zip.7zip") || len(r.ProgramNotes) != 1 {
		t.Errorf("then a new list: %q %q", f.names(r), r.ProgramNotes)
	}
}

// TestWingetByHand: programs updated alone, where one that fails makes the
// job fail, and those of an approval.
func TestWingetByHand(t *testing.T) {
	f, ctx := newFakeWinget(t), context.Background()
	f.fakeWindows.scan = wuaSample
	f.fakeWindows.install = `{"language":"FullLanguage","items":[]}`
	w := f.wua(t.TempDir())
	latest := Scan(ctx, w)
	f.calls = nil
	f.results["7zip.7zip"] = exit(0x8A150101)
	o, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopePrograms, Programs: []string{"7zip.7zip", "Google.Chrome"}}, io.Discard)
	if err == nil || err.Error() != "1 of 2 programs were not updated: 7-Zip 23.01 (x64) (the program is open (0x8A150101))" || len(o.Transaction) != 0 {
		t.Errorf("by hand: %v", err)
	}
	if !slices.Equal(f.calls, []string{"7zip.7zip", "Google.Chrome"}) || f.fakeWindows.ids != nil {
		t.Errorf("by hand: %v and updates %v", f.calls, f.fakeWindows.ids)
	}
	// Nothing left of what was asked for.
	var out strings.Builder
	f.calls = nil
	if o, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopePrograms, Programs: []string{"VideoLAN.VLC"}}, &out); err != nil || SummaryLine(o) != "nothing to patch" || len(f.calls) != 0 {
		t.Errorf("no update: %v %v", err, f.calls)
	}
	// An approval holds for the program, not for its version, and has
	// Windows updates too.
	delete(f.results, "7zip.7zip")
	approved := []api.PackageUpdate{
		{Name: "KB5070001", Available: "bbbbbbbb-2222-4222-8222-222222222222.200", Action: api.ActionUpgrade, Channel: api.ChannelUpdate},
		{Name: "7zip.7zip", Available: "24.00", Action: api.ActionUpgrade, Channel: api.ChannelPrograms},
		{Name: "Gone.Meanwhile", Available: "1", Action: api.ActionUpgrade, Channel: api.ChannelPrograms}}
	out.Reset()
	o, err = Patch(ctx, w, latest, PatchRequest{Approved: approved}, &out)
	if err != nil || SummaryLine(o) != "1 upgraded, 1 of 1 programs updated" || !slices.Equal(f.calls, []string{"7zip.7zip"}) ||
		!slices.Equal(f.fakeWindows.ids, []string{"bbbbbbbb-2222-4222-8222-222222222222"}) || strings.Contains(out.String(), "no longer pending") {
		t.Errorf("approval: %v, %v, %v\n%s", err, f.calls, f.fakeWindows.ids, out.String())
	}
	// Only a program in it.
	f.calls, f.fakeWindows.ids = nil, nil
	if o, err = Patch(ctx, w, latest, PatchRequest{Approved: approved[1:]}, io.Discard); err != nil || len(f.calls) != 1 || f.fakeWindows.ids != nil {
		t.Errorf("approval of a program: %v, %v, %v", err, f.calls, f.fakeWindows.ids)
	}
	// Windows Update changed since the approval: nothing is installed.
	f.calls = nil
	approved[0].Available = "bbbbbbbb-2222-4222-8222-222222222222.199"
	var ref *Refusal
	if _, err = Patch(ctx, w, latest, PatchRequest{Approved: approved}, io.Discard); !errors.As(err, &ref) || len(f.calls) != 0 {
		t.Errorf("changed since the approval: %v, %v", err, f.calls)
	}
	// A dry run names them.
	out.Reset()
	if _, err = Patch(ctx, w, latest, PatchRequest{Scope: ScopeAll, Programs: []string{"7zip.7zip"}, DryRun: true}, &out); err != nil || len(f.calls) != 0 ||
		!strings.Contains(out.String(), "Programs to update with winget (1):\n  7-Zip 23.01 (x64) (7zip.7zip) 23.01 -> 24.07\n") {
		t.Errorf("dry run: %v, %v\n%s", err, f.calls, out.String())
	}
	// Windows updates that failed don't keep programs from being updated.
	f.fakeWindows.install = `{"language":"FullLanguage","items":[{"title":"A","result":4}]}`
	o, err = Patch(ctx, w, latest, PatchRequest{Scope: ScopeAll, Programs: []string{"7zip.7zip"}}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "updates did not install") || len(f.calls) != 1 || len(o.Programs) != 1 {
		t.Errorf("failed Windows update: %v, %v", err, f.calls)
	}
}

// TestWingetStops: an installer that doesn't end is left alone, with its
// files, and nothing is started after it.
func TestWingetStops(t *testing.T) {
	f, dir, ctx := newFakeWinget(t), t.TempDir(), context.Background()
	w := f.wua(dir)
	latest := Scan(ctx, w)
	f.calls = nil
	f.results["7zip.7zip"] = &command.LeftRunning{Name: "winget.exe", PID: 4711, Why: "the time limit was reached"}
	all := PatchRequest{Scope: ScopeAll, Programs: strings.Fields(allPrograms)}
	o, err := Patch(ctx, w, latest, all, io.Discard)
	if err != nil || !slices.Equal(f.calls, []string{"7zip.7zip"}) || len(o.NotUpdated) != 3 ||
		!strings.Contains(o.NotUpdated[0], "(process 4711) was left running") || !strings.HasSuffix(o.NotUpdated[2], "(not started, because the installer before it still runs)") {
		t.Errorf("left running: %v %v %q", err, f.calls, o.NotUpdated)
	}
	if _, err := os.Stat(filepath.Join(f.temps[0], "installer.exe")); err != nil {
		t.Errorf("its files are gone: %v", err)
	}
	// They go some days later.
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(f.temps[0], old, old); err != nil {
		t.Fatal(err)
	}
	w = f.wua(dir)
	w.Fresh()
	Scan(ctx, w)
	if _, err := os.Stat(f.temps[0]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its files are still there: %v", err)
	}
	// The job was stopped.
	f.calls = nil
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if left := w.UpdatePrograms(ended, latest.Packages, io.Discard); len(left) != 3 || len(f.calls) != 0 || !strings.HasSuffix(left[0], "(the job was stopped)") {
		t.Errorf("stopped: %q %v", left, f.calls)
	}
	// winget was removed since the scan, or turned off.
	if err := os.RemoveAll(f.apps); err != nil {
		t.Fatal(err)
	}
	if left := w.UpdatePrograms(ctx, latest.Packages, io.Discard); len(left) != 3 || !strings.Contains(left[1], "winget isn't installed here") {
		t.Errorf("no winget: %q", left)
	}
	w.env.Programs = false
	if left := w.UpdatePrograms(ctx, latest.Packages, io.Discard); len(left) != 3 || !strings.Contains(left[1], "program_updates") {
		t.Errorf("turned off: %q", left)
	}
	// Nothing that fits: not offered again, and it says why.
	f = newFakeWinget(t)
	f.results["7zip.7zip"] = exit(wingetNoUpdate)
	w = f.wua(dir)
	w.Fresh()
	if o, err := Patch(ctx, w, Scan(ctx, w), all, io.Discard); err != nil || len(o.NotUpdated) != 0 {
		t.Fatalf("no update that fits: %v %q", err, o.NotUpdated)
	}
	f.now = f.now.Add(time.Minute)
	w = f.wua(dir)
	w.Fresh()
	if r := Scan(ctx, w); strings.Contains(f.names(r), "7zip.7zip") || !strings.Contains(strings.Join(r.ProgramNotes, " "), "has no installer for it that fits this machine") {
		t.Errorf("no update that fits: %q %q", f.names(r), r.ProgramNotes)
	}
}
