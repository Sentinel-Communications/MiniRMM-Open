package patcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// A scan result as wua_scan.ps1 writes it on Windows 11 (shortened), with
// a German classification name to show the IDs, not the names, decide.
const wuaSample = `{"language":"FullLanguage","error":"","hresult":"",
"reboot":{"wua":false,"cbs":true,"wu":false},
"policy":{"wuServer":"","useWUServer":null,"noAutoUpdate":null,"auOptions":null,"deferQualityDays":null,"deferFeatureDays":null,"pauseQuality":"","mdm":[]},
"updates":[
 {"id":"aaaaaaaa-1111-4111-8111-111111111111","rev":1,"title":"2026-12 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5071234)","kbs":["5071234"],"severity":"Critical",
  "categories":[{"id":"0FA1201D-4330-4FA8-8AE9-B877473B6441","name":"Sicherheitsupdates","type":"UpdateClassification"},{"id":"x","name":"Windows 11","type":"Product"}],
  "type":1,"hidden":false,"browseOnly":false,"downloaded":true,"size":812000000,"reboot":1},
 {"id":"bbbbbbbb-2222-4222-8222-222222222222","rev":200,"title":"2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5070001)","kbs":["5070001"],"severity":"",
  "categories":[{"id":"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83","name":"Updates","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":false,"downloaded":false,"size":70000000,"reboot":0},
 {"id":"cccccccc-3333-4333-8333-333333333333","rev":1,"title":"Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.441.1.0)","kbs":["2267602"],"severity":"",
  "categories":[{"id":"e0789628-ce08-4437-be74-2495b842f43b","name":"Definition Updates","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":false,"downloaded":false,"size":95000000,"reboot":0},
 {"id":"dddddddd-4444-4444-8444-444444444444","rev":1,"title":"Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.441.2.0)","kbs":["KB2267602"],"severity":"",
  "categories":[{"id":"e0789628-ce08-4437-be74-2495b842f43b","name":"Definition Updates","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":false,"downloaded":false,"size":1000000,"reboot":0},
 {"id":"eeeeeeee-5555-4555-8555-555555555555","rev":1,"title":"Red Hat, Inc. - Net - 100.100.104.27900","kbs":[],"severity":"",
  "categories":[{"id":"ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0","name":"Drivers","type":"UpdateClassification"}],"type":2,"hidden":false,"browseOnly":false,"downloaded":false,"size":300000,"reboot":0},
 {"id":"ffffffff-6666-4666-8666-666666666666","rev":1,"title":"2026-12 Cumulative Update Preview for Windows 11 Version 25H2 (KB5072222)","kbs":["5072222"],"severity":"",
  "categories":[{"id":"cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83","name":"Updates","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":true,"downloaded":false,"size":800000000,"reboot":1},
 {"id":"88888888-8888-4888-8888-888888888888","rev":1,"title":"2026-12 .NET Framework Security Update (KB5068888)","kbs":["5068888"],"severity":"Important",
  "categories":[{"id":"0fa1201d-4330-4fa8-8ae9-b877473b6441","name":"Security Updates","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":false,"downloaded":true,"size":1,"reboot":1,"installedPendingReboot":true},
 {"id":"99999999-7777-4777-8777-777777777777","rev":3,"title":"Some hidden update (KB5069999)","kbs":["5069999"],"severity":"Important",
  "categories":[{"id":"0fa1201d-4330-4fa8-8ae9-b877473b6441","name":"Security Updates","type":"UpdateClassification"}],"type":1,"hidden":true,"browseOnly":false,"downloaded":false,"size":1,"reboot":0}
]}`

// fakePowerShell writes body to the script's -Out file, as the real script
// would, and records how it was called.
func fakePowerShell(t *testing.T, body string, calls *[]string) Env {
	return Env{Run: func(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		for i, a := range args {
			if a == "-Out" && i+1 < len(args) && body != "" {
				if err := os.WriteFile(args[i+1], []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		return nil, []byte("boom"), 1, nil
	}, WorkDir: t.TempDir()}
}

func TestWuaScan(t *testing.T) {
	var calls []string
	env := fakePowerShell(t, "\ufeff"+wuaSample, &calls)
	w := &Wua{env: env}
	r := Scan(context.Background(), w)
	if r.Error != "" || r.Manager != "wua" || !r.SecurityKnown {
		t.Fatalf("scan: %+v", r)
	}
	if len(calls) != 1 { // the reboot check reuses the scan
		t.Fatalf("PowerShell runs: %d", len(calls))
	}
	if c := calls[0]; !strings.Contains(c, filepath.Join("System32", "WindowsPowerShell", "v1.0", "powershell.exe")) ||
		!strings.Contains(c, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ") || strings.Contains(c, "EncodedCommand") {
		t.Errorf("command: %s", c)
	}
	if b, err := os.ReadFile(filepath.Join(env.WorkDir, "wua", "scan.ps1")); err != nil || !strings.Contains(string(b), "Microsoft.Update.Session") {
		t.Errorf("script not written: %v", err)
	}
	by := map[string]api.PackageUpdate{}
	for _, p := range r.Packages {
		by[p.Name] = p
	}
	want := map[string]string{
		"KB5071234":          api.ChannelSecurity, // by classification ID, whatever the language
		"KB5070001":          api.ChannelUpdate,
		"KB2267602":          api.ChannelDefinitions,
		"KB2267602-dddddddd": api.ChannelDefinitions, // a second update with the same KB
		"eeeeeeee":           api.ChannelOptional,    // a driver has no KB
		"KB5072222":          api.ChannelOptional,    // preview (browse-only)
	}
	if len(by) != len(want) {
		t.Errorf("packages: %v", r.Packages)
	}
	for n, ch := range want {
		if by[n].Channel != ch {
			t.Errorf("%s: channel %q, want %q", n, by[n].Channel, ch)
		}
	}
	cu := by["KB5071234"]
	if !cu.Security || cu.Available != "aaaaaaaa-1111-4111-8111-111111111111.1" || cu.Size != 812000000 || !strings.Contains(cu.Title, "Cumulative Update") || cu.Repo != "Sicherheitsupdates" {
		t.Errorf("cumulative update: %+v", cu)
	}
	if r.Packages[0].Name != "KB5071234" {
		t.Errorf("security first: %v", r.Packages[0].Name)
	}
	if len(r.Held) != 1 || r.Held[0] != "KB5069999" {
		t.Errorf("hidden: %v", r.Held)
	}
	// Pending counts security and other updates, not optional ones or
	// Defender definitions.
	if p, s := r.Counts(); p != 2 || s != 1 || r.Optional() != 2 {
		t.Errorf("counts: pending %d security %d optional %d", p, s, r.Optional())
	}
	// An update Windows installed that a restart finishes is not pending
	// (the search still lists it): it is a reboot reason.
	if !r.RebootRequired || len(r.RebootReasons) != 2 || !strings.Contains(r.RebootReasons[0], "Component Based Servicing") ||
		r.RebootReasons[1] != "installed, finished by a restart: KB5068888" {
		t.Errorf("reboot: %v %v", r.RebootRequired, r.RebootReasons)
	}
	if len(r.Notes) != 0 {
		t.Errorf("notes without policy: %v", r.Notes)
	}
}

func TestWuaFailures(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"restricted PowerShell", `{"language":"ConstrainedLanguage"}`, "PowerShell is restricted on this host (ConstrainedLanguage"},
		{"offline", `{"language":"FullLanguage","error":"Exception from HRESULT: 0x8024402C","hresult":"0x8024402C"}`, "can't reach its server"},
		{"no output", ``, "gave no result (exit 1): boom"},
		{"garbage", `not json`, "not valid"},
	} {
		var calls []string
		r := Scan(context.Background(), &Wua{env: fakePowerShell(t, c.body, &calls)})
		if !strings.Contains(r.Error, c.want) {
			t.Errorf("%s: %q", c.name, r.Error)
		}
	}
}

func TestWuaNotes(t *testing.T) {
	one, thirty, three := 1, 30, 3
	n := wuaPolicy{WUServer: "http://wsus.lan:8530", UseWUServer: &one, DeferQualityDays: &thirty, AUOptions: &three,
		MDM: []string{"AllowAutoUpdate", "ActiveHoursStart"}}.notes(false)
	got := strings.Join(n, "\n")
	for _, w := range []string{"WSUS (http://wsus.lan:8530)", "defers quality updates by 30 days", "download, notify before install", "MDM (Intune or similar): ActiveHoursStart, AllowAutoUpdate"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
	// A WSUS address without UseWUServer is not in use.
	if n := (wuaPolicy{WUServer: "http://old"}).notes(false); len(n) != 0 {
		t.Errorf("unused WSUS: %v", n)
	}
}

func FuzzParseWua(f *testing.F) {
	f.Add([]byte(wuaSample))
	f.Add([]byte(`{"updates":[{"id":"x","kbs":[""],"categories":[{}]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if o, err := parseWua(b); err == nil {
			_, _ = o.result()
			_ = o.reboot()
		}
	})
}

// fakeWindows answers the scan script with scan and the install script
// with install, and records the update IDs it was asked to install.
type fakeWindows struct {
	t       *testing.T
	scan    string
	install string
	ids     []string
	stream  int
}

func (f *fakeWindows) env() Env {
	writeOut := func(args []string, body string) {
		for i, a := range args {
			if a == "-Out" && body != "" {
				if err := os.WriteFile(args[i+1], []byte(body), 0o600); err != nil {
					f.t.Fatal(err)
				}
			}
			if a == "-Ids" {
				b, _ := os.ReadFile(args[i+1])
				f.ids = strings.Fields(string(b))
			}
		}
	}
	return Env{
		Run: func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
			writeOut(args, f.scan)
			return nil, nil, 0, nil
		},
		Stream: func(_ context.Context, w io.Writer, _ string, args ...string) ([]byte, int, error) {
			f.stream++
			if !strings.HasSuffix(args[5], "install.ps1") {
				f.t.Errorf("stream ran %v", args)
			}
			fmt.Fprintln(w, "Installing 2 updates...")
			writeOut(args, f.install)
			return nil, 0, nil
		},
		WorkDir: f.t.TempDir(),
	}
}

func TestWuaPatch(t *testing.T) {
	f := &fakeWindows{t: t, scan: wuaSample, install: `{"language":"FullLanguage","error":"","download":2,"install":2,"reboot":true,
		"items":[{"id":"aaaaaaaa-1111-4111-8111-111111111111","title":"2026-12 Cumulative Update","result":2,"hresult":"","phase":"install"},
		{"id":"bbbbbbbb-2222-4222-8222-222222222222","title":".NET update","result":2,"hresult":"","phase":"install"}]}`}
	w := &Wua{env: f.env()}
	ctx := context.Background()
	latest := Scan(ctx, w)
	var out strings.Builder
	o, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopeAll}, &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	// "all" is security and update: no drivers, previews or definitions;
	// the install script gets update IDs, not KB numbers.
	want := "aaaaaaaa-1111-4111-8111-111111111111 bbbbbbbb-2222-4222-8222-222222222222"
	if strings.Join(f.ids, " ") != want || len(o.Transaction) != 2 {
		t.Fatalf("installed %v, transaction %v", f.ids, o.Transaction)
	}
	for _, s := range []string{"KB5071234  2026-12 Cumulative Update for Windows 11", "installed              2026-12 Cumulative Update", "Windows needs a restart"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	// Security only.
	f.ids = nil
	if _, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopeSecurity}, &out); err != nil || strings.Join(f.ids, " ") != "aaaaaaaa-1111-4111-8111-111111111111" {
		t.Fatalf("security: %v %v", f.ids, err)
	}
	// An approval names the exact revision: a re-released update needs
	// approval again, and nothing is installed.
	f.ids, f.stream = nil, 0
	approved := []api.PackageUpdate{{Name: "KB5071234", Available: "aaaaaaaa-1111-4111-8111-111111111111.0", Action: api.ActionUpgrade}}
	_, err = Patch(ctx, w, latest, PatchRequest{Approved: approved}, &out)
	var ref *Refusal
	if !errors.As(err, &ref) || !ref.NeedsReapproval || f.stream != 0 {
		t.Fatalf("re-released: %v, ran install %d times", err, f.stream)
	}
}

func TestWuaInstallFailures(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"one failed", `{"language":"FullLanguage","items":[{"title":"A","result":2},{"title":"B","result":4,"hresult":"0x80070422","phase":"install"}]}`, "1 of 2 updates did not install"},
		{"download failed", `{"language":"FullLanguage","items":[{"title":"A","result":4,"phase":"download"}]}`, "1 of 1 updates did not install"},
		{"busy", `{"language":"FullLanguage","error":"another installation is in progress","hresult":"0x80131500"}`, "another installation is in progress"},
		{"restricted", `{"language":"ConstrainedLanguage"}`, "PowerShell is restricted"},
		{"no result", ``, "gave no result"},
	} {
		f := &fakeWindows{t: t, install: c.body}
		var out strings.Builder
		err := (&Wua{env: f.env()}).Apply(context.Background(), []string{"aaaaaaaa-1111-4111-8111-111111111111"}, false, &out)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// IDs are checked before anything runs.
	f := &fakeWindows{t: t}
	if err := (&Wua{env: f.env()}).Apply(context.Background(), []string{"-Command evil"}, false, io.Discard); err == nil || f.stream != 0 {
		t.Errorf("bad id: %v", err)
	}
}

func TestWuaControlNotes(t *testing.T) {
	body := strings.Replace(wuaSample, `"auOptions":null`, `"auOptions":3`, 1)
	var calls []string
	env := fakePowerShell(t, body, &calls)
	// MiniRMM set AUOptions itself: no note.
	env.WUControl = func() (bool, string) { return true, "" }
	if r := Scan(context.Background(), &Wua{env: env}); len(r.Notes) != 0 {
		t.Errorf("controlled: %v", r.Notes)
	}
	// Changed after MiniRMM set it: the conflict comes first.
	env.WUControl = func() (bool, string) { return false, "changed by Group Policy" }
	if r := Scan(context.Background(), &Wua{env: env}); len(r.Notes) != 2 || r.Notes[0] != "changed by Group Policy" {
		t.Errorf("conflict: %v", r.Notes)
	}
}

func TestWuaInstallPendingRestart(t *testing.T) {
	f := &fakeWindows{t: t, install: `{"language":"FullLanguage","reboot":true,"items":[{"title":".NET update","result":2,"phase":"pending-restart"}]}`}
	var out strings.Builder
	if err := (&Wua{env: f.env()}).Apply(context.Background(), []string{"bbbbbbbb-2222-4222-8222-222222222222"}, false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already installed      .NET update") || !strings.Contains(out.String(), "needs a restart") {
		t.Errorf("output:\n%s", out.String())
	}
}

// TestWuaInstallScriptTicker: the progress ticker starts only after the
// restricted-PowerShell check (a runspace can't be made there), and every
// way out of the script after that stops it first.
func TestWuaInstallScriptTicker(t *testing.T) {
	s := strings.ReplaceAll(string(wuaInstallScript), "\r\n", "\n")
	lang, start := strings.Index(s, "if ($result.language -ne 'FullLanguage')"), strings.Index(s, "$ticker.BeginInvoke()")
	if lang < 0 || start < 0 || start < lang {
		t.Fatal("the ticker must start after the language check")
	}
	rest := s[start:]
	if n, m := strings.Count(rest, "exit "), strings.Count(rest, "Stop-Ticker\n        Write-Result\n        exit "); n != m {
		t.Errorf("%d exits after the ticker starts, %d stop it first", n, m)
	}
	if !strings.HasSuffix(s, "Stop-Ticker\nWrite-Result\n") {
		t.Error("the script must stop the ticker at the end")
	}
	for _, p := range []string{"Set-Phase 'downloading'", "Set-Phase 'installing'", "Get-DeliveryOptimizationStatus"} {
		if !strings.Contains(s, p) {
			t.Errorf("missing %q", p)
		}
	}
}

// TestWuaScopeOptional: scope optional adds drivers and previews to "all",
// never Defender definitions; an approval can't carry definitions either.
func TestWuaScopeOptional(t *testing.T) {
	f := &fakeWindows{t: t, scan: wuaSample, install: `{"language":"FullLanguage","items":[]}`}
	w := &Wua{env: f.env()}
	ctx := context.Background()
	latest := Scan(ctx, w)
	if _, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopeOptional}, io.Discard); err != nil {
		t.Fatal(err)
	}
	want := "aaaaaaaa-1111-4111-8111-111111111111 bbbbbbbb-2222-4222-8222-222222222222 eeeeeeee-5555-4555-8555-555555555555 ffffffff-6666-4666-8666-666666666666"
	got := append([]string(nil), f.ids...)
	sort.Strings(got)
	if strings.Join(got, " ") != want {
		t.Errorf("optional installs %v", got)
	}
	f.ids = nil
	approved := []api.PackageUpdate{{Name: "KB2267602", Available: "cccccccc-3333-4333-8333-333333333333.1", Action: api.ActionUpgrade, Channel: api.ChannelDefinitions}}
	if _, err := Patch(ctx, w, latest, PatchRequest{Approved: approved}, io.Discard); err != nil || f.ids != nil {
		t.Errorf("approved definitions installed: %v %v", f.ids, err)
	}
}

// TestWuaKinds: optional updates say what they are, and a job can add some
// kinds to its scope.
func TestWuaKinds(t *testing.T) {
	const upgrade = "77777777-7777-4777-8777-777777777777"
	f := &fakeWindows{t: t, install: `{"language":"FullLanguage","items":[]}`, scan: strings.Replace(wuaSample, `"updates":[`, `"updates":[
 {"id":"`+upgrade+`","rev":1,"title":"Windows 11, version 26H2","kbs":["5069999"],"severity":"",
  "categories":[{"id":"3689BDC8-B205-4AF4-8D4A-A63924C5E9D5","name":"Upgrades","type":"UpdateClassification"}],"type":1,"hidden":false,"browseOnly":false,"downloaded":false,"size":4000000000,"reboot":1},`, 1)}
	w := &Wua{env: f.env()}
	ctx := context.Background()
	latest := Scan(ctx, w)
	got := map[string]string{}
	for _, p := range latest.Packages {
		if p.Kind != "" {
			got[p.Name] = p.Kind
		}
	}
	if want := map[string]string{"KB5069999": api.KindFeature, "eeeeeeee": api.KindDriver, "KB5072222": api.KindOther}; !maps.Equal(got, want) {
		t.Fatalf("kinds %v, want %v", got, want)
	}
	const security, normal, driver, preview = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222",
		"eeeeeeee-5555-4555-8555-555555555555", "ffffffff-6666-4666-8666-666666666666"
	for _, c := range []struct {
		scope, extras string
		want          []string
	}{
		{ScopeAll, "", []string{security, normal}},
		{ScopeAll, "driver", []string{security, normal, driver}},
		{ScopeSecurity, "driver,other", []string{security, driver, preview}}, // whatever the scope
		{ScopeAll, "feature", []string{upgrade, security, normal}},
		{ScopeOptional, "", []string{upgrade, security, normal, driver, preview}},
	} {
		f.ids = nil
		if _, err := Patch(ctx, w, latest, PatchRequest{Scope: c.scope, Extras: strings.Split(c.extras, ",")}, io.Discard); err != nil {
			t.Fatal(err)
		}
		slices.Sort(f.ids)
		slices.Sort(c.want)
		if !slices.Equal(f.ids, c.want) {
			t.Errorf("scope %s with %q installs %v, want %v", c.scope, c.extras, f.ids, c.want)
		}
	}
	// An older agent's scan has no kinds: nothing extra is installed.
	for i := range latest.Packages {
		latest.Packages[i].Kind = ""
	}
	f.ids = nil
	if _, err := Patch(ctx, w, latest, PatchRequest{Scope: ScopeSecurity, Extras: []string{"driver", "", "other"}}, io.Discard); err != nil || !slices.Equal(f.ids, []string{security}) {
		t.Errorf("without kinds: %v %v", f.ids, err)
	}
}

// TestWuaUndoneByRestart: an update that installed and needed a restart,
// and is offered again after it, is reported; one that finished is not.
func TestWuaUndoneByRestart(t *testing.T) {
	a, b := "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
	f := &fakeWindows{t: t, scan: strings.Replace(wuaSample, `"hresult":"",`, `"hresult":"","build":"26200.9974",`, 1),
		install: `{"language":"FullLanguage","download":2,"install":2,"reboot":true,"items":[
		{"id":"` + a + `","rev":1,"title":"Cumulative","result":2,"phase":"install","reboot":true},
		{"id":"` + b + `","rev":200,"title":".NET","result":2,"phase":"install","reboot":true}]}`}
	boot := "1"
	env := f.env()
	env.BootID = func() string { return boot }
	w := &Wua{env: env}
	ctx := context.Background()
	if err := w.Apply(ctx, []string{a, b}, false, io.Discard); err != nil {
		t.Fatal(err)
	}
	listed := f.scan
	if n := Scan(ctx, w).Notes; len(n) != 0 {
		t.Fatalf("before the restart: %v", n)
	}
	// After it .NET is done, the cumulative update is back. A new Wua: the
	// agent restarted too. The note stays on later scans.
	boot = "2"
	f.scan = strings.Replace(listed, b, "bbbbbbbb-0000-4222-8222-222222222222", 1)
	for i := 0; i < 2; i++ {
		n := Scan(ctx, &Wua{env: env}).Notes
		if len(n) != 1 || !strings.Contains(n[0], "KB5071234 was installed, but Windows undid it during the restart") || !strings.Contains(n[0], "build 26200.9974") {
			t.Fatalf("after the restart: %v", n)
		}
	}
	// A failed search forgets nothing; a later success ends it.
	f.scan = `{"language":"FullLanguage","error":"offline","hresult":"0x8024402C"}`
	Scan(ctx, w)
	if l := loadAwaiting(filepath.Join(env.WorkDir, "wua")); len(l) != 1 || l[0].ID != a {
		t.Fatalf("record after a failed search: %+v", l)
	}
	f.scan = `{"language":"FullLanguage","updates":[]}`
	if n := Scan(ctx, w).Notes; len(n) != 0 {
		t.Errorf("installed at last: %v", n)
	}
	if l := loadAwaiting(filepath.Join(env.WorkDir, "wua")); len(l) != 0 {
		t.Errorf("record kept: %+v", l)
	}
}

// TestWuaHistoryNotes: what Windows' own history says about a pending
// update (the KB5143579 case: installed, undone, then 0x8007139F).
func TestWuaHistoryNotes(t *testing.T) {
	before, after := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC), time.Date(2026, 12, 14, 13, 31, 0, 0, time.UTC)
	ok := wuaHistory{Date: "2026-12-14 13:30", Op: 1, Result: 2}
	bad := wuaHistory{Date: "2026-12-14 15:04", Op: 1, Result: 4, HResult: "0x8007139F"}
	gone := wuaHistory{Date: "2026-12-14 14:00", Op: 2, Result: 2}
	for _, c := range []struct {
		name string
		h    []wuaHistory
		want []string // nil: no note
	}{
		{"undone, then failed", []wuaHistory{bad, ok}, []string{"KB5143579 was installed on 2026-12-14 13:30 UTC, but is pending again", "The last attempt, on 2026-12-14 15:04 UTC, failed with 0x8007139F", "restart Windows and try again"}},
		{"undone", []wuaHistory{ok}, []string{"is pending again: Windows most likely undid it during a restart"}},
		{"failed only", []wuaHistory{bad, bad}, []string{"KB5143579 failed to install on 2026-12-14 15:04 UTC with 0x8007139F"}},
		{"uninstalled on purpose", []wuaHistory{gone, ok}, nil},
		{"never tried", nil, nil},
	} {
		u := wuaUpdate{ID: "x", KBs: []string{"5143579"}, Severity: "Critical", Reboot: 2, History: c.h}
		n := (&wuaOutput{Build: ".", Updates: []wuaUpdate{u}}).attemptNotes(nil, after)
		if strings.Contains(strings.Join(n, ""), "on build") {
			t.Errorf("%s: names an unknown build: %v", c.name, n)
		}
		if (len(n) == 0) != (c.want == nil) {
			t.Errorf("%s: %v", c.name, n)
		}
		for _, w := range c.want {
			if !strings.Contains(strings.Join(n, "\n"), w) {
				t.Errorf("%s: no %q in %v", c.name, w, n)
			}
		}
		u.Type = 2 // a driver
		if n := (&wuaOutput{Updates: []wuaUpdate{u}}).attemptNotes(nil, after); len(n) != 0 {
			t.Errorf("%s: driver noted: %v", c.name, n)
		}
	}
	// Only a restart that came later can have undone it, and only an update
	// that a restart finishes.
	for _, c := range []struct {
		name, kb string
		reboot   int
		boot     time.Time
	}{
		{"no restart since", "5143579", 1, before},
		{"start of Windows unknown", "5143579", 1, time.Time{}},
		{"needs no restart", "5143579", 0, after},
		{"the removal tool", "890830", 2, after},
	} {
		u := wuaUpdate{ID: "x", KBs: []string{c.kb}, Severity: "Critical", Reboot: c.reboot, History: []wuaHistory{ok}}
		want := "KB" + c.kb + " was installed on 2026-12-14 13:30 UTC, but Windows offers it again"
		if n := (&wuaOutput{Build: "19044.7943", Updates: []wuaUpdate{u}}).attemptNotes(nil, c.boot); len(n) != 1 || n[0] != want {
			t.Errorf("%s: %q", c.name, n)
		}
	}
}
