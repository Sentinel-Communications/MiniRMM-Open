package patcher

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Wua is Windows Update, driven through its COM API by a PowerShell script
// embedded here. The script is written to the agent's private state
// directory (SYSTEM and Administrators only) and run with -File, so no
// user can swap it, and it writes its answer as UTF-8 JSON to a file there:
// PowerShell's console output would mangle non-ASCII titles.
//
// Patching runs a second script, wua_install.ps1, with exactly the update
// IDs that passed the patch limits.
type Wua struct {
	env   Env
	last  *wuaOutput // the latest scan, for RebootRequired
	fresh bool       // ask winget now, however new its last list is
}

// Fresh makes the next scan a thorough one: somebody waits for it, or
// something was installed.
func (w *Wua) Fresh() { w.fresh = true }

//go:embed wua_scan.ps1
var wuaScanScript []byte

//go:embed wua_install.ps1
var wuaInstallScript []byte

// Name is "wua" (the Windows Update Agent).
func (w *Wua) Name() string { return "wua" }

// Refresh does nothing: the search goes online itself.
func (w *Wua) Refresh(context.Context) error { return nil }

// Scan searches Windows Update for updates that are not installed.
func (w *Wua) Scan(ctx context.Context) (Result, error) {
	controlled, conflict := false, ""
	if w.env.WUControl != nil {
		controlled, conflict = w.env.WUControl()
	}
	out, err := w.run(ctx)
	if err != nil {
		return Result{}, err
	}
	w.last = out
	out.controlled = controlled
	res, err := out.result()
	if dir, derr := w.workDir(); err == nil && derr == nil {
		res.Notes = append(res.Notes, out.attemptNotes(w.undone(dir, out), w.bootTime())...)
	}
	if conflict != "" {
		res.Notes = append([]string{conflict}, res.Notes...)
	}
	if err == nil {
		var list []api.PackageUpdate
		list, res.ProgramNotes = w.programs(ctx)
		res.Packages = append(res.Packages, list...)
	}
	return res, err
}

// RebootRequired uses the flags of the latest scan, or scans for them.
func (w *Wua) RebootRequired(ctx context.Context) (Reboot, error) {
	if w.last == nil {
		out, err := w.run(ctx)
		if err != nil {
			return Reboot{}, err
		}
		w.last = out
	}
	rb := w.last.reboot()
	if l := w.winget().restarts(); len(l) > 0 {
		rb.Required = true
		rb.Reasons = append(rb.Reasons, "to finish the update of "+strings.Join(l, ", "))
	}
	return rb, nil
}

// Simulate searches again and returns the requested updates as Windows
// Update offers them now (ids are update IDs, see argNames). Nothing is
// downloaded. An update that is no longer offered is left out; one that
// was re-released has a new revision, which the patch limits compare.
func (w *Wua) Simulate(ctx context.Context, ids []string) ([]api.PackageUpdate, error) {
	out, err := w.run(ctx)
	if err != nil {
		return nil, err
	}
	w.last = out
	res, err := out.result()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[strings.ToLower(id)] = true
	}
	sim := []api.PackageUpdate{}
	for _, p := range res.Packages {
		if want[updateID(p.Available)] {
			sim = append(sim, p)
		}
	}
	return sim, nil
}

// updateID is the update ID part of "<UpdateID>.<revision>".
func updateID(available string) string {
	if i := strings.LastIndexByte(available, '.'); i > 0 {
		available = available[:i]
	}
	return strings.ToLower(available)
}

var guidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Apply downloads and installs exactly these update IDs. It never restarts
// the machine: that is the reboot job's work.
func (w *Wua) Apply(ctx context.Context, ids []string, _ bool, out io.Writer) error {
	for _, id := range ids {
		if !guidRE.MatchString(id) {
			return fmt.Errorf("refused: %q is not a Windows Update ID", id)
		}
	}
	dir, err := w.workDir()
	if err != nil {
		return err
	}
	script, idPath, outPath := filepath.Join(dir, "install.ps1"), filepath.Join(dir, "install-ids.txt"), filepath.Join(dir, "install.json")
	_ = os.Remove(outPath)
	if err := os.WriteFile(script, wuaInstallScript, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(idPath, []byte(strings.Join(ids, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	w.last = nil // the reboot flags change
	_, code, err := w.env.Stream(ctx, out, osutil.PowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Ids", idPath, "-Out", outPath)
	if err != nil {
		return fmt.Errorf("running PowerShell: %w", err)
	}
	b, rerr := os.ReadFile(outPath)
	if rerr != nil {
		return fmt.Errorf("the Windows Update install script gave no result (exit %d)", code)
	}
	var r wuaInstallResult
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &r); err != nil {
		return fmt.Errorf("the Windows Update install script's result is not valid: %w", err)
	}
	if err := w.recordAwaiting(dir, &r); err != nil {
		fmt.Fprintf(out, "note: could not record the updates waiting for a restart: %v\n", err)
	}
	return r.report(out)
}

// wuaInstallResult is what wua_install.ps1 writes. Result codes are
// Windows Update's OperationResultCode.
type wuaInstallResult struct {
	Language string   `json:"language"`
	Error    string   `json:"error"`
	HResult  string   `json:"hresult"`
	Missing  []string `json:"missing"`
	Download int      `json:"download"`
	Install  int      `json:"install"`
	Reboot   bool     `json:"reboot"`
	Items    []struct {
		ID      string `json:"id"`
		Rev     int    `json:"rev"`
		Title   string `json:"title"`
		Result  int    `json:"result"`
		HResult string `json:"hresult"`
		Phase   string `json:"phase"`
		Reboot  bool   `json:"reboot"` // a restart finishes it
	} `json:"items"`
}

func resultName(code int) string {
	switch code {
	case 0:
		return "not started"
	case 1:
		return "in progress"
	case 2:
		return "installed"
	case 3:
		return "installed with errors"
	case 4:
		return "failed"
	case 5:
		return "aborted"
	}
	return fmt.Sprintf("result %d", code)
}

// report prints each update's result and fails unless every one installed.
func (r *wuaInstallResult) report(out io.Writer) error {
	if r.Language != "" && r.Language != "FullLanguage" {
		return fmt.Errorf("PowerShell is restricted on this host (%s, set by AppLocker or WDAC), so MiniRMM can't use the Windows Update API", r.Language)
	}
	fmt.Fprintln(out)
	failed := 0
	for _, it := range r.Items {
		what := resultName(it.Result)
		switch it.Phase {
		case "download":
			what = "download failed"
		case "pending-restart":
			what = "already installed"
		}
		line := fmt.Sprintf("  %-22s %s", what, it.Title)
		if it.HResult != "" {
			line += " (" + it.HResult + wuaHint(it.HResult) + ")"
		}
		fmt.Fprintln(out, line)
		if it.Result != 2 {
			failed++
		}
	}
	if len(r.Missing) > 0 {
		fmt.Fprintf(out, "note: %d requested updates are no longer offered by Windows Update (installed meanwhile or withdrawn)\n", len(r.Missing))
	}
	if r.Reboot {
		fmt.Fprintln(out, "Windows needs a restart to finish installing.")
	}
	switch {
	case r.Error != "":
		return fmt.Errorf("Windows Update failed (%s): %s%s", r.HResult, strings.TrimSpace(r.Error), wuaHint(r.HResult))
	case failed > 0:
		return fmt.Errorf("%d of %d updates did not install", failed, len(r.Items))
	}
	return nil
}

func (w *Wua) workDir() (string, error) {
	dir := w.env.WorkDir
	if dir == "" {
		dir = osutil.StateDir
	}
	dir = filepath.Join(dir, "wua")
	return dir, os.MkdirAll(dir, 0o700)
}

func (w *Wua) run(ctx context.Context) (*wuaOutput, error) {
	dir, err := w.workDir()
	if err != nil {
		return nil, err
	}
	script, outPath := filepath.Join(dir, "scan.ps1"), filepath.Join(dir, "scan.json")
	_ = os.Remove(outPath)
	if err := os.WriteFile(script, wuaScanScript, 0o600); err != nil {
		return nil, err
	}
	stdout, stderr, code, err := w.env.Run(ctx, osutil.PowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Out", outPath)
	if err != nil {
		return nil, fmt.Errorf("running PowerShell: %w", err)
	}
	b, rerr := os.ReadFile(outPath)
	if rerr != nil {
		msg := strings.TrimSpace(string(stderr) + " " + string(stdout))
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("the Windows Update script gave no result (exit %d): %s", code, msg)
	}
	return parseWua(b)
}

// wuaOutput is what wua_scan.ps1 writes.
type wuaOutput struct {
	Language string      `json:"language"`
	Error    string      `json:"error"`
	HResult  string      `json:"hresult"`
	Build    string      `json:"build"` // "26200.9974"
	Updates  []wuaUpdate `json:"updates"`
	Reboot   struct {
		WUA bool `json:"wua"`
		CBS bool `json:"cbs"`
		WU  bool `json:"wu"`
	} `json:"reboot"`
	Policy wuaPolicy `json:"policy"`

	controlled bool // MiniRMM set the automatic update values itself
}

type wuaUpdate struct {
	ID         string   `json:"id"`
	Rev        int      `json:"rev"`
	Title      string   `json:"title"`
	KBs        []string `json:"kbs"`
	Severity   string   `json:"severity"`
	Categories []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"categories"`
	Type       int   `json:"type"` // 1 software, 2 driver
	Hidden     bool  `json:"hidden"`
	BrowseOnly bool  `json:"browseOnly"`
	Downloaded bool  `json:"downloaded"`
	Size       int64 `json:"size"`
	Reboot     int   `json:"reboot"`
	// InstalledPendingReboot: installed, finished by the next restart.
	// Windows Update still lists it as not installed until then.
	InstalledPendingReboot bool `json:"installedPendingReboot"`
	// History has the past attempts at this revision, newest first.
	History []wuaHistory `json:"history"`
}

type wuaPolicy struct {
	WUServer         string   `json:"wuServer"`
	UseWUServer      *int     `json:"useWUServer"`
	NoAutoUpdate     *int     `json:"noAutoUpdate"`
	AUOptions        *int     `json:"auOptions"`
	DeferQualityDays *int     `json:"deferQualityDays"`
	DeferFeatureDays *int     `json:"deferFeatureDays"`
	PauseQuality     string   `json:"pauseQuality"`
	MDM              []string `json:"mdm"`
}

func parseWua(b []byte) (*wuaOutput, error) {
	b = []byte(strings.TrimPrefix(string(b), "\ufeff"))
	var o wuaOutput
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, fmt.Errorf("the Windows Update script's result is not valid: %w", err)
	}
	return &o, nil
}

// Windows Update classification IDs: fixed by Microsoft and the same in
// every language, unlike the names.
const (
	classSecurity    = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	classCritical    = "e6cf1350-c01b-414d-a61f-263d14d133b4"
	classDefinitions = "e0789628-ce08-4437-be74-2495b842f43b"
	classDrivers     = "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"
	classUpgrades    = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"
	classFeaturePack = "b54e7d24-7add-428f-8b75-90a396fa584f"
)

// channel sorts an update into a channel (api.Channel*).
func (u wuaUpdate) channel() string {
	classes := map[string]bool{}
	for _, c := range u.Categories {
		if c.Type == "" || strings.EqualFold(c.Type, "UpdateClassification") {
			classes[strings.ToLower(c.ID)] = true
		}
	}
	switch {
	case classes[classDefinitions]:
		return api.ChannelDefinitions
	case u.Type == 2, classes[classDrivers], classes[classUpgrades], classes[classFeaturePack], u.BrowseOnly:
		// Drivers, feature updates, and the "optional" previews Windows
		// itself only offers on request.
		return api.ChannelOptional
	case classes[classSecurity], classes[classCritical], u.Severity != "":
		return api.ChannelSecurity
	}
	return api.ChannelUpdate
}

// kind says what an optional update is; "" for the others.
func (u wuaUpdate) kind() string {
	if u.channel() != api.ChannelOptional {
		return ""
	}
	kind := api.KindOther
	if u.Type == 2 {
		kind = api.KindDriver
	}
	for _, c := range u.Categories {
		switch strings.ToLower(c.ID) {
		case classUpgrades:
			return api.KindFeature // whatever else it is: it takes the longest and changes the most
		case classDrivers:
			kind = api.KindDriver
		}
	}
	return kind
}

// category is the update's classification name, for display.
func (u wuaUpdate) category() string {
	for _, c := range u.Categories {
		if strings.EqualFold(c.Type, "UpdateClassification") {
			return c.Name
		}
	}
	return ""
}

func (o *wuaOutput) result() (Result, error) {
	if o.Language != "" && o.Language != "FullLanguage" {
		return Result{}, fmt.Errorf("PowerShell is restricted on this host (%s, set by AppLocker or WDAC), so MiniRMM can't use the Windows Update API", o.Language)
	}
	if o.Error != "" {
		return Result{}, fmt.Errorf("Windows Update search failed (%s): %s%s", o.HResult, strings.TrimSpace(o.Error), wuaHint(o.HResult))
	}
	res := Result{SecurityKnown: true, Packages: []api.PackageUpdate{}, Notes: o.Policy.notes(o.controlled)}
	seen := map[string]bool{}
	for _, u := range o.Updates {
		name := u.name()
		if seen[name] && len(u.ID) >= 8 {
			name += "-" + u.ID[:8]
		}
		seen[name] = true
		if u.Hidden {
			res.Held = append(res.Held, name)
			continue
		}
		if u.InstalledPendingReboot {
			continue // not pending: reboot() names it
		}
		ch := u.channel()
		res.Packages = append(res.Packages, api.PackageUpdate{
			Name:      name,
			Available: fmt.Sprintf("%s.%d", u.ID, u.Rev),
			Repo:      u.category(),
			Security:  ch == api.ChannelSecurity,
			Action:    api.ActionUpgrade,
			Title:     u.Title,
			Channel:   ch,
			Size:      u.Size,
			Kind:      u.kind(),
		})
	}
	sort.Strings(res.Held)
	return res, nil
}

// name is the KB number, or the start of the update ID for updates
// without one (most drivers).
func (u wuaUpdate) name() string {
	for _, kb := range u.KBs {
		if kb = strings.TrimSpace(kb); kb != "" {
			return "KB" + strings.TrimPrefix(strings.ToUpper(kb), "KB")
		}
	}
	if len(u.ID) >= 8 {
		return u.ID[:8]
	}
	return "update"
}

func (o *wuaOutput) reboot() Reboot {
	var r Reboot
	if o.Reboot.WUA {
		r.Reasons = append(r.Reasons, "Windows Update says a restart is required")
	}
	if o.Reboot.CBS {
		r.Reasons = append(r.Reasons, "Component Based Servicing has a restart pending")
	}
	if o.Reboot.WU && !o.Reboot.WUA {
		r.Reasons = append(r.Reasons, "Windows Update set RebootRequired")
	}
	var waiting []string
	for _, u := range o.Updates {
		if u.InstalledPendingReboot && !u.Hidden {
			waiting = append(waiting, u.name())
		}
	}
	if len(waiting) > 0 {
		sort.Strings(waiting)
		if len(waiting) > 10 {
			waiting = append(waiting[:10], "…")
		}
		r.Reasons = append(r.Reasons, "installed, finished by a restart: "+strings.Join(waiting, ", "))
	}
	r.Required = len(r.Reasons) > 0
	return r
}

// notes says how this host gets its updates when something else than
// MiniRMM has a say: WSUS, Group Policy deferrals and pauses, MDM.
//
// ours: MiniRMM set the automatic update values itself, so they need no
// note.
func (p wuaPolicy) notes(ours bool) []string {
	var n []string
	if p.UseWUServer != nil && *p.UseWUServer == 1 && p.WUServer != "" {
		n = append(n, "Windows Update gets its updates from WSUS ("+p.WUServer+"), not from Microsoft: MiniRMM sees only what WSUS approved")
	}
	if p.DeferQualityDays != nil && *p.DeferQualityDays > 0 {
		n = append(n, fmt.Sprintf("Group Policy defers quality updates by %d days", *p.DeferQualityDays))
	}
	if p.DeferFeatureDays != nil && *p.DeferFeatureDays > 0 {
		n = append(n, fmt.Sprintf("Group Policy defers feature updates by %d days", *p.DeferFeatureDays))
	}
	if p.PauseQuality != "" {
		n = append(n, "Group Policy has paused quality updates (since "+p.PauseQuality+")")
	}
	switch {
	case ours:
	case p.NoAutoUpdate != nil && *p.NoAutoUpdate == 1:
		n = append(n, "Group Policy turns automatic updates off")
	case p.AUOptions != nil:
		n = append(n, "Group Policy sets automatic updates to: "+auOption(*p.AUOptions))
	}
	if len(p.MDM) > 0 {
		m := append([]string(nil), p.MDM...)
		sort.Strings(m)
		if len(m) > 5 {
			m = append(m[:5], "…")
		}
		n = append(n, "Windows Update is also set by MDM (Intune or similar): "+strings.Join(m, ", "))
	}
	return n
}

func auOption(v int) string {
	switch v {
	case 2:
		return "notify before download"
	case 3:
		return "download, notify before install"
	case 4:
		return "download and install on a schedule"
	case 5:
		return "local admin chooses"
	case 7:
		return "download, notify before install, notify before restart"
	}
	return fmt.Sprintf("option %d", v)
}

// wuaHint explains the Windows Update errors admins meet most.
func wuaHint(hr string) string {
	switch strings.ToUpper(hr) {
	case "0X8024402C", "0X80072EE2", "0X80072EFD", "0X80072EFE", "0X8024401C":
		return " (Windows Update can't reach its server: check the network, proxy or firewall)"
	case "0X8024002E", "0X80240438":
		return " (access to Windows Update is blocked by policy)"
	case "0X8024001E":
		return " (the search was cancelled, for example by a shutdown)"
	case "0X8007139F":
		return " (Windows can't install this in its current state, often because an earlier attempt was left unfinished or undone by a restart: restart Windows and try again; if it fails again, run DISM /Online /Cleanup-Image /RestoreHealth)"
	case "0X80070422":
		return " (the Windows Update service is disabled)"
	}
	return ""
}

var _ Patcher = (*Wua)(nil)
