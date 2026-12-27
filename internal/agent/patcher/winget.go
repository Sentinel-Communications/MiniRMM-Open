package patcher

// Programs that Windows Update doesn't know are updated with winget,
// Microsoft's package manager.
//
// winget.exe is part of the App Installer package and made for people who
// are logged in. The agent runs as SYSTEM, which has no "winget" command:
// it starts the program in the package's folder, and has it find the Visual
// C++ runtime of the package next to it through PATH. As SYSTEM it sees the
// programs that are installed for all users, not those of one user.
//
// winget is no reason for a scan or a patch to fail: what goes wrong with it
// is noted (api.ScanReport.ProgramNotes), and Windows Update goes on.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/command"
	"github.com/sentinel-communications/minirmm-open/internal/agent/osutil"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

const (
	// listEvery: winget downloads its whole index, some megabytes that
	// change several times a day, to look for updates.
	listEvery = 20 * time.Hour
	// listKeep is how long the last list is used when there is no new one.
	listKeep = 7 * 24 * time.Hour
	listTime = 5 * time.Minute
	// programTime is how long one update may take, programsTime when the
	// last one of a job starts.
	programTime  = 30 * time.Minute
	programsTime = time.Hour
	// offeredAgain: some programs register another version than winget
	// expects and are offered for ever. They get another try after that.
	offeredAgain = 30 * 24 * time.Hour
)

// What winget returns, of those that matter here.
const (
	wingetBadArgs      = 0x8A150002
	wingetNothingFound = 0x8A150014
	wingetNoUpdate     = 0x8A15002B
	wingetRestart      = 0x8A150109 // installed, a restart finishes it
	wingetRestartFirst = 0x8A15010A
)

var wingetCodes = map[uint32]string{
	wingetBadArgs:      "winget is too old here: App Installer needs an update from the Microsoft Store",
	wingetRestartFirst: "Windows needs a restart first",
	0x8A150011:         "the download doesn't have the checksum it should have",
	0x8A15003A:         "a policy on this machine blocks it",
	0x8A150045:         "winget's list of programs can't be opened",
	0x8A150056:         "its installer refuses to run as administrator",
	0x8A150068:         "it is pinned to its version on this machine",
	0x8A15007D:         "it is installed for one user only",
	0x8A15008E:         "the new version has another kind of installer: it has to be removed and installed again",
	0x8A150101:         "the program is open",
	0x8A150102:         "another installation is running",
	0x8A150103:         "one of its files is in use",
	0x8A150105:         "there isn't enough disk space",
	0x8A150107:         "there is no network connection",
	0x8A15010B:         "its installer restarts Windows",
	0x8A15010C:         "the installation was cancelled",
	0x8A15010F:         "a policy on this machine blocks it",
	0x8A150111:         "the program is in use",
	0xC0000135:         "winget can't start: the Visual C++ runtime is missing",
}

var errNoWinget = errors.New("winget isn't installed here (it comes with Windows 10, 11 and Server 2025, but not with LTSC editions)")

// winget is one use of it, by a scan or a job.
type winget struct {
	exe    string
	run    Runner
	stream StreamRunner
	dir    string // private, for all of it
	temp   string // for this use
	left   bool   // an installer still runs, with files in temp
	boot   string
	now    func() time.Time
	st     wingetState
}

// wingetState is programs.json.
type wingetState struct {
	Listed   time.Time           `json:"listed"` // when winget was last asked
	Programs []api.PackageUpdate `json:"programs"`
	Updated  []updatedProgram    `json:"updated"`
}

type updatedProgram struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Boot    string    `json:"boot,omitempty"`  // a restart after this boot finishes it
	Unfit   bool      `json:"unfit,omitempty"` // not updated: winget has nothing that fits
}

// winget reads what is known about programs; open is needed to run it.
func (w *Wua) winget() *winget {
	dir, now := w.env.WorkDir, w.env.Now
	if dir == "" {
		dir = osutil.StateDir
	}
	if now == nil {
		now = time.Now
	}
	g := &winget{dir: filepath.Join(dir, "winget"), boot: w.bootID(), now: now}
	if b, err := os.ReadFile(g.path("programs.json")); err == nil {
		_ = json.Unmarshal(b, &g.st) // unreadable: start over
	}
	return g
}

func (g *winget) path(name string) string { return filepath.Join(g.dir, name) }

// open finds the program and prepares its environment. close follows.
func (g *winget) open(env Env) error {
	getenv, with := env.Getenv, env.With
	if getenv == nil {
		getenv = os.Getenv
	}
	if with == nil {
		with = ExecWith
	}
	exe, libs, err := findWinget(getenv)
	if err != nil {
		return err
	}
	// Downloads go to the temporary folder and are started from there. In
	// SYSTEM's own, C:\Windows\Temp, every user can put files.
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return err
	}
	if old, err := filepath.Glob(g.path(tempPrefix + "*")); err == nil {
		for _, d := range old { // of installers that were left running
			if fi, err := os.Lstat(d); err == nil && time.Since(fi.ModTime()) > 48*time.Hour {
				_ = os.RemoveAll(d)
			}
		}
	}
	if g.temp, err = os.MkdirTemp(g.dir, tempPrefix); err != nil {
		return err
	}
	g.exe = exe
	g.run, g.stream = with("TEMP="+g.temp, "TMP="+g.temp, "PATH="+strings.Join(append(libs, getenv("PATH")), string(os.PathListSeparator)))
	return nil
}

func (g *winget) close() {
	if g.temp != "" && !g.left {
		_ = os.RemoveAll(g.temp)
	}
}

const tempPrefix = "tmp"

func (g *winget) save() error {
	b, err := json.Marshal(g.st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return err
	}
	tmp := g.path("programs.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.path("programs.json"))
}

// findWinget finds winget.exe in the newest App Installer package, and the
// folders with the Visual C++ runtime for it. Only Windows itself can put
// something in WindowsApps.
func findWinget(getenv func(string) string) (exe string, libs []string, err error) {
	root := getenv("ProgramW6432") // the real one, in a 32-bit agent on 64-bit Windows
	if root == "" {
		root = getenv("ProgramFiles")
	}
	if root == "" {
		return "", nil, errNoWinget
	}
	apps := filepath.Join(root, "WindowsApps")
	ents, err := os.ReadDir(apps)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, errNoWinget
	} else if err != nil {
		return "", nil, fmt.Errorf("looking for winget: %w", err)
	}
	own := getenv("PROCESSOR_ARCHITEW6432")
	if own == "" {
		own = getenv("PROCESSOR_ARCHITECTURE")
	}
	if own = strings.ToLower(own); own == "amd64" {
		own = "x64"
	}
	// name_version_architecture_resource_publisher
	type pkg struct{ dir, version, arch string }
	newer := func(a, b pkg) bool {
		if c := CompareVersions(a.version, b.version); c != 0 || a.arch == b.arch {
			return c > 0
		}
		return a.arch == own
	}
	var app pkg
	vclibs := map[string]pkg{}
	for _, e := range ents {
		f := strings.Split(e.Name(), "_")
		if len(f) != 5 || f[4] != "8wekyb3d8bbwe" {
			continue
		}
		p := pkg{e.Name(), f[1], strings.ToLower(f[2])}
		switch {
		case f[0] == "Microsoft.DesktopAppInstaller":
			if _, err := os.Stat(filepath.Join(apps, p.dir, "winget.exe")); err == nil && (app.dir == "" || newer(p, app)) {
				app = p
			}
		case strings.HasPrefix(f[0], "Microsoft.VCLibs.140.00"):
			if old, ok := vclibs[f[0]+p.arch]; !ok || newer(p, old) {
				vclibs[f[0]+p.arch] = p
			}
		}
	}
	if app.dir == "" {
		return "", nil, errNoWinget
	}
	for _, p := range vclibs {
		if p.arch == app.arch {
			libs = append(libs, filepath.Join(apps, p.dir))
		}
	}
	slices.Sort(libs)
	return filepath.Join(apps, app.dir, "winget.exe"), libs, nil
}

// programs lists the programs with an update for a scan, and what there is
// to say about them. Unless fresh, a list from the last hours is good enough.
func (w *Wua) programs(ctx context.Context) (list []api.PackageUpdate, notes []string) {
	if !w.env.Programs {
		return nil, nil
	}
	g := w.winget()
	if age := g.now().Sub(g.st.Listed); w.fresh || age < 0 || age >= listEvery {
		if err := g.open(w.env); err != nil {
			return nil, []string{err.Error()}
		}
		defer g.close()
		list, err := g.query(ctx)
		if err == nil {
			g.st.Programs, g.st.Listed = list, g.now()
		} else {
			notes = append(notes, "winget couldn't look for updates of programs: "+err.Error())
			if age < 0 || age >= listKeep {
				g.st.Programs = nil
			}
		}
	}
	list, more := g.offered()
	if err := g.save(); err != nil {
		more = append(more, "the list of programs can't be saved: "+err.Error())
	}
	return list, append(notes, more...)
}

// offered are the listed programs without those that were updated already,
// and forgets the updates that are finished.
func (g *winget) offered() (list []api.PackageUpdate, notes []string) {
	offered := map[string]string{}
	for _, p := range g.st.Programs {
		offered[p.Name] = p.Available
	}
	skip := map[string]bool{}
	g.st.Updated = slices.DeleteFunc(g.st.Updated, func(u updatedProgram) bool {
		switch {
		case u.Boot != "" && u.Boot == g.boot: // waits for a restart
			skip[u.ID] = offered[u.ID] == u.Version
			return false
		case !g.st.Listed.After(u.At):
			return false // there is no newer list yet
		case offered[u.ID] != u.Version, g.now().Sub(u.At) > offeredAgain:
			return true
		}
		skip[u.ID] = true
		what := "was updated to %s without an error, but winget still offers that"
		if u.Unfit {
			what = "is offered at version %s, but winget has no installer for it that fits this machine"
		}
		notes = append(notes, fmt.Sprintf("%s "+what+". It is left out until there is a newer version.", u.Title, u.Version))
		return false
	})
	for _, p := range g.st.Programs {
		if !skip[p.Name] {
			list = append(list, p)
		}
	}
	return list, notes
}

// restarts says which updated programs need a restart.
func (g *winget) restarts() []string {
	var out []string
	for _, u := range g.st.Updated {
		if u.Boot != "" && u.Boot == g.boot {
			out = append(out, u.Title)
		}
	}
	return out
}

// query asks winget which programs have an update.
func (g *winget) query(ctx context.Context) ([]api.PackageUpdate, error) {
	ctx, cancel := context.WithTimeout(ctx, listTime)
	defer cancel()
	// Its list of updates is a table for people, in the language of the
	// system and with names of any form. The IDs of what is installed come
	// as JSON: with them, the lines of the table can be read for certain.
	file := g.path("installed.json")
	_ = os.Remove(file)
	out, _, code, err := g.run(ctx, g.exe, "export", "-o", file, "--source", "winget", "--include-versions", "--accept-source-agreements", "--disable-interactivity")
	if err != nil {
		return nil, wingetStart(ctx, err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		if uint32(code) == wingetNothingFound {
			return nil, nil
		}
		return nil, wingetError(code, out)
	}
	installed, err := exportedIDs(b)
	if err != nil || len(installed) == 0 {
		return nil, err
	}
	out, _, code, err = g.run(ctx, g.exe, "upgrade", "--source", "winget", "--accept-source-agreements", "--disable-interactivity")
	if err != nil {
		return nil, wingetStart(ctx, err)
	}
	switch uint32(code) {
	case 0, wingetNoUpdate, wingetNothingFound:
		return upgradeTable(out, installed), nil
	}
	return nil, wingetError(code, out)
}

func wingetStart(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("it took more than " + listTime.String())
	}
	return err
}

// exportedIDs reads the IDs in winget's export.
func exportedIDs(b []byte) (map[string]bool, error) {
	var x struct {
		Sources []struct {
			Packages []struct {
				PackageIdentifier string
			}
		}
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(b), "\ufeff")), &x); err != nil {
		return nil, fmt.Errorf("its list of installed programs is not valid: %w", err)
	}
	ids := map[string]bool{}
	for _, s := range x.Sources {
		for _, p := range s.Packages {
			ids[p.PackageIdentifier] = true
		}
	}
	return ids, nil
}

var (
	ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	ruleRE = regexp.MustCompile(`^-{5,}$`)
	wordRE = regexp.MustCompile(`\S+`)
)

// wingetLine is a line of output as it stands on the screen in the end:
// winget draws its progress on the same line, over and over.
func wingetLine(l string) string {
	l = strings.TrimRight(ansiRE.ReplaceAllString(strings.ToValidUTF8(l, "?"), ""), " \t\r\n")
	return l[strings.LastIndexByte(l, '\r')+1:]
}

// upgradeTable reads the output of `winget upgrade`: a table with name, ID,
// installed version, available version and source.
//
// A second table can follow, introduced by a line that ends in a colon:
// programs whose publishers want them updated only when they are asked for
// by name. They are left out.
func upgradeTable(out []byte, installed map[string]bool) []api.PackageUpdate {
	var ls []string
	for _, l := range lines(out) {
		ls = append(ls, wingetLine(l))
	}
	list := []api.PackageUpdate{}
	seen, in := map[string]bool{}, false
	for i, l := range ls {
		if ruleRE.MatchString(l) { // under the header
			in = i < 2 || !strings.HasSuffix(ls[i-2], ":") && !strings.HasSuffix(ls[i-2], "：")
			continue
		}
		if !in {
			continue
		}
		if p, ok := upgradeRow(l, installed); ok && !seen[p.Name] && pkgNameRE.MatchString(p.Name) {
			seen[p.Name] = true
			list = append(list, p)
		}
	}
	return list
}

func upgradeRow(l string, installed map[string]bool) (api.PackageUpdate, bool) {
	at := wordRE.FindAllStringIndex(l, -1)
	word := func(i int) string { return l[at[i][0]:at[i][1]] }
	n := len(at)
	if n > 0 && word(n-1) == "winget" { // the source
		n--
	}
	// The versions come after the ID, so the last word that is one counts:
	// a program may be named like its ID.
	for i := n - 3; i >= 0; i-- {
		id := fullID(word(i), installed)
		if id == "" {
			continue
		}
		title := strings.TrimSpace(l[:at[i][0]])
		if title == "" {
			title = id
		}
		return api.PackageUpdate{Name: id, Title: title, Current: l[at[i+1][0]:at[n-2][1]], Available: word(n - 1),
			Repo: "winget", Action: api.ActionUpgrade, Channel: api.ChannelPrograms}, true
	}
	return api.PackageUpdate{}, false
}

// fullID is the installed program's ID that word is, or that it is the
// beginning of: older versions cut what is too long for the table.
func fullID(word string, installed map[string]bool) string {
	if installed[word] {
		return word
	}
	begin, cut := strings.CutSuffix(word, "…")
	if !cut || begin == "" {
		return ""
	}
	full := ""
	for id := range installed {
		if strings.HasPrefix(id, begin) {
			if full != "" {
				return "" // could be either
			}
			full = id
		}
	}
	return full
}

// wingetError explains an exit code, with winget's own last words if it is
// not a known one.
func wingetError(code int, out []byte) error {
	why := wingetCodes[uint32(code)]
	if why == "" {
		ls := lines(out)
		for i := len(ls) - 1; i >= 0 && why == ""; i-- {
			if l := wingetLine(ls[i]); !drawing(l) {
				why = strings.TrimSpace(l)
			}
		}
		why = api.Clip(why, 200)
	}
	if why != "" {
		why += " "
	}
	return fmt.Errorf("%s(0x%08X)", why, uint32(code))
}

// drawing: the line has nothing to read, only winget's progress.
func drawing(l string) bool {
	return strings.Trim(l, ` -\|/`) == "" || strings.ContainsAny(l, "█▒░▓")
}

// wingetOutput passes winget's output on without the progress.
type wingetOutput struct {
	w    io.Writer
	line []byte
}

func (o *wingetOutput) Write(b []byte) (int, error) {
	for _, c := range b {
		if c == '\n' {
			o.flush()
		} else if len(o.line) < 64<<10 {
			o.line = append(o.line, c)
		}
	}
	return len(b), nil
}

func (o *wingetOutput) flush() {
	if l := wingetLine(string(o.line)); !drawing(l) {
		fmt.Fprintln(o.w, "  "+strings.TrimSpace(l))
	}
	o.line = o.line[:0]
}

// UpdatePrograms updates programs that the latest scan listed, one after the
// other, and says which were not updated and why.
func (w *Wua) UpdatePrograms(ctx context.Context, list []api.PackageUpdate, out io.Writer) (failed []string) {
	fail := func(p api.PackageUpdate, why string) {
		fmt.Fprintf(out, "  not updated: %s\n", why)
		failed = append(failed, fmt.Sprintf("%s (%s)", p.Title, why))
	}
	g, start, why := w.winget(), time.Now(), ""
	if !w.env.Programs {
		why = "program updates are turned off on this machine (program_updates in agent.yaml)"
	} else if err := g.open(w.env); err != nil {
		why = err.Error()
	}
	defer g.close()
	for _, p := range list {
		fmt.Fprintf(out, "\n%s (%s): %s -> %s\n", p.Title, p.Name, p.Current, p.Available)
		switch {
		case why != "": // goes for the others too
		case ctx.Err() != nil:
			why = "the job was stopped"
		case time.Since(start) > programsTime:
			why = "not started, after " + programsTime.String() + " of updating programs"
		}
		if why != "" {
			fail(p, why)
			continue
		}
		err := g.update(ctx, p, out)
		var left *command.LeftRunning
		switch {
		case errors.As(err, &left):
			fail(p, left.Error())
			g.left, why = true, "not started, because the installer before it still runs"
		case err != nil:
			fail(p, err.Error())
		}
	}
	return failed
}

// update updates one program and remembers that.
func (g *winget) update(ctx context.Context, p api.PackageUpdate, out io.Writer) error {
	if !pkgNameRE.MatchString(p.Name) {
		return fmt.Errorf("%q is not a program ID", p.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, programTime)
	defer cancel()
	o := &wingetOutput{w: out}
	last, code, err := g.stream(ctx, o, g.exe, "upgrade", "--id", p.Name, "--exact", "--source", "winget", "--silent",
		"--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity")
	o.flush()
	if err != nil {
		return err
	}
	done := updatedProgram{ID: p.Name, Title: p.Title, Version: p.Available, At: g.now()}
	switch uint32(code) {
	case 0:
		fmt.Fprintln(out, "  updated")
	case wingetNoUpdate:
		fmt.Fprintln(out, "  winget has no update for it any more that fits this machine")
		done.Unfit = true
	case wingetRestart:
		fmt.Fprintln(out, "  updated; Windows needs a restart to finish it")
		done.Boot = g.boot
	default:
		return wingetError(code, last)
	}
	g.st.Updated = append(slices.DeleteFunc(g.st.Updated, func(u updatedProgram) bool { return u.ID == p.Name }), done)
	g.st.Programs = slices.DeleteFunc(g.st.Programs, func(q api.PackageUpdate) bool { return q.Name == p.Name })
	if err := g.save(); err != nil {
		fmt.Fprintf(out, "  note: can't record that: %v\n", err)
	}
	return nil
}
