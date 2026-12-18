package relup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Disk needs.
const (
	gib         = 1 << 30
	minRootFree = 5 * gib
	minBootFree = 300 << 20
)

// Checker runs the precheck. Tests replace Env, Statfs and Scan.
type Checker struct {
	Env     patcher.Env
	WorkDir string // the agent's relup state dir
	// TreeParent overrides TreeParent (tests).
	TreeParent string
	// Statfs returns the bytes free on the filesystem holding path.
	Statfs func(path string) (uint64, error)
	// Scan refreshes and scans the host (the agent's own scanner, so the
	// dashboard is updated too).
	Scan func(ctx context.Context) (*api.ScanReport, error)
	// Disabled is the agent's local release_upgrades: false.
	Disabled bool
}

// Current reads the running release from os-release.
func Current(root string) (api.Release, error) {
	osr := facts.ReadOSRelease(filepath.Join(root, "etc/os-release"))
	r := api.Release{Distro: osr["ID"], Version: osr["VERSION_ID"], Codename: osr["VERSION_CODENAME"]}
	if r.Distro == "" {
		return r, errors.New("cannot read /etc/os-release")
	}
	return r, nil
}

// Report collects checks as they run.
type report struct {
	*api.ReleasePrecheck
	out io.Writer
}

func (r *report) add(name, status, detail string) {
	r.Checks = append(r.Checks, api.ReleaseCheck{Name: name, Status: status, Detail: detail})
	mark := map[string]string{api.CheckPass: "ok  ", api.CheckWarn: "WARN", api.CheckFail: "FAIL"}[status]
	if detail != "" {
		fmt.Fprintf(r.out, "[%s] %s: %s\n", mark, name, detail)
	} else {
		fmt.Fprintf(r.out, "[%s] %s\n", mark, name)
	}
}

// Precheck runs every check and returns the report. It changes nothing on
// the host except the package lists (a normal refresh) and a temp dir.
func (c *Checker) Precheck(ctx context.Context, jobID string, out io.Writer) *api.ReleasePrecheck {
	r := &report{ReleasePrecheck: &api.ReleasePrecheck{JobID: jobID, At: time.Now().UTC().Format(time.RFC3339)}, out: out}
	defer func() {
		r.Pass = true
		for _, ch := range r.Checks {
			if ch.Status == api.CheckFail {
				r.Pass = false
			}
		}
	}()
	if c.Disabled {
		r.add("Allowed on this host", api.CheckFail, "release_upgrades: false in /etc/minirmm/agent.yaml")
		return r.ReleasePrecheck
	}
	cur, err := Current(c.Env.Root)
	if err != nil {
		r.add("Current release", api.CheckFail, err.Error())
		return r.ReleasePrecheck
	}
	from, to, ok := api.NextRelease(cur.Distro, cur.Version)
	if !ok {
		r.From = cur
		r.add("Supported release", api.CheckFail, fmt.Sprintf("MiniRMM has no upgrade path from %s %s", cur.Distro, cur.Version))
		return r.ReleasePrecheck
	}
	if cur.Codename != "" && cur.Codename != from.Codename {
		r.add("Supported release", api.CheckFail, fmt.Sprintf("os-release says %s %s but codename %s (expected %s)", cur.Distro, cur.Version, cur.Codename, from.Codename))
		return r.ReleasePrecheck
	}
	r.From, r.To = from, to
	fmt.Fprintf(out, "Release upgrade precheck: %s → %s\n\n", from, to)
	if c.Env.Container {
		r.add("Container", api.CheckWarn, "the kernel is the Proxmox node's: only the container's userland is upgraded")
	}

	// Fully patched, nothing held, no reboot pending.
	fmt.Fprintf(out, "Refreshing and scanning...\n")
	sc, err := c.Scan(ctx)
	switch {
	case err != nil:
		r.add("Fully patched", api.CheckFail, "scan failed: "+err.Error())
	case sc.Error != "":
		r.add("Fully patched", api.CheckFail, "scan failed: "+sc.Error)
	default:
		if pending, _ := sc.Counts(); pending > 0 {
			r.add("Fully patched", api.CheckFail, fmt.Sprintf("%d updates pending on %s; patch first", pending, from.Codename))
		} else {
			r.add("Fully patched", api.CheckPass, "")
		}
		if len(sc.Held) > 0 {
			r.add("No held packages", api.CheckFail, "held: "+strings.Join(sc.Held, ", ")+" (apt-mark unhold, or the upgrade cannot finish)")
		} else {
			r.add("No held packages", api.CheckPass, "")
		}
		if sc.RebootRequired {
			r.add("No reboot pending", api.CheckFail, "reboot first: "+strings.Join(sc.RebootReasons, "; "))
		} else {
			r.add("No reboot pending", api.CheckPass, "")
		}
		if sc.RefreshWarnings != "" {
			r.add("Package lists refresh", api.CheckWarn, firstLine(sc.RefreshWarnings))
		}
	}

	// dpkg healthy.
	o, e, code, err := c.Env.Run(ctx, "dpkg", "--audit")
	switch {
	case err != nil || code != 0:
		r.add("dpkg state", api.CheckFail, fmt.Sprintf("dpkg --audit failed: %v %s", err, firstLine(string(e))))
	case strings.TrimSpace(string(o)) != "":
		r.add("dpkg state", api.CheckFail, "dpkg --audit reports half-installed packages: "+firstLine(string(o))+" (run dpkg --configure -a)")
	default:
		r.add("dpkg state", api.CheckPass, "")
	}

	var download int64
	if from.Distro == "debian" {
		download = c.debian(ctx, r, from, to)
	} else {
		c.ubuntu(ctx, r, from, to)
	}

	// Disk.
	need := max(int64(minRootFree), 2*download)
	if free, err := c.Statfs(c.Env.Root + "/"); err != nil {
		r.add("Free space on /", api.CheckFail, err.Error())
	} else if int64(free) < need {
		r.add("Free space on /", api.CheckFail, fmt.Sprintf("%s free, need %s", size(int64(free)), size(need)))
	} else {
		r.add("Free space on /", api.CheckPass, size(int64(free))+" free")
	}
	if !c.Env.Container {
		if free, err := c.Statfs(c.Env.Root + "/boot"); err == nil {
			if free < minBootFree {
				r.add("Free space on /boot", api.CheckFail, fmt.Sprintf("%s free, need %s for the new kernel", size(int64(free)), size(minBootFree)))
			} else {
				r.add("Free space on /boot", api.CheckPass, size(int64(free))+" free")
			}
		}
	}
	return r.ReleasePrecheck
}

// --- Debian ---

// aptTree is a temp copy of the apt sources with its own lists, so the
// target release can be read and simulated without touching the host's
// sources.
type aptTree struct {
	dir string
	env patcher.Env
}

func (t *aptTree) opts() []string {
	return []string{
		"-o", "Dir::Etc::SourceList=" + filepath.Join(t.dir, "etc/apt/sources.list"),
		"-o", "Dir::Etc::SourceParts=" + filepath.Join(t.dir, "etc/apt/sources.list.d"),
		"-o", "Dir::State::Lists=" + filepath.Join(t.dir, "lists"),
		"-o", "Dir::Cache::Archives=" + filepath.Join(t.dir, "archives"),
		"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
		"-o", "Debug::NoLocking=1",
	}
}

// write puts the host's source files, with the plan applied, in the tree.
func (t *aptTree) write(root string, plans []api.SourcePlan, from, to api.Release) error {
	if err := os.RemoveAll(filepath.Join(t.dir, "etc")); err != nil {
		return err
	}
	for _, d := range []string{"etc/apt/sources.list.d", "lists/partial", "archives/partial"} {
		if err := os.MkdirAll(filepath.Join(t.dir, d), 0o755); err != nil {
			return err
		}
	}
	changed, err := Rewrite(root, plans, from, to)
	if err != nil {
		return err
	}
	for _, f := range SourceFiles(root) {
		b, ok := changed[f]
		if !ok {
			raw, err := os.ReadFile(filepath.Join(root, f))
			if err != nil {
				return err
			}
			b = string(raw)
		}
		if err := os.WriteFile(filepath.Join(t.dir, f), []byte(b), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (t *aptTree) update(ctx context.Context) (string, error) {
	o, e, code, err := t.env.Run(ctx, "apt-get", append(t.opts(), "-q", "update")...)
	all := string(o) + string(e)
	if err != nil {
		return all, err
	}
	_ = code // missing suites make apt-get update fail; the lists say what exists
	return all, nil
}

// listPrefix is apt's file name for a URI (URItoFileName): no scheme or
// credentials, '_' escaped, '/' → '_'.
func listPrefix(uri string) string {
	u := uri
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.Index(u, "@"); i >= 0 && i < strings.Index(u+"/", "/") {
		u = u[i+1:]
	}
	u = strings.TrimRight(u, "/")
	u = strings.ReplaceAll(u, "_", "%5f")
	return strings.ReplaceAll(u, "/", "_")
}

// releaseFile returns the path of a suite's InRelease/Release in the lists.
func (t *aptTree) releaseFile(uri, suite string) string {
	base := filepath.Join(t.dir, "lists", listPrefix(uri)+"_dists_"+strings.ReplaceAll(suite, "/", "_")+"_")
	for _, n := range []string{"InRelease", "Release"} {
		if _, err := os.Stat(base + n); err == nil {
			return base + n
		}
	}
	return ""
}

func (t *aptTree) hasSuite(uri, suite string) (bool, error) {
	return t.releaseFile(uri, suite) != "", nil
}

// releaseField reads a field of a (In)Release file.
func releaseField(path, name string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, name+":") {
			return strings.TrimSpace(strings.TrimPrefix(l, name+":"))
		}
		if l == "-----BEGIN PGP SIGNATURE-----" {
			break
		}
	}
	return ""
}

// TreeParent is where the temporary apt trees go. It must be traversable
// by apt's sandbox user (_apt): with the tree under the agent's 0700 state
// directory, apt would download and parse the target's package lists as
// root instead.
var TreeParent = "/var/tmp"

func (c *Checker) newTree(jobID string) (*aptTree, error) {
	parent := TreeParent
	if c.TreeParent != "" {
		parent = c.TreeParent
	}
	dir, err := os.MkdirTemp(parent, "minirmm-relup-"+jobID+"-") // 0700, unique, no symlink races
	if err != nil {
		return nil, err
	}
	// Traversable, so _apt reaches lists/partial (apt hands that one to
	// _apt itself); the sources copied in stay 0600 root.
	if err := os.Chmod(dir, 0o755); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return &aptTree{dir: dir, env: c.Env}, nil
}

// debian checks the target release, plans the sources and simulates the
// upgrade. It returns the download size.
func (c *Checker) debian(ctx context.Context, r *report, from, to api.Release) int64 {
	root := c.Env.Root
	if root == "" {
		root = "/"
	}
	entries, err := ReadEntries(root)
	if err != nil {
		r.add("Apt sources", api.CheckFail, err.Error())
		return 0
	}
	if len(entries) == 0 {
		r.add("Apt sources", api.CheckFail, "no enabled apt sources")
		return 0
	}
	t, err := c.newTree(r.JobID)
	if err != nil {
		r.add("Apt sources", api.CheckFail, err.Error())
		return 0
	}
	defer os.RemoveAll(t.dir)

	// First pass: every source that names the release moved to the target,
	// to learn which repositories publish it.
	probe := Plan(entries, from, to, func(string, string) (bool, error) { return true, nil })
	if err := t.write(root, probe, from, to); err != nil {
		r.add("Apt sources", api.CheckFail, err.Error())
		return 0
	}
	fmt.Fprintf(r.out, "\nReading the %s package lists...\n", to.Codename)
	if log, err := t.update(ctx); err != nil {
		r.add("Target release", api.CheckFail, "apt-get update failed: "+err.Error()+" "+lastLine(log))
		return 0
	}

	// Released: the official archive's target suite says Suite: stable.
	suite := ""
	for _, p := range probe {
		if p.Official && p.Action == api.SourceSwitch && p.NewSuite == to.Codename {
			if f := t.releaseFile(p.URI, p.NewSuite); f != "" {
				suite = releaseField(f, "Suite")
				break
			}
		}
	}
	switch suite {
	case "":
		r.add("Target release", api.CheckFail, "could not read the "+to.Codename+" release from the Debian archive in the apt sources")
		return 0
	case "stable", "oldstable":
		r.add("Target release", api.CheckPass, to.String()+" is "+suite)
	default:
		r.add("Target release", api.CheckFail, to.String()+" is not released yet (the archive calls it "+suite+")")
		return 0
	}

	plans := Plan(entries, from, to, t.hasSuite)
	r.Sources = plans
	var disabled []string
	for _, p := range plans {
		if p.Action == api.SourceDisable {
			disabled = append(disabled, p.URI+" "+p.Suite)
		}
	}
	fmt.Fprintf(r.out, "\nApt sources:\n  %s\n\n", strings.Join(Describe(plans), "\n  "))
	if len(disabled) > 0 {
		r.add("Third-party sources", api.CheckWarn, "disabled during the upgrade (no "+to.Codename+" release): "+strings.Join(disabled, ", "))
		if err := t.write(root, plans, from, to); err != nil {
			r.add("Apt sources", api.CheckFail, err.Error())
			return 0
		}
		if _, err := t.update(ctx); err != nil {
			r.add("Dry run", api.CheckFail, err.Error())
			return 0
		}
	} else {
		r.add("Third-party sources", api.CheckPass, "")
	}

	// Simulate the full upgrade against the target lists.
	o, e, code, err := c.Env.Run(ctx, "apt-get", append(t.opts(), "-s", "-q", "dist-upgrade")...)
	if err != nil || code != 0 {
		r.add("Dry run", api.CheckFail, fmt.Sprintf("apt-get -s dist-upgrade failed: %v %s", err, tail(string(o)+string(e), 6)))
		return 0
	}
	d := &api.DryRun{}
	for _, p := range patcher.ParseAptSimulate(o) {
		switch p.Action {
		case api.ActionUpgrade:
			d.Upgrade++
		case api.ActionInstall:
			d.New++
		case api.ActionRemove:
			d.Remove++
			d.Removed = append(d.Removed, p.Name)
		}
	}
	sort.Strings(d.Removed)
	if o, _, code, err := c.Env.Run(ctx, "apt-get", append(t.opts(), "-qq", "--print-uris", "dist-upgrade")...); err == nil && code == 0 {
		d.DownloadBytes = sumURIs(o)
	}
	r.DryRun = d
	detail := fmt.Sprintf("%d upgraded, %d new, %d removed, %s to download", d.Upgrade, d.New, d.Remove, size(d.DownloadBytes))
	if d.Remove > 0 {
		r.add("Dry run", api.CheckWarn, detail+"; removes: "+strings.Join(d.Removed, ", "))
	} else {
		r.add("Dry run", api.CheckPass, detail)
	}
	return d.DownloadBytes
}

// sumURIs adds the sizes from `apt-get --print-uris`: 'uri' file size hash.
func sumURIs(out []byte) int64 {
	var n int64
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && strings.HasPrefix(f[0], "'") {
			if v, err := strconv.ParseInt(f[2], 10, 64); err == nil {
				n += v
			}
		}
	}
	return n
}

// --- Ubuntu ---

var newRelease = regexp.MustCompile(`New release '([0-9.]+)`)

func (c *Checker) ubuntu(ctx context.Context, r *report, from, to api.Release) {
	if _, err := c.Env.LookPath("do-release-upgrade"); err != nil {
		r.add("Ubuntu upgrader", api.CheckFail, "do-release-upgrade is missing (apt install ubuntu-release-upgrader-core)")
		return
	}
	prompt := "lts"
	if b, err := os.ReadFile(filepath.Join(c.Env.Root, "etc/update-manager/release-upgrades")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "Prompt" {
				prompt = strings.TrimSpace(v)
			}
		}
	}
	if prompt == "never" {
		r.add("Ubuntu upgrader", api.CheckFail, "Prompt=never in /etc/update-manager/release-upgrades; set Prompt=lts")
		return
	}
	o, e, _, err := c.Env.Run(ctx, "do-release-upgrade", "-c")
	if err != nil {
		r.add("Target release", api.CheckFail, "do-release-upgrade -c: "+err.Error())
		return
	}
	m := newRelease.FindSubmatch(append(o, e...))
	switch {
	case m == nil:
		r.add("Target release", api.CheckFail, "Ubuntu offers no new release yet ("+lastLine(string(o)+string(e))+"); LTS upgrades open with the .1 point release")
	case !strings.HasPrefix(string(m[1]), to.Version):
		r.add("Target release", api.CheckFail, fmt.Sprintf("Ubuntu offers %s, not %s; set Prompt=lts in /etc/update-manager/release-upgrades", m[1], to.Version))
	default:
		r.add("Target release", api.CheckPass, "Ubuntu offers "+string(m[1]))
	}
	root := c.Env.Root
	if root == "" {
		root = "/"
	}
	if entries, err := ReadEntries(root); err == nil {
		r.Sources = Plan(entries, from, to, nil)
		var third []string
		for _, p := range r.Sources {
			if !p.Official {
				third = append(third, p.URI)
			}
		}
		if len(third) > 0 {
			r.add("Third-party sources", api.CheckWarn, "do-release-upgrade disables these: "+strings.Join(third, ", "))
		}
	}
	r.DryRun = &api.DryRun{Note: "do-release-upgrade plans the package changes itself; no dry run"}
}

// --- helpers ---

// Encode is the marker line that ends a precheck's output.
func Encode(marker string, v any) string {
	b, _ := json.Marshal(v)
	return marker + string(b)
}

func size(n int64) string {
	switch {
	case n >= gib:
		return fmt.Sprintf("%.1f GiB", float64(n)/gib)
	case n >= 1<<20:
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d KiB", n>>10)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func tail(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, "\n")
}
