package api

// Release upgrades (milestone 12). The table is shared by the agent, which
// decides the target itself, and the server, which only shows it.

// Job types and parameters for release upgrades.
const (
	TypeReleasePrecheck = "release-precheck"
	TypeReleaseUpgrade  = "release-upgrade"

	ParamTarget   = "target"   // release-upgrade: the target VERSION_ID the agent must agree on
	ParamPrecheck = "precheck" // release-upgrade: the job ID of the precheck the admin saw

	// Marker lines that end the jobs' output with a JSON report.
	PrecheckMarker = "MINIRMM-RELEASE-PRECHECK: "
	ResultMarker   = "MINIRMM-RELEASE-RESULT: "
	// RecheckPrefix starts the summary of a release-upgrade that stopped
	// before changing anything because the plan changed since the precheck.
	RecheckPrefix = "needs recheck: "
)

// Release is one distribution release.
type Release struct {
	Distro   string `json:"distro"`   // debian, ubuntu
	Version  string `json:"version"`  // VERSION_ID: 12, 24.04
	Codename string `json:"codename"` // bookworm, noble
}

// nextRelease maps a release to the only one MiniRMM upgrades it to:
// Debian one release at a time, Ubuntu LTS to the next LTS.
var nextRelease = map[Release]Release{
	{"debian", "11", "bullseye"}: {"debian", "12", "bookworm"},
	{"debian", "12", "bookworm"}: {"debian", "13", "trixie"},
	{"debian", "13", "trixie"}:   {"debian", "14", "forky"},
	{"ubuntu", "22.04", "jammy"}: {"ubuntu", "24.04", "noble"},
	{"ubuntu", "24.04", "noble"}: {"ubuntu", "26.04", "resolute"},
}

// released lists the targets that are out, for the dashboard: a host
// whose next release is not out yet gets no "upgrade available" tag.
// Update it when a release ships. It decides nothing on the agent: the
// precheck asks the archive itself (Debian: Suite: stable; Ubuntu:
// do-release-upgrade -c), so an outdated list never allows an upgrade.
var released = map[Release]bool{
	{"debian", "12", "bookworm"}:    true,
	{"debian", "13", "trixie"}:      true,
	{"ubuntu", "24.04", "noble"}:    true,
	{"ubuntu", "26.04", "resolute"}: true,
}

// Released reports whether a target release is out (see released).
func Released(r Release) bool { return released[r] }

// NextRelease returns the release MiniRMM would upgrade distro/version to.
// The codename is not needed to look it up (os-release may lack it).
func NextRelease(distro, version string) (from, to Release, ok bool) {
	for f, t := range nextRelease {
		if f.Distro == distro && f.Version == version {
			return f, t, true
		}
	}
	return Release{}, Release{}, false
}

// String is "Debian 12 (bookworm)".
func (r Release) String() string {
	name := r.Distro
	switch r.Distro {
	case "debian":
		name = "Debian"
	case "ubuntu":
		name = "Ubuntu"
	}
	s := name + " " + r.Version
	if r.Codename != "" {
		s += " (" + r.Codename + ")"
	}
	return s
}

// Check statuses in a precheck.
const (
	CheckPass = "pass"
	CheckWarn = "warn"
	CheckFail = "fail"
)

// ReleaseCheck is one line of a precheck.
type ReleaseCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Source plan actions (Debian third-party repositories, and official ones).
const (
	SourceSwitch  = "switch"   // suite moved to the target release
	SourceKeep    = "keep"     // codename-free suite, left as is
	SourceDisable = "disable"  // no target release published: commented out
	SourceUbuntu  = "upgrader" // Ubuntu: do-release-upgrade switches or disables it itself
)

// SourcePlan is what happens to one apt source entry.
type SourcePlan struct {
	File     string `json:"file"`
	URI      string `json:"uri"`
	Suite    string `json:"suite"`
	NewSuite string `json:"new_suite,omitempty"`
	Official bool   `json:"official"`
	Action   string `json:"action"`
	Note     string `json:"note,omitempty"`
}

// DryRun summarises the simulated upgrade.
type DryRun struct {
	Upgrade       int      `json:"upgrade"`
	New           int      `json:"new"`
	Remove        int      `json:"remove"`
	Removed       []string `json:"removed,omitempty"`
	DownloadBytes int64    `json:"download_bytes"`
	Note          string   `json:"note,omitempty"` // e.g. Ubuntu: the upgrader plans itself
}

// ReleasePrecheck is the precheck's report.
type ReleasePrecheck struct {
	JobID   string         `json:"job_id"`
	At      string         `json:"at"` // RFC 3339
	From    Release        `json:"from"`
	To      Release        `json:"to"`
	Checks  []ReleaseCheck `json:"checks"`
	Sources []SourcePlan   `json:"sources,omitempty"`
	DryRun  *DryRun        `json:"dry_run,omitempty"`
	Pass    bool           `json:"pass"`
}

// ReleaseResult is the upgrade's report after the reboot.
type ReleaseResult struct {
	From        Release  `json:"from"`
	Now         Release  `json:"now"`
	FailedUnits []string `json:"failed_units,omitempty"`
	Obsolete    []string `json:"obsolete,omitempty"`
	Disabled    []string `json:"disabled_sources,omitempty"`
}
