// Package api holds the request and response types shared by the MiniRMM
// server and agent. Field names are part of the wire protocol: add fields,
// never rename or repurpose them.
package api

import (
	"errors"
	"net/url"
	"strings"
	"time"
)

// ProtocolVersion is sent by agents on every request so the server can
// refuse or adapt to agents that are too old.
const ProtocolVersion = 1

// A server serves agents on its own protocol and the one before it in
// full. Agents on older protocols still check in but get only update-agent
// jobs ("update required"); agents on a newer protocol are refused.

// Header names used on agent requests.
const (
	HeaderProtocol = "X-MiniRMM-Protocol"
	HeaderAgentID  = "X-MiniRMM-Agent"
)

// Agent roles.
const (
	RoleGuest   = "guest"
	RolePVENode = "pve-node"
)

// Facts is the health snapshot an agent sends with every check-in.
type Facts struct {
	Hostname     string    `json:"hostname"`
	OSID         string    `json:"os_id"`         // e.g. debian, ubuntu, rocky, alpine
	OSVersion    string    `json:"os_version"`    // VERSION_ID from os-release
	OSPretty     string    `json:"os_pretty"`     // PRETTY_NAME from os-release
	Kernel       string    `json:"kernel"`        // running kernel release
	Arch         string    `json:"arch"`          // GOARCH of the agent binary
	Virt         string    `json:"virt"`          // "lxc", "kvm", "none", ... ("" if unknown)
	Container    bool      `json:"container"`     // true inside a container (kernel belongs to the host)
	Role         string    `json:"role"`          // RoleGuest or RolePVENode
	MachineID    string    `json:"machine_id"`    // /etc/machine-id
	SMBIOSUUID   string    `json:"smbios_uuid"`   // /sys/class/dmi/id/product_uuid (VMs only)
	IPs          []string  `json:"ips"`           // non-loopback addresses
	MACs         []string  `json:"macs"`          // MACs of non-loopback interfaces
	UptimeSec    int64     `json:"uptime_sec"`    //
	Load1        float64   `json:"load1"`         //
	Load5        float64   `json:"load5"`         //
	Load15       float64   `json:"load15"`        //
	MemTotalKB   int64     `json:"mem_total_kb"`  //
	MemAvailKB   int64     `json:"mem_avail_kb"`  //
	DiskTotalKB  int64     `json:"disk_total_kb"` // root filesystem
	DiskAvailKB  int64     `json:"disk_avail_kb"` // root filesystem
	AgentVersion string    `json:"agent_version"` //
	AgentTime    time.Time `json:"agent_time"`    // agent clock when the request was built
	// Console is the account remote consoles run as; "" while the host's
	// own config refuses them.
	Console string `json:"console,omitempty"`
	// ConsoleMode is what the host's own config says about consoles: a
	// Console* mode, "" from agents before 0.15.0-alpha.2.
	ConsoleMode string `json:"console_mode,omitempty"`
	// ScriptsMode is what the host's own config says about saved scripts:
	// a Scripts* mode, "" from agents before 0.16.
	ScriptsMode string `json:"scripts_mode,omitempty"`

	// Health (0.16): CPUs counts logical CPUs, Disks every real
	// filesystem. ServicesKnown says the agent can tell failed services
	// (systemd or Windows); FailedServices lists them. SMART is the last
	// disk health reading, on physical machines with smartctl.
	CPUs           int          `json:"cpus,omitempty"`
	Disks          []DiskUse    `json:"disks,omitempty"`
	ServicesKnown  bool         `json:"services_known,omitempty"`
	FailedServices []string     `json:"failed_services,omitempty"`
	SMART          *SMARTReport `json:"smart,omitempty"`
	// Protection (0.22, Windows): antivirus and drive encryption.
	Protection *Protection `json:"protection,omitempty"`
}

// EnrollRequest is sent once, with a one-time enrollment token, to obtain an
// agent identity. AgentID is set when an agent that already has an identity
// re-enrolls (for example after its certificate expired); the server then
// keeps the agent's history.
type EnrollRequest struct {
	Token   string `json:"token"`
	CSR     string `json:"csr"` // PEM
	AgentID string `json:"agent_id,omitempty"`
	// AgentToken is the agent's current token, sent with AgentID to prove
	// it is that agent. Without it the server enrolls a new agent ID.
	AgentToken string `json:"agent_token,omitempty"`
	Facts      Facts  `json:"facts"`
}

// EnrollResponse carries the agent's new identity. AgentToken is shown only
// once; the server stores only its hash.
type EnrollResponse struct {
	AgentID    string `json:"agent_id"`
	AgentToken string `json:"agent_token"`
	Cert       string `json:"cert"`  // PEM, client certificate
	Chain      string `json:"chain"` // PEM, agent intermediate CA
	RootCA     string `json:"root_ca"`
}

// CheckinRequest is sent every check-in interval.
type CheckinRequest struct {
	Facts Facts `json:"facts"`
	// TunnelVersion is the version of the server-pushed tunnel settings the
	// agent holds (0 for none). The server resends them when it has newer.
	TunnelVersion int `json:"tunnel_version,omitempty"`
	// Transport is the transport the agent is using now: lan, tunnel or auto.
	Transport string `json:"transport,omitempty"`
	// PVE carries Proxmox node facts, from node agents only, every few
	// minutes (milestone 8).
	PVE *PVEFacts `json:"pve,omitempty"`
}

// Transport modes.
const (
	TransportLAN    = "lan"
	TransportTunnel = "tunnel"
	TransportAuto   = "auto"
)

// TunnelSettings tell an agent how to reach the server through Cloudflare.
// They are set once in the dashboard and pushed to agents over an
// authenticated check-in, so rotating the Access service token needs no
// visit to each guest.
type TunnelSettings struct {
	Version      int    `json:"version"`
	URL          string `json:"url"` // https://rmm.example.com
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// Job is a unit of work for an agent. Type is one of the fixed job types;
// agents refuse anything else.
type Job struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Attempt int               `json:"attempt"`
	Params  map[string]string `json:"params,omitempty"`
}

// CheckinResponse returns queued jobs and when to check in next.
type CheckinResponse struct {
	Jobs           []Job     `json:"jobs"`
	NextCheckinSec int       `json:"next_checkin_sec"`
	ServerTime     time.Time `json:"server_time"`
	// Transport, when set, is the transport the admin chose for this agent
	// in the dashboard; "" means use the agent's local config.
	Transport string `json:"transport,omitempty"`
	// Tunnel carries new tunnel settings when the agent's are out of date.
	// TunnelCleared tells the agent to drop pushed settings (tunnel turned off).
	Tunnel        *TunnelSettings `json:"tunnel,omitempty"`
	TunnelCleared bool            `json:"tunnel_cleared,omitempty"`
	// ScanIntervalSec is how often the agent scans packages on its own
	// (0: the agent's default, 6 hours).
	ScanIntervalSec int `json:"scan_interval_sec,omitempty"`
	// ConsoleAllHosts: the server allows remote consoles on every host whose
	// own config doesn't say (ConsoleAuto). It never overrides ConsoleOff.
	ConsoleAllHosts bool `json:"console_all_hosts,omitempty"`
	// ScriptsAllHosts: the same for saved scripts (ScriptsAuto hosts).
	ScriptsAllHosts bool `json:"scripts_all_hosts,omitempty"`
}

// Console modes: what a host's own config says about remote consoles.
const (
	ConsoleOn   = "on"
	ConsoleOff  = "off"
	ConsoleAuto = "auto" // nothing: the server's "all hosts" setting decides
)

// Job result statuses.
const (
	JobDone        = "done"
	JobFailed      = "failed"
	JobUnsupported = "unsupported"
	// JobNeedsReapproval: a patch stopped before installing because its
	// transaction changed or would remove packages (milestone 5 sends it
	// back to the Approvals page).
	JobNeedsReapproval = "needs-reapproval"
)

// JobResult reports the outcome of a job. Posting the same result twice is
// harmless: the server keys results by job ID and attempt.
type JobResult struct {
	JobID      string    `json:"job_id"`
	Attempt    int       `json:"attempt"`
	Status     string    `json:"status"`
	Output     string    `json:"output"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
}

// RenewRequest asks for a new client certificate for a new key.
type RenewRequest struct {
	CSR string `json:"csr"` // PEM
}

// RenewResponse carries the renewed certificate.
type RenewResponse struct {
	Cert  string `json:"cert"`
	Chain string `json:"chain"`
}

// Error is the JSON body of every non-2xx agent API response.
type Error struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"` // machine-readable, e.g. "revoked", "reenroll"
}

// Error codes.
const (
	CodeRevoked  = "revoked"
	CodeReenroll = "reenroll"
	CodeBadToken = "bad_token"
	// CodeServerTooOld: the agent speaks a newer protocol than the server.
	CodeServerTooOld = "server_too_old"
)

// NormalizeTunnelURL accepts "rmm.example.com" or "https://rmm.example.com/"
// and returns "https://rmm.example.com". Only https is allowed: the tunnel
// path relies on Cloudflare's public certificate.
func NormalizeTunnelURL(in string) (string, error) {
	in = strings.TrimSpace(in)
	if !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("tunnel URL must be an https:// hostname, like https://rmm.example.com")
	}
	return "https://" + u.Host, nil
}

// Package actions in a scan (what the simulated upgrade would do).
const (
	ActionUpgrade = "upgrade"
	ActionInstall = "install" // new package pulled in as a dependency
	ActionRemove  = "remove"
)

// PackageUpdate is one package in a scan's simulated upgrade.
type PackageUpdate struct {
	Name      string `json:"name"`
	Arch      string `json:"arch,omitempty"`
	Current   string `json:"current,omitempty"` // "" for new installs
	Available string `json:"available,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Security  bool   `json:"security,omitempty"`
	Action    string `json:"action"`
	// Windows Update only (manager "wua"): the update's title, its channel
	// (Channel*) and its download size in bytes. Name is the KB number,
	// Available the update ID and revision, which an approval names.
	Title   string `json:"title,omitempty"`
	Channel string `json:"channel,omitempty"`
	Size    int64  `json:"size,omitempty"`
	// Kind is what an optional update is (Kind*); "" from an agent before
	// 0.22, which doesn't tell them apart.
	Kind string `json:"kind,omitempty"`
}

// Channels of Windows updates. A patch's "security" scope installs
// ChannelSecurity, "all" also ChannelUpdate. ChannelOptional (drivers,
// previews, feature updates) only when chosen, and ChannelDefinitions
// (Defender) never waits for MiniRMM: Windows installs them itself.
const (
	ChannelSecurity    = "security"
	ChannelUpdate      = "update"
	ChannelOptional    = "optional"
	ChannelDefinitions = "definitions"
	// ChannelPrograms are updates of other programs, found and installed by
	// winget, Microsoft's package manager: Name is the program's winget ID,
	// Title its name. Also only when chosen (ParamPrograms, or approved).
	ChannelPrograms = "programs"

	// Kinds of optional updates. A policy can have each installed too
	// (ParamExtras).
	KindDriver  = "driver"
	KindFeature = "feature" // a new version of Windows
	KindOther   = "other"   // previews, feature packs

	// NoteWUConflict starts the scan note a Windows agent sends when Windows
	// Update's settings were changed after MiniRMM set them; the server
	// alerts on it once.
	NoteWUConflict = "Windows Update settings were changed after MiniRMM set them"

	// NotePrograms starts the line in a patch job's output that names the
	// programs winget couldn't update: the job is done all the same.
	NotePrograms = "programs not updated: "
)

// Counted reports whether an update counts as pending: not a removal, not
// optional, not Defender definitions, not another program's.
func (p PackageUpdate) Counted() bool {
	switch p.Channel {
	case ChannelOptional, ChannelDefinitions, ChannelPrograms:
		return false
	}
	return p.Action != ActionRemove
}

// ScanReport is the result of a package scan, sent to POST /api/agent/scan
// after every scan (scheduled or a scan job) until the server confirms it.
type ScanReport struct {
	Manager   string    `json:"manager"` // apt, dnf, dnf5, apk
	ScannedAt time.Time `json:"scanned_at"`
	JobID     string    `json:"job_id,omitempty"` // set when a scan job asked for it
	// Error is set when the scan itself failed; Packages is then empty and
	// the server keeps the previous package list.
	Error    string          `json:"error,omitempty"`
	Packages []PackageUpdate `json:"packages"`
	// SecurityKnown is false where the manager cannot tell (apk).
	SecurityKnown bool     `json:"security_known"`
	Held          []string `json:"held,omitempty"`
	// RefreshWarnings are problems refreshing the package lists (an
	// unreachable mirror, an expired repo key); the scan then used the
	// lists already on disk.
	RefreshWarnings string   `json:"refresh_warnings,omitempty"`
	RebootRequired  bool     `json:"reboot_required"`
	RebootReasons   []string `json:"reboot_reasons,omitempty"`
	ServicesRestart []string `json:"services_restart,omitempty"`
	// Notes are things the admin should know about how this host gets its
	// updates (Windows: WSUS, Group Policy deferrals, MDM).
	Notes []string `json:"notes,omitempty"`
	// ProgramNotes say what is wrong with the updates of other programs on
	// Windows (ChannelPrograms): winget is missing, for example.
	ProgramNotes []string `json:"program_notes,omitempty"`
}

// Counts returns pending and security update counts: removals, optional
// Windows updates and Defender definitions excluded (see Counted).
func (r *ScanReport) Counts() (pending, security int) {
	for _, p := range r.Packages {
		if !p.Counted() {
			continue
		}
		pending++
		if p.Security {
			security++
		}
	}
	return
}

// Optional counts optional Windows updates (drivers, previews), shown
// apart from the pending count.
func (r *ScanReport) Optional() (n int) {
	for _, p := range r.Packages {
		if p.Channel == ChannelOptional {
			n++
		}
	}
	return
}

// Programs counts other programs with an update.
func (r *ScanReport) Programs() (n int) {
	for _, p := range r.Packages {
		if p.Channel == ChannelPrograms {
			n++
		}
	}
	return
}

// JobProgress is a running job's output so far, sent every few seconds so
// the dashboard can show it live. Output is the tail of the output.
type JobProgress struct {
	JobID   string `json:"job_id"`
	Attempt int    `json:"attempt"`
	Output  string `json:"output"`
	// Rebooting is set by a reboot job just before it reboots.
	Rebooting bool `json:"rebooting,omitempty"`
}

// Job parameters.
const (
	ParamScope       = "scope"        // patch: security or all
	ParamTransaction = "transaction"  // patch: JSON []PackageUpdate of an approval (milestone 5)
	ParamAcceptNewer = "accept_newer" // patch: "1" lets approved packages install at newer versions
	ParamExtras      = "extras"       // patch: kinds of optional updates to install with the scope, "driver,other"
	ParamPrograms    = "programs"     // patch: JSON []string of the programs (winget IDs) to update as well, or alone with scope "programs"
	ParamRunID       = "run"          // informational: the patch run that queued the job
	ParamMode        = "mode"         // reboot: if-required or now
	RebootIfRequired = "if-required"
	RebootNow        = "now"
)

// Agent self-update. FROZEN: every agent ever released uses these to update,
// so changes are additive only.
const (
	// HeaderUpdateManifest carries the signed manifest (base64) with the
	// binary from /api/agent/update; HeaderUpdateSignature its signature.
	HeaderUpdateManifest  = "X-MiniRMM-Manifest"
	HeaderUpdateSignature = "X-MiniRMM-Signature"
	// update-agent job parameters.
	ParamVersion  = "version"
	ParamPlatform = "platform"
)

// UpdateRequest asks for the binary of an update-agent job
// (POST /api/agent/update; the response body is the binary).
type UpdateRequest struct {
	JobID    string `json:"job_id"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
}
