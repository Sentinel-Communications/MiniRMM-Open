package api

import "time"

// Milestones 16, 20 and 21: host health, inventory and saved scripts.

// DiskUse is one mounted filesystem (Linux) or fixed drive (Windows).
type DiskUse struct {
	Mount   string `json:"mount"` // "/", "/data", "C:"
	FS      string `json:"fs"`    // ext4, zfs, NTFS
	TotalKB int64  `json:"total_kb"`
	AvailKB int64  `json:"avail_kb"`
}

// SMARTReport is the disk health of a physical machine, read with
// smartctl every few hours.
type SMARTReport struct {
	At    time.Time   `json:"at"`
	Disks []SMARTDisk `json:"disks"`
	Error string      `json:"error,omitempty"` // smartctl missing or failing
}

// SMARTDisk is one disk's health. Counts are -1 when the disk doesn't
// report them.
type SMARTDisk struct {
	Device      string `json:"device"` // /dev/sda
	Model       string `json:"model"`
	Serial      string `json:"serial"`
	Passed      bool   `json:"passed"`         // the disk's own overall assessment
	TempC       int    `json:"temp_c"`         // 0: unknown
	Reallocated int64  `json:"reallocated"`    // sectors (ATA 5)
	Pending     int64  `json:"pending"`        // sectors waiting to be reallocated (ATA 197)
	MediaErrors int64  `json:"media_errors"`   // NVMe
	WearPct     int    `json:"wear_pct"`       // NVMe percentage used, -1: unknown
	Note        string `json:"note,omitempty"` // why it could not be read
}

// Protection is what protects a Windows machine, read about once an hour.
type Protection struct {
	At    time.Time `json:"at"`
	Error string    `json:"error,omitempty"` // why nothing could be read
	// Defender is Microsoft Defender Antivirus; nil if it isn't installed
	// or, with DefenderError, can't be read though it runs.
	Defender      *Defender `json:"defender,omitempty"`
	DefenderError string    `json:"defender_error,omitempty"`
	// Others are other antivirus programs. Windows Server doesn't know of
	// any, whatever is installed: OthersKnown is false.
	OthersKnown bool        `json:"others_known,omitempty"`
	Others      []Antivirus `json:"others,omitempty"`
	// Drives and their encryption with BitLocker; DrivesKnown is false
	// where BitLocker isn't installed (Windows Server) or, with DrivesError,
	// can't be read.
	DrivesKnown bool              `json:"drives_known,omitempty"`
	DrivesError string            `json:"drives_error,omitempty"`
	Drives      []DriveProtection `json:"drives,omitempty"`
}

// Defender is the state of Microsoft Defender Antivirus.
type Defender struct {
	On            bool      `json:"on"`
	Realtime      bool      `json:"realtime"`          // checks files as they are used
	Passive       bool      `json:"passive,omitempty"` // leaves that to another product
	Tamper        bool      `json:"tamper,omitempty"`  // programs can't switch it off
	Definitions   string    `json:"definitions,omitempty"`
	DefinitionsAt time.Time `json:"definitions_at,omitzero"`
	ScannedAt     time.Time `json:"scanned_at,omitzero"`
	Threats       []string  `json:"threats,omitempty"` // found and not removed
	ThreatsError  string    `json:"threats_error,omitempty"`
}

// Antivirus is another antivirus program, as Windows Security Center has it.
type Antivirus struct {
	Name    string `json:"name"`
	On      bool   `json:"on"`
	Current bool   `json:"current"` // its definitions are up to date
}

// DriveProtection is one drive's encryption.
type DriveProtection struct {
	Drive   string `json:"drive"` // "C:"
	System  bool   `json:"system,omitempty"`
	State   string `json:"state"`             // Drive*
	Percent int    `json:"percent,omitempty"` // encrypted
	Method  string `json:"method,omitempty"`
}

// States of a drive's encryption.
const (
	DriveOn         = "on"
	DriveOff        = "off"
	DriveSuspended  = "suspended" // encrypted, with the key next to it
	DriveWaiting    = "waiting"   // the same, because it was never activated
	DriveEncrypting = "encrypting"
	DriveDecrypting = "decrypting"
	DriveLocked     = "locked"
)

// Other returns another antivirus program that is on, or nil.
func (p *Protection) Other() *Antivirus {
	for i := range p.Others {
		if p.Others[i].On {
			return &p.Others[i]
		}
	}
	return nil
}

// Guarded reports whether an antivirus program protects the machine in real
// time. known is false if that can't be told.
func (p *Protection) Guarded() (ok, known bool) {
	switch d := p.Defender; {
	case p.Error != "":
		return false, false
	case p.Other() != nil:
		return true, true
	case d != nil && !d.Passive:
		return d.On && d.Realtime, true
	case p.DefenderError != "":
		return false, false
	}
	// On a server, another one may be in charge without Windows knowing it.
	return false, p.OthersKnown
}

// Inventory is a host's hardware and installed software, sent once a day
// and when asked for (POST /api/agent/inventory).
type Inventory struct {
	CollectedAt time.Time  `json:"collected_at"`
	Hardware    Hardware   `json:"hardware"`
	Manager     string     `json:"manager"` // where the software list comes from: dpkg, rpm, apk, windows
	Software    []Software `json:"software"`
	Error       string     `json:"error,omitempty"` // the software list could not be read
	// Sources: the software list says what each package was built from.
	// Vulnerabilities are published by source package.
	Sources bool `json:"sources,omitempty"`
	// Docker: this host has Docker or Podman, and Containers lists what it
	// has, unless ContainersError says why not.
	Docker          bool        `json:"docker,omitempty"`
	Containers      []Container `json:"containers,omitempty"`
	ContainersError string      `json:"containers_error,omitempty"`
}

// Container is a container on a host.
type Container struct {
	Name    string `json:"name"`
	Image   string `json:"image"`             // as it was started: nginx:1.27
	State   string `json:"state,omitempty"`   // running, exited, …
	Project string `json:"project,omitempty"` // of Docker Compose
	// Digests identify the image it runs in the registry; none for an
	// image that was built on the host.
	Digests []string `json:"digests,omitempty"`
	// CanUpdate: the agent can update its Compose project; WhyNot says why
	// it can't.
	CanUpdate bool   `json:"can_update,omitempty"`
	WhyNot    string `json:"why_not,omitempty"`
}

// Hardware is what the machine says about itself. In VMs and containers
// it describes the virtual machine.
type Hardware struct {
	Vendor   string   `json:"vendor"`
	Model    string   `json:"model"`
	Serial   string   `json:"serial"`
	BIOS     string   `json:"bios"` // vendor, version and date
	CPU      string   `json:"cpu"`
	Cores    int      `json:"cores"` // logical CPUs
	MemoryKB int64    `json:"memory_kb"`
	Disks    []HWDisk `json:"disks"`
}

// HWDisk is a physical (or virtual) disk.
type HWDisk struct {
	Name   string `json:"name"` // sda, nvme0n1, PhysicalDrive0
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Bytes  int64  `json:"bytes"`
}

// Software is one installed package or program.
type Software struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher,omitempty"`
	// The source package it was built from (dpkg), when Inventory.Sources.
	// Left out where they are the same as Name and Version.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Inventory limits, checked by both sides.
const (
	MaxSoftware    = 20000
	MaxInventoryKB = 4096
	MaxContainers  = 500
)

// Script modes: what a host's own config says about saved scripts, like
// the console's modes.
const (
	ScriptsOn   = "on"
	ScriptsOff  = "off"
	ScriptsAuto = "auto"
)

// Script languages.
const (
	LangShell      = "sh"         // /bin/sh on Linux
	LangPowerShell = "powershell" // Windows PowerShell 5.1
)

// Script job parameters (job type "script").
const (
	ParamScriptName = "script"
	ParamScriptLang = "lang"
	ParamScriptBody = "body"
	ParamTimeoutSec = "timeout_sec"
	ParamProject    = "project"
	ParamScriptRun  = "script_run" // the run the job belongs to (server side)
)

// Script limits, checked by both sides.
const (
	MaxScriptBytes   = 64 << 10
	MaxScriptTimeout = 60 * time.Minute
)

// TypeScript and TypeInventory are job types.
const (
	TypeScript    = "script"
	TypeInventory = "inventory"
	// TypeContainerUpdate updates one Docker Compose project (ParamProject)
	// that the agent itself finds on its host.
	TypeContainerUpdate = "container-update"
)
