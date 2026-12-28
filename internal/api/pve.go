package api

import "time"

// Proxmox node facts (milestone 8). A node agent reports the cluster as its
// node sees it: most of this is cluster-wide (pvesh reads the cluster
// file system), plus a few things only the node itself knows (its CPU,
// kernels, repositories).

// PVEFacts is what a Proxmox node agent reports.
type PVEFacts struct {
	CollectedAt time.Time `json:"collected_at"`
	Node        string    `json:"node"`      // this node's name in the cluster
	Version     string    `json:"version"`   // pve-manager version, e.g. 8.3.2
	CPUModel    string    `json:"cpu_model"` // /proc/cpuinfo model name
	Cluster     string    `json:"cluster"`   // "" for a standalone node
	// ClusterID tells clusters apart whatever they are called: the SHA-256
	// fingerprint of the root certificate that every node of a cluster
	// shares. A standalone node has its own. "": unknown.
	ClusterID   string    `json:"cluster_id,omitempty"`
	Quorum      PVEQuorum `json:"quorum"`       // from pvecm status
	Nodes       []PVENode `json:"nodes"`        // every node in the cluster
	Guests      []PVEVM   `json:"guests"`       // every guest in the cluster
	Storages    []PVEStor `json:"storages"`     // storages per node, with free space
	HAResources []string  `json:"ha_resources"` // "vm:100", "ct:200"
	Kernel      PVEKernel `json:"kernel"`
	Repos       PVERepos  `json:"repos"`
	ZFS         []string  `json:"zfs"`              // zpool status -x problem lines; empty: healthy (or no ZFS)
	Ceph        *PVECeph  `json:"ceph"`             // nil: no Ceph
	Errors      []string  `json:"errors,omitempty"` // what could not be read: "what: why"
	// NodeJobs is whether the node's own agent.yaml allows node jobs:
	// NodeJobsOn or NodeJobsOff. "": the agent is too old to say.
	NodeJobs string `json:"node_jobs,omitempty"`
}

const (
	NodeJobsOn  = "on"
	NodeJobsOff = "off"
	// NodeJobsRefused is in what an agent answers to a node job when its
	// agent.yaml doesn't allow them. The server knows the reason by it, so
	// it stays as it is.
	NodeJobsRefused = "pve_host_jobs is not enabled in this node's"
)

// PVEQuorum is the corosync vote count.
type PVEQuorum struct {
	Quorate       bool           `json:"quorate"`
	ExpectedVotes int            `json:"expected_votes"`
	TotalVotes    int            `json:"total_votes"`
	Quorum        int            `json:"quorum"` // votes needed
	QDevice       bool           `json:"qdevice"`
	NodeVotes     map[string]int `json:"node_votes"` // by node name
}

// PVENode is one node of the cluster.
type PVENode struct {
	Name        string `json:"name"`
	Online      bool   `json:"online"`
	Maintenance bool   `json:"maintenance"` // HA maintenance mode
	MaxMem      int64  `json:"maxmem"`
	Mem         int64  `json:"mem"`
}

// PVEVM is one guest.
type PVEVM struct {
	VMID        int       `json:"vmid"`
	Type        string    `json:"type"` // qemu, lxc
	Name        string    `json:"name"`
	Node        string    `json:"node"`
	Status      string    `json:"status"` // running, stopped, unknown (pvestatd does not report)
	MaxMem      int64     `json:"maxmem"`
	HA          bool      `json:"ha"`
	CPU         string    `json:"cpu"` // qemu cpu type, e.g. host, x86-64-v2-AES
	Passthrough []string  `json:"passthrough,omitempty"`
	LocalISO    string    `json:"local_iso,omitempty"`
	LocalDisks  []PVEDisk `json:"local_disks,omitempty"`
	MACs        []string  `json:"macs,omitempty"`
	Lock        string    `json:"lock,omitempty"`
	Template    bool      `json:"template,omitempty"`
	OnBoot      bool      `json:"onboot,omitempty"`
	Replicated  []string  `json:"replicated,omitempty"` // ZFS replication targets
	UUID        string    `json:"uuid,omitempty"`       // smbios1 uuid (VMs)
}

// PVEDisk is a guest disk on storage that is not shared.
type PVEDisk struct {
	Key     string `json:"key"` // scsi0, rootfs, mp0
	Storage string `json:"storage"`
	Size    int64  `json:"size"` // bytes
}

// PVEStor is one storage as seen from one node.
type PVEStor struct {
	Node   string `json:"node"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Shared bool   `json:"shared"`
	Total  int64  `json:"total"`
	Used   int64  `json:"used"`
	Active bool   `json:"active"`
}

// PVEKernel is the node's kernel state.
type PVEKernel struct {
	Running string   `json:"running"`
	Newest  string   `json:"newest"`  // newest installed proxmox-kernel/pve-kernel
	Pinned  string   `json:"pinned"`  // proxmox-boot-tool pin, if any
	Boot    string   `json:"boot"`    // what the next boot uses: pinned, else newest
	Reboot  bool     `json:"reboot"`  // Boot differs from Running
	Kernels []string `json:"kernels"` // installed
}

// PVERepos is the node's package repository setup.
type PVERepos struct {
	Enterprise     bool     `json:"enterprise"`
	NoSubscription bool     `json:"no_subscription"`
	Test           bool     `json:"test"`
	Subscription   string   `json:"subscription"` // active, notfound, expired, ...
	Warnings       []string `json:"warnings,omitempty"`
}

// CephUnknown is a Ceph health that could not be read.
const CephUnknown = "HEALTH_UNKNOWN"

// PVEGuestConfigError starts the entry in PVEFacts.Errors about one guest's
// config ("config of 101: ..."). Every other entry is about the node or the
// cluster itself.
const PVEGuestConfigError = "config of "

// PVECeph is the Ceph health.
type PVECeph struct {
	Health  string   `json:"health"` // HEALTH_OK, HEALTH_WARN, HEALTH_ERR, CephUnknown
	Checks  []string `json:"checks"` // check names, e.g. MON_CLOCK_SKEW
	PGs     int      `json:"pgs"`
	PGClean int      `json:"pg_clean"` // active+clean
	NoOut   bool     `json:"noout"`
}

// PVEFactsMarker starts the facts line in a pve-precheck job's output.
const PVEFactsMarker = "MINIRMM-PVE-FACTS "

// Parameters of the node jobs.
const (
	ParamAction = "action" // pve-maintenance: enable, disable; pve-ceph-flags: set, unset
	ParamPlan   = "plan"   // pve-evacuate, pve-migrate-back: JSON []PVEMove
	ParamVMID   = "vmid"   // pve-snapshot
	ParamName   = "name"   // pve-snapshot
	ParamDesc   = "description"
	// ParamPVERun marks a patch or reboot job as a step of a rolling node
	// run: only then does a node agent accept it.
	ParamPVERun = "pve_run"
)

// PVEMove is one step of an evacuation or of moving guests back.
type PVEMove struct {
	VMID           int    `json:"vmid"`
	Type           string `json:"type"`
	Action         string `json:"action"` // migrate, shutdown, start
	From           string `json:"from"`   // the node it should be on now
	Target         string `json:"target,omitempty"`
	WithLocalDisks bool   `json:"with_local_disks,omitempty"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`
}
