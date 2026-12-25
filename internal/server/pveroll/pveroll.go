// Package pveroll decides what a rolling Proxmox node update does: whether
// a node may go down now, where its guests go, and when the cluster is back
// to health. It only reads facts; the server's run engine acts on its plans.
package pveroll

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Policy choices for nodes.
const (
	UnmovableShutdown = "shutdown" // guests that cannot be live-migrated are shut down for the reboot
	UnmovableBlock    = "block"    // ... or they stop the run
	LocalMigrate      = "migrate"  // migrate guests with local disks (copying the disks)
	LocalShutdown     = "shutdown"
	LocalBlock        = "block"
)

// Options are the node policy's choices.
type Options struct {
	Unmovable   string // UnmovableShutdown, UnmovableBlock
	LocalDisks  string // LocalMigrate, LocalShutdown, LocalBlock
	MoveBack    bool   // move non-HA guests back after the node is done
	Guided      bool   // wait for a click after every step
	TwoNodeAuto bool   // allow automatic runs on 2 nodes without a QDevice
	Standalone  bool   // the admin confirmed that a standalone node may go down in the window
	// InPlace: the node is patched but never rebooted (the policy's reboot
	// is "never"), so nothing is planned for it going down: no HA
	// maintenance, no guest moves or shutdowns, no Ceph noout. The guests
	// keep running through the dist-upgrade.
	InPlace bool
}

// Topologies.
const (
	TopoStandalone = "standalone"
	TopoTwoQDevice = "2 nodes + QDevice"
	TopoTwoNode    = "2 nodes, no QDevice"
	TopoCluster    = "3 or more nodes"
)

// Topology names the cluster's shape.
func Topology(f *api.PVEFacts) string {
	switch {
	case f.Cluster == "" || len(f.Nodes) <= 1:
		return TopoStandalone
	case len(f.Nodes) == 2 && f.Quorum.QDevice:
		return TopoTwoQDevice
	case len(f.Nodes) == 2:
		return TopoTwoNode
	}
	return TopoCluster
}

// Guided reports whether the run must wait for a click after each step:
// the policy asks for it, or the topology defaults to it (2 nodes without
// a QDevice, unless the admin opted in to automatic runs).
func Guided(f *api.PVEFacts, o Options) bool {
	return o.Guided || (Topology(f) == TopoTwoNode && !o.TwoNodeAuto)
}

// Baseline is the cluster's health at the start of a run. Later waits
// require no check that is not in it.
type Baseline struct {
	CephChecks []string `json:"ceph_checks,omitempty"`
	Ceph       bool     `json:"ceph"`
	CephNodes  []string `json:"ceph_nodes,omitempty"` // nodes that reported Ceph
	CephPGs    bool     `json:"ceph_pgs,omitempty"`   // it had placement groups
	ZFS        []string `json:"zfs,omitempty"`
}

// TakeBaseline records the health now. A cluster that is already in error
// (HEALTH_ERR, a degraded pool) is refused.
func TakeBaseline(all []*api.PVEFacts) (Baseline, []string) {
	var b Baseline
	var problems []string
	for _, f := range all {
		if f.Ceph != nil {
			b.Ceph = true
			b.CephNodes = union(b.CephNodes, []string{f.Node})
			b.CephPGs = b.CephPGs || f.Ceph.PGs > 0
			if f.Ceph.Health == "HEALTH_ERR" {
				problems = append(problems, "Ceph is in HEALTH_ERR ("+strings.Join(f.Ceph.Checks, ", ")+")")
			}
			b.CephChecks = union(b.CephChecks, f.Ceph.Checks)
		}
		for _, z := range f.ZFS {
			b.ZFS = union(b.ZFS, []string{f.Node + ": " + z})
			if strings.Contains(z, "DEGRADED") || strings.Contains(z, "FAULTED") || strings.Contains(z, "UNAVAIL") {
				problems = append(problems, "ZFS pool on "+f.Node+" is "+z)
			}
		}
	}
	return b, dedupe(problems)
}

// Health compares the cluster with the baseline: quorate, every node
// online, no new Ceph check or ZFS problem, every PG active+clean. It
// returns what is still wrong (empty: healthy). What a node could not read
// is not healthy either.
func Health(b Baseline, all []*api.PVEFacts) []string {
	var why []string
	for _, f := range all {
		for _, e := range f.Errors {
			if !strings.HasPrefix(e, api.PVEGuestConfigError) {
				why = append(why, f.Node+" could not read "+e)
			}
		}
		why = append(why, health(b, f)...)
	}
	return dedupe(why)
}

// health is Health for what one node did report.
func health(b Baseline, f *api.PVEFacts) []string {
	var why []string
	if !f.Quorum.Quorate {
		why = append(why, f.Node+" reports no quorum")
	}
	for _, n := range f.Nodes {
		if !n.Online {
			why = append(why, "node "+n.Name+" is offline")
		}
	}
	switch {
	case f.Ceph == nil:
		if contains(b.CephNodes, f.Node) {
			why = append(why, f.Node+" no longer reports Ceph's health")
		}
	case f.Ceph.Health != "HEALTH_OK" && f.Ceph.Health != "HEALTH_WARN" && f.Ceph.Health != "HEALTH_ERR":
		why = append(why, "Ceph's health could not be read on "+f.Node)
	default:
		if f.Ceph.Health == "HEALTH_ERR" { // never in a baseline
			why = append(why, "Ceph is in HEALTH_ERR ("+strings.Join(f.Ceph.Checks, ", ")+")")
		}
		for _, c := range f.Ceph.Checks {
			if !contains(b.CephChecks, c) && c != "OSDMAP_FLAGS" { // noout itself raises OSDMAP_FLAGS
				why = append(why, "new Ceph health check "+c)
			}
		}
		if f.Ceph.PGClean < f.Ceph.PGs {
			why = append(why, fmt.Sprintf("Ceph: %d of %d PGs active+clean", f.Ceph.PGClean, f.Ceph.PGs))
		}
		if b.CephPGs && f.Ceph.PGs == 0 {
			why = append(why, "Ceph's placement groups could not be read on "+f.Node)
		}
	}
	for _, z := range f.ZFS {
		if !contains(b.ZFS, f.Node+": "+z) {
			why = append(why, "ZFS on "+f.Node+": "+z)
		}
	}
	return why
}

// Plan is what taking one node down means.
type Plan struct {
	Node     string
	Topology string
	Problems []string // stop the run before touching anything
	Warnings []string
	// Maintenance: HA resources exist, so the node enters HA maintenance
	// (which moves HA guests).
	Maintenance bool
	Ceph        bool
	Moves       []api.PVEMove  // MiniRMM's evacuation, in order
	Placement   map[int]string // every guest's node now
	Notes       []string       // per guest: what happens to it and why
}

// Cluster is what the server knows beyond one node's facts.
type Cluster struct {
	Versions   map[string]string // node → pve-manager version (from each node agent)
	CPUs       map[string]string // node → CPU model
	Agents     map[string]bool   // nodes with a node agent
	Members    map[string]bool   // nodes that another node counts as a cluster member
	ServerVMID int               // the guest running the MiniRMM server (0: not in this cluster)
	InOurRun   map[string]bool   // nodes this run put in maintenance (a resume)
}

// Precheck decides whether node may go down now and plans its evacuation.
func Precheck(f *api.PVEFacts, node string, o Options, c Cluster, base *Baseline) Plan {
	p := Plan{Node: node, Topology: Topology(f), Placement: map[int]string{}}
	bad := func(format string, a ...any) { p.Problems = append(p.Problems, fmt.Sprintf(format, a...)) }
	warn := func(format string, a ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(format, a...)) }
	for _, e := range f.Errors {
		if o.InPlace && strings.HasPrefix(e, api.PVEGuestConfigError) {
			warn("could not read %s", e) // the guests stay where they are
		} else {
			bad("could not read %s", e)
		}
	}
	if f.Cluster == "" && c.Members[node] {
		bad("%s says it is in no cluster, but another node counts it as a member", node)
	}
	var self *api.PVENode
	for i := range f.Nodes {
		if f.Nodes[i].Name == node {
			self = &f.Nodes[i]
		}
	}
	if self == nil {
		bad("node %s is not in the cluster's node list", node)
		return p
	}

	// Versions: one major version across the cluster.
	majors := map[string][]string{}
	for n, v := range c.Versions {
		m, _, _ := strings.Cut(v, ".")
		majors[m] = append(majors[m], n)
	}
	if len(majors) > 1 {
		var parts []string
		for m, ns := range majors {
			sort.Strings(ns)
			parts = append(parts, "PVE "+m+" on "+strings.Join(ns, ", "))
		}
		sort.Strings(parts)
		bad("mixed major versions (%s): finish the major upgrade by hand first, see https://pve.proxmox.com/wiki/Upgrade_from_8_to_9", strings.Join(parts, "; "))
	}
	for _, n := range f.Nodes {
		if !c.Agents[n.Name] && n.Name != node {
			warn("node %s has no MiniRMM agent: it is not updated in this run", n.Name)
		}
	}

	// Membership, quorum.
	for _, n := range f.Nodes {
		if !n.Online {
			bad("node %s is offline", n.Name)
		}
		if n.Maintenance && !c.InOurRun[n.Name] {
			bad("node %s is already in HA maintenance", n.Name)
		}
	}
	if !f.Quorum.Quorate {
		bad("the cluster is not quorate")
	}
	ha := len(f.HAResources) > 0
	p.Maintenance = ha && !o.InPlace
	if !o.InPlace {
		// Quorum, standalone and 2-node concerns are about the node going
		// down; patched in place, it stays up.
		p.checkTopology(f, node, o, ha, bad, warn)
	}

	// Health baseline.
	if base != nil {
		for _, w := range dedupe(health(*base, f)) {
			bad("health: %s", w)
		}
	}
	if f.Ceph != nil && !o.InPlace {
		p.Ceph = true
	}
	for _, w := range f.Repos.Warnings {
		warn("repositories on this node: %s", w)
	}
	if o.InPlace {
		running := 0
		for _, g := range f.Guests {
			if g.Node == node && !g.Template && g.Status == "running" {
				running++
			}
		}
		guests := fmt.Sprintf("%d running guests stay", running)
		if running == 1 {
			guests = "1 running guest stays"
		}
		p.Notes = append(p.Notes, "patch in place (reboots are off): "+guests+" where they are and keep running")
		return p
	}
	return p.planMoves(f, node, o, c)
}

// checkTopology refuses a node going down when the cluster can't take it.
func (p *Plan) checkTopology(f *api.PVEFacts, node string, o Options, ha bool, bad, warn func(string, ...any)) {
	switch p.Topology {
	case TopoStandalone:
		if !o.Standalone {
			bad("standalone node: every guest stops while it reboots. Confirm this once in the Proxmox nodes policy")
		}
	case TopoTwoNode:
		warn("2 nodes without a QDevice: the other node loses quorum while %s reboots (/etc/pve is read-only meanwhile)", node)
		if ha && !Guided(f, o) {
			bad("automatic runs on 2 nodes without a QDevice are blocked while HA resources exist: a node without quorum can fence itself. Use guided mode")
		}
	default:
		left := f.Quorum.TotalVotes - f.Quorum.NodeVotes[node]
		if f.Quorum.NodeVotes[node] == 0 {
			left = f.Quorum.TotalVotes - 1
		}
		if left < f.Quorum.Quorum {
			bad("with %s down the cluster keeps %d votes, %d are needed for quorum", node, left, f.Quorum.Quorum)
		}
	}
}

// planMoves plans the evacuation of node's running guests.
func (p Plan) planMoves(f *api.PVEFacts, node string, o Options, c Cluster) Plan {
	bad := func(format string, a ...any) { p.Problems = append(p.Problems, fmt.Sprintf(format, a...)) }
	warn := func(format string, a ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(format, a...)) }

	// Targets: other online nodes, with room counted by configured
	// maximum memory of the guests running there.
	room := map[string]int64{}
	var targets []string
	for _, n := range f.Nodes {
		if n.Name != node && n.Online && !n.Maintenance {
			room[n.Name] = n.MaxMem
			targets = append(targets, n.Name)
		}
	}
	for _, g := range f.Guests {
		p.Placement[g.VMID] = g.Node
		if g.Node != node && g.Status == "running" && room[g.Node] > 0 {
			room[g.Node] -= g.MaxMem
		}
	}
	free := map[string]map[string]int64{} // node → storage → free bytes
	for _, s := range f.Storages {
		if free[s.Node] == nil {
			free[s.Node] = map[string]int64{}
		}
		free[s.Node][s.Name] = s.Total - s.Used
	}
	cpuRisk := CPURisk(c.CPUs, node, targets)

	// Guests on the node, biggest first so they get the roomiest target.
	var mine []api.PVEVM
	for _, g := range f.Guests {
		if g.Node != node || g.Template {
			continue
		}
		switch g.Status {
		case "stopped":
		case "running":
			mine = append(mine, g)
		default:
			if p.Topology != TopoStandalone { // there every guest stops anyway
				bad("%s may be running: Proxmox gives its status as %q (is pvestatd running on %s?)", label(g), g.Status, node)
			}
		}
	}
	sort.Slice(mine, func(i, j int) bool {
		if (mine[i].VMID == c.ServerVMID) != (mine[j].VMID == c.ServerVMID) {
			return mine[i].VMID == c.ServerVMID
		}
		if mine[i].MaxMem != mine[j].MaxMem {
			return mine[i].MaxMem > mine[j].MaxMem
		}
		return mine[i].VMID < mine[j].VMID
	})
	if p.Topology == TopoStandalone {
		for _, g := range mine {
			p.Notes = append(p.Notes, fmt.Sprintf("%s: stops with the reboot and starts again by its own boot setting (onboot=%v)", label(g), g.OnBoot))
		}
		return p
	}
	if len(targets) == 0 {
		if len(mine) > 0 {
			bad("no other node can take the guests")
		}
		return p
	}
	var shutdowns []api.PVEMove
	for _, g := range mine {
		if g.Lock != "" {
			bad("%s is locked (%s)", label(g), g.Lock)
			continue
		}
		blockers := Blockers(g, cpuRisk)
		local := len(g.LocalDisks) > 0
		var diskBytes int64
		for _, d := range g.LocalDisks {
			diskBytes += d.Size
		}
		if g.HA {
			// The HA manager moves it when the node enters maintenance.
			if len(blockers) > 0 {
				bad("HA guest %s cannot be migrated by the HA manager: %s", label(g), strings.Join(blockers, ", "))
			}
			if local {
				warn("HA guest %s has local disks; the HA manager's migration copies them or fails", label(g))
			}
			t := pick(room, targets, g.MaxMem, nil)
			if t == "" {
				bad("no node has %s of free memory for HA guest %s", gib(g.MaxMem), label(g))
				continue
			}
			room[t] -= g.MaxMem
			p.Notes = append(p.Notes, fmt.Sprintf("%s: HA, moved by the HA manager (room planned on %s)", label(g), t))
			continue
		}
		shutdown := func(why string) {
			shutdowns = append(shutdowns, api.PVEMove{VMID: g.VMID, Type: g.Type, Action: "shutdown", From: node, TimeoutSec: 600})
			p.Notes = append(p.Notes, fmt.Sprintf("%s: shut down for the reboot (%s), started again afterwards", label(g), why))
		}
		if len(blockers) > 0 {
			if o.Unmovable == UnmovableBlock {
				bad("%s cannot be live-migrated: %s", label(g), strings.Join(blockers, ", "))
			} else {
				shutdown(strings.Join(blockers, ", "))
			}
			continue
		}
		if local && len(g.Replicated) == 0 {
			switch o.LocalDisks {
			case LocalBlock:
				bad("%s has local disks (%s) and the policy does not migrate them", label(g), gib(diskBytes))
				continue
			case LocalShutdown, "":
				shutdown("local disks, " + gib(diskBytes))
				continue
			}
		}
		// Prefer a replication target: the disks are already there.
		var prefer []string
		for _, r := range g.Replicated {
			if room[r] > 0 {
				prefer = append(prefer, r)
			}
		}
		var t string
		if local && len(g.Replicated) == 0 {
			t = pick(room, targets, g.MaxMem, func(n string) bool {
				need := map[string]int64{}
				for _, d := range g.LocalDisks {
					need[d.Storage] += d.Size
				}
				for st, b := range need {
					if free[n][st] < b {
						return false
					}
				}
				return true
			})
		} else {
			t = pick(room, append(prefer, targets...), g.MaxMem, nil)
		}
		if t == "" {
			if local && len(g.Replicated) == 0 {
				bad("no node has %s of free memory and %s of space on the same storage for %s", gib(g.MaxMem), gib(diskBytes), label(g))
			} else {
				bad("no node has %s of free memory for %s", gib(g.MaxMem), label(g))
			}
			continue
		}
		room[t] -= g.MaxMem
		if local && len(g.Replicated) == 0 {
			for _, d := range g.LocalDisks {
				free[t][d.Storage] -= d.Size
			}
		}
		m := api.PVEMove{VMID: g.VMID, Type: g.Type, Action: "migrate", From: node, Target: t,
			WithLocalDisks: local && g.Type == "qemu", TimeoutSec: MoveTimeout(diskBytes)}
		p.Moves = append(p.Moves, m)
		how := "live migration"
		if g.Type == "lxc" {
			how = "restart migration (down while it moves"
			if local {
				how += fmt.Sprintf(", about %s for %s of disk", duration(diskBytes), gib(diskBytes))
			}
			how += ")"
		} else if local {
			how += fmt.Sprintf(" with local disks (%s, about %s)", gib(diskBytes), duration(diskBytes))
		}
		if g.VMID == c.ServerVMID {
			how += "; this is the MiniRMM server, which is down while it moves"
		}
		p.Notes = append(p.Notes, fmt.Sprintf("%s: %s to %s", label(g), how, t))
	}
	p.Moves = append(p.Moves, shutdowns...)
	p.Problems = dedupe(p.Problems)
	return p
}

// CPURisk says why a VM with cpu type host may not survive a live
// migration from node to targets: their CPU models differ, or one of them
// is unknown (a node without an agent reports none). "" when every model
// is known and the same, or there is no target.
func CPURisk(cpus map[string]string, node string, targets []string) string {
	if len(targets) == 0 {
		return ""
	}
	var unknown []string
	differ := false
	for _, n := range append([]string{node}, targets...) {
		switch {
		case cpus[n] == "":
			unknown = append(unknown, n)
		case cpus[node] != "" && cpus[n] != cpus[node]:
			differ = true
		}
	}
	switch {
	case differ:
		return "cpu type host on nodes with different CPU models"
	case len(unknown) > 0:
		sort.Strings(unknown)
		return "cpu type host, and the CPU model of " + strings.Join(unknown, ", ") + " is unknown (no confirmed node agent)"
	}
	return ""
}

// MigrationTargets are the nodes a guest on node could move to: online,
// not in maintenance.
func MigrationTargets(f *api.PVEFacts, node string) []string {
	var t []string
	for _, n := range f.Nodes {
		if n.Name != node && n.Online && !n.Maintenance {
			t = append(t, n.Name)
		}
	}
	return t
}

// Blockers lists why a guest cannot be live-migrated; cpuRisk is CPURisk
// for its node.
func Blockers(g api.PVEVM, cpuRisk string) []string {
	var b []string
	if g.Type == "qemu" && g.CPU == "host" && cpuRisk != "" {
		b = append(b, cpuRisk)
	}
	if len(g.Passthrough) > 0 {
		b = append(b, "passthrough: "+strings.Join(g.Passthrough, ", "))
	}
	if g.LocalISO != "" {
		b = append(b, "ISO on node-local storage mounted ("+g.LocalISO+")")
	}
	return b
}

// pick returns the candidate with the most room that fits need (and ok).
func pick(room map[string]int64, cands []string, need int64, ok func(string) bool) string {
	best := ""
	for _, n := range cands {
		if room[n] < need || (ok != nil && !ok(n)) {
			continue
		}
		if best == "" || room[n] > room[best] {
			best = n
		}
	}
	return best
}

// MoveTimeout is 10 minutes plus twice the time to copy the local disks
// at 50 MB/s.
func MoveTimeout(diskBytes int64) int {
	return 600 + int(2*diskBytes/(50<<20))
}

func duration(b int64) string {
	s := b / (100 << 20) // ~100 MB/s
	if s < 60 {
		return "1 minute"
	}
	return strconv.FormatInt(s/60, 10) + " minutes"
}

func gib(b int64) string {
	return strconv.FormatFloat(float64(b)/(1<<30), 'f', 1, 64) + " GiB"
}

func label(g api.PVEVM) string {
	kind := "VM"
	if g.Type == "lxc" {
		kind = "CT"
	}
	if g.Name == "" {
		return fmt.Sprintf("%s %d", kind, g.VMID)
	}
	return fmt.Sprintf("%s %d (%s)", kind, g.VMID, g.Name)
}

// Restore plans what happens after the node is back: guests MiniRMM shut
// down are started again on it; with MoveBack, non-HA guests MiniRMM
// migrated are moved back. done is the evacuation that ran.
func Restore(f *api.PVEFacts, node string, done []api.PVEMove, moveBack bool) []api.PVEMove {
	where := map[int]api.PVEVM{}
	for _, g := range f.Guests {
		where[g.VMID] = g
	}
	var out []api.PVEMove
	for _, m := range done {
		g, ok := where[m.VMID]
		if !ok {
			continue // deleted meanwhile
		}
		switch m.Action {
		case "shutdown":
			if g.Node == node && g.Status != "running" {
				out = append(out, api.PVEMove{VMID: m.VMID, Type: g.Type, Action: "start", From: node, TimeoutSec: 600})
			}
		case "migrate":
			if moveBack && !g.HA && g.Node != node {
				var disk int64
				for _, d := range g.LocalDisks {
					disk += d.Size
				}
				out = append(out, api.PVEMove{VMID: m.VMID, Type: g.Type, Action: "migrate", From: g.Node, Target: node,
					WithLocalDisks: len(g.LocalDisks) > 0 && g.Type == "qemu", TimeoutSec: MoveTimeout(disk)})
			}
		}
	}
	return out
}

// Order is the order nodes are updated in: by name, with the node that
// runs the MiniRMM server last.
func Order(nodes []string, serverNode string) []string {
	out := append([]string(nil), nodes...)
	sort.Slice(out, func(i, j int) bool {
		if (out[i] == serverNode) != (out[j] == serverNode) {
			return out[j] == serverNode
		}
		return out[i] < out[j]
	})
	return out
}

// ServerGuest finds the guest whose MACs include one of the server's own.
func ServerGuest(f *api.PVEFacts, macs []string) (vmid int, node string) {
	for _, g := range f.Guests {
		for _, m := range g.MACs {
			for _, s := range macs {
				if strings.EqualFold(m, s) {
					return g.VMID, g.Node
				}
			}
		}
	}
	return 0, ""
}

func union(a, b []string) []string {
	for _, x := range b {
		if !contains(a, x) {
			a = append(a, x)
		}
	}
	sort.Strings(a)
	return a
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func dedupe(l []string) []string {
	var out []string
	for _, s := range l {
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
