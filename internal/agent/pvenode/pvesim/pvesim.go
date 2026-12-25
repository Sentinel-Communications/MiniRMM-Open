// Package pvesim simulates a Proxmox VE cluster at the command line level
// (pvesh, pvecm, ha-manager, ceph, zpool, dpkg-query, proxmox-boot-tool),
// so node agents can be tested without Proxmox. Every node of a Cluster
// shares its state; Env(node) is that node's view.
package pvesim

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/pvenode"
)

// Node is one simulated node.
type Node struct {
	Name        string
	IP          string
	Online      bool
	Votes       int
	MaxMem      int64
	Mem         int64
	CPU         string
	Version     string // pve-manager
	Running     string // kernel
	Kernels     []string
	Pinned      string
	Maintenance bool
	Sources     map[string]string // file → content
	Sub         string
}

// Guest is one simulated guest.
type Guest struct {
	VMID     int
	Type     string // qemu, lxc
	Name     string
	Node     string
	Status   string
	MaxMem   int64
	HA       bool
	Config   map[string]any
	Snaps    []string
	Template bool
}

// Storage is one storage (on every node).
type Storage struct {
	Name, Type string
	Shared     bool
	Total      int64
	Used       int64
}

// Cluster is the shared state.
type Cluster struct {
	mu           sync.Mutex
	Name         string // "" = standalone
	CA           string // /etc/pve/pve-root-ca.pem, New makes one; "" = missing
	QDevice      bool
	Nodes        []*Node
	Guests       []*Guest
	Storages     []Storage
	Ceph         bool
	CephHealth   string
	CephChecks   []string
	PGs, PGClean int
	NoOut        bool
	ZFS          string // zpool status -x output; "" = healthy
	// FailMove makes moves of these guests fail.
	FailMove map[int]bool
	// HAStuck keeps HA guests on a node in maintenance (the HA manager
	// does not move them).
	HAStuck bool
	// Hook may answer a command itself: a Proxmox that fails, or gives
	// half an answer. It runs under the cluster lock.
	Hook func(node, call string) (out string, code int, done bool)
	// Unknown: pvestatd does not report, so the resource list gives every
	// guest's status as "unknown".
	Unknown bool
	sleeps  int
	tasks   map[string]string // UPID → exitstatus
	seq     int
	Calls   []string
}

var made atomic.Int64

// New makes a cluster of n nodes (pve1..pveN), 64 GiB each, PVE 8.3.2,
// one shared and one local storage, no guests.
func New(name string, n int) *Cluster {
	c := &Cluster{Name: name, CephHealth: "HEALTH_OK", tasks: map[string]string{}, FailMove: map[int]bool{}}
	c.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fmt.Appendf(nil, "root certificate %d", made.Add(1))}))
	for i := 1; i <= n; i++ {
		c.Nodes = append(c.Nodes, &Node{Name: fmt.Sprintf("pve%d", i), IP: fmt.Sprintf("10.0.0.%d", i), Online: true, Votes: 1,
			MaxMem: 64 << 30, Mem: 8 << 30, CPU: "AMD EPYC 7302P 16-Core Processor", Version: "8.3.2",
			Running: "6.8.12-4-pve", Kernels: []string{"6.8.12-4-pve"}, Sub: "notfound",
			Sources: map[string]string{"/etc/apt/sources.list.d/pve.list": "deb http://download.proxmox.com/debian/pve bookworm pve-no-subscription\n"}})
	}
	c.Storages = []Storage{{Name: "shared", Type: "nfs", Shared: true, Total: 2 << 40}, {Name: "local-zfs", Type: "zfspool", Total: 1 << 40}}
	return c
}

// AddGuest adds a guest. Disks on "shared" are shared.
func (c *Cluster) AddGuest(g *Guest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g.Status == "" {
		g.Status = "running"
	}
	if g.Config == nil {
		g.Config = map[string]any{}
	}
	c.Guests = append(c.Guests, g)
}

// Guest returns a guest by VMID.
func (c *Cluster) Guest(vmid int) *Guest {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.Guests {
		if g.VMID == vmid {
			return g
		}
	}
	return nil
}

// Node returns a node by name.
func (c *Cluster) Node(name string) *Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.node(name)
}

func (c *Cluster) node(name string) *Node {
	for _, n := range c.Nodes {
		if n.Name == name {
			return n
		}
	}
	return nil
}

// Do runs f under the cluster lock.
func (c *Cluster) Do(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

// Count returns how many calls start with prefix.
func (c *Cluster) Count(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, s := range c.Calls {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

// Env is node's view of the cluster.
func (c *Cluster) Env(node string) pvenode.Env {
	return pvenode.Env{
		Run: func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
			return c.run(node, name, args)
		},
		ReadFile: func(p string) ([]byte, error) { return c.readFile(node, p) },
		Glob: func(pat string) ([]string, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			var out []string
			for f := range c.node(node).Sources {
				if ok, _ := path.Match(pat, f); ok {
					out = append(out, f)
				}
			}
			sort.Strings(out)
			return out, nil
		},
		LookPath: func(name string) (string, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if name == "ceph" && !c.Ceph {
				return "", errors.New("not found")
			}
			return "/usr/sbin/" + name, nil
		},
		Hostname: func() (string, error) { return node, nil },
		Now:      time.Now,
		// Waiting is instant; a wait that would never end gives up after
		// 100 rounds, as a real job would at its timeout.
		Sleep: func(ctx context.Context, d time.Duration) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.sleeps++
			if c.sleeps%100 == 0 {
				return context.DeadlineExceeded
			}
			return ctx.Err()
		},
	}
}

func (c *Cluster) readFile(node, p string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.node(node)
	switch p {
	case "/proc/cpuinfo":
		return []byte("processor\t: 0\nmodel name\t: " + n.CPU + "\n"), nil
	case "/etc/pve/pve-root-ca.pem":
		if c.CA != "" {
			return []byte(c.CA), nil
		}
	case "/etc/pve/ceph.conf":
		if c.Ceph {
			return []byte("[global]\n"), nil
		}
	case "/etc/pve/corosync.conf":
		if c.Name != "" {
			return []byte("totem {\n}\n"), nil
		}
	}
	if b := c.guestFile(p); b != nil {
		return b, nil
	}
	if s, ok := n.Sources[p]; ok {
		return []byte(s), nil
	}
	return nil, os.ErrNotExist
}

// guestFile renders a guest's file in /etc/pve/nodes, or returns nil.
func (c *Cluster) guestFile(p string) []byte {
	for _, g := range c.Guests {
		dir := "qemu-server"
		if g.Type == "lxc" {
			dir = "lxc"
		}
		if p != fmt.Sprintf("/etc/pve/nodes/%s/%s/%d.conf", g.Node, dir, g.VMID) {
			continue
		}
		var keys []string
		for k := range g.Config {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("#a note: with a colon\nname: " + g.Name + "\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "%s: %v\n", k, g.Config[k])
		}
		b.WriteString("\n[before-upgrade]\nhostpci7: 0000:07:00\nlock: backup\n") // a snapshot: not in effect
		return []byte(b.String())
	}
	return nil
}

func ok(v any) ([]byte, []byte, int, error) {
	b, _ := json.Marshal(v)
	return b, nil, 0, nil
}

func fail(msg string) ([]byte, []byte, int, error) { return nil, []byte(msg + "\n"), 2, nil }

func (c *Cluster) run(node, name string, args []string) ([]byte, []byte, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	call := strings.TrimSpace(name + " " + strings.Join(args, " "))
	c.Calls = append(c.Calls, node+": "+call)
	if c.Hook != nil {
		if out, code, done := c.Hook(node, call); done {
			if code != 0 {
				return nil, []byte(out + "\n"), code, nil
			}
			return []byte(out), nil, 0, nil
		}
	}
	n := c.node(node)
	switch name {
	case "pveversion":
		return []byte("pve-manager/" + n.Version + "/abcdef (running kernel: " + n.Running + ")\n"), nil, 0, nil
	case "uname":
		return []byte(n.Running + "\n"), nil, 0, nil
	case "dpkg-query":
		var b strings.Builder
		for _, k := range n.Kernels {
			fmt.Fprintf(&b, "proxmox-kernel-%s-signed install ok installed\n", k)
		}
		return []byte(b.String()), nil, 0, nil
	case "proxmox-boot-tool":
		s := "Manually selected kernels:\nNone.\n\nAutomatically selected kernels:\n" + strings.Join(n.Kernels, "\n") + "\n"
		if n.Pinned != "" {
			s += "\nPinned kernel:\n" + n.Pinned + "\n"
		}
		return []byte(s), nil, 0, nil
	case "pvecm":
		return []byte(c.pvecm(node)), nil, 0, nil
	case "zpool":
		if c.ZFS == "" {
			return []byte("all pools are healthy\n"), nil, 0, nil
		}
		return []byte(c.ZFS), nil, 0, nil
	case "ceph":
		return c.ceph(args)
	case "ha-manager":
		if len(args) == 4 && args[0] == "crm-command" && args[1] == "node-maintenance" {
			t := c.node(args[3])
			if t == nil {
				return fail("no such node")
			}
			t.Maintenance = args[2] == "enable"
			if t.Maintenance && !c.HAStuck {
				for _, g := range c.Guests {
					if g.Node == t.Name && g.HA {
						if to := c.otherOnline(t.Name); to != "" {
							g.Node = to
						}
					}
				}
			}
			return nil, nil, 0, nil
		}
		return fail("bad ha-manager call")
	case "pvesh":
		return c.pvesh(node, args)
	}
	return fail(name + ": not simulated")
}

func (c *Cluster) otherOnline(not string) string {
	for _, n := range c.Nodes {
		if n.Name != not && n.Online && !n.Maintenance {
			return n.Name
		}
	}
	return ""
}

func (c *Cluster) pvecm(local string) string {
	total, expected := 0, 0
	var members strings.Builder
	for i, n := range c.Nodes {
		expected += n.Votes
		if n.Online {
			total += n.Votes
			tag := ""
			if n.Name == local {
				tag = " (local)"
			}
			fmt.Fprintf(&members, "0x%08x          %d %s%s\n", i+1, n.Votes, n.IP, tag)
		}
	}
	flags := ""
	if c.QDevice {
		expected++
		total++
		flags = " Qdevice"
		fmt.Fprintf(&members, "0x00000000          1            Qdevice\n")
	}
	quorum := expected/2 + 1
	if total >= quorum {
		flags = "Quorate" + flags
	}
	return fmt.Sprintf(`Cluster information
-------------------
Name:             %s
Config Version:   3

Votequorum information
----------------------
Expected votes:   %d
Highest expected: %d
Total votes:      %d
Quorum:           %d
Flags:            %s

Membership information
----------------------
    Nodeid      Votes Name
%s`, c.Name, expected, expected, total, quorum, strings.TrimSpace(flags), members.String())
}

func (c *Cluster) ceph(args []string) ([]byte, []byte, int, error) {
	if !c.Ceph {
		return fail("ceph: not configured")
	}
	j := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(j, "health detail"):
		checks := map[string]any{}
		for _, k := range c.CephChecks {
			checks[k] = map[string]any{"severity": "HEALTH_WARN"}
		}
		return ok(map[string]any{"status": c.CephHealth, "checks": checks})
	case strings.HasPrefix(j, "pg stat"):
		return ok(map[string]any{"pg_summary": map[string]any{"num_pgs": c.PGs,
			"num_pg_by_state": []map[string]any{{"name": "active+clean", "num": c.PGClean}}}})
	case strings.HasPrefix(j, "osd dump"):
		f := "sortbitwise,recovery_deletes"
		if c.NoOut {
			f += ",noout"
		}
		return ok(map[string]any{"flags": f})
	case j == "osd set noout":
		c.NoOut = true
		return nil, []byte("noout is set\n"), 0, nil
	case j == "osd unset noout":
		c.NoOut = false
		return nil, []byte("noout is unset\n"), 0, nil
	}
	return fail("ceph: not simulated")
}

func (c *Cluster) guest(vmid int) *Guest {
	for _, g := range c.Guests {
		if g.VMID == vmid {
			return g
		}
	}
	return nil
}

func (c *Cluster) task(node, kind string, exit string) string {
	c.seq++
	upid := fmt.Sprintf("UPID:%s:%08X:00000000:00000000:%s::root@pam:", node, c.seq, kind)
	c.tasks[upid] = exit
	return upid
}

func (c *Cluster) pvesh(local string, args []string) ([]byte, []byte, int, error) {
	if len(args) < 2 {
		return fail("pvesh: usage")
	}
	verb, p := args[0], args[1]
	opts := map[string]string{}
	for i := 2; i+1 < len(args); i += 2 {
		opts[strings.TrimPrefix(args[i], "--")] = args[i+1]
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch verb {
	case "get":
		switch {
		case p == "/cluster/status":
			var out []map[string]any
			if c.Name != "" {
				q := 0
				if c.quorate() {
					q = 1
				}
				out = append(out, map[string]any{"type": "cluster", "name": c.Name, "quorate": q, "nodes": len(c.Nodes)})
				for _, n := range c.Nodes {
					out = append(out, map[string]any{"type": "node", "name": n.Name, "ip": n.IP, "online": b2i(n.Online), "local": b2i(n.Name == local)})
				}
			}
			return ok(out)
		case p == "/cluster/resources":
			var out []map[string]any
			if opts["type"] != "vm" {
				for _, n := range c.Nodes {
					st := "online"
					if !n.Online {
						st = "offline"
					}
					out = append(out, map[string]any{"type": "node", "node": n.Name, "status": st, "maxmem": n.MaxMem, "mem": n.Mem})
					for _, s := range c.Storages {
						out = append(out, map[string]any{"type": "storage", "node": n.Name, "storage": s.Name, "plugintype": s.Type,
							"shared": b2i(s.Shared), "maxdisk": s.Total, "disk": s.Used, "status": "available"})
					}
				}
			}
			for _, g := range c.Guests {
				m := map[string]any{"type": g.Type, "vmid": g.VMID, "name": g.Name, "node": g.Node, "status": g.Status, "maxmem": g.MaxMem, "template": b2i(g.Template)}
				if g.HA {
					m["hastate"] = "started"
				}
				if c.Unknown {
					m["status"] = "unknown"
					delete(m, "maxmem")
				}
				out = append(out, m)
			}
			return ok(out)
		case p == "/cluster/ha/resources":
			var out []map[string]any
			for _, g := range c.Guests {
				if g.HA {
					pre := "vm:"
					if g.Type == "lxc" {
						pre = "ct:"
					}
					out = append(out, map[string]any{"sid": pre + strconv.Itoa(g.VMID)})
				}
			}
			return ok(out)
		case p == "/cluster/ha/status/current":
			out := []map[string]any{{"id": "quorum", "status": "OK"}}
			for _, n := range c.Nodes {
				st := "active"
				if n.Maintenance {
					st = "maintenance mode"
				}
				out = append(out, map[string]any{"id": "lrm:" + n.Name, "node": n.Name, "status": n.Name + " (" + st + ")"})
			}
			return ok(out)
		case p == "/cluster/replication":
			return ok([]any{})
		case len(parts) == 3 && parts[0] == "nodes" && parts[2] == "subscription":
			return ok(map[string]any{"status": c.node(parts[1]).Sub})
		case len(parts) == 3 && parts[0] == "nodes" && (parts[2] == "qemu" || parts[2] == "lxc"):
			out := []map[string]any{}
			for _, g := range c.Guests {
				if g.Node == parts[1] && g.Type == parts[2] {
					out = append(out, map[string]any{"vmid": g.VMID, "name": g.Name, "status": g.Status})
				}
			}
			return ok(out)
		case len(parts) == 6 && parts[0] == "nodes" && parts[4] == "status" && parts[5] == "current":
			id, _ := strconv.Atoi(parts[3])
			g := c.guest(id)
			if g == nil || g.Node != parts[1] {
				return fail("no such guest")
			}
			return ok(map[string]any{"status": g.Status})
		case len(parts) == 5 && parts[0] == "nodes" && parts[4] == "config":
			id, _ := strconv.Atoi(parts[3])
			g := c.guest(id)
			if g == nil || g.Node != parts[1] {
				return fail(fmt.Sprintf("Configuration file 'nodes/%s/%s/%d.conf' does not exist", parts[1], parts[2], id))
			}
			return ok(g.Config)
		case len(parts) == 5 && parts[0] == "nodes" && parts[4] == "snapshot":
			id, _ := strconv.Atoi(parts[3])
			g := c.guest(id)
			if g == nil || g.Node != parts[1] {
				return fail("no such guest")
			}
			out := []map[string]any{}
			for _, s := range append(slices.Clone(g.Snaps), "current") {
				out = append(out, map[string]any{"name": s})
			}
			return ok(out)
		case len(parts) == 5 && parts[0] == "nodes" && parts[2] == "tasks" && parts[4] == "status":
			exit, found := c.tasks[parts[3]]
			if !found {
				return fail("no such task")
			}
			return ok(map[string]any{"status": "stopped", "exitstatus": exit})
		case len(parts) == 5 && parts[0] == "nodes" && parts[2] == "tasks" && parts[4] == "log":
			return ok([]map[string]any{{"n": 1, "t": "task log: " + c.tasks[parts[3]]}})
		}
	case "create":
		if len(parts) >= 5 && parts[0] == "nodes" {
			id, _ := strconv.Atoi(parts[3])
			g := c.guest(id)
			if g == nil || g.Node != parts[1] || g.Type != parts[2] {
				return fail(fmt.Sprintf("guest %d is not on node %s", id, parts[1]))
			}
			action := strings.Join(parts[4:], "/")
			switch action {
			case "migrate":
				t := c.node(opts["target"])
				if t == nil || !t.Online {
					return fail("target node is not online")
				}
				if c.FailMove[id] {
					return ok(c.task(parts[1], "qmigrate", "migration aborted"))
				}
				if g.Type == "qemu" && g.Status == "running" && opts["online"] != "1" {
					return fail("can't migrate running VM without --online")
				}
				g.Node = t.Name
				return ok(c.task(parts[1], "qmigrate", "OK"))
			case "status/shutdown":
				if c.FailMove[id] {
					return ok(c.task(parts[1], "qmshutdown", "shutdown timed out"))
				}
				g.Status = "stopped"
				return ok(c.task(parts[1], "qmshutdown", "OK"))
			case "status/start":
				g.Status = "running"
				return ok(c.task(parts[1], "qmstart", "OK"))
			case "snapshot":
				g.Snaps = append(g.Snaps, opts["snapname"])
				return ok(c.task(parts[1], "qmsnapshot", "OK"))
			}
		}
	case "delete":
		if len(parts) == 6 && parts[4] == "snapshot" {
			id, _ := strconv.Atoi(parts[3])
			g := c.guest(id)
			if g == nil {
				return fail("no such guest")
			}
			for i, s := range g.Snaps {
				if s == parts[5] {
					g.Snaps = append(g.Snaps[:i], g.Snaps[i+1:]...)
					return ok(c.task(parts[1], "qmdelsnapshot", "OK"))
				}
			}
			return ok(c.task(parts[1], "qmdelsnapshot", "snapshot '"+parts[5]+"' does not exist"))
		}
	}
	return fail("pvesh " + verb + " " + p + ": not simulated")
}

func (c *Cluster) quorate() bool {
	total, expected := 0, 0
	for _, n := range c.Nodes {
		expected += n.Votes
		if n.Online {
			total += n.Votes
		}
	}
	if c.QDevice {
		expected++
		total++
	}
	return total >= expected/2+1
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
