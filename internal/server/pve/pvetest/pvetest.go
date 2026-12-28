// Package pvetest is a fake Proxmox VE API for tests: guests, snapshots,
// vzdump and tasks, in memory.
package pvetest

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Guest is a fake VM or container.
type Guest struct {
	VMID       int
	Node       string
	Type       string // qemu or lxc
	Name       string
	UUID       string
	MACs       []string
	Lock       string // set: snapshot and config calls report it locked
	NoSnapshot bool   // storage without snapshot support
	Snaps      []Snap
}

// Snap is a fake snapshot.
type Snap struct {
	Name, Description string
	Time              int64
}

type task struct {
	polls  int // status calls left before it ends
	exit   string
	finish func()
}

// PVE is the fake server.
type PVE struct {
	URL     string
	Cert    *x509.Certificate
	Pool    *x509.CertPool
	TokenID string
	Secret  string

	mu sync.Mutex
	// Guests by VMID.
	Guests map[int]*Guest
	// TaskPolls is how many status calls a new task stays running for.
	TaskPolls int
	// SnapshotExit, when set, ends snapshot tasks with this exit status.
	SnapshotExit string
	// Privs, when set, are the token's privileges on every path (for
	// /access/permissions and the guest list, which shows nothing without
	// VM.Audit, like Proxmox). Nil: every privilege.
	Privs []string
	// Name of the cluster; "": a standalone machine. CA is its root
	// certificate's SHA-256 in hex; "": the nodes don't say.
	Name, CA string
	// Nodes, by name; false: offline. New makes pve1.
	Nodes map[string]bool
	// Calls records "METHOD path" of every request.
	Calls []string
	// OnCall, when set, sees "METHOD path" before a request is answered, and
	// may keep it waiting.
	OnCall func(call string)
	tasks  map[string]*task
	seq    int
	now    func() time.Time
}

var made atomic.Int64

// New starts a fake with no guests: a standalone machine, pve1.
func New(t testing.TB) *PVE {
	p := &PVE{TokenID: "minirmm@pve!rmm", Secret: "11111111-2222-3333-4444-555555555555",
		Nodes: map[string]bool{"pve1": true}, Guests: map[int]*Guest{}, tasks: map[string]*task{}, now: time.Now}
	p.CA = fmt.Sprintf("%064x", made.Add(1))
	srv := httptest.NewTLSServer(http.HandlerFunc(p.serve))
	t.Cleanup(srv.Close)
	p.URL, p.Cert = srv.URL, srv.Certificate()
	p.Pool = x509.NewCertPool()
	p.Pool.AddCert(p.Cert)
	return p
}

// Add adds a guest.
func (p *PVE) Add(g *Guest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Guests[g.VMID] = g
}

// Do runs f with the fake locked (to change guests safely).
func (p *PVE) Do(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

// SnapNames returns a guest's snapshot names.
func (p *PVE) SnapNames(vmid int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	if g := p.Guests[vmid]; g != nil {
		for _, s := range g.Snaps {
			out = append(out, s.Name)
		}
	}
	return out
}

// Count returns how many calls contained s.
func (p *PVE) Count(s string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.Calls {
		if strings.Contains(c, s) {
			n++
		}
	}
	return n
}

func (p *PVE) allPrivs() []string {
	if p.Privs != nil {
		return p.Privs
	}
	return []string{"VM.Audit", "VM.Snapshot", "VM.Backup", "Datastore.Audit", "Datastore.AllocateSpace", "Sys.Audit"}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func reply(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	// Proxmox puts the reason in the status line.
	w.Header().Set("X-Reason", msg)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": msg})
}

// colons writes a fingerprint like Proxmox: AB:CD:...
func colons(hex string) string {
	var parts []string
	for i := 0; i+2 <= len(hex); i += 2 {
		parts = append(parts, strings.ToUpper(hex[i:i+2]))
	}
	return strings.Join(parts, ":")
}

func (p *PVE) newTask(node, typ, id string, finish func(), exit string) string {
	p.seq++
	upid := fmt.Sprintf("UPID:%s:%08X:00000000:%08X:%s:%s:%s:", node, p.seq, p.now().Unix(), typ, id, p.TokenID)
	p.tasks[upid] = &task{polls: p.TaskPolls, exit: exit, finish: finish}
	if p.TaskPolls == 0 {
		p.endTask(upid)
	}
	return upid
}

func (p *PVE) endTask(upid string) {
	t := p.tasks[upid]
	if t.finish != nil && (t.exit == "OK" || strings.HasPrefix(t.exit, "WARNINGS")) {
		t.finish()
	}
	t.finish = nil
}

func (p *PVE) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	f := p.OnCall
	p.mu.Unlock()
	if f != nil {
		f(r.Method + " " + r.URL.Path)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Calls = append(p.Calls, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "PVEAPIToken="+p.TokenID+"="+p.Secret {
		fail(w, http.StatusUnauthorized, "authentication failure")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	_ = r.ParseForm()
	switch {
	case path == "/version":
		reply(w, map[string]string{"version": "9.1.2", "release": "9.1"})
	case path == "/access/permissions":
		privs := map[string]int{}
		for _, pr := range p.allPrivs() {
			privs[pr] = 1
		}
		reply(w, map[string]any{r.Form.Get("path"): privs})
	case path == "/nodes":
		var out []map[string]any
		for _, n := range slices.Sorted(maps.Keys(p.Nodes)) {
			out = append(out, map[string]any{"node": n, "status": map[bool]string{true: "online", false: "offline"}[p.Nodes[n]], "type": "node"})
		}
		reply(w, out)
	case path == "/cluster/status":
		if !contains(p.allPrivs(), "Sys.Audit") {
			fail(w, http.StatusForbidden, "Permission check failed (/, Sys.Audit)")
			return
		}
		var out []map[string]any
		if p.Name != "" {
			out = append(out, map[string]any{"type": "cluster", "name": p.Name, "quorate": 1})
		}
		for _, n := range slices.Sorted(maps.Keys(p.Nodes)) {
			out = append(out, map[string]any{"type": "node", "name": n, "online": map[bool]int{true: 1}[p.Nodes[n]]})
		}
		reply(w, out)
	case len(parts) == 4 && parts[0] == "nodes" && parts[2] == "certificates" && parts[3] == "info":
		if !p.Nodes[parts[1]] {
			fail(w, 595, "No route to host")
			return
		}
		out := []map[string]any{{"filename": "pve-ssl.pem", "fingerprint": colons(strings.Repeat("ab", 32))}}
		if p.CA != "" {
			out = append(out, map[string]any{"filename": "pve-root-ca.pem", "fingerprint": colons(p.CA)})
		}
		reply(w, out)
	case path == "/cluster/resources":
		var out []map[string]any
		if p.Privs != nil && !contains(p.Privs, "VM.Audit") {
			reply(w, []any{}) // Proxmox hides what the token may not see
			return
		}
		ids := make([]int, 0, len(p.Guests))
		for id := range p.Guests {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		for _, id := range ids {
			g := p.Guests[id]
			out = append(out, map[string]any{"id": g.Type + "/" + strconv.Itoa(id), "vmid": id, "node": g.Node, "type": g.Type,
				"name": g.Name, "status": "running", "template": 0})
		}
		reply(w, out)
	case len(parts) == 4 && parts[0] == "nodes" && parts[2] == "tasks" || len(parts) == 5 && parts[2] == "tasks":
		upid := parts[3]
		t := p.tasks[upid]
		if t == nil {
			fail(w, http.StatusInternalServerError, "no such task")
			return
		}
		if t.polls > 0 {
			t.polls--
			reply(w, map[string]any{"status": "running"})
			return
		}
		p.endTask(upid)
		reply(w, map[string]any{"status": "stopped", "exitstatus": t.exit})
	case len(parts) == 3 && parts[0] == "nodes" && parts[2] == "vzdump" && r.Method == http.MethodPost:
		id, _ := strconv.Atoi(r.PostForm.Get("vmid"))
		g := p.Guests[id]
		if g == nil || g.Node != parts[1] {
			fail(w, http.StatusInternalServerError, "guest not on this node")
			return
		}
		if r.PostForm.Get("storage") == "" {
			fail(w, http.StatusBadRequest, "storage missing")
			return
		}
		reply(w, p.newTask(g.Node, "vzdump", strconv.Itoa(id), nil, "OK"))
	case len(parts) >= 5 && parts[0] == "nodes" && (parts[2] == "qemu" || parts[2] == "lxc"):
		id, _ := strconv.Atoi(parts[3])
		g := p.Guests[id]
		if g == nil || g.Node != parts[1] || g.Type != parts[2] {
			fail(w, http.StatusInternalServerError, fmt.Sprintf("Configuration file 'nodes/%s/%s/%d.conf' does not exist", parts[1], parts[2], id))
			return
		}
		p.guest(w, r, g, parts[4:])
	default:
		fail(w, http.StatusNotImplemented, "not implemented in the fake: "+path)
	}
}

func (p *PVE) guest(w http.ResponseWriter, r *http.Request, g *Guest, rest []string) {
	kind := "VM"
	if g.Type == "lxc" {
		kind = "CT"
	}
	locked := func() bool {
		if g.Lock != "" {
			fail(w, http.StatusInternalServerError, fmt.Sprintf("%s %d is locked (%s)", kind, g.VMID, g.Lock))
			return true
		}
		return false
	}
	switch {
	case rest[0] == "config":
		cfg := map[string]any{"name": g.Name, "memory": 2048, "digest": "x"}
		for i, m := range g.MACs {
			if g.Type == "qemu" {
				cfg["net"+strconv.Itoa(i)] = "virtio=" + strings.ToUpper(m) + ",bridge=vmbr0,firewall=1"
			} else {
				cfg["net"+strconv.Itoa(i)] = "name=eth" + strconv.Itoa(i) + ",bridge=vmbr0,hwaddr=" + strings.ToUpper(m) + ",ip=dhcp,type=veth"
			}
		}
		if g.UUID != "" {
			cfg["smbios1"] = "uuid=" + g.UUID
		}
		if g.Lock != "" {
			cfg["lock"] = g.Lock
		}
		reply(w, cfg)
	case rest[0] == "feature":
		has := 1
		if g.NoSnapshot {
			has = 0
		}
		reply(w, map[string]any{"hasFeature": has, "nodes": []string{g.Node}})
	case rest[0] == "snapshot" && len(rest) == 1 && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, s := range g.Snaps {
			out = append(out, map[string]any{"name": s.Name, "description": s.Description, "snaptime": s.Time})
		}
		out = append(out, map[string]any{"name": "current", "description": "You are here!"})
		reply(w, out)
	case rest[0] == "snapshot" && len(rest) == 1 && r.Method == http.MethodPost:
		if locked() {
			return
		}
		if g.NoSnapshot {
			fail(w, http.StatusInternalServerError, "snapshot feature is not available")
			return
		}
		name := r.PostForm.Get("snapname")
		for _, s := range g.Snaps {
			if s.Name == name {
				fail(w, http.StatusInternalServerError, "snapshot name '"+name+"' already used")
				return
			}
		}
		if g.Type == "lxc" && r.PostForm.Has("vmstate") {
			fail(w, http.StatusBadRequest, "vmstate: property is not defined in schema")
			return
		}
		desc := r.PostForm.Get("description")
		exit := "OK"
		if p.SnapshotExit != "" {
			exit = p.SnapshotExit
		}
		reply(w, p.newTask(g.Node, "qmsnapshot", strconv.Itoa(g.VMID), func() {
			g.Snaps = append(g.Snaps, Snap{Name: name, Description: desc, Time: p.now().Unix()})
		}, exit))
	case rest[0] == "snapshot" && len(rest) == 2 && r.Method == http.MethodDelete:
		if locked() {
			return
		}
		name := rest[1]
		idx := -1
		for i, s := range g.Snaps {
			if s.Name == name {
				idx = i
			}
		}
		if idx < 0 {
			fail(w, http.StatusInternalServerError, "snapshot '"+name+"' does not exist")
			return
		}
		reply(w, p.newTask(g.Node, "qmdelsnapshot", strconv.Itoa(g.VMID), func() {
			for i, s := range g.Snaps {
				if s.Name == name {
					g.Snaps = append(g.Snaps[:i], g.Snaps[i+1:]...)
					return
				}
			}
		}, "OK"))
	default:
		fail(w, http.StatusNotImplemented, "not implemented in the fake")
	}
}
