// Package pvenode is the agent's side of Proxmox node support: reading the
// cluster's state (facts) and the few actions a rolling node update needs.
//
// Everything goes through Env, so tests can run it against a simulated
// cluster. Cluster-wide data comes from pvesh, which reads the cluster file
// system, so any node sees every guest.
package pvenode

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Env is how the package reaches the system.
type Env struct {
	Run      patcher.Runner
	ReadFile func(string) ([]byte, error)
	Glob     func(string) ([]string, error)
	LookPath func(string) (string, error)
	Hostname func() (string, error)
	Now      func() time.Time
	// Sleep waits between task polls (tests make it instant).
	Sleep func(context.Context, time.Duration) error
}

// System is the real environment.
func System() Env {
	return Env{
		Run: patcher.ExecRunner, ReadFile: os.ReadFile, Glob: filepath.Glob, LookPath: lookPath,
		Hostname: os.Hostname, Now: time.Now, Sleep: sleepCtx,
	}
}

func lookPath(name string) (string, error) {
	for _, d := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found", name)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// pvesh runs `pvesh <verb> <path> [args] --output-format json` and decodes
// the result into out.
func (e Env) pvesh(ctx context.Context, out any, verb, path string, args ...string) error {
	a := append([]string{verb, path}, args...)
	a = append(a, "--output-format", "json")
	stdout, stderr, code, err := e.Run(ctx, "pvesh", a...)
	if err != nil {
		return fmt.Errorf("pvesh %s %s: %w", verb, path, err)
	}
	if code != 0 {
		return fmt.Errorf("pvesh %s %s: %s", verb, path, firstLine(string(stderr)+string(stdout)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout), out); err != nil {
		return fmt.Errorf("pvesh %s %s: bad output: %w", verb, path, err)
	}
	return nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// num reads a JSON number or numeric string (pvesh is not consistent).
type num float64

func (n *num) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil // not a number: leave 0
	}
	*n = num(f)
	return nil
}

// Collect reads the cluster's state as this node sees it. Parts that fail
// are listed in Errors, and a node with any does not go down; the rest is
// still returned. full also reads every guest's config (migration
// blockers); health checks during a rolling run skip it.
func Collect(ctx context.Context, e Env, full bool) *api.PVEFacts {
	f := &api.PVEFacts{CollectedAt: e.Now().UTC()}
	fail := func(what string, err error) {
		f.Errors = append(f.Errors, what+": "+err.Error())
	}
	if out, _, code, err := e.Run(ctx, "pveversion"); err == nil && code == 0 {
		f.Version = ParsePVEVersion(string(out))
	} else if err != nil {
		fail("pveversion", err)
	}
	if b, err := e.ReadFile("/proc/cpuinfo"); err == nil {
		f.CPUModel = ParseCPUModel(b)
	}
	if b, err := e.ReadFile("/etc/pve/pve-root-ca.pem"); err == nil {
		if p, _ := pem.Decode(b); p != nil {
			f.ClusterID = fmt.Sprintf("%x", sha256.Sum256(p.Bytes))
		}
	}

	// Cluster membership.
	var status []struct {
		Type        string `json:"type"`
		Name        string `json:"name"`
		Online      num    `json:"online"`
		Local       num    `json:"local"`
		Quorate     num    `json:"quorate"`
		IP          string `json:"ip"`
		Maintenance any    `json:"maintenance"`
	}
	ips := map[string]string{}
	if err := e.pvesh(ctx, &status, "get", "/cluster/status"); err != nil {
		fail("cluster status", err)
	}
	standalone := true
	for _, s := range status {
		switch s.Type {
		case "cluster":
			f.Cluster, standalone = s.Name, false
			f.Quorum.Quorate = s.Quorate == 1
		case "node":
			if s.Local == 1 {
				f.Node = s.Name
			}
			ips[s.IP] = s.Name
			f.Nodes = append(f.Nodes, api.PVENode{Name: s.Name, Online: s.Online == 1})
		}
	}
	if f.Node == "" && e.Hostname != nil {
		if h, err := e.Hostname(); err == nil {
			f.Node = strings.SplitN(h, ".", 2)[0]
		}
	}
	if standalone {
		f.Quorum = api.PVEQuorum{Quorate: true, ExpectedVotes: 1, TotalVotes: 1, Quorum: 1, NodeVotes: map[string]int{f.Node: 1}}
	} else if out, _, code, err := e.Run(ctx, "pvecm", "status"); err == nil && code == 0 {
		q := ParsePvecmStatus(string(out), ips)
		q.Quorate = q.Quorate || f.Quorum.Quorate
		f.Quorum = q
	} else {
		fail("pvecm status", fmt.Errorf("exit %d %v", code, err))
	}

	// Resources: nodes' memory, guests, storages.
	var res []struct {
		Type       string `json:"type"`
		Node       string `json:"node"`
		VMID       num    `json:"vmid"`
		Name       string `json:"name"`
		Status     string `json:"status"`
		MaxMem     num    `json:"maxmem"`
		Mem        num    `json:"mem"`
		Template   num    `json:"template"`
		HAState    string `json:"hastate"`
		Storage    string `json:"storage"`
		PluginType string `json:"plugintype"`
		Shared     num    `json:"shared"`
		MaxDisk    num    `json:"maxdisk"`
		Disk       num    `json:"disk"`
	}
	if err := e.pvesh(ctx, &res, "get", "/cluster/resources"); err != nil {
		fail("cluster resources", err)
	}
	shared, listed := map[string]bool{}, false
	for _, r := range res {
		if r.Type == "storage" && (r.Shared == 1 || sharedType(r.PluginType)) {
			shared[r.Storage] = true
		}
		listed = listed || r.Type == "node" && r.Node == f.Node
	}
	if !listed && len(f.Errors) == 0 {
		// The list always has the node itself: this one is not complete,
		// and guests may be missing from it.
		fail("cluster resources", errors.New("this node is not in the list"))
	}
	for _, r := range res {
		switch r.Type {
		case "node":
			found := false
			for i := range f.Nodes {
				if f.Nodes[i].Name == r.Node {
					f.Nodes[i].MaxMem, f.Nodes[i].Mem, found = int64(r.MaxMem), int64(r.Mem), true
				}
			}
			if !found { // standalone: no node entry in /cluster/status
				f.Nodes = append(f.Nodes, api.PVENode{Name: r.Node, Online: r.Status == "online", MaxMem: int64(r.MaxMem), Mem: int64(r.Mem)})
			}
		case "qemu", "lxc":
			f.Guests = append(f.Guests, api.PVEVM{VMID: int(r.VMID), Type: r.Type, Name: r.Name, Node: r.Node, Status: r.Status,
				MaxMem: int64(r.MaxMem), Template: r.Template == 1, HA: r.HAState != ""})
		case "storage":
			f.Storages = append(f.Storages, api.PVEStor{Node: r.Node, Name: r.Storage, Type: r.PluginType, Shared: shared[r.Storage],
				Total: int64(r.MaxDisk), Used: int64(r.Disk), Active: r.Status == "available"})
		}
	}

	// HA.
	var ha []struct {
		SID string `json:"sid"`
	}
	if err := e.pvesh(ctx, &ha, "get", "/cluster/ha/resources"); err != nil && !standalone {
		fail("ha resources", err)
	}
	haSet := map[string]bool{}
	for _, h := range ha {
		f.HAResources = append(f.HAResources, h.SID)
		haSet[h.SID] = true
	}
	var hast []struct {
		ID     string `json:"id"`
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if len(ha) > 0 {
		if err := e.pvesh(ctx, &hast, "get", "/cluster/ha/status/current"); err != nil {
			fail("ha status", err)
		}
	}
	for _, h := range hast {
		if strings.HasPrefix(h.ID, "lrm:") && strings.Contains(strings.ToLower(h.Status), "maintenance") {
			for i := range f.Nodes {
				if f.Nodes[i].Name == h.Node {
					f.Nodes[i].Maintenance = true
				}
			}
		}
	}

	// Replication jobs (ZFS): a guest replicated to a node migrates there fast.
	var repl []struct {
		Guest  num    `json:"guest"`
		Target string `json:"target"`
	}
	_ = e.pvesh(ctx, &repl, "get", "/cluster/replication")
	replTo := map[int][]string{}
	for _, r := range repl {
		replTo[int(r.Guest)] = append(replTo[int(r.Guest)], r.Target)
	}

	// Each guest's config.
	for i := range f.Guests {
		if !full {
			break
		}
		g := &f.Guests[i]
		prefix := "vm:"
		if g.Type == "lxc" {
			prefix = "ct:"
		}
		g.HA = g.HA || haSet[prefix+strconv.Itoa(g.VMID)]
		g.Replicated = replTo[g.VMID]
		cfg, err := e.guestConfig(ctx, g)
		if err != nil {
			fail(api.PVEGuestConfigError+strconv.Itoa(g.VMID), err)
			continue
		}
		ApplyConfig(g, cfg, shared)
	}
	sort.Slice(f.Guests, func(i, j int) bool { return f.Guests[i].VMID < f.Guests[j].VMID })
	sort.Slice(f.Nodes, func(i, j int) bool { return f.Nodes[i].Name < f.Nodes[j].Name })

	f.Kernel = e.kernel(ctx, fail)
	f.Repos = e.repos(ctx, f.Node)
	f.ZFS = e.zfs(ctx, fail)
	f.Ceph = e.ceph(ctx, fail)
	return f
}

// guestConfig reads a guest's settings from its file in /etc/pve (the
// cluster file system, so any node sees every guest), else through pvesh:
// that takes one to two seconds per guest.
func (e Env) guestConfig(ctx context.Context, g *api.PVEVM) (map[string]any, error) {
	dir := "qemu-server"
	if g.Type == "lxc" {
		dir = "lxc"
	}
	if ValidNodeName(g.Node) {
		if b, err := e.ReadFile(fmt.Sprintf("/etc/pve/nodes/%s/%s/%d.conf", g.Node, dir, g.VMID)); err == nil {
			if cfg := ParseGuestConfig(string(b)); len(cfg) > 0 {
				return cfg, nil
			}
		}
	}
	var cfg map[string]any
	err := e.pvesh(ctx, &cfg, "get", fmt.Sprintf("/nodes/%s/%s/%d/config", g.Node, g.Type, g.VMID))
	return cfg, err
}

var confLineRE = regexp.MustCompile(`^([a-z][a-z0-9_.-]*):\s*(.*?)\s*$`)

// ParseGuestConfig reads the settings in effect from a guest's .conf file:
// the lines before the first [section] (pending changes, snapshots).
func ParseGuestConfig(s string) map[string]any {
	cfg := map[string]any{}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "[") {
			break
		}
		if m := confLineRE.FindStringSubmatch(line); m != nil {
			cfg[m[1]] = m[2]
		}
	}
	return cfg
}

func sharedType(t string) bool {
	switch t {
	case "rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "pbs":
		return true
	}
	return false
}

var pveVersionRE = regexp.MustCompile(`pve-manager/([0-9][^/ ]*)`)

// ParsePVEVersion reads `pveversion` output.
func ParsePVEVersion(s string) string {
	if m := pveVersionRE.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

// ParseCPUModel returns the first "model name" in /proc/cpuinfo.
func ParseCPUModel(b []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ParsePvecmStatus reads the vote counts and per-node votes from
// `pvecm status`. ips maps node IPs to names (membership lists IPs).
func ParsePvecmStatus(s string, ips map[string]string) api.PVEQuorum {
	q := api.PVEQuorum{NodeVotes: map[string]int{}}
	inMembers := false
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if k, v, ok := strings.Cut(t, ":"); ok && !inMembers {
			v = strings.TrimSpace(v)
			switch strings.TrimSpace(k) {
			case "Expected votes":
				q.ExpectedVotes, _ = strconv.Atoi(v)
			case "Total votes":
				q.TotalVotes, _ = strconv.Atoi(v)
			case "Quorum":
				q.Quorum, _ = strconv.Atoi(strings.Fields(v + " 0")[0])
			case "Flags":
				for _, fl := range strings.Fields(v) {
					switch fl {
					case "Quorate":
						q.Quorate = true
					case "Qdevice":
						q.QDevice = true
					}
				}
			}
		}
		if strings.HasPrefix(t, "Membership information") {
			inMembers = true
			continue
		}
		if !inMembers || !strings.HasPrefix(t, "0x") {
			continue
		}
		// "0x00000001          1    A,V,NMW 10.0.0.1 (local)" or "0x00000000          1            Qdevice"
		fs := strings.Fields(strings.ReplaceAll(t, "(local)", ""))
		if len(fs) < 3 {
			continue
		}
		votes, _ := strconv.Atoi(fs[1])
		last := fs[len(fs)-1]
		if last == "Qdevice" {
			q.QDevice = true
			continue
		}
		name := ips[last]
		if name == "" {
			name = last
		}
		q.NodeVotes[name] = votes
	}
	return q
}

var (
	diskKeyRE = regexp.MustCompile(`^(ide|sata|scsi|virtio|efidisk|tpmstate)\d+$`)
	ctDiskRE  = regexp.MustCompile(`^(rootfs|mp\d+)$`)
	macRE     = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)
)

// ApplyConfig fills a guest's migration-relevant facts from its config.
func ApplyConfig(g *api.PVEVM, cfg map[string]any, shared map[string]bool) {
	str := func(k string) string {
		switch v := cfg[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return ""
	}
	g.Lock = str("lock")
	for _, part := range strings.Split(str("smbios1"), ",") {
		if u, ok := strings.CutPrefix(part, "uuid="); ok {
			g.UUID = strings.ToLower(u)
		}
	}
	g.OnBoot = str("onboot") == "1"
	if g.Type == "qemu" {
		cpu := str("cpu")
		if cpu == "" {
			cpu = "default"
		}
		for _, part := range strings.Split(cpu, ",") {
			if strings.HasPrefix(part, "cputype=") {
				cpu = strings.TrimPrefix(part, "cputype=")
			} else if !strings.Contains(part, "=") {
				cpu = part
			}
		}
		g.CPU = cpu
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := str(k)
		switch {
		case strings.HasPrefix(k, "hostpci"):
			g.Passthrough = append(g.Passthrough, k+" (PCI)")
		case strings.HasPrefix(k, "usb") && strings.Contains(v, "host="):
			g.Passthrough = append(g.Passthrough, k+" (USB)")
		case strings.HasPrefix(k, "usb") && optValue(v, "mapping") != "":
			// A Proxmox resource mapping (Datacenter → Resource Mappings)
			// names the device instead of host=; it still pins the VM.
			g.Passthrough = append(g.Passthrough, k+" (USB, mapping "+optValue(v, "mapping")+")")
		case strings.HasPrefix(k, "net"):
			for _, part := range strings.Split(v, ",") {
				if _, m, ok := strings.Cut(part, "="); ok && macRE.MatchString(m) {
					g.MACs = append(g.MACs, strings.ToLower(m))
				}
			}
		case g.Type == "qemu" && diskKeyRE.MatchString(k):
			vol := strings.SplitN(v, ",", 2)[0]
			if strings.Contains(v, "media=cdrom") {
				if st, file, ok := strings.Cut(vol, ":"); ok && strings.HasPrefix(file, "iso/") && !shared[st] {
					g.LocalISO = vol
				}
				continue
			}
			if st, _, ok := strings.Cut(vol, ":"); ok && !shared[st] {
				g.LocalDisks = append(g.LocalDisks, api.PVEDisk{Key: k, Storage: st, Size: sizeOpt(v)})
			} else if !ok && strings.HasPrefix(vol, "/") {
				g.Passthrough = append(g.Passthrough, k+" (host device or file "+vol+")")
			}
		case g.Type == "lxc" && ctDiskRE.MatchString(k):
			vol := strings.SplitN(v, ",", 2)[0]
			if strings.HasPrefix(vol, "/") {
				g.Passthrough = append(g.Passthrough, k+" (bind mount "+vol+")")
				continue
			}
			if st, _, ok := strings.Cut(vol, ":"); ok && !shared[st] {
				g.LocalDisks = append(g.LocalDisks, api.PVEDisk{Key: k, Storage: st, Size: sizeOpt(v)})
			}
		case g.Type == "lxc" && strings.HasPrefix(k, "dev"):
			g.Passthrough = append(g.Passthrough, k+" (device "+strings.SplitN(v, ",", 2)[0]+")")
		}
	}
}

// optValue returns key's value in a comma-separated option string
// ("mapping=zigbee,usb3=1" → "zigbee" for "mapping").
func optValue(v, key string) string {
	for _, part := range strings.Split(v, ",") {
		if val, ok := strings.CutPrefix(part, key+"="); ok {
			return val
		}
	}
	return ""
}

// sizeOpt reads "size=32G" from a volume string.
func sizeOpt(v string) int64 {
	for _, part := range strings.Split(v, ",") {
		if s, ok := strings.CutPrefix(part, "size="); ok {
			return ParseSize(s)
		}
	}
	return 0
}

// ParseSize reads Proxmox sizes like 32G, 512M, 1T, 4096 (bytes).
func ParseSize(s string) int64 {
	if s == "" {
		return 0
	}
	mult := int64(1)
	switch s[len(s)-1] {
	case 'K', 'k':
		mult = 1 << 10
	case 'M', 'm':
		mult = 1 << 20
	case 'G', 'g':
		mult = 1 << 30
	case 'T', 't':
		mult = 1 << 40
	}
	if mult > 1 {
		s = s[:len(s)-1]
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(f * float64(mult))
}

var kernelPkgRE = regexp.MustCompile(`^(?:proxmox-kernel|pve-kernel)-(\d+\.\d+\.\d+-\d+-pve)(?:-signed)?$`)

func (e Env) kernel(ctx context.Context, fail func(string, error)) api.PVEKernel {
	var k api.PVEKernel
	if out, _, _, err := e.Run(ctx, "uname", "-r"); err == nil {
		k.Running = strings.TrimSpace(string(out))
	}
	out, _, _, err := e.Run(ctx, "dpkg-query", "-W", "-f", "${Package} ${Status}\n", "proxmox-kernel-*", "pve-kernel-*")
	if err != nil {
		fail("kernels", err)
	}
	k.Kernels = ParseKernelPackages(string(out))
	if len(k.Kernels) > 0 {
		k.Newest = k.Kernels[len(k.Kernels)-1]
	}
	if out, _, code, err := e.Run(ctx, "proxmox-boot-tool", "kernel", "list"); err == nil && code == 0 {
		k.Pinned = ParsePinned(string(out))
	}
	k.Boot = k.Newest
	if k.Pinned != "" {
		k.Boot = k.Pinned
	}
	k.Reboot = k.Boot != "" && k.Running != "" && k.Boot != k.Running
	return k
}

// ParseKernelPackages returns installed kernel versions, oldest first.
func ParseKernelPackages(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 4 || fs[len(fs)-1] != "installed" || fs[len(fs)-2] != "ok" {
			continue
		}
		if m := kernelPkgRE.FindStringSubmatch(fs[0]); m != nil && !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Slice(out, func(i, j int) bool { return kernelLess(out[i], out[j]) })
	return out
}

// kernelLess orders "6.8.12-4-pve" before "6.8.12-10-pve".
func kernelLess(a, b string) bool {
	na, nb := kernelNums(a), kernelNums(b)
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] < nb[i]
		}
	}
	return len(na) < len(nb)
}

func kernelNums(s string) []int {
	var out []int
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' }) {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// ParsePinned reads the pinned kernel from `proxmox-boot-tool kernel list`.
func ParsePinned(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "Pinned kernel:") {
			if v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "Pinned kernel:")); v != "" {
				return v
			}
			for _, n := range lines[i+1:] {
				if n = strings.TrimSpace(n); n != "" {
					return n
				}
			}
		}
	}
	return ""
}

func (e Env) repos(ctx context.Context, node string) api.PVERepos {
	var r api.PVERepos
	files := []string{"/etc/apt/sources.list"}
	for _, pat := range []string{"/etc/apt/sources.list.d/*.list", "/etc/apt/sources.list.d/*.sources"} {
		if m, err := e.Glob(pat); err == nil {
			files = append(files, m...)
		}
	}
	for _, f := range files {
		b, err := e.ReadFile(f)
		if err != nil {
			continue
		}
		ScanRepos(&r, string(b), strings.HasSuffix(f, ".sources"))
	}
	var sub struct {
		Status string `json:"status"`
	}
	if node != "" && e.pvesh(ctx, &sub, "get", "/nodes/"+node+"/subscription") == nil {
		r.Subscription = strings.ToLower(sub.Status)
	}
	r.Warnings = RepoWarnings(r)
	return r
}

// aptNo reports whether apt takes v as "no". Proxmox's own pages write
// "Enabled: false".
func aptNo(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "no", "false", "without", "off", "disable", "0":
		return true
	}
	return false
}

// ScanRepos marks which Proxmox repositories one APT source file enables.
// deb822: true for a .sources file.
func ScanRepos(r *api.PVERepos, content string, deb822 bool) {
	mark := func(text string) {
		switch {
		case strings.Contains(text, "enterprise.proxmox.com"):
			r.Enterprise = true
		case strings.Contains(text, "pve-no-subscription") || strings.Contains(text, "no-subscription"):
			r.NoSubscription = true
		case strings.Contains(text, "pvetest") || strings.Contains(text, "pve-test"):
			r.Test = true
		}
	}
	if !deb822 {
		for _, line := range strings.Split(content, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "deb ") || strings.HasPrefix(l, "deb\t") {
				mark(l)
			}
		}
		return
	}
	for _, stanza := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n\n") {
		enabled := true
		var uris, comps string
		for _, line := range strings.Split(stanza, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "enabled":
				enabled = !aptNo(v)
			case "uris":
				uris = v
			case "components":
				comps = v
			case "types":
				if !strings.Contains(v, "deb") || strings.TrimSpace(v) == "deb-src" {
					enabled = false
				}
			}
		}
		if enabled && uris != "" {
			mark(uris + " " + comps)
		}
	}
}

// RepoWarnings explains repository setups that will not update well.
func RepoWarnings(r api.PVERepos) []string {
	var w []string
	if r.Enterprise && r.Subscription != "" && r.Subscription != "active" {
		w = append(w, "the enterprise repository is enabled without an active subscription: apt update will fail for it")
	}
	if r.Enterprise && r.NoSubscription {
		w = append(w, "both the enterprise and the no-subscription repository are enabled")
	}
	if r.Test {
		w = append(w, "the pvetest repository is enabled")
	}
	if !r.Enterprise && !r.NoSubscription && !r.Test {
		w = append(w, "no Proxmox VE repository is enabled")
	}
	return w
}

func (e Env) zfs(ctx context.Context, fail func(string, error)) []string {
	if _, err := e.LookPath("zpool"); err != nil {
		return nil
	}
	out, errb, _, err := e.Run(ctx, "zpool", "status", "-x")
	if err != nil {
		fail("zpool status", err)
		return nil
	}
	return ParseZpoolStatusX(string(out) + string(errb))
}

// ParseZpoolStatusX returns one line per unhealthy pool, or nil.
func ParseZpoolStatusX(s string) []string {
	t := strings.TrimSpace(s)
	if t == "" || strings.Contains(t, "all pools are healthy") || strings.Contains(t, "no pools available") {
		return nil
	}
	var out []string
	pool := ""
	for _, line := range strings.Split(t, "\n") {
		l := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(l, "pool:"); ok {
			pool = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "state:"); ok {
			out = append(out, pool+": "+strings.TrimSpace(v))
		}
	}
	if len(out) == 0 {
		out = []string{firstLine(t)}
	}
	return out
}

func (e Env) ceph(ctx context.Context, fail func(string, error)) *api.PVECeph {
	if _, err := e.LookPath("ceph"); err != nil {
		return nil
	}
	if _, err := e.ReadFile("/etc/pve/ceph.conf"); err != nil {
		return nil
	}
	c := &api.PVECeph{Health: api.CephUnknown}
	// read runs a ceph command; what it can't read is an error, not a zero.
	// Without the time limit ceph waits minutes for monitors that are down.
	read := func(what string, args ...string) ([]byte, bool) {
		out, errb, code, err := e.Run(ctx, "ceph", append(args, "--format", "json", "--connect-timeout", "15")...)
		switch {
		case err != nil:
		case code != 0:
			err = fmt.Errorf("exit %d: %s", code, firstLine(string(errb)))
		case !json.Valid(out):
			err = errors.New("the answer could not be read")
		}
		if err != nil {
			fail(what, err)
		}
		return out, err == nil
	}
	out, ok := read("ceph health", "health", "detail")
	if !ok {
		return c
	}
	c.Health, c.Checks = ParseCephHealth(out)
	if out, ok := read("ceph pg stat", "pg", "stat"); ok {
		c.PGs, c.PGClean = ParseCephPGStat(out)
	}
	if out, _, code, err := e.Run(ctx, "ceph", "osd", "dump", "--format", "json", "--connect-timeout", "15"); err == nil && code == 0 {
		var d struct {
			Flags string `json:"flags"`
		}
		if json.Unmarshal(out, &d) == nil {
			for _, fl := range strings.Split(d.Flags, ",") {
				if fl == "noout" {
					c.NoOut = true
				}
			}
		}
	}
	return c
}

// ParseCephHealth reads `ceph health detail --format json`.
func ParseCephHealth(b []byte) (string, []string) {
	var h struct {
		Status string                     `json:"status"`
		Checks map[string]json.RawMessage `json:"checks"`
	}
	if json.Unmarshal(b, &h) != nil || h.Status == "" {
		return api.CephUnknown, nil
	}
	var checks []string
	for k := range h.Checks {
		checks = append(checks, k)
	}
	sort.Strings(checks)
	return h.Status, checks
}

// ParseCephPGStat reads `ceph pg stat --format json` (Quincy and later put
// the numbers under pg_summary).
func ParseCephPGStat(b []byte) (total, clean int) {
	type byState struct {
		Name string `json:"name"`
		Num  int    `json:"num"`
	}
	var v struct {
		NumPGs    int       `json:"num_pgs"`
		ByState   []byState `json:"num_pg_by_state"`
		PGSummary *struct {
			NumPGs  int       `json:"num_pgs"`
			ByState []byState `json:"num_pg_by_state"`
		} `json:"pg_summary"`
	}
	if json.Unmarshal(b, &v) != nil {
		return 0, 0
	}
	total, states := v.NumPGs, v.ByState
	if v.PGSummary != nil {
		total, states = v.PGSummary.NumPGs, v.PGSummary.ByState
	}
	for _, s := range states {
		if s.Name == "active+clean" {
			clean += s.Num
		}
	}
	return total, clean
}
