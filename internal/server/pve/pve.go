// Package pve is a small Proxmox VE API client: just what MiniRMM needs to
// map agents to guests and take snapshots before patching.
//
// It authenticates with an API token (Authorization: PVEAPIToken=...).
// Proxmox uses a self-signed certificate by default, so the server
// certificate can be pinned by its SHA-256 fingerprint instead of being
// checked against the system roots.
package pve

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Config is how to reach the cluster.
type Config struct {
	URL         string // https://pve1.lan:8006
	TokenID     string // minirmm@pve!rmm
	Secret      string // the token's UUID secret
	Fingerprint string // SHA-256 of the server certificate, hex with or without colons; empty = system roots
	// RootCAs is for tests (a fake server's certificate).
	RootCAs *x509.CertPool
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z][A-Za-z0-9._-]*$`)

// Check validates a config and returns it normalized.
func Check(c Config) (Config, error) {
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return c, errors.New("the Proxmox URL must be https://host:8006")
	}
	u.Path = strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), "/api2/json")
	c.URL = strings.TrimRight(u.String(), "/")
	if !tokenRE.MatchString(c.TokenID) {
		return c, errors.New("the token ID looks like user@realm!tokenname, e.g. minirmm@pve!rmm")
	}
	if c.Fingerprint != "" {
		fp, err := normFingerprint(c.Fingerprint)
		if err != nil {
			return c, err
		}
		c.Fingerprint = fp
	}
	return c, nil
}

func normFingerprint(s string) (string, error) {
	h := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
	if b, err := hex.DecodeString(h); err != nil || len(b) != sha256.Size {
		return "", errors.New("the certificate fingerprint must be a SHA-256 fingerprint (64 hex digits, colons allowed)")
	}
	return h, nil
}

// Client talks to one cluster.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a client.
func New(c Config) (*Client, error) {
	c, err := Check(c)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs}
	if c.Fingerprint != "" {
		want := c.Fingerprint
		tc.InsecureSkipVerify = true // replaced by the pin below
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("pve: no server certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != want {
				return fmt.Errorf("pve: server certificate fingerprint %s does not match the configured one", Fingerprint(cs.PeerCertificates[0]))
			}
			return nil
		}
	}
	return &Client{cfg: c, http: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: 60 * time.Second},
	}}, nil
}

// Fingerprint formats a certificate's SHA-256 fingerprint like Proxmox does.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// Error is an error reply from the API.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("proxmox: %d %s", e.Status, e.Msg) }

// IsLocked reports whether err says the guest is locked (backup, migrate,
// snapshot ...). Such guests are retried later.
func IsLocked(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "is locked")
}

func (c *Client) call(ctx context.Context, method, path string, form url.Values, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.URL+"/api2/json"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.cfg.TokenID+"="+c.cfg.Secret)
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("proxmox: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("proxmox: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		// Proxmox puts the reason in the status line; some replies add
		// "message" or per-parameter "errors" in the body.
		msg := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
		var e struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal(raw, &e) == nil {
			if e.Message != "" {
				msg = strings.TrimSpace(e.Message)
			}
			keys := make([]string, 0, len(e.Errors))
			for k := range e.Errors {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				msg += "; " + k + ": " + strings.TrimSpace(e.Errors[k])
			}
		}
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return &Error{Status: resp.StatusCode, Msg: msg}
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("proxmox: bad reply: %w", err)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("proxmox: bad reply: %w", err)
	}
	return nil
}

// Version returns the API's version string.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if err := c.call(ctx, http.MethodGet, "/version", nil, &v); err != nil {
		return "", err
	}
	return v.Version, nil
}

// Privileges returns the token's effective privileges on path (such as
// "/vms"), as Proxmox computes them: the token's own ACLs and, with
// privilege separation, only those its user also has.
func (c *Client) Privileges(ctx context.Context, path string) (map[string]bool, error) {
	var res map[string]map[string]int
	if err := c.call(ctx, http.MethodGet, "/access/permissions?path="+url.QueryEscape(path), nil, &res); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for p := range res[path] { // the value is the propagate flag; the key being there is the grant
		out[p] = true
	}
	return out, nil
}

// Identity says which cluster answers.
type Identity struct {
	// ID is the SHA-256 of the root certificate that all its nodes share, in
	// hex: what node agents report as api.PVEFacts.ClusterID. "" if no node
	// says it.
	ID    string
	Nodes []string
	// Name is the cluster's, or the node's of a standalone machine; "" if
	// the token may not ask (Sys.Audit on /).
	Name  string
	Alone bool // a standalone machine; without that right: it has one node
}

// Identity asks which cluster this is. The nodes and their certificates are
// open to every valid token.
func (c *Client) Identity(ctx context.Context) (*Identity, error) {
	var nodes []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := c.call(ctx, http.MethodGet, "/nodes", nil, &nodes); err != nil {
		return nil, err
	}
	id := &Identity{}
	for _, n := range nodes {
		id.Nodes = append(id.Nodes, n.Node)
	}
	sort.Strings(id.Nodes)
	tries := 0
	for _, n := range nodes { // a node says it itself, so it has to be online
		if n.Status != "online" || tries == 3 {
			continue
		}
		tries++
		var certs []struct {
			Filename    string `json:"filename"`
			Fingerprint string `json:"fingerprint"`
		}
		if err := c.call(ctx, http.MethodGet, "/nodes/"+url.PathEscape(n.Node)+"/certificates/info", nil, &certs); err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			continue
		}
		for _, cert := range certs {
			if strings.HasSuffix(cert.Filename, "pve-root-ca.pem") {
				if fp, err := normFingerprint(cert.Fingerprint); err == nil {
					id.ID = fp
				}
			}
		}
		if id.ID != "" {
			break
		}
	}
	var status []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	id.Alone = len(id.Nodes) == 1
	if err := c.call(ctx, http.MethodGet, "/cluster/status", nil, &status); err == nil {
		id.Alone = true
		for _, st := range status {
			if st.Type == "cluster" {
				id.Name, id.Alone = st.Name, false
			}
		}
	} else if ctx.Err() != nil {
		return nil, err
	}
	if id.Alone && len(id.Nodes) == 1 {
		id.Name = id.Nodes[0]
	}
	return id, nil
}

// Guest is a VM or container.
type Guest struct {
	VMID     int
	Node     string
	Type     string // qemu or lxc
	Name     string
	Status   string
	Template bool
	// From the guest's config (GuestConfig):
	UUID string   // SMBIOS UUID, VMs only, lower case
	MACs []string // lower case
	Lock string   // backup, migrate, snapshot ... when locked
}

// Guests lists the cluster's VMs and containers (not templates).
func (c *Client) Guests(ctx context.Context) ([]Guest, error) {
	var res []struct {
		VMID     json.Number `json:"vmid"`
		Node     string      `json:"node"`
		Type     string      `json:"type"`
		Name     string      `json:"name"`
		Status   string      `json:"status"`
		Template json.Number `json:"template"`
	}
	if err := c.call(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &res); err != nil {
		return nil, err
	}
	var out []Guest
	for _, r := range res {
		id, err := strconv.Atoi(r.VMID.String())
		if err != nil || (r.Type != "qemu" && r.Type != "lxc") {
			continue
		}
		if r.Template.String() == "1" {
			continue
		}
		out = append(out, Guest{VMID: id, Node: r.Node, Type: r.Type, Name: r.Name, Status: r.Status})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VMID < out[j].VMID })
	return out, nil
}

// Find returns the guest with a VMID (wherever it runs now).
func (c *Client) Find(ctx context.Context, vmid int) (*Guest, error) {
	gs, err := c.Guests(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range gs {
		if g.VMID == vmid {
			return &g, nil
		}
	}
	return nil, fmt.Errorf("proxmox: guest %d not found in the cluster", vmid)
}

func (g *Guest) path() string {
	return "/nodes/" + url.PathEscape(g.Node) + "/" + g.Type + "/" + strconv.Itoa(g.VMID)
}

var macRE = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

// LoadConfig fills in the guest's UUID, MACs and lock from its config.
func (c *Client) LoadConfig(ctx context.Context, g *Guest) error {
	var cfg map[string]any
	if err := c.call(ctx, http.MethodGet, g.path()+"/config", nil, &cfg); err != nil {
		return err
	}
	g.UUID, g.MACs, g.Lock = "", nil, ""
	for k, v := range cfg {
		s, ok := v.(string)
		if !ok {
			continue
		}
		switch {
		case k == "smbios1":
			for _, part := range strings.Split(s, ",") {
				if strings.HasPrefix(part, "uuid=") {
					g.UUID = strings.ToLower(strings.TrimPrefix(part, "uuid="))
				}
			}
		case k == "lock":
			g.Lock = s
		case strings.HasPrefix(k, "net"):
			// qemu: "virtio=BC:24:11:..,bridge=vmbr0"; lxc: "name=eth0,hwaddr=BC:..,bridge=vmbr0"
			for _, part := range strings.Split(s, ",") {
				if i := strings.IndexByte(part, '='); i > 0 && macRE.MatchString(part[i+1:]) {
					g.MACs = append(g.MACs, strings.ToLower(part[i+1:]))
				}
			}
		}
	}
	sort.Strings(g.MACs)
	return nil
}

// CanSnapshot asks whether the guest's storage supports snapshots.
func (c *Client) CanSnapshot(ctx context.Context, g *Guest) (bool, error) {
	var f struct {
		HasFeature json.Number `json:"hasFeature"`
	}
	if err := c.call(ctx, http.MethodGet, g.path()+"/feature?feature=snapshot", nil, &f); err != nil {
		return false, err
	}
	return f.HasFeature.String() == "1", nil
}

// Snapshot starts a snapshot without RAM state and returns the task ID.
func (c *Client) Snapshot(ctx context.Context, g *Guest, name, description string) (string, error) {
	form := url.Values{"snapname": {name}, "description": {description}}
	if g.Type == "qemu" {
		form.Set("vmstate", "0")
	}
	var upid string
	err := c.call(ctx, http.MethodPost, g.path()+"/snapshot", form, &upid)
	return upid, err
}

// Snap is one snapshot of a guest.
type Snap struct {
	Name        string
	Description string
	Time        time.Time
}

// Snapshots lists a guest's snapshots (without "current").
func (c *Client) Snapshots(ctx context.Context, g *Guest) ([]Snap, error) {
	var res []struct {
		Name        string      `json:"name"`
		Description string      `json:"description"`
		SnapTime    json.Number `json:"snaptime"`
	}
	if err := c.call(ctx, http.MethodGet, g.path()+"/snapshot", nil, &res); err != nil {
		return nil, err
	}
	var out []Snap
	for _, r := range res {
		if r.Name == "current" {
			continue
		}
		t, _ := r.SnapTime.Int64()
		out = append(out, Snap{Name: r.Name, Description: r.Description, Time: time.Unix(t, 0)})
	}
	return out, nil
}

// DeleteSnapshot starts deleting a snapshot and returns the task ID.
func (c *Client) DeleteSnapshot(ctx context.Context, g *Guest, name string) (string, error) {
	var upid string
	err := c.call(ctx, http.MethodDelete, g.path()+"/snapshot/"+url.PathEscape(name), nil, &upid)
	return upid, err
}

// Vzdump starts a backup of the guest to a storage and returns the task ID.
func (c *Client) Vzdump(ctx context.Context, g *Guest, storage, notes string) (string, error) {
	form := url.Values{"vmid": {strconv.Itoa(g.VMID)}, "storage": {storage}, "mode": {"snapshot"}, "compress": {"zstd"}}
	if notes != "" {
		form.Set("notes-template", notes)
	}
	var upid string
	err := c.call(ctx, http.MethodPost, "/nodes/"+url.PathEscape(g.Node)+"/vzdump", form, &upid)
	return upid, err
}

// Task is a task's state.
type Task struct {
	Running    bool
	ExitStatus string // "OK" when it succeeded
}

// OK reports whether a finished task succeeded. Proxmox ends tasks that
// succeeded with warnings with "WARNINGS: n"; those count as success.
func (t Task) OK() bool {
	return !t.Running && (t.ExitStatus == "OK" || strings.HasPrefix(t.ExitStatus, "WARNINGS"))
}

// TaskStatus returns a task's state. The node is the one in the task ID.
func (c *Client) TaskStatus(ctx context.Context, upid string) (Task, error) {
	node, err := upidNode(upid)
	if err != nil {
		return Task{}, err
	}
	var st struct {
		Status     string `json:"status"`
		ExitStatus string `json:"exitstatus"`
	}
	if err := c.call(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/tasks/"+url.PathEscape(upid)+"/status", nil, &st); err != nil {
		return Task{}, err
	}
	return Task{Running: st.Status == "running", ExitStatus: st.ExitStatus}, nil
}

// WaitTask polls a task until it ends or ctx is done.
func (c *Client) WaitTask(ctx context.Context, upid string, every time.Duration) (Task, error) {
	for {
		t, err := c.TaskStatus(ctx, upid)
		if err != nil || !t.Running {
			return t, err
		}
		select {
		case <-ctx.Done():
			return t, ctx.Err()
		case <-time.After(every):
		}
	}
}

// upidNode returns the node from "UPID:node:pid:pstart:starttime:type:id:user:".
func upidNode(upid string) (string, error) {
	f := strings.Split(upid, ":")
	if len(f) < 3 || f[0] != "UPID" || f[1] == "" {
		return "", fmt.Errorf("proxmox: not a task ID: %q", upid)
	}
	return f[1], nil
}

// SnapName is the snapshot name for a time: minirmm-YYYYMMDD-HHMM, with a
// suffix if that name is taken.
func SnapName(t time.Time, taken []Snap) string {
	return uniqueName("minirmm-"+t.Format("20060102-1504"), taken)
}

func uniqueName(base string, taken []Snap) string {
	used := map[string]bool{}
	for _, s := range taken {
		used[s.Name] = true
	}
	name := base
	for i := 2; used[name]; i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	return name
}

// Ours reports whether a snapshot was made by MiniRMM. Nothing else is
// ever deleted.
// Release-upgrade snapshots (RelupPrefix) are not: they have their own
// retention.
func Ours(name string) bool {
	return strings.HasPrefix(name, "minirmm-") && !strings.HasPrefix(name, RelupPrefix)
}

// RelupPrefix names the snapshot taken before a release upgrade.
const RelupPrefix = "minirmm-relup-"

// RelupSnapName names a release-upgrade snapshot, unique among taken.
func RelupSnapName(t time.Time, taken []Snap) string {
	return uniqueName(RelupPrefix+t.Format("20060102-1504"), taken)
}

// GuestURL links to a guest in the Proxmox web UI.
func GuestURL(base string, g Guest) string {
	return strings.TrimRight(base, "/") + "/#v1:0:=" + url.PathEscape(g.Type+"/"+strconv.Itoa(g.VMID))
}
