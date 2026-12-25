package httpd

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- settings ---

const (
	pveSettingKey  = "proxmox"
	pveSyncKey     = "proxmox.sync"
	pveSecretAAD   = "setting:proxmox.token_secret"
	pveSyncEvery   = 10 * time.Minute
	snapTimeout    = 30 * time.Minute // a snapshot task that runs longer counts as failed
	lockRetryAfter = 2 * time.Minute
)

// pveSettings is the "proxmox" setting. The token secret is sealed.
type pveSettings struct {
	URL           string `json:"url"`
	TokenID       string `json:"token_id"`
	Secret        string `json:"secret_sealed,omitempty"`
	Fingerprint   string `json:"fingerprint"`
	RetentionDays int    `json:"retention_days"`
	// RelupRetentionDays: release-upgrade snapshots (minirmm-relup-*) are
	// kept this long after a successful upgrade; after a failed one, until
	// an admin clears it.
	RelupRetentionDays int `json:"relup_retention_days,omitempty"`
	// Method: "" (the API token) or "agent" (node agents take snapshots
	// with pve-snapshot jobs; no token).
	Method string `json:"method,omitempty"`
}

const pveMethodAgent = "agent"

func (c *pveSettings) agentMode() bool { return c.Method == pveMethodAgent }

func (c *pveSettings) configured() bool { return c.URL != "" && c.TokenID != "" && c.Secret != "" }

// pveSync is the result of the last sync.
type pveSync struct {
	At     time.Time `json:"at"`
	Error  string    `json:"error"`
	Guests int       `json:"guests"`
	Mapped int       `json:"mapped"`
}

func (s *Server) pveSettings(ctx context.Context) (*pveSettings, error) {
	c := &pveSettings{RetentionDays: 7, RelupRetentionDays: 7}
	raw, err := s.st.GetSetting(ctx, pveSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), c); err != nil {
		return nil, fmt.Errorf("proxmox setting: %w", err)
	}
	if c.RetentionDays <= 0 {
		c.RetentionDays = 7
	}
	if c.RelupRetentionDays <= 0 {
		c.RelupRetentionDays = 7
	}
	return c, nil
}

func (s *Server) savePVESettings(ctx context.Context, c *pveSettings) error {
	b, _ := json.Marshal(c)
	return s.st.SetSetting(ctx, pveSettingKey, string(b))
}

func (s *Server) lastSync(ctx context.Context) pveSync {
	var st pveSync
	if raw, err := s.st.GetSetting(ctx, pveSyncKey); err == nil {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	return st
}

// pveClient returns a client, or nil when Proxmox is not set up.
func (s *Server) pveClient(ctx context.Context) (*pve.Client, *pveSettings, error) {
	c, err := s.pveSettings(ctx)
	if err != nil || !c.configured() {
		return nil, c, err
	}
	secret, err := s.box.Open(c.Secret, pveSecretAAD)
	if err != nil {
		return nil, c, fmt.Errorf("cannot decrypt the Proxmox token secret (was secret.key replaced?): %w", err)
	}
	cl, err := pve.New(pve.Config{URL: c.URL, TokenID: c.TokenID, Secret: secret, Fingerprint: c.Fingerprint, RootCAs: s.pveRoots})
	return cl, c, err
}

// serverFingerprint fetches the certificate a Proxmox URL presents, without
// trusting it, so the admin can compare it with the one Proxmox shows.
func serverFingerprint(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{InsecureSkipVerify: true}} // only to read the certificate
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	cs := conn.(*tls.Conn).ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("no certificate")
	}
	return pve.Fingerprint(cs.PeerCertificates[0]), nil
}

// --- sync and mapping ---

// pveWorker syncs guests and applies age-based retention.
func (s *Server) pveWorker(ctx context.Context) {
	t := time.NewTicker(pveSyncEvery)
	defer t.Stop()
	for {
		s.safely("proxmox sync", func() { s.PVEOnce(ctx, time.Now()) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// PVEOnce syncs guests and mappings, then deletes MiniRMM snapshots older
// than the retention age (tests call it).
func (s *Server) PVEOnce(ctx context.Context, now time.Time) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	if c, err := s.pveSettings(ctx); err == nil && c.agentMode() {
		s.pveAgentOnce(ctx, c, now)
		return
	}
	cl, cfg, err := s.pveClient(ctx)
	if err != nil {
		s.log.Error("proxmox", "err", err)
		return
	}
	if cl == nil {
		return
	}
	if err := s.syncGuests(ctx, cl, now); err != nil {
		if ctx.Err() == nil {
			s.log.Warn("proxmox sync failed", "err", err)
		}
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return
	}
	for _, a := range agents {
		if a.Revoked() || !a.Guest() {
			continue
		}
		s.pruneGuest(ctx, cl, a, 0, time.Duration(cfg.RetentionDays)*24*time.Hour, now)
	}
}

// syncGuests reads every guest's config and maps agents to guests: VMs by
// SMBIOS UUID, then any guest by MAC address. A host matching several
// guests, or two hosts matching one guest, is left unmapped with a note
// instead of guessed. Manual mappings and "not a guest" are kept.
func (s *Server) syncGuests(ctx context.Context, cl *pve.Client, now time.Time) error {
	gs, err := cl.Guests(ctx)
	if err != nil {
		s.saveSync(ctx, pveSync{At: now, Error: err.Error()})
		return err
	}
	rows := make([]store.PVEGuest, 0, len(gs))
	for i := range gs {
		g := &gs[i]
		if err := cl.LoadConfig(ctx, g); err != nil {
			s.log.Warn("proxmox: cannot read guest config", "vmid", g.VMID, "err", err)
		}
		rows = append(rows, store.PVEGuest{VMID: g.VMID, Node: g.Node, Type: g.Type, Name: g.Name, Status: g.Status, UUID: g.UUID, MACs: g.MACs, Lock: g.Lock})
	}
	if err := s.st.ReplaceGuests(ctx, rows, now); err != nil {
		return err
	}
	mapped, err := s.mapAgents(ctx, rows, nil)
	if err != nil {
		return err
	}
	s.saveSync(ctx, pveSync{At: now, Guests: len(rows), Mapped: mapped})
	return nil
}

func (s *Server) saveSync(ctx context.Context, st pveSync) {
	b, _ := json.Marshal(st)
	_ = s.st.SetSetting(ctx, pveSyncKey, string(b))
}

type mapping struct {
	vmid int
	note string
}

// mapAgents maps hosts to guests; left are guests MiniRMM knows of but does
// not work with: a host that is one of those gets a note.
func (s *Server) mapAgents(ctx context.Context, guests []store.PVEGuest, left []leftGuest) (int, error) {
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return 0, err
	}
	elsewhere := newLeftOut(left)
	byID := map[int]store.PVEGuest{}
	byUUID := map[string][]int{}
	byMAC := map[string][]int{}
	for _, g := range guests {
		byID[g.VMID] = g
		if g.UUID != "" {
			byUUID[g.UUID] = append(byUUID[g.UUID], g.VMID)
		}
		for _, m := range g.MACs {
			byMAC[m] = appendUnique(byMAC[m], g.VMID)
		}
	}
	want := map[string]mapping{}
	owners := map[int][]string{} // vmid -> agents that matched it automatically
	for _, a := range agents {
		if a.Revoked() || a.Role == "pve-node" || a.PVEMap == store.MapNone {
			continue
		}
		if a.PVEMap == store.MapManual {
			continue
		}
		var cands []int
		how := ""
		if u := strings.ToLower(a.SMBIOSUUID); u != "" && len(byUUID[u]) > 0 {
			cands, how = byUUID[u], "SMBIOS UUID"
		} else {
			for _, m := range a.MACs {
				for _, id := range byMAC[strings.ToLower(m)] {
					cands = appendUnique(cands, id)
				}
			}
			how = "MAC address"
		}
		switch len(cands) {
		case 0:
			want[a.ID] = mapping{note: cmp.Or(elsewhere.why(a, store.PVEGuest{}), "no Proxmox guest matches its SMBIOS UUID or MAC addresses")}
		case 1:
			if why := elsewhere.why(a, byID[cands[0]]); why != "" {
				want[a.ID] = mapping{note: why}
				continue
			}
			want[a.ID] = mapping{vmid: cands[0], note: "matched by " + how}
			owners[cands[0]] = append(owners[cands[0]], a.ID)
		default:
			sort.Ints(cands)
			ids := make([]string, len(cands))
			for i, c := range cands {
				ids[i] = strconv.Itoa(c)
			}
			want[a.ID] = mapping{note: "its " + how + " matches several guests (" + strings.Join(ids, ", ") + "); map it by hand"}
		}
	}
	// Manual mappings also claim their guest.
	names := map[string]string{}
	for _, a := range agents {
		names[a.ID] = hostLabel(a)
		if a.PVEMap == store.MapManual && !a.Revoked() {
			owners[a.PVEVMID] = append(owners[a.PVEVMID], a.ID)
		}
	}
	for vmid, ids := range owners {
		if len(ids) < 2 {
			continue
		}
		var hs []string
		for _, id := range ids {
			hs = append(hs, names[id])
		}
		sort.Strings(hs)
		for _, id := range ids {
			if m, ok := want[id]; ok { // automatic ones only; manual stays
				m.vmid, m.note = 0, fmt.Sprintf("guest %d also matches %s (a duplicate UUID or MAC, e.g. a clone); map it by hand", vmid, strings.Join(hs, ", "))
				want[id] = m
			}
		}
	}
	mapped := 0
	for _, a := range agents {
		if a.Revoked() || a.Role == "pve-node" {
			continue
		}
		switch a.PVEMap {
		case store.MapNone:
			continue
		case store.MapManual:
			// Keep it; follow the guest if it moved to another node.
			g, ok := byID[a.PVEVMID]
			if why := elsewhere.why(a, g); why != "" {
				if a.PVENote != why {
					if err := s.st.SetAgentGuest(ctx, a.ID, a.PVEVMID, a.PVENode, a.PVEType, store.MapManual, why); err != nil {
						return 0, err
					}
				}
			} else if ok {
				mapped++
				if g.Node != a.PVENode || g.Type != a.PVEType || a.PVENote != "" {
					if err := s.st.SetAgentGuest(ctx, a.ID, g.VMID, g.Node, g.Type, store.MapManual, ""); err != nil {
						return 0, err
					}
				}
			} else if a.PVENote == "" {
				if err := s.st.SetAgentGuest(ctx, a.ID, a.PVEVMID, a.PVENode, a.PVEType, store.MapManual, fmt.Sprintf("guest %d is no longer in the cluster", a.PVEVMID)); err != nil {
					return 0, err
				}
			}
			continue
		}
		m := want[a.ID]
		if m.vmid == 0 {
			if a.PVEVMID != 0 || a.PVEMap != "" || a.PVENote != m.note {
				if err := s.st.SetAgentGuest(ctx, a.ID, 0, "", "", "", m.note); err != nil {
					return 0, err
				}
			}
			continue
		}
		mapped++
		g := byID[m.vmid]
		if a.PVEVMID != g.VMID || a.PVENode != g.Node || a.PVEType != g.Type || a.PVEMap != store.MapAuto || a.PVENote != m.note {
			if err := s.st.SetAgentGuest(ctx, a.ID, g.VMID, g.Node, g.Type, store.MapAuto, m.note); err != nil {
				return 0, err
			}
		}
	}
	return mapped, nil
}

func appendUnique(l []int, v int) []int {
	for _, x := range l {
		if x == v {
			return l
		}
	}
	return append(l, v)
}

// --- snapshots in a run ---

type snapOutcome int

const (
	snapProceed snapOutcome = iota // patch now, without a snapshot (the note says why)
	snapStarted                    // a snapshot or backup is running
	snapWait                       // not now; h says why
	snapFinal                      // h has a final state
)

// beforePatch takes the policy's snapshot before a host is patched.
func (s *Server) beforePatch(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, now time.Time) (snapOutcome, string, error) {
	if a.PVEMap == store.MapNone {
		return snapProceed, "no snapshot: not a Proxmox guest", nil
	}
	if c, err := s.pveSettings(ctx); err != nil {
		return 0, "", err
	} else if c.agentMode() {
		return s.beforePatchAgent(ctx, r, h, a, now)
	}
	cl, _, err := s.pveClient(ctx)
	if err != nil {
		return 0, "", err
	}
	if cl == nil {
		return s.snapFallback(ctx, r, h, a, nil, nil, "Proxmox is not set up (Settings → Proxmox)", false, now)
	}
	if !a.Guest() {
		why := "not mapped to a Proxmox guest"
		if a.PVENote != "" {
			why += ": " + a.PVENote
		}
		return s.snapFallback(ctx, r, h, a, cl, nil, why, false, now)
	}
	g, err := cl.Find(ctx, a.PVEVMID)
	if err == nil {
		err = cl.LoadConfig(ctx, g)
	}
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, nil, "cannot reach the guest in Proxmox: "+err.Error(), true, now)
	}
	if g.Lock != "" {
		return s.lockedWait(h, g.Lock, now), "", nil
	}
	can, err := cl.CanSnapshot(ctx, g)
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "cannot check snapshot support: "+err.Error(), true, now)
	}
	if !can {
		return s.snapFallback(ctx, r, h, a, cl, g, "the guest's storage cannot take snapshots", false, now)
	}
	snaps, err := cl.Snapshots(ctx, g)
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "cannot list snapshots: "+err.Error(), true, now)
	}
	name := pve.SnapName(now.In(time.Local), snaps)
	desc := fmt.Sprintf("MiniRMM: before patch run %s (group %s)", r.ID, r.GroupName)
	upid, err := cl.Snapshot(ctx, g, name, desc)
	if pve.IsLocked(err) {
		return s.lockedWait(h, err.Error(), now), "", nil
	}
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "snapshot failed: "+err.Error(), true, now)
	}
	sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "snapshot", VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: upid, State: store.SnapRunning, CreatedAt: now}
	if err := s.st.AddSnapshot(ctx, sn); err != nil {
		return 0, "", err
	}
	h.State, h.SnapID, h.RetryAt, h.Detail = store.HostSnapshotting, sn.ID, time.Time{}, "taking snapshot "+name
	s.log.Info("snapshot started", "run", r.ID, "host", a.ID, "vmid", g.VMID, "name", name)
	return snapStarted, "", nil
}

func (s *Server) lockedWait(h *store.RunHost, why string, now time.Time) snapOutcome {
	h.RetryAt = now.Add(lockRetryAfter)
	h.Detail = "guest locked (" + strings.TrimSpace(why) + "); trying again later in the window"
	return snapWait
}

// snapFallback applies the policy's fallback when there is no snapshot.
// failure: something went wrong (alert), rather than "cannot snapshot".
func (s *Server) snapFallback(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, cl *pve.Client, g *pve.Guest, why string, failure bool, now time.Time) (snapOutcome, string, error) {
	p := r.Policy
	if failure {
		s.raise(ctx, alertIn{Type: alertSnapshotFailed, Key: a.ID, AgentID: a.ID, Path: "/runs/" + r.ID,
			Title: "Snapshot failed for " + hostLabel(a),
			Body: fmt.Sprintf("The snapshot before patching %s in the %s run failed: %s\n\nFallback in this policy: %s.",
				hostLabel(a), r.GroupName, why, fallbackText(p.SnapshotFallback))})
	}
	switch p.SnapshotFallback {
	case store.FallbackPatch:
		return snapProceed, "no snapshot: " + why, nil
	case store.FallbackVzdump:
		if cl == nil || g == nil {
			if cl != nil && a.Guest() {
				var err error
				if g, err = cl.Find(ctx, a.PVEVMID); err != nil {
					g = nil
				}
			}
			if g == nil {
				h.State, h.Detail = store.HostSkipped, "skipped: "+why+"; no vzdump possible either"
				return snapFinal, "", nil
			}
		}
		upid, err := cl.Vzdump(ctx, g, p.VzdumpStorage, "MiniRMM before patch run "+r.ID)
		if pve.IsLocked(err) {
			return s.lockedWait(h, err.Error(), now), "", nil
		}
		if err != nil {
			s.raise(ctx, alertIn{Type: alertSnapshotFailed, Key: a.ID, AgentID: a.ID, Path: "/runs/" + r.ID,
				Title: "Backup failed for " + hostLabel(a), Body: fmt.Sprintf("No snapshot (%s), and the vzdump backup could not start: %v. The host was skipped.", why, err)})
			h.State, h.Detail = store.HostSkipped, "skipped: "+why+"; vzdump failed: "+err.Error()
			return snapFinal, "", nil
		}
		sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "vzdump", VMID: g.VMID, Node: g.Node, Type: g.Type, Name: p.VzdumpStorage, UPID: upid, State: store.SnapRunning, CreatedAt: now}
		if err := s.st.AddSnapshot(ctx, sn); err != nil {
			return 0, "", err
		}
		h.State, h.SnapID, h.RetryAt, h.Detail = store.HostSnapshotting, sn.ID, time.Time{}, "no snapshot ("+why+"); backing up with vzdump to "+p.VzdumpStorage
		return snapStarted, "", nil
	default:
		h.State, h.Detail = store.HostSkipped, "skipped: "+why
		return snapFinal, "", nil
	}
}

func fallbackText(f string) string {
	switch f {
	case store.FallbackPatch:
		return "patch without a snapshot"
	case store.FallbackVzdump:
		return "back up with vzdump first"
	}
	return "skip the host"
}

// followSnapshot moves a host on when its snapshot or backup task ends.
// Once an admin has stopped the run, nothing new is started.
func (s *Server) followSnapshot(ctx context.Context, r *store.Run, h *store.RunHost, now time.Time) error {
	sn, err := s.st.GetSnapshot(ctx, h.SnapID)
	if err != nil {
		h.State, h.Detail = store.HostFailed, "snapshot record lost: "+err.Error()
		return s.st.UpdateRunHost(ctx, h)
	}
	var cl *pve.Client
	var t pve.Task
	if strings.HasPrefix(sn.UPID, "job:") {
		t, err = s.snapJobStatus(ctx, sn)
	} else {
		cl, _, err = s.pveClient(ctx)
		if err != nil || cl == nil {
			h.State, h.Detail = store.HostFailed, "Proxmox settings removed while a snapshot was running"
			return s.st.UpdateRunHost(ctx, h)
		}
		s.offLock(ctx, r, func() { t, err = cl.TaskStatus(ctx, sn.UPID) })
	}
	limit := snapTimeout
	if sn.Kind == "vzdump" {
		limit = r.WindowEnd.Sub(sn.CreatedAt) // a backup may use the whole window
	}
	late := now.Sub(sn.CreatedAt) > limit
	if err != nil || t.Running {
		if !late {
			return nil // ask again on the next pass
		}
		why := fmt.Sprintf("no result within %s", limit.Round(time.Minute))
		if err != nil {
			why += " (" + err.Error() + ")"
		}
		t = pve.Task{ExitStatus: why}
	}
	a, aerr := s.st.GetAgent(ctx, h.AgentID)
	if aerr != nil {
		h.State, h.Detail = store.HostSkipped, "host no longer exists"
		return s.st.UpdateRunHost(ctx, h)
	}
	if !t.OK() {
		_ = s.st.FinishSnapshot(ctx, sn.ID, store.SnapFailed, t.ExitStatus)
		h.SnapID = 0
		if pve.IsLocked(errors.New(t.ExitStatus)) && r.StoppedBy == "" {
			h.State = store.HostPending
			s.lockedWait(h, t.ExitStatus, now)
			return s.st.UpdateRunHost(ctx, h)
		}
		if r.StoppedBy != "" {
			h.State, h.Detail = store.HostSkipped, sn.Kind+" failed ("+t.ExitStatus+"); run stopped"
			return s.st.UpdateRunHost(ctx, h)
		}
		if sn.Kind == "vzdump" {
			s.raise(ctx, alertIn{Type: alertSnapshotFailed, Key: a.ID, AgentID: a.ID, Path: "/runs/" + r.ID,
				Title: "Backup failed for " + hostLabel(a), Body: fmt.Sprintf("The vzdump backup of %s before patching failed: %s. The host was skipped.", hostLabel(a), t.ExitStatus)})
			h.State, h.Detail = store.HostSkipped, "skipped: vzdump backup failed: "+t.ExitStatus
			return s.st.UpdateRunHost(ctx, h)
		}
		var out snapOutcome
		var note string
		s.offLock(ctx, r, func() {
			out, note, err = s.snapFallback(ctx, r, h, a, cl, nil, "snapshot task failed: "+t.ExitStatus, true, now)
		})
		if err != nil {
			return err
		}
		if out == snapProceed && r.StoppedBy != "" {
			h.State, h.Detail = store.HostSkipped, sn.Kind+" failed ("+t.ExitStatus+"); run stopped"
		} else if out == snapProceed {
			return s.patchAfterSnapshot(ctx, r, h, a, note)
		}
		return s.st.UpdateRunHost(ctx, h)
	}
	_ = s.st.FinishSnapshot(ctx, sn.ID, store.SnapOK, "")
	_ = s.st.Audit(ctx, "system", "snapshot."+sn.Kind, a.ID, fmt.Sprintf("run=%s vmid=%d node=%s name=%s", r.ID, sn.VMID, sn.Node, sn.Name), "")
	if r.StoppedBy != "" {
		h.State, h.Detail = store.HostSkipped, sn.Kind+" done; not patched: the run was stopped"
		return s.st.UpdateRunHost(ctx, h)
	}
	what := "snapshot " + sn.Name
	if sn.Kind == "vzdump" {
		what = "vzdump backup to " + sn.Name
	}
	return s.patchAfterSnapshot(ctx, r, h, a, what)
}

// patchAfterSnapshot plans the host again (an approval may have changed)
// and queues its patch job.
func (s *Server) patchAfterSnapshot(ctx context.Context, r *store.Run, h *store.RunHost, a *store.Agent, note string) error {
	params, approvalID, final, detail, err := s.planHost(ctx, r.Policy, a)
	if err != nil {
		return err
	}
	if final != "" {
		h.State, h.Detail = final, joinDetail(detail, note)
		return s.st.UpdateRunHost(ctx, h)
	}
	if err := s.queuePatch(ctx, r, h, a, params, approvalID, joinDetail(detail, note)); err != nil {
		return err
	}
	return s.st.UpdateRunHost(ctx, h)
}

func joinDetail(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// --- retention ---

// pruneGuest deletes MiniRMM's snapshots of a guest beyond the newest keep
// (keep 0: no count limit) and older than maxAge (0: no age limit).
// Snapshots not named minirmm-* are never touched.
func (s *Server) pruneGuest(ctx context.Context, cl *pve.Client, a *store.Agent, keep int, maxAge time.Duration, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	g, err := cl.Find(ctx, a.PVEVMID)
	if err != nil {
		s.log.Warn("snapshot retention", "host", a.ID, "err", err)
		return
	}
	snaps, err := cl.Snapshots(ctx, g)
	if err != nil {
		s.log.Warn("snapshot retention", "host", a.ID, "vmid", g.VMID, "err", err)
		return
	}
	var ours []pve.Snap
	for _, sn := range snaps {
		if pve.Ours(sn.Name) {
			ours = append(ours, sn)
		}
	}
	sort.Slice(ours, func(i, j int) bool { return ours[i].Time.After(ours[j].Time) })
	for i, sn := range ours {
		why := ""
		switch {
		case keep > 0 && i >= keep:
			why = fmt.Sprintf("beyond the newest %d", keep)
		case maxAge > 0 && now.Sub(sn.Time) > maxAge:
			why = fmt.Sprintf("older than %d days", int(maxAge.Hours()/24))
		default:
			continue
		}
		upid, err := cl.DeleteSnapshot(ctx, g, sn.Name)
		if err == nil {
			var t pve.Task
			t, err = cl.WaitTask(ctx, upid, 2*time.Second)
			if err == nil && !t.OK() {
				err = errors.New(t.ExitStatus)
			}
		}
		if err != nil {
			s.log.Warn("snapshot retention: delete failed", "vmid", g.VMID, "name", sn.Name, "err", err)
			continue
		}
		_ = s.st.MarkSnapshotDeleted(ctx, g.VMID, sn.Name)
		_ = s.st.Audit(ctx, "system", "snapshot.delete", a.ID, fmt.Sprintf("vmid=%d name=%s (%s)", g.VMID, sn.Name, why), "")
		s.log.Info("snapshot deleted", "vmid", g.VMID, "name", sn.Name, "why", why)
	}
}

// afterPatch applies count-based retention once a host was patched.
func (s *Server) afterPatch(ctx context.Context, r *store.Run, h *store.RunHost) {
	if !r.Policy.Snapshot || h.SnapID == 0 {
		return
	}
	sn, err := s.st.GetSnapshot(ctx, h.SnapID)
	if err != nil || sn.Kind != "snapshot" {
		return
	}
	a, err := s.st.GetAgent(ctx, h.AgentID)
	if err != nil || !a.Guest() {
		return
	}
	if c, err := s.pveSettings(ctx); err == nil && c.agentMode() {
		s.pruneAgent(ctx, a, r.Policy.SnapshotKeep)
		return
	}
	cl, _, err := s.pveClient(ctx)
	if err != nil || cl == nil {
		return
	}
	s.pruneGuest(ctx, cl, a, r.Policy.SnapshotKeep, 0, time.Now())
}
