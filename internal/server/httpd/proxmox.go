package httpd

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	pveSyncEvery   = 10 * time.Minute
	snapTimeout    = 30 * time.Minute // a snapshot task that runs longer counts as failed
	lockRetryAfter = 2 * time.Minute
	pveAtOnce      = 4 // clusters asked at the same time
)

// --- connections ---

// clusterSecret is what a cluster's token secret is sealed for.
func clusterSecret(id int64) string { return fmt.Sprintf("cluster:%d:token_secret", id) }

// pveClient returns a client for a cluster with an API token.
func (s *Server) pveClient(c *store.Cluster) (*pve.Client, error) {
	secret, err := s.box.Open(c.Secret, clusterSecret(c.ID))
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the Proxmox token secret (was secret.key replaced?): %w", err)
	}
	return pve.New(pve.Config{URL: c.URL, TokenID: c.TokenID, Secret: secret, Fingerprint: c.Fingerprint, RootCAs: s.pveRoots})
}

// clusterOf is the cluster of the guest that a host is, or nil.
func (s *Server) clusterOf(ctx context.Context, a *store.Agent) (*store.Cluster, error) {
	if !a.Guest() {
		return nil, nil
	}
	c, err := s.st.GetCluster(ctx, a.PVECluster)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return c, err
}

// guestLink opens a host's guest in the Proxmox web interface; "" if the
// address isn't known.
func guestLink(c *store.Cluster, a *store.Agent) string {
	if c == nil || c.URL == "" || !a.Guest() {
		return ""
	}
	return pve.GuestURL(c.URL, pve.Guest{VMID: a.PVEVMID, Type: a.PVEType})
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

// --- sync ---

// pveWorker reads the clusters' guests and applies age-based retention.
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

// PVEOnce syncs all clusters, then deletes the snapshots that are older than
// their cluster keeps them (tests call it).
func (s *Server) PVEOnce(ctx context.Context, now time.Time) {
	s.pveMu.Lock()
	defer s.pveMu.Unlock()
	vs, err := s.syncClusters(ctx, 0, now)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("proxmox sync", "err", err)
		}
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return
	}
	eachCluster(vs, func(v *clusterView) { s.pruneOld(ctx, v, agents, now) })
}

// eachCluster runs f for the clusters, a few at the same time: one that
// doesn't answer must not hold up the others.
func eachCluster(vs []*clusterView, f func(v *clusterView)) {
	var wg sync.WaitGroup
	room := make(chan struct{}, pveAtOnce)
	for _, v := range vs {
		room <- struct{}{}
		wg.Go(func() {
			defer func() { <-room }()
			f(v)
		})
	}
	wg.Wait()
}

// syncClusters reads the guests of a cluster (0: of all), and matches all
// hosts anew. s.pveMu is held. A cluster that can't be read keeps the guests
// it had, and says why (Cluster.SyncError).
func (s *Server) syncClusters(ctx context.Context, only int64, now time.Time) ([]*clusterView, error) {
	if err := s.sortNodes(ctx); err != nil {
		return nil, err
	}
	vs, err := s.clusterViews(ctx)
	if err != nil {
		return nil, err
	}
	var known []*store.Cluster // as they were: several are asked at once
	for _, v := range vs {
		c := *v.C
		known = append(known, &c)
	}
	eachCluster(vs, func(v *clusterView) {
		if only != 0 && v.C.ID != only {
			return
		}
		read := s.syncByAgents
		if v.C.Token() {
			read = func(ctx context.Context, v *clusterView) error { return s.syncByToken(ctx, v, known) }
		}
		problem := ""
		if err := read(ctx, v); err != nil {
			if ctx.Err() != nil {
				return
			}
			problem = err.Error()
			if v.C.SyncError != problem {
				s.log.Warn("proxmox sync failed", "cluster", v.C.Title(), "err", err)
			}
		}
		v.C.SyncAt, v.C.SyncError = now, problem
		if err := s.st.SetClusterSync(ctx, v.C.ID, now, problem); err != nil && ctx.Err() == nil {
			s.log.Error("proxmox sync", "cluster", v.C.Title(), "err", err)
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return vs, s.matchGuests(ctx, now)
}

// syncByToken reads a cluster's guests with their configs through the API.
func (s *Server) syncByToken(ctx context.Context, v *clusterView, known []*store.Cluster) error {
	cl, err := s.pveClient(v.C)
	if err != nil {
		return err
	}
	if err := s.checkIdentity(ctx, cl, v, known); err != nil {
		return err
	}
	gs, err := cl.Guests(ctx)
	if err != nil {
		return err
	}
	rows := make([]store.PVEGuest, 0, len(gs))
	for i := range gs {
		g := &gs[i]
		if err := cl.LoadConfig(ctx, g); err != nil {
			s.log.Warn("proxmox: cannot read guest config", "cluster", v.C.Title(), "vmid", g.VMID, "err", err)
		}
		rows = append(rows, apiGuest(v.C, g))
	}
	return s.st.ReplaceGuests(ctx, v.C.ID, rows, time.Now())
}

// apiGuest is a guest from the API as it is stored.
func apiGuest(c *store.Cluster, g *pve.Guest) store.PVEGuest {
	return store.PVEGuest{Cluster: c.ID, VMID: g.VMID, Node: g.Node, Type: g.Type, Name: g.Name, Status: g.Status, UUID: g.UUID, MACs: g.MACs, Lock: g.Lock, SyncedAt: time.Now()}
}

// checkIdentity asks which cluster answers at the address. Another one's
// guests have the same numbers, so nothing is taken from it.
func (s *Server) checkIdentity(ctx context.Context, cl *pve.Client, v *clusterView, known []*store.Cluster) error {
	id, err := cl.Identity(ctx)
	if err != nil {
		return err
	}
	c := v.C
	if why := otherThan(c, id, known); why != "" {
		return errors.New(why + ". Nothing was read. If only the root certificate of the cluster is new, enter the API token again in its settings")
	}
	if len(v.Nodes) > 0 {
		return nil // its node agents know more
	}
	was := *c
	takeIdentity(c, id)
	if c.Ident == was.Ident && c.Name == was.Name && c.Alone == was.Alone && slices.Equal(c.Members, was.Members) {
		return nil
	}
	return s.st.SaveClusterIdent(ctx, c)
}

// otherThan says why what answers is not the cluster c, or "".
func otherThan(c *store.Cluster, id *pve.Identity, known []*store.Cluster) string {
	if c.Ident == "" {
		for _, o := range known {
			if o.ID != c.ID && sameIdentity(o, id) {
				return "the " + o.Kind() + " " + o.Title() + " answers at " + c.URL + ", which MiniRMM knows already: enter the token there, and remove this entry"
			}
		}
	}
	renamed := c.Alone && id.Alone && id.ID != "" && c.Ident == id.ID
	if c.Ident != "" && id.ID != "" && c.Ident != id.ID || !renamed && len(c.Members) > 0 && !share(c.Members, id.Nodes) {
		return "another cluster answers at " + c.URL + " (" + identityText(id) + "): add that one by itself, in Settings → Proxmox"
	}
	return ""
}

func takeIdentity(c *store.Cluster, id *pve.Identity) {
	c.Ident, c.Name, c.Alone, c.Members = cmp.Or(id.ID, c.Ident), cmp.Or(id.Name, c.Name), id.Alone, id.Nodes
}

// sameIdentity reports whether an entry is the cluster that answered. A node
// that was separated from its cluster keeps the root certificate, so the
// nodes have to fit too.
func sameIdentity(c *store.Cluster, id *pve.Identity) bool {
	return id.ID != "" && c.Ident == id.ID && (len(c.Members) == 0 || share(c.Members, id.Nodes))
}

func identityText(id *pve.Identity) string {
	nodes := "node " + strings.Join(id.Nodes, ", ")
	if len(id.Nodes) != 1 {
		nodes = "nodes " + strings.Join(id.Nodes, ", ")
	}
	if id.Name == "" || id.Alone {
		return nodes
	}
	return id.Name + ", " + nodes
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
	c, err := s.clusterOf(ctx, a)
	if err != nil {
		return 0, "", err
	}
	if c == nil {
		why := "not mapped to a Proxmox guest"
		if a.PVENote != "" {
			why += ": " + a.PVENote
		}
		return s.snapFallback(ctx, r, h, a, nil, nil, why, false, now)
	}
	may, own, err := s.st.MaySnapshot(ctx, c.ID, a.Tenant)
	if err != nil {
		return 0, "", err
	}
	if !may {
		return s.snapFallback(ctx, r, h, a, nil, nil, noForeignSnapshots, false, now)
	}
	if !c.Token() {
		return s.beforePatchAgent(ctx, r, h, a, c, now)
	}
	said := func(err error) string { return s.proxmoxSaid(own, a, err) }
	cl, err := s.pveClient(c)
	if err != nil {
		return s.snapFallback(ctx, r, h, a, nil, nil, said(err), true, now)
	}
	g, err := cl.Find(ctx, a.PVEVMID)
	if err == nil {
		err = cl.LoadConfig(ctx, g)
	}
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, nil, "cannot reach the guest in Proxmox: "+said(err), true, now)
	}
	if why, err := s.notIt(ctx, a, apiGuest(c, g), now); err != nil {
		return 0, "", err
	} else if why != "" {
		return s.snapFallback(ctx, r, h, a, nil, nil, "not its Proxmox guest: "+why, false, now)
	}
	if g.Lock != "" {
		return s.lockedWait(h, g.Lock, now), "", nil
	}
	can, err := cl.CanSnapshot(ctx, g)
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "cannot check snapshot support: "+said(err), true, now)
	}
	if !can {
		return s.snapFallback(ctx, r, h, a, cl, g, "the guest's storage cannot take snapshots", false, now)
	}
	snaps, err := cl.Snapshots(ctx, g)
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "cannot list snapshots: "+said(err), true, now)
	}
	name := pve.SnapName(now.In(time.Local), snaps)
	desc := fmt.Sprintf("MiniRMM: before patch run %s (group %s)", r.ID, r.GroupName)
	upid, err := cl.Snapshot(ctx, g, name, desc)
	if pve.IsLocked(err) {
		return s.lockedWait(h, err.Error(), now), "", nil
	}
	if err != nil {
		return s.snapFallback(ctx, r, h, a, cl, g, "snapshot failed: "+said(err), true, now)
	}
	sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "snapshot", Cluster: c.ID, VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: upid, State: store.SnapRunning, CreatedAt: now}
	if err := s.st.AddSnapshot(ctx, sn); err != nil {
		return 0, "", err
	}
	h.State, h.SnapID, h.RetryAt, h.Detail = store.HostSnapshotting, sn.ID, time.Time{}, "taking snapshot "+name
	s.log.Info("snapshot started", "run", r.ID, "host", a.ID, "vmid", g.VMID, "name", name)
	return snapStarted, "", nil
}

const noForeignSnapshots = "its Proxmox belongs to another tenant, which allows no snapshots"

// proxmoxSaid is an error of Proxmox, for a host's page. It can tell of the
// cluster, so of another tenant's only the server's log has it.
func (s *Server) proxmoxSaid(own bool, a *store.Agent, err error) string {
	if own {
		return err.Error()
	}
	s.log.Warn("Proxmox failed for a host of another tenant", "agent", a.ID, "err", err)
	return "Proxmox reported an error"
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
		if a.Guest() { // a whole backup goes to the storage of a tenant's own cluster only
			if _, own, err := s.st.MaySnapshot(ctx, a.PVECluster, a.Tenant); err != nil {
				return 0, "", err
			} else if !own {
				cl, g = nil, nil
			}
		}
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
		sn := &store.Snapshot{AgentID: a.ID, RunID: r.ID, Kind: "vzdump", Cluster: a.PVECluster, VMID: g.VMID, Node: g.Node, Type: g.Type, Name: p.VzdumpStorage, UPID: upid, State: store.SnapRunning, CreatedAt: now}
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
		if cl, err = s.clientOf(ctx, sn); err != nil {
			h.State, h.Detail = store.HostFailed, "the snapshot was running when "+err.Error()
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

// clientOf returns a client for the cluster where a snapshot was taken.
func (s *Server) clientOf(ctx context.Context, sn *store.Snapshot) (*pve.Client, error) {
	c, err := s.st.GetCluster(ctx, sn.Cluster)
	if errors.Is(err, store.ErrNotFound) || err == nil && !c.Token() {
		return nil, errors.New("the API token of its cluster was removed")
	} else if err != nil {
		return nil, err
	}
	return s.pveClient(c)
}

// pruneOld deletes the snapshots that are older than their cluster keeps
// them. Through node agents, and where a host is no longer the guest it was,
// it goes by the records: a snapshot that nobody deletes fills up the
// storage.
func (s *Server) pruneOld(ctx context.Context, v *clusterView, agents []*store.Agent, now time.Time) {
	var cl *pve.Client
	maxAge := time.Duration(v.C.KeepDays) * 24 * time.Hour
	seen := map[int]bool{}
	if v.C.Token() {
		if v.C.SyncError != "" {
			return // no answer, or not from this cluster
		}
		var err error
		if cl, err = s.pveClient(v.C); err != nil {
			return
		}
		for _, a := range agents {
			if !a.Revoked() && a.Guest() && a.PVECluster == v.C.ID {
				s.pruneGuest(ctx, cl, a, 0, maxAge, now)
				seen[a.PVEVMID] = true
			}
		}
	}
	old, err := s.st.SnapshotsBefore(ctx, v.C.ID, now.Add(-maxAge))
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("snapshot retention", "err", err)
		}
		return
	}
	for _, sn := range old {
		if !pve.Ours(sn.Name) || seen[sn.VMID] {
			continue
		}
		why := fmt.Sprintf("older than %d days", v.C.KeepDays)
		if cl == nil {
			s.dropSnapshot(ctx, v, sn, why)
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		if g, err := cl.Find(dctx, sn.VMID); err == nil {
			s.dropByToken(dctx, cl, v.C.ID, g, sn.Name, sn.AgentID, why)
		}
		cancel()
	}
}

// dropByToken deletes one snapshot through the API.
func (s *Server) dropByToken(ctx context.Context, cl *pve.Client, cluster int64, g *pve.Guest, name, agentID, why string) {
	upid, err := cl.DeleteSnapshot(ctx, g, name)
	if err == nil {
		var t pve.Task
		t, err = cl.WaitTask(ctx, upid, 2*time.Second)
		if err == nil && !t.OK() {
			err = errors.New(t.ExitStatus)
		}
	}
	if err != nil && strings.Contains(err.Error(), "does not exist") {
		err = nil // somebody was faster
	}
	if err != nil {
		s.log.Warn("snapshot retention: delete failed", "cluster", cluster, "vmid", g.VMID, "name", name, "err", err)
		return
	}
	_ = s.st.MarkSnapshotDeleted(ctx, cluster, g.VMID, name)
	_ = s.st.Audit(ctx, "system", "snapshot.delete", agentID, fmt.Sprintf("vmid=%d name=%s (%s)", g.VMID, name, why), "")
	s.log.Info("snapshot deleted", "cluster", cluster, "vmid", g.VMID, "name", name, "why", why)
}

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
		s.dropByToken(ctx, cl, a.PVECluster, g, sn.Name, a.ID, why)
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
	if err != nil {
		return
	}
	c, err := s.clusterOf(ctx, a)
	if err != nil || c == nil {
		return
	}
	if !c.Token() {
		s.pruneAgent(ctx, a, r.Policy.SnapshotKeep)
	} else if cl, err := s.pveClient(c); err == nil {
		s.pruneGuest(ctx, cl, a, r.Policy.SnapshotKeep, 0, time.Now())
	}
}
