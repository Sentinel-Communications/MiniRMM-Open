package httpd

// Milestone 12: release upgrades. The admin runs a precheck, then starts
// the upgrade: the server takes a required snapshot, queues the
// release-upgrade job, follows it to the end, raises alerts, and deletes
// the snapshot after the retention period (never after a failure until an
// admin clears it). One upgrade at a time across the fleet.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	typeRelPrecheck = api.TypeReleasePrecheck
	typeRelUpgrade  = api.TypeReleaseUpgrade
	relupMinAgent   = "0.12.0"
	precheckValid   = time.Hour // the agent enforces the same
	relupPruneEvery = time.Hour
)

// relupStates for a precheck report found in a job's output.
func parseMarker(output, marker string, v any) bool {
	i := strings.LastIndex(output, marker)
	if i < 0 {
		return false
	}
	line := output[i+len(marker):]
	if j := strings.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	return json.Unmarshal([]byte(line), v) == nil
}

// beforeMarker is the job output without the trailing report line.
func beforeMarker(output string) string {
	for _, m := range []string{api.PrecheckMarker, api.ResultMarker} {
		if i := strings.LastIndex(output, m); i >= 0 {
			output = strings.TrimRight(output[:i], "\n")
		}
	}
	return output
}

// relupTarget is the host's next release by MiniRMM's table.
func relupTarget(a *store.Agent) (from, to api.Release, ok bool) {
	return api.NextRelease(a.OSID, a.OSVersion)
}

// latestPrecheck returns the host's newest precheck job and its report.
func (s *Server) latestPrecheck(ctx context.Context, agentID string) (*store.JobRow, *api.ReleasePrecheck, error) {
	js, err := s.st.ListAllJobs(ctx, store.JobFilter{AgentID: agentID, Type: typeRelPrecheck}, 1)
	if err != nil || len(js) == 0 {
		return nil, nil, err
	}
	j, err := s.st.GetJob(ctx, js[0].ID) // the list may not carry the full output
	if err != nil {
		return nil, nil, err
	}
	var rep api.ReleasePrecheck
	if !parseMarker(j.Output, api.PrecheckMarker, &rep) {
		return j, nil, nil
	}
	return j, &rep, nil
}

// hostBlockers are the reasons this host can never be release-upgraded by
// MiniRMM as it stands, or not right now (before the precheck).
func (s *Server) relupHostBlockers(ctx context.Context, a *store.Agent, now time.Time) ([]string, error) {
	var b []string
	if a.Revoked() {
		return []string{"the agent is revoked"}, nil
	}
	if a.Role == api.RolePVENode {
		return []string{"it is a Proxmox VE node: Proxmox major upgrades follow their own procedure (pveXtoY), outside MiniRMM"}, nil
	}
	if s.isServerAgent(a) {
		return []string{"it is the MiniRMM server's own host, which cannot watch itself reboot into a new release; upgrade it by hand"}, nil
	}
	if _, _, ok := relupTarget(a); !ok {
		return []string{fmt.Sprintf("MiniRMM has no upgrade path from %s", a.OSPretty)}, nil
	}
	if release.Compare(a.AgentVersion, relupMinAgent) < 0 {
		b = append(b, "its agent is "+a.AgentVersion+"; release upgrades need "+relupMinAgent+" or later (update the agent)")
	}
	if !a.Guest() {
		why := "it is not mapped to a Proxmox guest, so no snapshot can be taken first; upgrade it by hand"
		if a.PVENote != "" {
			why += " (" + a.PVENote + ")"
		}
		b = append(b, why)
	} else if c, err := s.pveSettings(ctx); err != nil {
		return nil, err
	} else if !c.agentMode() && !c.configured() {
		b = append(b, "Proxmox is not set up (Settings → Proxmox), so no snapshot can be taken first")
	}
	if now.Sub(a.LastSeen) > s.cfg.OfflineAfter() {
		b = append(b, "the host is offline")
	}
	return b, nil
}

// relupStartBlockers adds what the upgrade itself needs: a fresh passing
// precheck, nothing else running on the host, no other upgrade anywhere.
func (s *Server) relupStartBlockers(ctx context.Context, a *store.Agent, pj *store.JobRow, rep *api.ReleasePrecheck, now time.Time) ([]string, error) {
	b, err := s.relupHostBlockers(ctx, a, now)
	if err != nil {
		return nil, err
	}
	_, to, _ := relupTarget(a)
	switch {
	case pj == nil:
		b = append(b, "run the precheck first")
	case pj.Open():
		b = append(b, "the precheck is still running")
	case rep == nil:
		b = append(b, "the last precheck did not produce a report ("+pj.Status+"); run it again")
	case !rep.Pass:
		b = append(b, "the last precheck failed; fix what it reports and run it again")
	case now.Sub(pj.FinishedAt) > precheckValid:
		b = append(b, "the last precheck is more than an hour old; run it again")
	case rep.To.Version != to.Version:
		b = append(b, "the last precheck was for another release; run it again")
	}
	open, err := s.st.OpenRelups(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range open {
		h := r.AgentID
		if o, err := s.st.GetAgent(ctx, r.AgentID); err == nil {
			h = hostLabel(o)
		}
		b = append(b, "a release upgrade is already running on "+h+" (one at a time)")
	}
	for _, typ := range []string{"patch", "reboot", typeUpdateAgent, typeRelPrecheck, typeRelUpgrade} {
		if busy, err := s.st.HasOpenJob(ctx, a.ID, typ); err != nil {
			return nil, err
		} else if busy && !(typ == typeRelPrecheck && pj != nil && pj.Open()) {
			b = append(b, "a "+typ+" job is queued or running on the host")
		}
	}
	return b, nil
}

// relupActive reports whether a release upgrade is under way on a host.
func (s *Server) relupActive(ctx context.Context, agentID string) (bool, error) {
	open, err := s.st.OpenRelups(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range open {
		if r.AgentID == agentID {
			return true, nil
		}
	}
	return false, nil
}

// startRelupSnapshot starts the snapshot that must precede the upgrade.
// refusal: why it cannot be taken (nothing was started).
func (s *Server) startRelupSnapshot(ctx, asking context.Context, a *store.Agent, desc string, now time.Time) (*store.Snapshot, string, error) {
	c, err := s.pveSettings(ctx)
	if err != nil {
		return nil, "", err
	}
	var taken []pve.Snap
	if prev, err := s.st.ListSnapshots(ctx, a.ID, 200); err == nil {
		for _, p := range prev {
			if p.State != store.SnapDeleted && p.State != store.SnapFailed {
				taken = append(taken, pve.Snap{Name: p.Name})
			}
		}
	}
	if c.agentMode() {
		g, err := s.guestByID(ctx, a.PVEVMID)
		if err != nil {
			return nil, "", err
		}
		if g == nil {
			return nil, fmt.Sprintf("guest %d is not in the node agents' facts", a.PVEVMID), nil
		}
		if g.Lock != "" {
			return nil, "the guest is locked (" + g.Lock + "); try again later", nil
		}
		na, err := s.nodeAgentFor(ctx, g.Node)
		if err != nil {
			return nil, "", err
		}
		if na == nil {
			return nil, "no MiniRMM agent on node " + g.Node + " to take the snapshot", nil
		}
		name := pve.RelupSnapName(now.In(time.Local), taken)
		id, err := s.st.QueueJob(ctx, na.ID, "pve-snapshot",
			map[string]string{api.ParamVMID: strconv.Itoa(g.VMID), api.ParamName: name, api.ParamDesc: desc}, "system")
		if err != nil {
			return nil, "", err
		}
		sn := &store.Snapshot{AgentID: a.ID, Kind: "relup", VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: "job:" + id, State: store.SnapRunning, CreatedAt: now}
		return sn, "", s.st.AddSnapshot(ctx, sn)
	}
	cl, _, err := s.pveClient(ctx)
	if err != nil {
		return nil, "", err
	}
	if cl == nil {
		return nil, "Proxmox is not set up (Settings → Proxmox)", nil
	}
	g, err := cl.Find(asking, a.PVEVMID)
	if err == nil {
		err = cl.LoadConfig(asking, g)
	}
	if err != nil {
		return nil, "cannot reach the guest in Proxmox: " + err.Error(), nil
	}
	if g.Lock != "" {
		return nil, "the guest is locked (" + g.Lock + "); try again later", nil
	}
	can, err := cl.CanSnapshot(asking, g)
	if err != nil {
		return nil, "cannot check snapshot support: " + err.Error(), nil
	}
	if !can {
		return nil, "the guest's storage cannot take snapshots, and a release upgrade needs one; upgrade it by hand", nil
	}
	if snaps, err := cl.Snapshots(asking, g); err == nil {
		taken = append(taken, snaps...)
	}
	name := pve.RelupSnapName(now.In(time.Local), taken)
	upid, err := cl.Snapshot(asking, g, name, desc)
	if err != nil {
		return nil, "snapshot failed: " + err.Error(), nil
	}
	sn := &store.Snapshot{AgentID: a.ID, Kind: "relup", VMID: g.VMID, Node: g.Node, Type: g.Type, Name: name, UPID: upid, State: store.SnapRunning, CreatedAt: now}
	return sn, "", s.st.AddSnapshot(ctx, sn)
}

// snapTask reads a snapshot's task, through the API or the node agent job.
func (s *Server) snapTask(ctx, asking context.Context, sn *store.Snapshot) (pve.Task, error) {
	if strings.HasPrefix(sn.UPID, "job:") {
		return s.snapJobStatus(ctx, sn)
	}
	cl, _, err := s.pveClient(ctx)
	if err != nil {
		return pve.Task{}, err
	}
	if cl == nil {
		return pve.Task{}, errors.New("Proxmox settings removed")
	}
	return cl.TaskStatus(asking, sn.UPID)
}

func (s *Server) relupWorker(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.safely("release upgrades", func() { s.RelupOnce(ctx, time.Now()) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RelupOnce moves release upgrades on, and deletes the snapshots that are
// past their time.
func (s *Server) RelupOnce(ctx context.Context, now time.Time) {
	s.followRelups(ctx, now)
	if now.Sub(s.relupPrunedAt) >= relupPruneEvery && s.pruneRelups(ctx, now) {
		s.relupPrunedAt = now
	}
}

func (s *Server) followRelups(ctx context.Context, now time.Time) {
	s.relupMu.Lock()
	defer s.relupMu.Unlock()
	open, err := s.st.OpenRelups(ctx)
	if err != nil {
		s.log.Error("release upgrades", "err", err)
		return
	}
	// If Proxmox hangs, the others are asked about in a minute: an admin
	// may be waiting for the lock.
	asking, cancel := context.WithTimeout(ctx, slowPass)
	defer cancel()
	for _, r := range open {
		if err := s.followRelup(ctx, asking, r, now); err != nil {
			s.log.Error("release upgrade", "id", r.ID, "err", err)
		}
	}
}

func (s *Server) followRelup(ctx, asking context.Context, r *store.Relup, now time.Time) error {
	a, err := s.st.GetAgent(ctx, r.AgentID)
	if err != nil {
		r.State, r.Detail, r.FinishedAt = store.RelupFailed, "host no longer exists", now
		return s.st.UpdateRelup(ctx, r)
	}
	switch r.State {
	case store.RelupSnapshotting:
		sn, err := s.st.GetSnapshot(ctx, r.SnapID)
		if err != nil {
			return err
		}
		t, err := s.snapTask(ctx, asking, sn)
		late := now.Sub(sn.CreatedAt) > snapTimeout
		if err != nil || t.Running {
			if !late {
				return nil
			}
			why := "no result within " + snapTimeout.String()
			if err != nil {
				why += " (" + err.Error() + ")"
			}
			t = pve.Task{ExitStatus: why}
		}
		if !t.OK() {
			_ = s.st.FinishSnapshot(ctx, sn.ID, store.SnapFailed, t.ExitStatus)
			r.State, r.FinishedAt = store.RelupFailed, now
			r.Detail = "the snapshot failed (" + t.ExitStatus + "); nothing was changed on the host"
			r.RecoveredAt = now // nothing to keep
			s.raise(ctx, alertIn{Type: alertRelupFailed, Key: a.ID, AgentID: a.ID, Path: "/hosts/" + a.ID + "/release",
				Title: "Release upgrade of " + hostLabel(a) + " not started",
				Body:  fmt.Sprintf("The snapshot before upgrading %s to %s failed: %s. Nothing was changed on the host.", hostLabel(a), r.To, t.ExitStatus)})
			_ = s.st.Audit(ctx, "system", "release.upgrade", a.ID, "snapshot failed: "+t.ExitStatus, "")
			return s.st.UpdateRelup(ctx, r)
		}
		_ = s.st.FinishSnapshot(ctx, sn.ID, store.SnapOK, "")
		_ = s.st.Audit(ctx, "system", "snapshot.relup", a.ID, fmt.Sprintf("vmid=%d node=%s name=%s", sn.VMID, sn.Node, sn.Name), "")
		id, err := s.st.QueueJob(ctx, a.ID, typeRelUpgrade,
			map[string]string{api.ParamTarget: r.Target, api.ParamPrecheck: r.PrecheckJob}, r.CreatedBy)
		if err != nil {
			return err
		}
		r.State, r.JobID, r.Detail = store.RelupUpgrading, id, "snapshot "+sn.Name+" taken; upgrading"
		_ = s.st.Audit(ctx, r.CreatedBy, "job.queue", a.ID, "type="+typeRelUpgrade+" target="+r.Target+" job="+id, "")
		return s.st.UpdateRelup(ctx, r)
	case store.RelupUpgrading:
		j, err := s.st.GetJob(ctx, r.JobID)
		if err != nil {
			return err
		}
		if j.Open() {
			return nil
		}
		s.finishRelup(ctx, r, a, j, now)
		return s.st.UpdateRelup(ctx, r)
	}
	return nil
}

func (s *Server) finishRelup(ctx context.Context, r *store.Relup, a *store.Agent, j *store.JobRow, now time.Time) {
	out := beforeMarker(j.Output)
	summary := lastLine(out)
	r.FinishedAt = now
	snapNote := ""
	if sn, err := s.st.GetSnapshot(ctx, r.SnapID); err == nil {
		snapNote = fmt.Sprintf("\n\nThe snapshot %s (guest %d on %s) is the way back.", sn.Name, sn.VMID, sn.Node)
	}
	switch {
	case j.Status == api.JobDone && strings.Contains(summary, "with warnings"):
		r.State, r.Detail = store.RelupWarnings, summary
	case j.Status == api.JobDone:
		r.State, r.Detail = store.RelupDone, summary
	case j.Status == api.JobFailed && strings.HasPrefix(summary, api.RecheckPrefix):
		// Only the agent's own last line counts: the output above it holds
		// apt and package-script text, which must not be able to turn a
		// failure (snapshot kept, urgent alert) into a recheck.
		r.State, r.Detail = store.RelupRecheck, summary
		r.RecoveredAt = now // nothing was changed: the snapshot follows the normal retention
	case j.Status == api.JobUnsupported:
		r.State, r.Detail = store.RelupFailed, "the agent does not support release upgrades; update it"
		r.RecoveredAt = now
	default:
		r.State, r.Detail = store.RelupFailed, summary
		if r.Detail == "" {
			r.Detail = "job " + j.Status
		}
	}
	_ = s.st.Audit(ctx, "system", "release.result", a.ID, fmt.Sprintf("job=%s state=%s: %s", j.ID, r.State, r.Detail), "")
	switch r.State {
	case store.RelupFailed:
		s.raise(ctx, alertIn{Type: alertRelupFailed, Key: a.ID, AgentID: a.ID, Path: "/jobs/" + j.ID,
			Title: "Release upgrade failed on " + hostLabel(a),
			Body:  fmt.Sprintf("Upgrading %s from %s to %s failed: %s%s\nThe snapshot is kept until you clear the upgrade on the host's Release upgrade page.", hostLabel(a), r.From, r.To, r.Detail, snapNote)})
	default:
		s.raise(ctx, alertIn{Type: alertRelupDone, Key: a.ID + "/" + strconv.FormatInt(r.ID, 10), AgentID: a.ID, Path: "/jobs/" + j.ID,
			Title: "Release upgrade " + r.State + " on " + hostLabel(a),
			Body:  fmt.Sprintf("%s: %s → %s: %s", hostLabel(a), r.From, r.To, r.Detail)})
	}
}

// pruneRelups deletes release-upgrade snapshots past their retention: the
// configured days after a finished upgrade, or after an admin cleared a
// failed one. It reports whether it got through them all; it stops after a
// few minutes, as the upgrades that are going on wait for it.
func (s *Server) pruneRelups(ctx context.Context, now time.Time) bool {
	c, err := s.pveSettings(ctx)
	if err != nil {
		return true
	}
	keep := time.Duration(c.RelupRetentionDays) * 24 * time.Hour
	rs, err := s.st.FinishedRelups(ctx)
	if err != nil {
		s.log.Warn("release upgrade retention", "err", err)
		return true
	}
	began := time.Now()
	for _, r := range rs {
		if time.Since(began) > 3*time.Minute {
			return false
		}
		base := r.FinishedAt
		if r.State == store.RelupFailed {
			if r.RecoveredAt.IsZero() {
				continue // kept until cleared
			}
			base = r.RecoveredAt
		}
		if now.Sub(base) < keep {
			continue
		}
		sn, err := s.st.GetSnapshot(ctx, r.SnapID)
		if err != nil {
			continue
		}
		a, err := s.st.GetAgent(ctx, r.AgentID)
		if err != nil {
			continue
		}
		s.deleteRelupSnapshot(ctx, c, a, sn, now)
	}
	return true
}

func (s *Server) deleteRelupSnapshot(ctx context.Context, c *pveSettings, a *store.Agent, sn *store.Snapshot, now time.Time) {
	why := fmt.Sprintf("release-upgrade snapshot past %d days", c.RelupRetentionDays)
	if c.agentMode() {
		na, err := s.nodeAgentFor(ctx, sn.Node)
		if err != nil || na == nil {
			return
		}
		if open, _ := s.st.HasOpenJob(ctx, na.ID, "pve-snapshot"); open {
			return
		}
		id, err := s.st.QueueJob(ctx, na.ID, "pve-snapshot",
			map[string]string{api.ParamAction: "delete", api.ParamVMID: strconv.Itoa(sn.VMID), api.ParamName: sn.Name}, "system")
		if err == nil {
			_ = s.st.Audit(ctx, "system", "snapshot.delete", a.ID, fmt.Sprintf("vmid=%d name=%s (%s) job=%s", sn.VMID, sn.Name, why, id), "")
		}
		return
	}
	cl, _, err := s.pveClient(ctx)
	if err != nil || cl == nil {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	g, err := cl.Find(dctx, sn.VMID)
	if err != nil {
		return
	}
	upid, err := cl.DeleteSnapshot(dctx, g, sn.Name)
	if err == nil {
		var t pve.Task
		t, err = cl.WaitTask(dctx, upid, 2*time.Second)
		if err == nil && !t.OK() {
			err = errors.New(t.ExitStatus)
		}
	}
	if err != nil {
		s.log.Warn("release upgrade retention: delete failed", "vmid", sn.VMID, "name", sn.Name, "err", err)
		return
	}
	_ = s.st.MarkSnapshotDeleted(ctx, sn.VMID, sn.Name)
	_ = s.st.Audit(ctx, "system", "snapshot.delete", a.ID, fmt.Sprintf("vmid=%d name=%s (%s)", sn.VMID, sn.Name, why), "")
}
