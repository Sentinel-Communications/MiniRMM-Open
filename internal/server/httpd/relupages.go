package httpd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// relupCard is the host page's summary.
type relupCard struct {
	From, To api.Release
	Has      bool
	Released bool // the target is out (api.Released)
	Last     *store.Relup
}

func (s *Server) relupCardFor(r *http.Request, a *store.Agent) relupCard {
	c := relupCard{}
	c.From, c.To, c.Has = relupTarget(a)
	c.Released = c.Has && api.Released(c.To)
	if rs, err := s.st.ListRelups(r.Context(), a.ID, 1); err == nil && len(rs) > 0 {
		c.Last = rs[0]
	}
	return c
}

type relupRow struct {
	*store.Relup
	Snap     *store.Snapshot
	CanClear bool
}

// handleRelupPage: GET /hosts/{id}/release.
func (s *Server) handleRelupPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	now := time.Now()
	from, to, has := relupTarget(a)
	pj, rep, err := s.latestPrecheck(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	hostBlock, err := s.relupHostBlockers(ctx, a, now)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	startBlock, err := s.relupStartBlockers(ctx, a, pj, rep, now)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	rs, err := s.st.ListRelups(ctx, a.ID, 20)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	var rows []relupRow
	for _, x := range rs {
		row := relupRow{Relup: x}
		if x.SnapID != 0 {
			row.Snap, _ = s.st.GetSnapshot(ctx, x.SnapID)
		}
		row.CanClear = x.State == store.RelupFailed && x.RecoveredAt.IsZero()
		rows = append(rows, row)
	}
	pveLink := ""
	if a.Guest() {
		if pc, err := s.pveSettings(ctx); err == nil && pc.URL != "" {
			pveLink = pve.GuestURL(pc.URL, pve.Guest{VMID: a.PVEVMID, Type: a.PVEType})
		}
	}
	retention := 7
	if pc, err := s.pveSettings(ctx); err == nil {
		retention = pc.RelupRetentionDays
	}
	var pjv *jobView
	if pj != nil {
		v := viewJobs([]*store.JobRow{pj})[0]
		pjv = &v
	}
	removals := rep != nil && rep.DryRun != nil && len(rep.DryRun.Removed) > 0
	disabled := false
	if rep != nil {
		for _, sp := range rep.Sources {
			disabled = disabled || sp.Action == api.SourceDisable
		}
	}
	p := s.basePage(r, "hosts")
	p.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "relup", "", struct {
		page
		A             *store.Agent
		From, To      api.Release
		Has           bool
		HostBlockers  []string
		StartBlockers []string
		Precheck      *jobView
		PrecheckID    string
		PrecheckAge   time.Duration
		Report        *api.ReleasePrecheck
		Removals      bool
		Rows          []relupRow
		PVELink       string
		Retention     int
		MinAgent      string
		Disabled      bool
		Released      bool
	}{p, a, from, to, has, hostBlock, startBlock, pjv, idOf(pj), ageOf(pj, now), rep, removals, rows, pveLink, retention, relupMinAgent, disabled, has && api.Released(to)})
}

func idOf(j *store.JobRow) string {
	if j == nil {
		return ""
	}
	return j.ID
}

func ageOf(j *store.JobRow, now time.Time) time.Duration {
	if j == nil || j.FinishedAt.IsZero() {
		return 0
	}
	return now.Sub(j.FinishedAt)
}

// handleRelupPrecheck: POST /hosts/{id}/release/precheck.
func (s *Server) handleRelupPrecheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	si := sessionFrom(r)
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + a.ID + "/release"
	switch _, _, has := relupTarget(a); {
	case a.Revoked():
		redirectFlash(w, r, back, "The agent is revoked.")
		return
	case a.Role == api.RolePVENode:
		redirectFlash(w, r, back, "Proxmox VE nodes are not release-upgraded by MiniRMM.")
		return
	case !has:
		redirectFlash(w, r, back, "MiniRMM has no upgrade path from "+a.OSPretty+".")
		return
	case release.Compare(a.AgentVersion, relupMinAgent) < 0:
		redirectFlash(w, r, back, "Update the agent to "+relupMinAgent+" or later first.")
		return
	}
	if busy, err := s.relupActive(ctx, a.ID); err != nil {
		s.pageError(w, r, err)
		return
	} else if busy {
		redirectFlash(w, r, back, "A release upgrade is running on this host.")
		return
	}
	id, err := s.st.QueueOnly(ctx, a.ID, typeRelPrecheck, nil, si.Username)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, back, "A precheck is already queued or running.")
		return
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "release.precheck", a.ID, "job="+id, remoteIP(r))
	redirectFlash(w, r, back, "Precheck queued. It refreshes the package lists and simulates the upgrade, so it can take a few minutes; nothing on the host is changed.")
}

// handleRelupStart: POST /hosts/{id}/release/upgrade.
func (s *Server) handleRelupStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	si := sessionFrom(r)
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + a.ID + "/release"
	// One start at a time, so two admins cannot both pass the
	// one-upgrade-at-a-time check.
	if !lockWithin(&s.relupMu, 15*time.Second) {
		redirectFlash(w, r, back, "MiniRMM is busy with another release upgrade at this moment. Try again in a minute.")
		return
	}
	defer s.relupMu.Unlock()
	// What was started is recorded even if the browser is gone by then.
	ctx = context.WithoutCancel(ctx)
	asking, cancel := context.WithTimeout(ctx, answerWithin-15*time.Second)
	defer cancel()
	now := time.Now()
	pj, rep, err := s.latestPrecheck(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if pj == nil || r.PostFormValue("precheck") != pj.ID {
		redirectFlash(w, r, back, "A newer precheck exists than the one you reviewed; review it and start again.")
		return
	}
	block, err := s.relupStartBlockers(ctx, a, pj, rep, now)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if len(block) > 0 {
		redirectFlash(w, r, back, "Not started: "+strings.Join(block, "; ")+".")
		return
	}
	typed := strings.TrimSpace(r.PostFormValue("confirm"))
	if a.Hostname == "" || !strings.EqualFold(typed, a.Hostname) {
		redirectFlash(w, r, back, "Not started: type the host's name ("+a.Hostname+") to confirm.")
		return
	}
	if rep.DryRun != nil && len(rep.DryRun.Removed) > 0 && r.PostFormValue("ack_removals") != "1" {
		redirectFlash(w, r, back, "Not started: tick that you reviewed the packages the upgrade removes.")
		return
	}
	desc := fmt.Sprintf("MiniRMM: before release upgrade %s -> %s (by %s)", rep.From, rep.To, si.Username)
	sn, refusal, err := s.startRelupSnapshot(ctx, asking, a, desc, now)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if refusal != "" {
		_ = s.st.Audit(ctx, si.Username, "release.upgrade", a.ID, "refused: "+refusal, remoteIP(r))
		redirectFlash(w, r, back, "Not started: "+refusal+".")
		return
	}
	rel := &store.Relup{AgentID: a.ID, From: rep.From.String(), To: rep.To.String(), Target: rep.To.Version, PrecheckJob: pj.ID,
		SnapID: sn.ID, State: store.RelupSnapshotting, Detail: "taking snapshot " + sn.Name, CreatedBy: si.Username, CreatedAt: now}
	if err := s.st.AddRelup(ctx, rel); err != nil {
		s.pageError(w, r, err)
		return
	}
	removed := ""
	if rep.DryRun != nil && len(rep.DryRun.Removed) > 0 {
		removed = " removals_acknowledged=" + strings.Join(rep.DryRun.Removed, ",")
	}
	_ = s.st.Audit(ctx, si.Username, "release.upgrade", a.ID, fmt.Sprintf("target=%s precheck=%s snapshot=%s confirmed=%q%s", rep.To, pj.ID, sn.Name, typed, removed), remoteIP(r))
	s.log.Info("release upgrade started", "host", a.ID, "to", rep.To.String(), "snapshot", sn.Name, "by", si.Username)
	redirectFlash(w, r, back, "Taking snapshot "+sn.Name+"; the upgrade starts when it is done.")
}

// handleRelupClear: POST /hosts/{id}/release/{rid}/clear. The admin says a
// failed upgrade is dealt with; its snapshot then follows the retention.
func (s *Server) handleRelupClear(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	si := sessionFrom(r)
	id := r.PathValue("id")
	rid, _ := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	rel, err := s.st.GetRelup(ctx, rid)
	if errors.Is(err, store.ErrNotFound) || (err == nil && rel.AgentID != id) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + id + "/release"
	if rel.State != store.RelupFailed || !rel.RecoveredAt.IsZero() {
		redirectFlash(w, r, back, "Only a failed upgrade that is not cleared yet can be cleared.")
		return
	}
	rel.RecoveredAt = time.Now()
	if err := s.st.UpdateRelup(ctx, rel); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "release.clear", id, fmt.Sprintf("upgrade=%d", rel.ID), remoteIP(r))
	days := 7
	if pc, err := s.pveSettings(ctx); err == nil {
		days = pc.RelupRetentionDays
	}
	redirectFlash(w, r, back, fmt.Sprintf("Cleared. Its snapshot is deleted after %d days.", days))
}
