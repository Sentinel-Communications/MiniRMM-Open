package httpd

// Milestone 9: agent update rollouts. One fleet-wide update policy: a
// canary (a group, or the first batch), a soak, the remaining guests in
// batches, then the Proxmox node agents one at a time, never during a
// rolling node update or a busy guest run. The MiniRMM server's own agent
// is left out: it is updated by hand.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const updatePolicyKey = "updates.policy"

// updatePolicy is the fleet's agent update policy.
type updatePolicy struct {
	Trigger     string `json:"trigger"` // manual, automatic
	Days        int    `json:"days"`
	StartTime   string `json:"start_time"`
	TimeZone    string `json:"time_zone"`
	CanaryGroup int64  `json:"canary_group"` // 0: the first batch is the canary
	SoakHours   int    `json:"soak_hours"`
	BatchSize   int    `json:"batch_size"`
	Threshold   int    `json:"threshold"`
	LastSlot    int64  `json:"last_slot"`
}

// Rollout phases.
const (
	phaseCanary = "canary"
	phaseSoak   = "soak"
	phaseGuests = "guests"
	phaseNodes  = "nodes"
)

var phaseNames = map[string]string{phaseCanary: "Canary", phaseSoak: "Soak", phaseGuests: "Guests in batches", phaseNodes: "Proxmox nodes, one at a time"}

// rolloutOpen is how long a rollout waits for offline agents.
var rolloutOpen = 7 * 24 * time.Hour

func defaultUpdatePolicy() updatePolicy {
	return updatePolicy{Trigger: "manual", Days: 1, StartTime: "02:00", SoakHours: 24, BatchSize: 5, Threshold: 2}
}

func (s *Server) updatePolicy(ctx context.Context) (updatePolicy, error) {
	p := defaultUpdatePolicy()
	raw, err := s.st.GetSetting(ctx, updatePolicyKey)
	if errors.Is(err, store.ErrNotFound) {
		return p, nil
	} else if err != nil {
		return p, err
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return p, err
	}
	return p, nil
}

func (s *Server) saveUpdatePolicy(ctx context.Context, p updatePolicy) error {
	b, _ := json.Marshal(p)
	return s.st.SetSetting(ctx, updatePolicyKey, string(b))
}

// asSchedule lets the patch scheduler's window logic serve the update policy.
func (p updatePolicy) asSchedule() store.Policy {
	return store.Policy{Enabled: p.Trigger == "automatic", Days: p.Days, StartTime: p.StartTime, TimeZone: p.TimeZone,
		WindowMinutes: 120, LastSlot: p.LastSlot}
}

// isServerAgent reports whether an agent runs on the MiniRMM server itself.
func (s *Server) isServerAgent(a *store.Agent) bool {
	for _, m := range a.MACs {
		if slices.Contains(s.serverMACs(), strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// scheduleRollout starts an automatic rollout when its window opens and an
// agent is behind the newest release.
func (s *Server) scheduleRollout(ctx context.Context, now time.Time) error {
	p, err := s.updatePolicy(ctx)
	if err != nil || p.Trigger != "automatic" {
		return err
	}
	slot, due := policy.Due(p.asSchedule(), now)
	if !due {
		return nil
	}
	p.LastSlot = slot.Unix()
	if err := s.saveUpdatePolicy(ctx, p); err != nil {
		return err
	}
	_, refusal, err := s.startRollout(ctx, "schedule", "system", now)
	if err != nil {
		return err
	}
	if refusal != "" {
		s.log.Info("automatic agent rollout not started", "reason", refusal)
	}
	return nil
}

// startRollout creates a rollout of every outdated agent.
func (s *Server) startRollout(ctx context.Context, trigger, by string, now time.Time) (*store.Run, string, error) {
	if r, err := s.st.ActiveRollout(ctx); err != nil {
		return nil, "", err
	} else if r != nil {
		return r, "an agent rollout is already open", nil
	}
	p, err := s.updatePolicy(ctx)
	if err != nil {
		return nil, "", err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, "", err
	}
	latest := map[string]string{}
	newest := ""
	for _, pl := range release.Platforms {
		if rel, _ := s.st.LatestRelease(ctx, pl); rel != nil {
			latest[pl] = rel.Version
			if newest == "" || release.Compare(rel.Version, newest) > 0 {
				newest = rel.Version
			}
		}
	}
	if newest == "" {
		return nil, "no release has been imported", nil
	}
	sort.Slice(agents, func(i, j int) bool {
		if agents[i].GroupName != agents[j].GroupName {
			return agents[i].GroupName < agents[j].GroupName
		}
		return agents[i].Hostname < agents[j].Hostname
	})
	var hosts []store.RunHost
	var canary, nodes, guests []string
	var skippedServer []string
	for _, a := range agents {
		l := latest[agentPlatform(a)]
		if a.Revoked() || l == "" || !release.Valid(a.AgentVersion) || release.Compare(l, a.AgentVersion) <= 0 {
			continue
		}
		if s.isServerAgent(a) {
			skippedServer = append(skippedServer, hostLabel(a))
			continue
		}
		hosts = append(hosts, store.RunHost{AgentID: a.ID, Hostname: hostLabel(a), State: store.HostPending})
		switch {
		case a.Role == api.RolePVENode:
			nodes = append(nodes, a.ID)
		case p.CanaryGroup != 0 && a.GroupID == p.CanaryGroup:
			canary = append(canary, a.ID)
		default:
			guests = append(guests, a.ID)
		}
	}
	if len(hosts) == 0 {
		return nil, "every agent is on the newest release", nil
	}
	batch, threshold := max(p.BatchSize, 1), max(p.Threshold, 1)
	if p.CanaryGroup == 0 {
		canary = guests[:min(batch, len(guests))]
	}
	r := &store.Run{Kind: store.RunKindRollout, GroupName: "agent update " + newest, Trigger: trigger, CreatedBy: by,
		StartedAt: now, WindowEnd: now.Add(rolloutOpen)}
	if err := s.st.CreateRun(ctx, r, hosts); err != nil {
		return nil, "", err
	}
	ro := &store.Rollout{RunID: r.ID, Version: newest, Phase: phaseCanary, Canary: canary, Nodes: nodes, Batch: batch, Threshold: threshold, ClosesAt: r.WindowEnd}
	if err := s.st.CreateRollout(ctx, ro); err != nil {
		return nil, "", err
	}
	msg := fmt.Sprintf("rollout of %s to %d agent%s started by %s: %d canary, %d node%s", newest, len(hosts), plural(len(hosts)), by,
		len(canary), len(nodes), plural(len(nodes)))
	if len(skippedServer) > 0 {
		msg += "; left out (the MiniRMM server's own agent, update it by hand): " + strings.Join(skippedServer, ", ")
	}
	_ = s.st.AddRunEvent(ctx, r.ID, "", msg)
	_ = s.st.Audit(ctx, by, "rollout.start", "", fmt.Sprintf("run=%s version=%s agents=%d trigger=%s", r.ID, newest, len(hosts), trigger), "")
	s.log.Info("agent rollout started", "run", r.ID, "version", newest, "agents", len(hosts))
	return r, "", nil
}

// advanceRollout moves a rollout forward.
func (s *Server) advanceRollout(ctx context.Context, r *store.Run, now time.Time) error {
	ro, err := s.st.GetRollout(ctx, r.ID)
	if err != nil {
		return err
	}
	hosts, err := s.st.RunHosts(ctx, r.ID)
	if err != nil {
		return err
	}
	stopping := strings.HasPrefix(r.Summary, stoppedBy)
	// Results first.
	failures, updating := 0, 0
	for _, h := range hosts {
		if h.State == store.HostPatching {
			j, err := s.st.GetJob(ctx, h.PatchJob)
			if err != nil {
				h.State, h.Detail = store.HostFailed, "update job lost"
			} else if j.Open() {
				if s.holdsSlot(ctx, j, now) {
					updating++
				}
				continue
			} else if j.Status == api.JobDone {
				h.State, h.Detail = store.HostDone, "updated: "+lastLine(j.Output)
			} else {
				h.State, h.Detail = store.HostFailed, "update "+j.Status+": "+lastLine(j.Output)
			}
			_ = s.st.UpdateRunHost(ctx, h)
			_ = s.st.AddRunEvent(ctx, r.ID, h.Hostname, h.Detail)
		}
		if h.State == store.HostFailed {
			failures++
		}
	}
	if stopping {
		if updating == 0 {
			return s.finishRollout(ctx, r, store.RunStopped, "")
		}
		return nil
	}
	if failures >= ro.Threshold {
		return s.stopRollout(ctx, r, hosts, fmt.Sprintf("%d failure%s or rollback%s reached the threshold of %d", failures, plural(failures), plural(failures), ro.Threshold))
	}
	in := func(l []string, id string) bool { return slices.Contains(l, id) }
	switch ro.Phase {
	case phaseCanary:
		// Offline canaries are not waited for: they become ordinary guests.
		var keep []string
		dropped := 0
		for _, id := range ro.Canary {
			if h := hostIn(hosts, id); h != nil && h.State == store.HostPending && !s.online(ctx, id, now) {
				_ = s.st.AddRunEvent(ctx, r.ID, h.Hostname, "offline: not used as a canary")
				dropped++
				continue
			}
			keep = append(keep, id)
		}
		ro.Canary = keep
		left := 0
		for _, id := range ro.Canary {
			h := hostIn(hosts, id)
			if h == nil {
				continue
			}
			if h.State == store.HostFailed {
				return s.stopRollout(ctx, r, hosts, "canary "+h.Hostname+" failed or rolled back")
			}
			if h.State == store.HostPending || s.slotBusy(ctx, h, now) {
				left++
			}
		}
		if left > 0 {
			s.releaseUpdates(ctx, r, ro, hosts, func(h *store.RunHost) bool { return in(ro.Canary, h.AgentID) }, now)
			return s.st.SaveRollout(ctx, ro)
		}
		p, _ := s.updatePolicy(ctx)
		ro.Phase = phaseSoak
		switch {
		case len(ro.Canary) > 0:
			if r.Trigger == "schedule" && p.SoakHours > 0 {
				ro.SoakUntil = now.Add(time.Duration(p.SoakHours) * time.Hour)
				_ = s.st.AddRunEvent(ctx, r.ID, "", fmt.Sprintf("canary done; soaking until %s", ro.SoakUntil.Local().Format("2006-01-02 15:04")))
			} else {
				ro.Waiting = true
				_ = s.st.AddRunEvent(ctx, r.ID, "", "canary done; waiting for Continue before the rest")
			}
		case dropped > 0:
			// Nothing tried the new version: an admin decides.
			ro.Waiting, ro.SoakUntil = true, time.Time{}
			_ = s.st.AddRunEvent(ctx, r.ID, "", "every canary is offline, so nothing has tried this version; waiting for Continue before the rest")
			s.raise(ctx, alertIn{Type: alertRunSummary, Key: r.ID + ":canary", Path: "/runs/" + r.ID,
				Title: "Agent rollout of " + ro.Version + " is waiting for you",
				Body:  "Every canary host is offline, so nothing has tried this version yet. Continue the rollout from its page to update the other hosts anyway, or stop it."})
		default:
			ro.Phase, ro.Waiting, ro.SoakUntil = phaseGuests, false, time.Time{}
			_ = s.st.AddRunEvent(ctx, r.ID, "", "no canary needs this update; going on with the guests")
		}
		return s.st.SaveRollout(ctx, ro)
	case phaseSoak:
		if ro.Waiting || now.Before(ro.SoakUntil) {
			return nil
		}
		ro.Phase = phaseGuests
		_ = s.st.AddRunEvent(ctx, r.ID, "", "soak over; updating the guests")
		return s.st.SaveRollout(ctx, ro)
	case phaseGuests:
		guest := func(h *store.RunHost) bool { return !in(ro.Nodes, h.AgentID) }
		s.releaseUpdates(ctx, r, ro, hosts, guest, now)
		for _, h := range hosts {
			if guest(h) && (s.slotBusy(ctx, h, now) || h.State == store.HostPending && s.online(ctx, h.AgentID, now)) {
				return nil
			}
		}
		ro.Phase = phaseNodes
		_ = s.st.AddRunEvent(ctx, r.ID, "", "guests done; updating Proxmox node agents one at a time")
		return s.st.SaveRollout(ctx, ro)
	case phaseNodes:
		// Guests that come back online still get theirs.
		s.releaseUpdates(ctx, r, ro, hosts, func(h *store.RunHost) bool { return !in(ro.Nodes, h.AgentID) }, now)
		nodeBusy := false
		for _, h := range hosts {
			if in(ro.Nodes, h.AgentID) && s.slotBusy(ctx, h, now) {
				nodeBusy = true
			}
		}
		if !nodeBusy {
			why := ""
			if rr, err := s.st.ActiveRolling(ctx); err != nil {
				return err
			} else if rr != nil {
				why = "a rolling node update is running"
			} else if id, err := s.st.GuestRunBusy(ctx); err != nil {
				return err
			} else if id != "" {
				why = "guest patch run " + id + " is patching"
			}
			if why == "" {
				one := *ro
				one.Batch = 1
				s.releaseUpdates(ctx, r, &one, hosts, func(h *store.RunHost) bool { return in(ro.Nodes, h.AgentID) }, now)
			}
		}
		hosts, _ = s.st.RunHosts(ctx, r.ID)
		open := 0
		for _, h := range hosts {
			if !store.HostFinal(h.State) {
				open++
			}
		}
		if open == 0 {
			return s.finishRollout(ctx, r, store.RunDone, "")
		}
		if now.After(ro.ClosesAt) {
			updating = 0
			for _, h := range hosts {
				switch {
				case h.State == store.HostPending:
					h.State, h.Detail = store.HostSkipped, "offline until the rollout closed"
					_ = s.st.UpdateRunHost(ctx, h)
				case h.State == store.HostPatching && !s.slotBusy(ctx, h, now):
					_ = s.st.CancelJob(ctx, h.PatchJob, "rollout")
					h.State, h.Detail = store.HostSkipped, "offline until the rollout closed; its update was cancelled"
					_ = s.st.UpdateRunHost(ctx, h)
				case h.State == store.HostPatching:
					updating++
				}
			}
			if updating == 0 {
				return s.finishRollout(ctx, r, store.RunDone, "")
			}
		}
	}
	return nil
}

// holdsSlot: an open update job counts against the batch unless it was
// never delivered and its agent has gone offline; that agent gets the
// update when it is back (while the rollout is open) and takes no slot
// meanwhile.
func (s *Server) holdsSlot(ctx context.Context, j *store.JobRow, now time.Time) bool {
	return !j.SentAt.IsZero() || s.online(ctx, j.AgentID, now)
}

// slotBusy reports whether a run host is updating and holds a slot.
func (s *Server) slotBusy(ctx context.Context, h *store.RunHost, now time.Time) bool {
	if h.State != store.HostPatching {
		return false
	}
	j, err := s.st.GetJob(ctx, h.PatchJob)
	return err == nil && j.Open() && s.holdsSlot(ctx, j, now)
}

func hostIn(hosts []*store.RunHost, id string) *store.RunHost {
	for _, h := range hosts {
		if h.AgentID == id {
			return h
		}
	}
	return nil
}

func (s *Server) online(ctx context.Context, agentID string, now time.Time) bool {
	a, err := s.st.GetAgent(ctx, agentID)
	return err == nil && !a.Revoked() && now.Sub(a.LastSeen) < s.cfg.OfflineAfter()
}

// releaseUpdates queues update-agent jobs for pending hosts that match,
// keeping at most ro.Batch updating at once.
func (s *Server) releaseUpdates(ctx context.Context, r *store.Run, ro *store.Rollout, hosts []*store.RunHost, match func(*store.RunHost) bool, now time.Time) {
	busy := 0
	for _, h := range hosts {
		if s.slotBusy(ctx, h, now) {
			busy++
		}
	}
	for _, h := range hosts {
		if busy >= ro.Batch {
			return
		}
		if h.State != store.HostPending || !match(h) || !s.online(ctx, h.AgentID, now) {
			continue
		}
		a, err := s.st.GetAgent(ctx, h.AgentID)
		if err != nil {
			continue
		}
		params, refusal, err := s.updateParams(ctx, a, ro.Version)
		if err != nil {
			s.log.Error("rollout", "run", r.ID, "agent", a.ID, "err", err)
			continue
		}
		if refusal != "" {
			if strings.HasPrefix(refusal, "already on") {
				h.State, h.Detail = store.HostDone, refusal
			} else if h.Detail != "waiting: "+refusal {
				h.Detail = "waiting: " + refusal
			} else {
				continue
			}
			_ = s.st.UpdateRunHost(ctx, h)
			continue
		}
		if open, _ := s.st.HasOpenJob(ctx, a.ID, typeUpdateAgent); open {
			continue
		}
		id, err := s.st.QueueRunJob(ctx, r.ID, a.ID, typeUpdateAgent, params, "run:"+r.ID)
		if err != nil {
			s.log.Error("rollout", "run", r.ID, "agent", a.ID, "err", err)
			continue
		}
		h.State, h.PatchJob, h.Detail = store.HostPatching, id, "updating "+a.AgentVersion+" → "+params[api.ParamVersion]
		_ = s.st.UpdateRunHost(ctx, h)
		_ = s.st.AddRunEvent(ctx, r.ID, h.Hostname, h.Detail)
		busy++
	}
}

func (s *Server) stopRollout(ctx context.Context, r *store.Run, hosts []*store.RunHost, why string) error {
	for _, h := range hosts {
		if h.State == store.HostPending {
			h.State, h.Detail = store.HostSkipped, "not updated: the rollout stopped"
			_ = s.st.UpdateRunHost(ctx, h)
		}
	}
	_ = s.st.AddRunEvent(ctx, r.ID, "", "rollout stopped: "+why)
	s.raise(ctx, alertIn{Type: alertUpdateFailed, Key: "rollout:" + r.ID, Path: "/runs/" + r.ID, Once: true,
		Title: "Agent rollout stopped: " + r.GroupName,
		Body:  "The agent update rollout stopped: " + why + ". Agents not yet updated stay on their version. Check the failed agents' update jobs, then start a new rollout."})
	return s.finishRollout(ctx, r, store.RunStopped, "stopped: "+why+"; ")
}

func (s *Server) finishRollout(ctx context.Context, r *store.Run, state, prefix string) error {
	hosts, _ := s.st.RunHosts(ctx, r.ID)
	c := map[string]int{}
	for _, h := range hosts {
		c[h.State]++
	}
	sum := prefix + runSummary(c)
	_ = s.st.AddRunEvent(ctx, r.ID, "", "rollout finished: "+sum)
	if state == store.RunDone {
		s.raise(ctx, alertIn{Type: alertRunSummary, Key: "rollout:" + r.ID, Path: "/runs/" + r.ID, Once: true,
			Title: "Agent rollout finished: " + r.GroupName, Body: "The agent update rollout finished: " + sum + "."})
	}
	s.log.Info("agent rollout finished", "run", r.ID, "summary", sum)
	return s.st.FinishRun(ctx, r.ID, state, sum)
}

// continueRollout ends a manual soak.
func (s *Server) continueRollout(ctx context.Context, r *store.Run, by string) (string, error) {
	ro, err := s.st.GetRollout(ctx, r.ID)
	if err != nil {
		return "", err
	}
	if r.State != store.RunRunning || ro.Phase != phaseSoak {
		return "the rollout is not soaking", nil
	}
	ro.Waiting, ro.SoakUntil = false, time.Time{}
	if err := s.st.SaveRollout(ctx, ro); err != nil {
		return "", err
	}
	_ = s.st.AddRunEvent(ctx, r.ID, "", by+" ended the soak")
	_ = s.st.Audit(ctx, by, "rollout.continue", "", "run="+r.ID, "")
	return "", nil
}

// handleStartRollout: POST /updates/rollout.
func (s *Server) handleStartRollout(w http.ResponseWriter, r *http.Request) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	run, refusal, err := s.startRollout(r.Context(), "manual", sessionFrom(r).Username, time.Now())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if refusal != "" {
		if run != nil {
			redirectFlash(w, r, "/runs/"+run.ID, "Not started: "+refusal+".")
			return
		}
		redirectFlash(w, r, "/updates", "Not started: "+refusal+".")
		return
	}
	redirectFlash(w, r, "/runs/"+run.ID, "Rollout started: the canary updates first.")
}

// handleSaveUpdatePolicy: POST /updates/policy.
func (s *Server) handleSaveUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	old, err := s.updatePolicy(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	f := r.PostForm
	if f == nil {
		_ = r.ParseForm()
		f = r.PostForm
	}
	p := old
	p.Trigger = f.Get("trigger")
	if p.Trigger != "automatic" {
		p.Trigger = "manual"
	}
	p.Days = 0
	for _, d := range f["day"] {
		n, _ := strconv.Atoi(d)
		if n > 0 && n <= 64 {
			p.Days |= n
		}
	}
	p.StartTime, p.TimeZone = strings.TrimSpace(f.Get("start_time")), strings.TrimSpace(f.Get("time_zone"))
	p.CanaryGroup, _ = strconv.ParseInt(f.Get("canary_group"), 10, 64)
	p.SoakHours, _ = strconv.Atoi(f.Get("soak_hours"))
	p.BatchSize, _ = strconv.Atoi(f.Get("batch_size"))
	p.Threshold, _ = strconv.Atoi(f.Get("threshold"))
	sp := p.asSchedule()
	sp.ApprovalMode, sp.Scope, sp.Reboot, sp.BatchSize, sp.FailureThreshold = store.ModeApprove, "all", store.RebootIfRequired, max(p.BatchSize, 1), max(p.Threshold, 1)
	switch {
	case policy.Validate(&sp) != nil:
		redirectFlash(w, r, "/updates", "Not saved: "+policy.Validate(&sp).Error()+".")
		return
	case p.SoakHours < 0 || p.SoakHours > 24*14:
		redirectFlash(w, r, "/updates", "Not saved: soak is 0 to 336 hours.")
		return
	case p.BatchSize < 1 || p.BatchSize > 100 || p.Threshold < 1 || p.Threshold > 1000:
		redirectFlash(w, r, "/updates", "Not saved: batch size is 1 to 100 and the failure threshold 1 to 1000.")
		return
	case p.Trigger == "automatic" && p.Days == 0:
		redirectFlash(w, r, "/updates", "Not saved: automatic rollouts need at least one day.")
		return
	}
	if p.CanaryGroup != 0 {
		if g, err := s.st.GetGroup(ctx, p.CanaryGroup); err != nil || g.Builtin == "pve-nodes" {
			redirectFlash(w, r, "/updates", "Not saved: pick a guest group as the canary.")
			return
		}
	}
	// Only windows after the save start rollouts.
	if slot, ok := policy.LastSlot(p.asSchedule(), time.Now()); ok {
		p.LastSlot = max(p.LastSlot, slot.Unix())
	}
	if err := s.saveUpdatePolicy(ctx, p); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, sessionFrom(r).Username, "updates.policy", "", fmt.Sprintf("trigger=%s schedule=%q canary_group=%d soak=%dh batch=%d threshold=%d",
		p.Trigger, policy.Describe(p.asSchedule()), p.CanaryGroup, p.SoakHours, p.BatchSize, p.Threshold), remoteIP(r))
	redirectFlash(w, r, "/updates", "Update policy saved.")
}
