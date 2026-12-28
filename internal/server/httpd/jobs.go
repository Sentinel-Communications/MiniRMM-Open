package httpd

// Milestone 4: on-demand jobs (scan, patch, reboot) for one host or many,
// live progress from agents, server-side timeouts, the Jobs pages.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// jobAction is something an admin can start from the dashboard.
type jobAction struct {
	Key       string
	Label     string
	Type      string
	Params    map[string]string
	Confirm   string // asked before submitting ("" = no question)
	GuestOnly bool   // refused on Proxmox nodes (they go through the node rollout)
	// WindowsOnly: offered and accepted only for Windows hosts.
	WindowsOnly bool
}

var jobActions = []jobAction{
	{Key: "scan", Label: "Scan", Type: "scan"},
	{Key: "patch-security", Label: "Patch security updates", Type: "patch", GuestOnly: true,
		Params:  map[string]string{api.ParamScope: "security"},
		Confirm: "Install pending security updates now?"},
	{Key: "patch-all", Label: "Patch all updates", Type: "patch", GuestOnly: true,
		Params:  map[string]string{api.ParamScope: "all"},
		Confirm: "Install all pending updates now?"},
	{Key: "patch-optional", Label: "Patch all + optional updates", Type: "patch", GuestOnly: true, WindowsOnly: true,
		Params:  map[string]string{api.ParamScope: "optional"},
		Confirm: "Install all pending updates now, optional ones (drivers, previews, feature updates) included?"},
	{Key: actPrograms, Label: "Update programs", Type: "patch", GuestOnly: true, WindowsOnly: true,
		Params:  map[string]string{api.ParamScope: "programs"},
		Confirm: "Update the other programs now, except those the group's policy leaves alone? An installer may close a program that is open."},
	{Key: "reboot-if-required", Label: "Reboot if required", Type: "reboot", GuestOnly: true,
		Params:  map[string]string{api.ParamMode: api.RebootIfRequired},
		Confirm: "Reboot if a reboot is required? Services on the host go down during the reboot."},
	{Key: "reboot-now", Label: "Reboot now", Type: "reboot", GuestOnly: true,
		Params:  map[string]string{api.ParamMode: api.RebootNow},
		Confirm: "Reboot now, whether or not a reboot is required? Services on the host go down during the reboot."},
	{Key: "update-agent", Label: "Update agent", Type: "update-agent",
		Confirm: "Update the MiniRMM agent to the latest release? The agent restarts; if the new one does not check in within 5 minutes, the old one is restored."},
}

// actPrograms updates programs that aren't from Windows Update.
const actPrograms = "patch-programs"

func findAction(key string) (jobAction, bool) {
	for _, a := range jobActions {
		if a.Key == key {
			return a, true
		}
	}
	return jobAction{}, false
}

// Job timeouts from the plan (per type), plus grace for the network and
// the agent's own timeout to fire first.
var (
	// update-agent: up to an hour to download over a slow line, 5 minutes
	// for the new binary to check in, and the restart.
	// patch: installing is never cut off, and can take hours on a slow
	// machine or with Windows' cumulative updates.
	jobTimeouts = map[string]time.Duration{"scan": 15 * time.Minute, "patch": 4 * time.Hour, "reboot": 15 * time.Minute, "update-agent": 70 * time.Minute,
		// Node jobs: the agent's own timeouts, plus room. Evacuations carry
		// a timeout per move; 12 hours bounds the whole job.
		"pve-precheck": 10 * time.Minute, "pve-maintenance": 30 * time.Minute, "pve-evacuate": 12 * time.Hour,
		"pve-migrate-back": 12 * time.Hour, "pve-ceph-flags": 5 * time.Minute, "pve-snapshot": 35 * time.Minute,
		// Release upgrades: the agent's precheck limit; the upgrade's 30
		// minutes to prepare, 3 hours in its unit and 20 to reboot.
		typeRelPrecheck: 30 * time.Minute, typeRelUpgrade: 4 * time.Hour,
		// Scripts: at most an hour, as the agent limits them.
		api.TypeScript: api.MaxScriptTimeout + time.Minute, api.TypeInventory: 10 * time.Minute,
		api.TypeContainerUpdate: 61 * time.Minute}
	jobTimeout = 60 * time.Minute // other types
	jobGrace   = 10 * time.Minute
	// Windows: the restart after cumulative updates can take 10 minutes or
	// more.
	windowsJobTimeouts = map[string]time.Duration{"reboot": 45 * time.Minute}
	// jobSilence: a running job that reported nothing for so long is over,
	// however long its type may take: the host is off, or its agent gone.
	jobSilence = map[string]time.Duration{"patch": time.Hour, "update-agent": 20 * time.Minute}
)

// jobLimit is a job's timeout: per type, longer on Windows.
func jobLimit(j *store.JobRow) time.Duration {
	if j.OSID == "windows" {
		if d, ok := windowsJobTimeouts[j.Type]; ok {
			return d
		}
	}
	if d, ok := jobTimeouts[j.Type]; ok {
		return d
	}
	return jobTimeout
}

// queueAction queues one action on one host. refusal is a reason for the
// admin when the action does not apply; err is an internal error.
func (s *Server) queueAction(ctx context.Context, a *store.Agent, act jobAction, user, ip string) (jobID, refusal string, err error) {
	if a.Revoked() {
		return "", "the agent is revoked", nil
	}
	if a.Protocol < minFullProtocol() && act.Type != typeUpdateAgent {
		return "", "its agent is too old for this server (protocol " + strconv.Itoa(a.Protocol) + "); update the agent first", nil
	}
	if act.WindowsOnly && a.OSID != "windows" {
		return "", "that is for Windows; this host is not Windows", nil
	}
	if act.GuestOnly && a.Role == api.RolePVENode {
		return "", "it is a Proxmox VE node; nodes are patched and rebooted through the node rollout, which moves guests off first", nil
	}
	if act.Key == "patch-security" {
		sc, err := s.st.GetScan(ctx, a.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return "", "", err
		}
		if sc != nil && !sc.ScannedAt.IsZero() && !sc.SecurityKnown {
			return "", sc.Manager + " cannot tell which updates are security updates; use Patch all updates", nil
		}
	}
	if busy, err := s.relupActive(ctx, a.ID); err != nil {
		return "", "", err
	} else if busy && act.Type != "scan" {
		return "", "a release upgrade is running on it", nil
	}
	if act.Key == actPrograms {
		params, refusal, err := s.programParams(ctx, a, act.Params[api.ParamPrograms])
		if err != nil || refusal != "" {
			return "", refusal, err
		}
		act.Params = params
	}
	if act.Type == typeUpdateAgent {
		params, refusal, err := s.updateParams(ctx, a, "")
		if err != nil || refusal != "" {
			return "", refusal, err
		}
		act.Params = params // act is a copy; jobActions is not changed
	}
	jobID, err = s.st.QueueOnly(ctx, a.ID, act.Type, act.Params, user)
	if errors.Is(err, store.ErrExists) {
		return "", "a " + act.Type + " job is already queued or running", nil
	}
	if err != nil {
		return "", "", err
	}
	detail := "type=" + act.Type
	keys := make([]string, 0, len(act.Params))
	for k := range act.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		detail += " " + k + "=" + act.Params[k]
	}
	_ = s.st.Audit(ctx, user, "job.queue", a.ID, detail+" job="+jobID, ip)
	return jobID, "", nil
}

// handleHostAction: POST /hosts/{id}/jobs (action=...). Also serves the
// milestone 3 route POST /hosts/{id}/scan.
func (s *Server) handleHostAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	key := r.PostFormValue("action")
	if strings.HasSuffix(r.URL.Path, "/scan") {
		key = "scan"
	}
	act, ok := findAction(key)
	if !ok {
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if act.Type == typeUpdateAgent { // agent releases are the server's
		if r = s.limit(w, r, rightServer); r == nil {
			return
		}
	}
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	jobID, refusal, err := s.queueAction(ctx, a, act, sessionFrom(r).Username, remoteIP(r))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	msg := act.Label + " queued; the agent runs it at its next check-in."
	if refusal != "" {
		msg = act.Label + " not queued: " + refusal + "."
	}
	_ = jobID
	back := "/hosts/" + id
	if act.Type == "update-agent" {
		back += "?tab=agent"
	}
	redirectFlash(w, r, back, msg)
}

// maxBulk is the most hosts one bulk action takes.
const maxBulk = 2000

// handleBulk: POST /hosts/bulk (action=..., id=... repeated).
func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	act, ok := findAction(r.PostForm.Get("action"))
	ids := r.PostForm["id"]
	back := func(msg string) {
		redirectFlash(w, r, hostsBack(r), msg)
	}
	switch r.PostForm.Get("action") {
	case "move":
		if r = s.limit(w, r, rightManage); r != nil {
			s.bulkMove(w, r, ids, back)
		}
		return
	case "order":
		if r = s.limit(w, r, rightManage); r != nil {
			s.bulkOrder(w, r, ids, back)
		}
		return
	}
	if to := map[string]string{"script": "/scripts", "maintenance": "/maintenance/new"}[r.PostForm.Get("action")]; to != "" {
		if len(ids) == 0 {
			back("Select at least one host.")
			return
		}
		one, ok, err := s.oneTenant(r, ids)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if !ok {
			back("Select hosts of one tenant only: a script or a maintenance time belongs to one.")
			return
		}
		http.Redirect(w, r, withTenant(to+pickQuery(ids), one), http.StatusSeeOther)
		return
	}
	if !ok {
		back("Choose an action.")
		return
	}
	if len(ids) == 0 {
		back("Select at least one host.")
		return
	}
	if len(ids) > maxBulk {
		back(fmt.Sprintf("Too many hosts selected (at most %d).", maxBulk))
		return
	}
	if act.Type == typeUpdateAgent {
		if r = s.limit(w, r, rightServer); r == nil {
			return
		}
	}
	ctx := r.Context()
	user, ip := sessionFrom(r).Username, remoteIP(r)
	queued := 0
	skipped := map[string][]string{} // reason -> hosts
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, err := s.st.GetAgent(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			skipped["no longer exists"] = append(skipped["no longer exists"], id)
			continue
		} else if err != nil {
			s.pageError(w, r, err)
			return
		}
		_, refusal, err := s.queueAction(ctx, a, act, user, ip)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if refusal != "" {
			name := a.Hostname
			if name == "" {
				name = a.ID
			}
			skipped[refusal] = append(skipped[refusal], name)
			continue
		}
		queued++
	}
	msg := fmt.Sprintf("%s: queued on %d host%s.", act.Label, queued, plural(queued))
	reasons := make([]string, 0, len(skipped))
	for k := range skipped {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		hosts := skipped[k]
		list := strings.Join(hosts[:min(len(hosts), 5)], ", ")
		if len(hosts) > 5 {
			list += fmt.Sprintf(" and %d more", len(hosts)-5)
		}
		msg += fmt.Sprintf(" Skipped %d (%s): %s.", len(hosts), k, list)
	}
	back(msg)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// jobView adds display fields to a job.
type jobView struct {
	*store.JobRow
	What     string // "patch (security)", "reboot (if required)"
	Duration time.Duration
	By       string // who queued it, for reading
	ByLink   string
}

// jobBy reads a job's "created by": a user, the system, a patch run or a
// rolling node update ("run:<id>"), or a rollout.
func jobBy(by string) (label, link string) {
	if id, ok := strings.CutPrefix(by, "run:"); ok {
		return "patch run", "/runs/" + id
	}
	return by, ""
}

func viewJob(j *store.JobRow) jobView {
	v := jobView{JobRow: j, What: j.Type}
	v.By, v.ByLink = jobBy(j.CreatedBy)
	switch {
	case j.Params[api.ParamScope] != "":
		v.What += " (" + j.Params[api.ParamScope] + ")"
	case j.Params[api.ParamMode] != "":
		v.What += " (" + strings.ReplaceAll(j.Params[api.ParamMode], "-", " ") + ")"
	}
	if n := j.Params[api.ParamScriptName]; j.Type == api.TypeScript && n != "" {
		v.What = "script: " + n
	}
	if n := j.Params[api.ParamPrograms]; j.Type == "patch" && n != "" {
		var ids []string
		_ = json.Unmarshal([]byte(n), &ids)
		switch what := fmt.Sprintf("%d program%s", len(ids), plural(len(ids))); {
		case j.Params[api.ParamScope] != "programs":
			v.What += " + " + what
		case len(ids) == 1:
			v.What = "update " + ids[0]
		default:
			v.What = "update " + what
		}
	}
	if p := j.Params[api.ParamProject]; j.Type == api.TypeContainerUpdate && p != "" {
		v.What += " (" + p + ")"
	}
	if j.Params[api.ParamTransaction] != "" {
		v.What += " (approved transaction)"
	}
	if j.Type == typeRelPrecheck || j.Type == typeRelUpgrade {
		if t := j.Params[api.ParamTarget]; t != "" {
			v.What += " (to " + t + ")"
		}
		cp := *j // the report line is for the server, not for reading
		cp.Output = beforeMarker(cp.Output)
		v.JobRow = &cp
	}
	if !j.StartedAt.IsZero() && !j.FinishedAt.IsZero() {
		v.Duration = j.FinishedAt.Sub(j.StartedAt).Round(time.Second)
	}
	return v
}

func viewJobs(js []*store.JobRow) []jobView {
	out := make([]jobView, len(js))
	for i, j := range js {
		out[i] = viewJob(j)
	}
	return out
}

// jobTypes are the types the jobs list can show alone.
var jobTypes = []string{"scan", "patch", "reboot", api.TypeScript, api.TypeInventory, api.TypeContainerUpdate, "update-agent", typeRelPrecheck, typeRelUpgrade,
	"pve-precheck", "pve-maintenance", "pve-evacuate", "pve-migrate-back", "pve-snapshot"}

var jobStatuses = []string{"open", "queued", "sent", "running", "done", "failed", "needs-reapproval", "unsupported", "cancelled"}

// handleJobs: GET /jobs, the job history across hosts.
func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.JobFilter{Type: q.Get("type"), Status: q.Get("status"), AgentID: q.Get("host")}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	const pageSize = 100
	one := sessionFrom(r).chosen()
	jobs, err := s.st.ListAllJobs(r.Context(), f, pageSize+1)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	next := ""
	if len(jobs) > pageSize {
		jobs = jobs[:pageSize]
		v := url.Values{}
		for k, val := range map[string]string{"type": f.Type, "status": f.Status, "host": f.AgentID} {
			if val != "" {
				v.Set(k, val)
			}
		}
		v.Set("before", strconv.FormatInt(jobs[len(jobs)-1].Seq, 10))
		next = withTenant("/jobs?"+v.Encode(), one)
	}
	p := s.basePage(r, "jobs")
	p.Flash = q.Get("flash")
	host := f.AgentID
	if f.AgentID != "" {
		if a, err := s.st.GetAgent(r.Context(), f.AgentID); err == nil && a.Hostname != "" {
			host = a.Hostname
		}
	}
	var chips []navItem
	for _, c := range [][2]string{{"", "All"}, {"open", "Open"}, {"failed", "Failed"}, {"needs-reapproval", "Needs re-approval"}, {"done", "Done"}, {"cancelled", "Cancelled"}} {
		v := url.Values{}
		for k, val := range map[string]string{"type": f.Type, "host": f.AgentID, "status": c[0]} {
			if val != "" {
				v.Set(k, val)
			}
		}
		href := "/jobs"
		if len(v) > 0 {
			href += "?" + v.Encode()
		}
		chips = append(chips, navItem{Label: c[1], Href: withTenant(href, one), On: f.Status == c[0]})
	}
	if f.Status != "" && !slices.ContainsFunc(chips, func(n navItem) bool { return n.On }) {
		chips = append(chips, navItem{Label: f.Status, Href: "#", On: true})
	}
	s.ui.Render(w, http.StatusOK, "jobs", "", struct {
		page
		Host     string
		Chips    []navItem
		Jobs     []jobView
		F        store.JobFilter
		Types    []string
		Statuses []string
		Next     string
		Paged    bool
	}{p, host, chips, viewJobs(jobs), f, jobTypes, jobStatuses, next, f.Before > 0})
}

// jobFromPath loads the job a request is about, for somebody who has the
// right its type takes at its host's tenant. Nil: it has answered.
func (s *Server) jobFromPath(w http.ResponseWriter, r *http.Request, need func(typ string) right) (*store.JobRow, *http.Request) {
	j, err := s.st.GetJob(r.Context(), r.PathValue("id"))
	if err == nil {
		if r = s.limit(w, r, need(j.Type)); r == nil {
			return nil, nil
		}
		j, err = s.st.GetJob(r.Context(), j.ID)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil, nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil, nil
	}
	return j, r
}

// handleJob: GET /jobs/{id}. While the job is open the page polls itself.
func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	j, r := s.jobFromPath(w, r, func(typ string) right {
		if typ == api.TypeScript { // what a script says may be as secret as what a console shows
			return rightScripts
		}
		return rightSee
	})
	if j == nil {
		return
	}
	var tx []api.PackageUpdate
	if t := j.Params[api.ParamTransaction]; t != "" {
		_ = json.Unmarshal([]byte(t), &tx)
	}
	help := nodeJobsHelp{Command: turnOnJobs, Then: "Then start the job again."}
	if refusedNodeJob(j) {
		help.Nodes = []string{j.Hostname}
	}
	p := s.basePage(r, "jobs")
	p.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "job", "", struct {
		page
		J           jobView
		Transaction []api.PackageUpdate
		Cancel      bool
		JobsOff     nodeJobsHelp
	}{p, viewJob(j), tx, (j.Status == "queued" || j.Status == "sent") && can(sessionFrom(r).here(), jobRight(j.Type)), help})
}

// handleCancelJob: POST /jobs/{id}/cancel, for jobs that have not started.
func (s *Server) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	j, r := s.jobFromPath(w, r, jobRight)
	if j == nil {
		return
	}
	id, si := j.ID, sessionFrom(r)
	err := s.st.CancelJob(r.Context(), id, si.Username)
	msg := "Job cancelled."
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrNotCancellable):
		msg = "Only jobs that have not started can be cancelled."
	case err != nil:
		s.pageError(w, r, err)
		return
	default:
		_ = s.st.Audit(r.Context(), si.Username, "job.cancel", j.AgentID, "job="+id, remoteIP(r))
	}
	http.Redirect(w, r, "/jobs/"+id+"?flash="+url.QueryEscape(msg), http.StatusSeeOther)
}

// handleProgress stores a running job's output so far (agent API).
func (s *Server) handleProgress(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var p api.JobProgress
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	err := s.st.RecordProgress(r.Context(), a.ID, p)
	if errors.Is(err, store.ErrStaleResult) {
		agentError(w, http.StatusGone, "no such running job for this agent", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	// The agent is busy with this job, not offline.
	s.st.TouchAgent(a.ID, time.Now())
	w.WriteHeader(http.StatusNoContent)
}

// jobSweeper fails running jobs whose agent never reported a result.
func (s *Server) jobSweeper(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.safely("job sweeper", func() {
			limits := func(j *store.JobRow) (limit, silence time.Duration) { return jobLimit(j), jobSilence[j.Type] }
			closed, err := s.st.TimeOutJobs(ctx, time.Now(), limits, jobGrace)
			if err != nil && ctx.Err() == nil {
				s.log.Error("job timeouts", "err", err)
			}
			for _, j := range closed {
				s.log.Warn("job timed out", "job", j.ID, "type", j.Type, "agent", j.AgentID)
				_ = s.st.Audit(ctx, "system", "job.timeout", j.AgentID, "type="+j.Type+" job="+j.ID, "")
				s.jobFinished(ctx, j.ID)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// bulkMove moves the selected hosts to a group.
func (s *Server) bulkMove(w http.ResponseWriter, r *http.Request, ids []string, back func(string)) {
	gid, _ := strconv.ParseInt(r.PostForm.Get("group_id"), 10, 64)
	g, err := s.st.GetGroup(r.Context(), gid)
	if err != nil {
		back("Choose a group.")
		return
	}
	s.bulkSet(w, r, ids, back, func(a *store.Agent) (string, error) {
		if a.Tenant != g.Tenant {
			return "the group is another tenant's", nil
		}
		return s.moveHost(r, a, g)
	},
		func(n int) string {
			return fmt.Sprintf("Moved %d host%s to %s.", n, plural(n), s.basePage(r, "").Label(g.Name, g.Tenant))
		})
}

// bulkOrder gives the selected hosts a place in the patch order.
func (s *Server) bulkOrder(w http.ResponseWriter, r *http.Request, ids []string, back func(string)) {
	place, err := strconv.Atoi(r.PostForm.Get("place"))
	if err != nil || place < store.PatchFirst || place > store.PatchLast {
		back("Choose a place in the patch order.")
		return
	}
	s.bulkSet(w, r, ids, back, func(a *store.Agent) (string, error) { return s.setPlace(r, a, place) },
		func(n int) string {
			return fmt.Sprintf("Place %s in the patch order: set for %d host%s.", placeText(place), n, plural(n))
		})
}

// bulkSet changes one thing on the selected hosts, and answers with what
// done says about their number and with the refusals.
func (s *Server) bulkSet(w http.ResponseWriter, r *http.Request, ids []string, back func(string), set func(*store.Agent) (refusal string, err error), done func(n int) string) {
	if len(ids) == 0 || len(ids) > maxBulk {
		back(fmt.Sprintf("Select at least one host, and at most %d.", maxBulk))
		return
	}
	n := 0
	skipped := map[string][]string{}
	for _, id := range ids {
		a, err := s.st.GetAgent(r.Context(), id)
		if err != nil {
			continue
		}
		refusal, err := set(a)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if refusal != "" {
			skipped[refusal] = append(skipped[refusal], hostLabel(a))
			continue
		}
		n++
	}
	msg := done(n)
	for _, k := range slices.Sorted(maps.Keys(skipped)) {
		hosts := skipped[k]
		msg += fmt.Sprintf(" Skipped %d (%s): %s.", len(hosts), k, namesText(hosts))
	}
	back(msg)
}
