package httpd

// Milestone 5 pages: Policies (and groups), Approvals, Runs.

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func redirectFlash(w http.ResponseWriter, r *http.Request, path, msg string) {
	if short := api.Clip(msg, 2000); short != msg { // a long list of hosts: it travels in the address
		msg = short + "…"
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	http.Redirect(w, r, path+sep+"flash="+url.QueryEscape(msg), http.StatusSeeOther)
}

// --- policies and groups ---

type policyRow struct {
	G      store.Group
	P      store.Policy
	When   string
	Next   time.Time
	Active *store.Run
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	pols, err := s.st.ListPolicies(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	var rows []policyRow
	for _, g := range groups {
		p, ok := pols[g.ID]
		if !ok {
			p = store.DefaultPolicy(g.ID)
		}
		row := policyRow{G: g, P: p, When: policy.Describe(p), Next: nextRun(p)}
		row.Active, _ = s.st.ActiveRunForGroup(ctx, g.ID)
		rows = append(rows, row)
	}
	pg := s.basePage(r, "policies")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "policies", "", struct {
		page
		Rows []policyRow
	}{pg, rows})
}

func (s *Server) groupFromPath(w http.ResponseWriter, r *http.Request) *store.Group {
	id, _ := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	g, err := s.st.GetGroup(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return g
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	g := s.groupFromPath(w, r)
	if g == nil {
		return
	}
	p, err := s.st.GetPolicy(r.Context(), g.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.renderPolicy(w, r, g, p, "")
}

func (s *Server) renderPolicy(w http.ResponseWriter, r *http.Request, g *store.Group, p store.Policy, formErr string) {
	pg := s.basePage(r, "policies")
	pg.Flash = r.URL.Query().Get("flash")
	pg.Error = formErr
	next, _ := policy.NextSlot(p, time.Now())
	var days []day
	for i, n := range policy.DayNames {
		days = append(days, day{1 << i, n, p.Days&(1<<i) != 0})
	}
	agents, err := s.st.ListAgents(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	runs, _ := s.st.ListRuns(r.Context(), "", 200)
	var mine []*store.Run
	for _, run := range runs {
		if run.GroupID == g.ID && len(mine) < 10 {
			mine = append(mine, run)
		}
	}
	code := http.StatusOK
	if formErr != "" {
		code = http.StatusBadRequest
	}
	var clusters, leftOut []*store.Cluster // of a node update
	if g.Builtin == "pve-nodes" {
		vs, err := s.clusterViews(r.Context())
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		for _, v := range vs {
			switch {
			case len(v.Nodes) == 0: // nobody there to do it
			case v.C.Updates:
				clusters = append(clusters, v.C)
			default:
				leftOut = append(leftOut, v.C)
			}
		}
	}
	windows := len(p.Extras) > 0 || slices.ContainsFunc(agents, func(a *store.Agent) bool { return a.GroupID == g.ID && a.OSID == "windows" && !a.Revoked() })
	s.ui.Render(w, code, "policy", "", struct {
		page
		G        *store.Group
		P        store.Policy
		Days     []day
		Next     time.Time
		When     string
		ServerTZ string
		Runs     []*store.Run
		Order    []orderLine
		Windows  bool // the part about Windows is open
		Clusters []*store.Cluster
		LeftOut  []*store.Cluster
	}{pg, g, p, days, next, policy.Describe(p), time.Local.String(), mine, patchOrder(agents, g.ID), windows, clusters, leftOut})
}

func (s *Server) handleSavePolicy(w http.ResponseWriter, r *http.Request) {
	g := s.groupFromPath(w, r)
	if g == nil {
		return
	}
	node := g.Builtin == "pve-nodes"
	_ = r.ParseForm()
	f := r.PostForm
	old, err := s.st.GetPolicy(r.Context(), g.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p := old
	p.Enabled = f.Get("enabled") == "1"
	p.Days = 0
	for _, d := range f["day"] {
		n, _ := strconv.Atoi(d)
		if n > 0 && n <= 64 {
			p.Days |= n
		}
	}
	p.StartTime = strings.TrimSpace(f.Get("start_time"))
	p.TimeZone = strings.TrimSpace(f.Get("time_zone"))
	p.Reboot = f.Get("reboot")
	p.WindowMinutes, _ = strconv.Atoi(f.Get("window_minutes"))
	if node {
		p.NodeUnmovable, p.NodeLocalDisks = f.Get("node_unmovable"), f.Get("node_local_disks")
		p.NodeMoveBack, p.NodeGuided = f.Get("node_move_back") == "1", f.Get("node_guided") == "1"
		p.NodeTwoNodeAuto, p.NodeStandalone = f.Get("node_two_node_auto") == "1", f.Get("node_standalone") == "1"
	} else {
		p.ApprovalMode, p.Scope = f.Get("approval_mode"), f.Get("scope")
		p.BatchSize, _ = strconv.Atoi(f.Get("batch_size"))
		p.FailureThreshold, _ = strconv.Atoi(f.Get("failure_threshold"))
		p.AcceptNewer = f.Get("accept_newer") == "1"
		p.Snapshot = f.Get("snapshot") == "1"
		p.SnapshotFallback = f.Get("snapshot_fallback")
		p.VzdumpStorage = strings.TrimSpace(f.Get("vzdump_storage"))
		p.SnapshotKeep, _ = strconv.Atoi(f.Get("snapshot_keep"))
		if f.Has("windows") { // the part about Windows was in the form
			p.Extras = f["extra"]
			p.ProgramSkip = strings.FieldsFunc(f.Get("program_skip"), func(c rune) bool { return c == '\n' || c == '\r' || c == ',' || c == ' ' || c == '\t' })
		}
	}
	if err := policy.Validate(&p); err != nil {
		s.renderPolicy(w, r, g, p, "Not saved: "+err.Error()+".")
		return
	}
	user := sessionFrom(r).Username
	if err := s.st.SavePolicy(r.Context(), p, user); err != nil {
		s.pageError(w, r, err)
		return
	}
	// A schedule change does not start a run for a window that has already
	// begun: only windows starting after the save count.
	if slot, ok := policy.LastSlot(p, time.Now()); ok && slot.Unix() > old.LastSlot {
		_, _ = s.st.SetPolicySlot(r.Context(), g.ID, slot.Unix())
	}
	if node {
		_ = s.st.Audit(r.Context(), user, "policy.save", "", fmt.Sprintf("group=%q enabled=%v schedule=%q window=%dm reboot=%s unmovable=%s local_disks=%s move_back=%v guided=%v two_node_auto=%v standalone=%v",
			g.Name, p.Enabled, policy.Describe(p), p.WindowMinutes, p.Reboot, p.NodeUnmovable, p.NodeLocalDisks, p.NodeMoveBack, p.NodeGuided, p.NodeTwoNodeAuto, p.NodeStandalone), remoteIP(r))
		redirectFlash(w, r, fmt.Sprintf("/policies/%d", g.ID), "Node policy saved.")
		return
	}
	_ = s.st.Audit(r.Context(), user, "policy.save", "", fmt.Sprintf("group=%q enabled=%v schedule=%q mode=%s scope=%s batch=%d threshold=%d reboot=%s window=%dm accept_newer=%v snapshot=%v fallback=%s vzdump_storage=%s keep=%d windows=%s leave_alone=%s",
		g.Name, p.Enabled, policy.Describe(p), p.ApprovalMode, p.Scope, p.BatchSize, p.FailureThreshold, p.Reboot, p.WindowMinutes, p.AcceptNewer,
		p.Snapshot, p.SnapshotFallback, p.VzdumpStorage, p.SnapshotKeep, cmp.Or(strings.Join(p.Extras, ","), "-"), cmp.Or(strings.Join(p.ProgramSkip, ","), "-")), remoteIP(r))
	redirectFlash(w, r, fmt.Sprintf("/policies/%d", g.ID), "Policy saved.")
}

// handleRunNow: POST /policies/{gid}/run starts a manual run, its window
// starting now.
func (s *Server) handleRunNow(w http.ResponseWriter, r *http.Request) {
	g := s.groupFromPath(w, r)
	if g == nil {
		return
	}
	if g.Builtin == "pve-nodes" { // takes more than patching guests
		if r = s.limit(w, r, rightUpgrade); r == nil {
			return
		} else if g = s.groupFromPath(w, r); g == nil {
			return
		}
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	ctx := r.Context()
	if g.Builtin == "pve-nodes" {
		p, err := s.st.GetPolicy(ctx, g.ID)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		s.startNodeRuns(w, r, *g, p, 0, "/cluster")
		return
	}
	if active, err := s.st.ActiveRunForGroup(ctx, g.ID); err != nil {
		s.pageError(w, r, err)
		return
	} else if active != nil {
		redirectFlash(w, r, "/runs/"+active.ID, "A run for this group is already going.")
		return
	}
	p, err := s.st.GetPolicy(ctx, g.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	run, err := s.startRun(ctx, *g, p, "manual", sessionFrom(r).Username, time.Now())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	redirectFlash(w, r, "/runs/"+run.ID, "Run started.")
}

var groupNameRE = regexp.MustCompile(`^[\pL\pN][\pL\pN _.\-]{0,63}$`)

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if !groupNameRE.MatchString(name) {
		redirectFlash(w, r, "/policies", "Group names are 1–64 letters, digits, spaces, dots, dashes or underscores.")
		return
	}
	id, err := s.st.CreateGroup(r.Context(), name)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, "/policies", "A group with that name exists.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "group.create", "", fmt.Sprintf("group=%q id=%d", name, id), remoteIP(r))
	redirectFlash(w, r, fmt.Sprintf("/policies/%d", id), "Group created. Its policy starts with the defaults: check the schedule and approval mode.")
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	g := s.groupFromPath(w, r)
	if g == nil {
		return
	}
	if active, _ := s.st.ActiveRunForGroup(r.Context(), g.ID); active != nil {
		redirectFlash(w, r, "/policies", "This group has a run going; stop it first.")
		return
	}
	err := s.st.DeleteGroup(r.Context(), g.ID)
	if errors.Is(err, store.ErrBuiltin) {
		redirectFlash(w, r, "/policies", "Built-in groups cannot be deleted.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "group.delete", "", fmt.Sprintf("group=%q hosts_moved=%d", g.Name, g.Hosts), remoteIP(r))
	redirectFlash(w, r, "/policies", fmt.Sprintf("Group %s deleted; its %d hosts moved to the default group.", g.Name, g.Hosts))
}

// moveHost moves one host to a group, keeping Proxmox nodes and guests apart.
func (s *Server) moveHost(r *http.Request, a *store.Agent, g *store.Group) (refusal string, err error) {
	if a.Revoked() {
		return "the agent is revoked", nil
	}
	if a.Role == api.RolePVENode && g.Builtin != "pve-nodes" {
		return "Proxmox nodes stay in the Proxmox nodes group", nil
	}
	if a.Role != api.RolePVENode && g.Builtin == "pve-nodes" {
		return "only Proxmox nodes belong in the Proxmox nodes group", nil
	}
	if a.GroupID == g.ID {
		return "already in " + g.Name, nil
	}
	if busy, err := s.st.InActiveRun(r.Context(), a.ID); err != nil {
		return "", err
	} else if busy {
		return "it is in a running patch run", nil
	}
	if err := s.st.SetAgentGroup(r.Context(), a.ID, g.ID); err != nil {
		return "", err
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "agent.group", a.ID, fmt.Sprintf("from=%q to=%q", a.GroupName, g.Name), remoteIP(r))
	return "", nil
}

// placeText names a place in the patch order.
func placeText(place int) string {
	switch place {
	case store.PatchFirst:
		return "1 (first)"
	case store.PatchNormal:
		return "5 (normal)"
	case store.PatchLast:
		return "9 (last)"
	}
	return strconv.Itoa(place)
}

// setPlace gives a host its place in the patch order. A run that is going
// on keeps the order it was started with.
func (s *Server) setPlace(r *http.Request, a *store.Agent, place int) (refusal string, err error) {
	if a.Revoked() {
		return "the agent is revoked", nil
	}
	if a.PatchOrder == place {
		return "already there", nil
	}
	if err := s.st.SetPatchOrder(r.Context(), a.ID, place); err != nil {
		return "", err
	}
	return "", s.st.Audit(r.Context(), sessionFrom(r).Username, "agent.order", a.ID, fmt.Sprintf("patch order from=%d to=%d", a.PatchOrder, place), remoteIP(r))
}

// handleHostOrder: POST /hosts/{id}/order.
func (s *Server) handleHostOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.st.GetAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + id + "?tab=agent"
	place, err := strconv.Atoi(r.PostFormValue("place"))
	if err != nil || place < store.PatchFirst || place > store.PatchLast {
		redirectFlash(w, r, back, "Choose a place in the patch order.")
		return
	}
	refusal, err := s.setPlace(r, a, place)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	msg := "Place in the patch order: " + placeText(place) + "."
	if refusal != "" {
		msg = "Not changed: " + refusal + "."
	} else if busy, err := s.st.InActiveRun(r.Context(), a.ID); err == nil && busy {
		msg += " The run it is in now keeps the old one."
	}
	redirectFlash(w, r, back, msg)
}

// orderLine is one place in a group's patch order.
type orderLine struct {
	Place string
	Hosts []*store.Agent // empty: too many to name
	N     int
}

// orderNamed is up to how many hosts of a place the policy page names.
const orderNamed = 20

// patchOrder says in which order the hosts of a group are patched.
func patchOrder(agents []*store.Agent, gid int64) []orderLine {
	by := map[int][]*store.Agent{}
	for _, a := range agents {
		if a.GroupID == gid && !a.Revoked() {
			by[a.PatchOrder] = append(by[a.PatchOrder], a)
		}
	}
	var out []orderLine
	for _, place := range slices.Sorted(maps.Keys(by)) {
		l := orderLine{Place: placeText(place), Hosts: by[place], N: len(by[place])}
		if l.N > orderNamed {
			l.Hosts = nil
		}
		out = append(out, l)
	}
	return out
}

func (s *Server) handleHostGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a, err := s.st.GetAgent(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	gid, _ := strconv.ParseInt(r.PostFormValue("group_id"), 10, 64)
	g, err := s.st.GetGroup(r.Context(), gid)
	if err != nil {
		redirectFlash(w, r, "/hosts/"+id+"?tab=agent", "Choose a group.")
		return
	}
	refusal, err := s.moveHost(r, a, g)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if refusal != "" {
		redirectFlash(w, r, "/hosts/"+id+"?tab=agent", "Not moved: "+refusal+".")
		return
	}
	redirectFlash(w, r, "/hosts/"+id+"?tab=agent", "Moved to "+g.Name+".")
}

// --- approvals ---

// approvalRow is a host on the Approvals page.
type approvalRow struct {
	A        *store.Agent
	Scan     *store.Scan
	Packages []store.Package // only of the rows that are shown
	Choices  []approvalChoice
	Hash     string
	Decision *store.Approval
	Status   string // needs-approval, changed, needs-reapproval, approved, rejected
	Counts   approvalCounts
}

// approvalCounts is what there is to decide on a host.
type approvalCounts struct {
	Upgrades, Security, Installs, Removes int // Approve all covers them
	Programs                              int // among the upgrades
	Optional                              int // Windows updates the policy leaves out
}

func countApproval(p store.Policy, pkgs []store.Package) (c approvalCounts) {
	for _, pk := range pkgs {
		switch {
		case p.Takes(pk):
		case pk.Channel == api.ChannelOptional:
			c.Optional++
			continue
		default:
			continue
		}
		switch pk.Action {
		case api.ActionUpgrade:
			c.Upgrades++
			if pk.Security {
				c.Security++
			}
			if pk.Channel == api.ChannelPrograms {
				c.Programs++
			}
		case api.ActionInstall:
			c.Installs++
		case api.ActionRemove:
			c.Removes++
		}
	}
	return c
}

// Takes: the group's policy installs the package once it is approved.
func (g approvalGroup) Takes(p store.Package) bool { return g.policy.Takes(p) }

// all is how many packages a decision can be about.
func (c approvalCounts) all() int { return c.Upgrades + c.Installs + c.Removes + c.Optional }

type approvalGroup struct {
	G      store.Group
	Mode   string
	Rows   []approvalRow
	N      int       // rows on all pages
	Review int       // rows needing a decision, on all pages
	Next   time.Time // the next scheduled run, zero if there is none
	policy store.Policy
}

// approvalStatus compares a host's latest decision with its current scan.
func approvalStatus(dec *store.Approval, hash string, pending int, scanned time.Time) string {
	switch {
	case dec == nil:
		if pending == 0 {
			return ""
		}
		return "needs-approval"
	case dec.State == store.ApprovalStale:
		return "needs-reapproval"
	case dec.Covers(hash) && dec.State == store.ApprovalActive:
		return "approved"
	case dec.Covers(hash) && dec.Kind == store.ApproveReject:
		return "rejected"
	case pending == 0:
		return ""
	case dec.Covers(hash) && !scanned.After(dec.UpdatedAt):
		return "" // used: installed, waiting for the next scan
	case dec.State == store.ApprovalActive:
		return "changed" // approved, but the scan has changed since
	}
	return "needs-approval"
}

func (s *Server) approvalGroups(r *http.Request) ([]approvalGroup, error) {
	ctx := r.Context()
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	pols, err := s.st.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, err
	}
	scans, err := s.st.ListScans(ctx)
	if err != nil {
		return nil, err
	}
	decs, err := s.st.LatestDecisions(ctx)
	if err != nil {
		return nil, err
	}
	var out []approvalGroup
	for _, g := range groups {
		p, ok := pols[g.ID]
		if !ok {
			p = store.DefaultPolicy(g.ID)
		}
		if g.Builtin == "pve-nodes" || p.ApprovalMode == store.ModeAuto {
			continue
		}
		ag := approvalGroup{G: g, Mode: p.ApprovalMode, Next: nextRun(p), policy: p}
		for _, a := range agents {
			if a.GroupID != g.ID || a.Revoked() {
				continue
			}
			sc := scans[a.ID]
			if sc == nil || sc.ScannedAt.IsZero() {
				continue
			}
			pkgs, err := s.st.ListPackages(ctx, a.ID)
			if err != nil {
				return nil, err
			}
			row := approvalRow{A: a, Scan: sc, Hash: store.PackagesHash(p.Concern(pkgs)), Decision: decs[a.ID], Counts: countApproval(p, pkgs)}
			row.Status = approvalStatus(row.Decision, row.Hash, row.Counts.all(), sc.ScannedAt)
			if row.Status == "" {
				continue
			}
			if row.Status == "needs-approval" || row.Status == "changed" || row.Status == "needs-reapproval" {
				ag.Review++
			}
			ag.Rows = append(ag.Rows, row)
		}
		sort.SliceStable(ag.Rows, func(i, j int) bool { return statusOrder(ag.Rows[i].Status) < statusOrder(ag.Rows[j].Status) })
		ag.N = len(ag.Rows)
		out = append(out, ag)
	}
	return out, nil
}

// nextRun is when a policy's next scheduled run starts, zero if none does.
func nextRun(p store.Policy) time.Time {
	if !p.Enabled {
		return time.Time{}
	}
	t, _ := policy.NextSlot(p, time.Now())
	return t
}

func statusOrder(s string) int {
	return map[string]int{"needs-reapproval": 0, "changed": 1, "needs-approval": 2, "approved": 3, "rejected": 4}[s]
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	groups, err := s.approvalGroups(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	shown, err := s.approvalPage(r, groups)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	pg := s.basePage(r, "approvals")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "approvals", "", struct {
		page
		Groups []approvalGroup
		Pager  pager
	}{pg, groups, shown})
}

const approvalsPerPage = 100

// approvalPage leaves in the groups only the rows of the page that is asked
// for, and gets their packages.
func (s *Server) approvalPage(r *http.Request, groups []approvalGroup) (pager, error) {
	type at struct{ g, row int }
	var all []at
	for g := range groups {
		for i := range groups[g].Rows {
			all = append(all, at{g, i})
		}
	}
	shown, p := pageOf(r, all, approvalsPerPage)
	rows := make([][]approvalRow, len(groups))
	for _, x := range shown {
		row := groups[x.g].Rows[x.row]
		pkgs, err := s.st.ListPackages(r.Context(), row.A.ID)
		if err != nil {
			return p, err
		}
		row.Packages = groups[x.g].policy.Concern(pkgs)
		dec := row.Decision
		if row.Status == "approved" { // approvalGroups leaves out what it covers
			if dec, err = s.st.GetApproval(r.Context(), dec.ID); err != nil {
				return p, err
			}
		}
		row.Choices = approvalChoices(row.Status, dec, groups[x.g].policy, row.Scan.SecurityKnown, pkgs)
		rows[x.g] = append(rows[x.g], row)
	}
	for g := range groups {
		groups[g].Rows = rows[g]
	}
	return p, nil
}

// decide records an approval decision for one host against the package
// set the admin saw (hash). A changed scan is refused: review again.
func (s *Server) decide(r *http.Request, agentID, kind, hash string) (string, error) {
	ctx := r.Context()
	a, err := s.st.GetAgent(ctx, agentID)
	if err != nil {
		return "host not found", nil
	}
	sc, err := s.st.GetScan(ctx, agentID)
	if err != nil || sc.ScannedAt.IsZero() {
		return a.Hostname + ": no successful scan", nil
	}
	pkgs, err := s.st.ListPackages(ctx, agentID)
	if err != nil {
		return "", err
	}
	p, err := s.st.GetPolicy(ctx, a.GroupID)
	if err != nil {
		return "", err
	}
	pkgs = p.Concern(pkgs)
	if hash != "" && store.PackagesHash(pkgs) != hash {
		return a.Hostname + ": the package list changed while you were looking; review it again", nil
	}
	var tx []api.PackageUpdate
	switch kind {
	case store.ApproveAll, store.ApproveSecurity, store.ApproveOptional:
		tx = approvalPackages(kind, p, pkgs)
		if kind == store.ApproveSecurity && !sc.SecurityKnown {
			return a.Hostname + ": " + sc.Manager + " cannot tell security updates apart", nil
		}
	case store.ApproveReject:
	default:
		return "unknown decision", nil
	}
	if kind == store.ApproveSecurity && countUpgrades(tx) == 0 {
		return a.Hostname + ": no security updates pending", nil
	}
	if kind == store.ApproveOptional && countUpgrades(tx) == countUpgrades(approvalPackages(store.ApproveAll, p, pkgs)) {
		return a.Hostname + ": no optional updates pending", nil
	}
	dec, err := s.st.LatestDecision(ctx, agentID)
	if err != nil {
		return "", err
	}
	if dec != nil && dec.Kind == kind && (dec.State == store.ApprovalActive || kind == store.ApproveReject) &&
		dec.ScanHash == store.PackagesHash(pkgs) && slices.Equal(dec.Packages, tx) {
		return "", nil // pressed twice
	}
	user := sessionFrom(r).Username
	id, err := s.st.CreateApproval(ctx, &store.Approval{AgentID: agentID, Kind: kind, Packages: tx, ScanHash: store.PackagesHash(pkgs),
		ScannedAt: sc.ScannedAt, CreatedBy: user})
	if err != nil {
		return "", err
	}
	_ = s.st.Audit(ctx, user, "approval."+kind, agentID, fmt.Sprintf("approval=%d packages=%d scan=%s", id, len(tx), sc.ScannedAt.UTC().Format(time.RFC3339)), remoteIP(r))
	return "", nil
}

func countUpgrades(tx []api.PackageUpdate) int {
	n := 0
	for _, t := range tx {
		if t.Action == api.ActionUpgrade {
			n++
		}
	}
	return n
}

func (s *Server) handleDecide(w http.ResponseWriter, r *http.Request) {
	kind := r.PostFormValue("kind")
	refusal, err := s.decide(r, r.PathValue("id"), kind, r.PostFormValue("hash"))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := r.PostFormValue("back")
	if back != "/approvals" && !strings.HasPrefix(back, "/hosts/") {
		back = "/approvals"
	}
	if refusal != "" {
		redirectFlash(w, r, back, "Not recorded: "+refusal+".")
		return
	}
	a, err := s.st.GetAgent(r.Context(), r.PathValue("id"))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p, err := s.st.GetPolicy(r.Context(), a.GroupID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if kind == store.ApproveReject {
		msg := "Rejected on " + a.Hostname + ": it is not patched until its package list changes."
		if p.ApprovalMode == store.ModeAutoSecurity {
			msg = "Rejected on " + a.Hostname + " until its package list changes. Security updates install all the same (auto-security)."
		}
		redirectFlash(w, r, back, msg)
		return
	}
	msg := map[string]string{store.ApproveAll: "Approved all pending packages on ", store.ApproveSecurity: "Approved the security updates on ",
		store.ApproveOptional: "Approved all pending updates, optional ones (drivers, previews) included, on "}[kind] + a.Hostname + ". "
	redirectFlash(w, r, back, msg+installedWhen(nextRun(p))+" Anything different by then needs approval again.")
}

// installedWhen says when what was just approved gets installed.
func installedWhen(next time.Time) string {
	if next.IsZero() {
		return "No run is scheduled for this group: start one on its policy's page."
	}
	return "The next run installs them, " + next.Local().Format("Mon 2006-01-02 15:04") + "."
}

// handleApproveGroupSecurity approves the security updates of every host
// in a group that needs a decision.
func (s *Server) handleApproveGroupSecurity(w http.ResponseWriter, r *http.Request) {
	g := s.groupFromPath(w, r)
	if g == nil {
		return
	}
	groups, err := s.approvalGroups(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	n := 0
	var next time.Time
	var skipped []string
	for _, ag := range groups {
		if ag.G.ID != g.ID {
			continue
		}
		next = ag.Next
		for _, row := range ag.Rows {
			if row.Status == "approved" || row.Status == "rejected" || row.Counts.Security == 0 {
				continue
			}
			refusal, err := s.decide(r, row.A.ID, store.ApproveSecurity, row.Hash)
			if err != nil {
				s.pageError(w, r, err)
				return
			}
			if refusal != "" {
				skipped = append(skipped, refusal)
				continue
			}
			n++
		}
	}
	msg := fmt.Sprintf("Approved security updates on %d host%s in %s.", n, plural(n), g.Name)
	if n > 0 {
		msg += " " + installedWhen(next)
	}
	if len(skipped) > 0 {
		msg += " Skipped: " + strings.Join(skipped, "; ") + "."
	}
	redirectFlash(w, r, "/approvals", msg)
}

// --- runs ---

func (s *Server) handleRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.st.ListRuns(r.Context(), "", 200)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	pg := s.basePage(r, "runs")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "runs", "", struct {
		page
		Runs []*store.Run
	}{pg, runs})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.st.GetRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	hosts, err := s.st.RunHosts(r.Context(), run.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	place, places := placeBusy(hosts), false
	for _, h := range hosts {
		places = places || h.Order != hosts[0].Order
		if h.State == store.HostPending && h.Detail == "" && place != 0 && h.Order != place && run.Kind != store.RunKindRolling {
			h.Detail = "waiting for its place in the patch order"
		}
	}
	if len(hosts) > hostsPerPage { // what needs a look comes first
		slices.SortStableFunc(hosts, func(a, b *store.RunHost) int { return hostRank(a.State) - hostRank(b.State) })
	}
	shown, pages := pageOf(r, hosts, hostsPerPage)
	pg := s.basePage(r, "runs")
	pg.Flash = r.URL.Query().Get("flash")
	var ro *store.Rolling
	var events []store.RunEvent
	stepName, nodeName := "", ""
	help := nodeJobsHelp{Command: turnOnJobs, Then: "Then click Resume on this page."}
	var rollout *store.Rollout
	if run.Kind == store.RunKindRollout {
		if rollout, err = s.st.GetRollout(r.Context(), run.ID); err != nil {
			s.pageError(w, r, err)
			return
		}
		events, _ = s.st.RunEvents(r.Context(), run.ID)
		stepName = phaseNames[rollout.Phase]
	}
	if run.Kind == store.RunKindRolling {
		if ro, err = s.st.GetRolling(r.Context(), run.ID); err != nil {
			s.pageError(w, r, err)
			return
		}
		events, _ = s.st.RunEvents(r.Context(), run.ID)
		stepName = stepNames[ro.Step]
		if ro.Idx < len(ro.Nodes) {
			for _, h := range hosts {
				if h.AgentID == ro.Nodes[ro.Idx] {
					nodeName = h.Hostname
				}
			}
		}
		if run.State == store.RunStopped && strings.Contains(run.Summary, jobsOffMark) {
			nodes, err := s.st.ListNodeFacts(r.Context())
			if err != nil {
				s.pageError(w, r, err)
				return
			}
			help.forRun(nodes, ro.Nodes[ro.Idx:], nodeName, run)
		}
	}
	s.ui.Render(w, http.StatusOK, "run", "", struct {
		page
		R        *store.Run
		Hosts    []*store.RunHost
		Pager    pager
		When     string
		Rolling  *store.Rolling
		Events   []store.RunEvent
		StepName string
		NodeName string
		Rollout  *store.Rollout
		Places   bool // not all hosts have the same place in the patch order
		JobsOff  nodeJobsHelp
	}{pg, run, shown, pages, policy.Describe(run.Policy), ro, events, stepName, nodeName, rollout, places, help})
}

// hostRank orders the hosts of a big run.
func hostRank(state string) int {
	switch state {
	case store.HostFailed:
		return 0
	case store.HostNeedsReapproval, store.HostWaitingApproval:
		return 1
	case store.HostSnapshotting, store.HostPatching, store.HostRebooting:
		return 2
	case store.HostPending:
		return 3
	}
	return 4
}

// handleRollingAction: POST /runs/{id}/continue and /runs/{id}/resume.
func (s *Server) handleRollingAction(action string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		s.runMu.Lock()
		defer s.runMu.Unlock()
		ctx := r.Context()
		run, err := s.st.GetRun(ctx, r.PathValue("id"))
		if errors.Is(err, store.ErrNotFound) {
			s.notFound(w, r)
			return
		} else if err != nil {
			s.pageError(w, r, err)
			return
		}
		user := sessionFrom(r).Username
		var refusal string
		if run.Kind == store.RunKindRollout && action == "continue" {
			refusal, err = s.continueRollout(ctx, run, user)
		} else if run.Kind != store.RunKindRolling {
			refusal = "only rolling node updates can be resumed, and only they and rollouts continued"
		} else if action == "continue" {
			refusal, err = s.continueRolling(ctx, run, user)
		} else {
			refusal, err = s.resumeRolling(ctx, run, user)
		}
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if refusal != "" {
			redirectFlash(w, r, "/runs/"+run.ID, "Not done: "+refusal+".")
			return
		}
		msg := "Continuing."
		if action == "resume" {
			msg = "Run resumed."
		}
		redirectFlash(w, r, "/runs/"+run.ID, msg)
	}
}

// stoppedBy marks hosts skipped by an admin's stop; a run with any of
// them ends as "stopped".
const stoppedBy = "run stopped by "

// handleStopRun: POST /runs/{id}/stop. Hosts not started are skipped;
// hosts being patched or rebooted finish what they are doing.
func (s *Server) handleStopRun(w http.ResponseWriter, r *http.Request) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	ctx := r.Context()
	run, err := s.st.GetRun(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	if run.Kind == store.RunKindRolling { // a node may be left empty
		if r = s.limit(w, r, rightUpgrade); r == nil {
			return
		}
		ctx = r.Context()
		if run, err = s.st.GetRun(ctx, run.ID); errors.Is(err, store.ErrNotFound) {
			s.notFound(w, r)
			return
		} else if err != nil {
			s.pageError(w, r, err)
			return
		}
	}
	if run.State != store.RunRunning {
		redirectFlash(w, r, "/runs/"+run.ID, "This run has already ended.")
		return
	}
	hosts, err := s.st.RunHosts(ctx, run.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	user := sessionFrom(r).Username
	if err := s.st.StopRun(ctx, run.ID, user); err != nil {
		s.pageError(w, r, err)
		return
	}
	// The engine may be asking Proxmox for a snapshot of one of these hosts.
	// It sees the stop when it has its answer, and ends the run itself.
	idle := s.engineMu.TryLock()
	if idle {
		defer s.engineMu.Unlock()
	}
	busy := 0
	for _, h := range hosts {
		switch h.State {
		case store.HostPending:
			h.State, h.Detail = store.HostSkipped, stoppedBy+user
			if err := s.st.UpdateRunHost(ctx, h); err != nil {
				s.pageError(w, r, err)
				return
			}
		case store.HostSnapshotting, store.HostPatching, store.HostRebooting:
			busy++
		}
	}
	var waiting []string
	if busy == 0 && idle {
		_ = s.st.FinishRun(ctx, run.ID, store.RunStopped, stoppedBy+user)
		if ro, err := s.st.GetRolling(ctx, run.ID); err == nil {
			waiting = s.endWaiting(ctx, run, ro)
		}
	} else if busy > 0 {
		_ = s.st.SetRunSummary(ctx, run.ID, fmt.Sprintf("%s%s; %d host%s still finishing", stoppedBy, user, busy, plural(busy)))
	}
	_ = s.st.Audit(ctx, user, "run.stop", "", "run="+run.ID, remoteIP(r))
	msg := "Run stopped."
	if len(waiting) > 0 {
		msg = "Run stopped. The updates that waited for it don't start: " + strings.Join(waiting, ", ") + "."
	}
	if busy == 0 && !idle {
		msg = "Run stopping: no new hosts start."
	} else if busy > 0 {
		msg = fmt.Sprintf("Run stopping: no new hosts start; %d already patching or rebooting finish first.", busy)
	}
	redirectFlash(w, r, "/runs/"+run.ID, msg)
}

// day is one weekday checkbox on a schedule form.
type day struct {
	Bit  int
	Name string
	On   bool
}
