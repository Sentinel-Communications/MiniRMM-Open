package httpd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pki"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Form size limits. Before login a form holds a name, a password and a
// code; the largest one after it is a saved script or a long host list.
const (
	maxLoginForm = 64 << 10
	maxAdminForm = 2 << 20
)

// capBodies limits what a request may send. Uploads have their own limit.
func capBodies(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method == http.MethodPost && p != "/updates/upload" {
			n := int64(maxAdminForm)
			if p == "/login" || strings.HasPrefix(p, "/login/") || strings.HasPrefix(p, "/setup/") {
				n = maxLoginForm
			}
			r.Body = http.MaxBytesReader(w, r.Body, n)
		}
		h.ServeHTTP(w, r)
	})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		// same-origin, not no-referrer: under no-referrer browsers send
		// "Origin: null" (and no Referer) on form posts, which sameOrigin
		// must refuse. same-origin still sends nothing to other sites.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// sameOrigin rejects state-changing requests from other origins. It backs
// up the per-session CSRF token and also covers the login form, which has
// no session yet.
func sameOrigin(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// Sec-Fetch-Site is set by the browser and cannot be forged
			// by a page; where present it settles it.
			switch r.Header.Get("Sec-Fetch-Site") {
			case "same-origin":
				h.ServeHTTP(w, r)
				return
			case "cross-site", "same-site":
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			src := r.Header.Get("Origin")
			if src == "" || src == "null" {
				src = r.Header.Get("Referer")
			}
			u, err := url.Parse(src)
			if src == "" || err != nil || u.Host != r.Host {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// page is the data every template gets.
type page struct {
	User    string
	CSRF    string
	Nav     string
	Flash   string
	Error   string
	Version string
	Source  string // link to this version's source code (AGPL section 13)
	Menu    []navItem
	Tabs    []navItem // the section's tabs, on a tab's own page
	Back    *navItem  // the way back, on a page inside a tab
	roles   []store.Role
	may     func(href string) bool

	// With several tenants (tenants.go):
	Several  bool
	TenantID int64          // the one that the page is about; 0: all
	Tenant   string         // its name
	Choice   []tenantChoice // at the top of a list
	names    map[int64]string
	all      []store.Tenant // that the login may see here
}

func (s *Server) basePage(r *http.Request, nav string) page {
	p := page{Nav: nav, Version: Version, Source: sourceLink()}
	if v := r.Context().Value(sessCtxKey{}); v != nil {
		si := v.(sessInfo)
		p.User, p.CSRF, p.roles = si.Username, si.CSRF, si.here()
		p.may = func(href string) bool { return s.mayOpen(p.roles, href) }
		p.tenants(r, si)
	}
	// The menu leads to every tenant's things from the page of one.
	p.Menu, p.Tabs, p.Back = pageNav(r.URL.Path, func(href string) bool { return p.User != "" && s.mayOpen(sessionFrom(r).Roles, href) })
	if p.Several {
		for _, l := range [][]navItem{p.Menu, p.Tabs} {
			for i := range l {
				s.keepTenant(&l[i], p)
			}
		}
		if p.Back != nil {
			s.keepTenant(p.Back, p)
		}
	}
	return p
}

// --- hosts ---

// hostView adds display state to an agent.
type hostView struct {
	UpdateRequired bool // old protocol: only agent updates are delivered
	A              *store.Agent
	Status         string // online, offline, never, revoked, expired
	StatusText     string
	Uptime         time.Duration
	CertWarn       bool
	Scan           *store.Scan // nil: never scanned
	ScanStale      bool        // no successful scan in two intervals
	ReleaseTo      string      // the next release MiniRMM can upgrade it to
	Upgrading      bool        // a release upgrade is under way
	IP             string      // hosts list
	Attention      []attention // hosts list
	Waits          string      // hosts list: why its "offline" alert waits
	Maintenance    string      // hosts list: the maintenance time it is in
}

func (s *Server) view(a *store.Agent, sc *store.Scan) hostView {
	v := hostView{A: a, Scan: sc, UpdateRequired: a.Protocol < minFullProtocol()}
	if _, to, ok := relupTarget(a); ok && api.Released(to) && a.Role != api.RolePVENode && !a.Revoked() {
		v.ReleaseTo = to.String()
	}
	if sc != nil && !a.Revoked() {
		v.ScanStale = sc.ScannedAt.IsZero() || time.Since(sc.ScannedAt) > 2*s.cfg.ScanInterval
	}
	// Uptime as of now, not as of the last check-in.
	if !a.FactsUpdatedAt.IsZero() {
		v.Uptime = time.Duration(a.UptimeSec)*time.Second + time.Since(a.FactsUpdatedAt)
	}
	switch {
	case a.Revoked():
		v.Status, v.StatusText = "revoked", "revoked"
	case !a.CertNotAfter.IsZero() && time.Now().After(a.CertNotAfter):
		v.Status, v.StatusText = "expired", "cert expired"
	case a.LastSeen.IsZero():
		v.Status, v.StatusText = "never", "never seen"
	case time.Since(a.LastSeen) > s.cfg.OfflineAfter():
		v.Status, v.StatusText = "offline", "offline"
	default:
		v.Status, v.StatusText = "online", "online"
	}
	v.CertWarn = !a.Revoked() && !a.CertNotAfter.IsZero() && time.Until(a.CertNotAfter) < 14*24*time.Hour
	return v
}

type hostsData struct {
	page
	Hosts   []hostView // those the query asks for, one page of them
	Pager   pager
	Total   int
	Counts  struct{ Pending, Security int }
	Query   hostsQuery
	Filters []hostFilter
	Windows bool // there is a Windows host
	Actions []jobAction
	Groups  []store.Group
}

func (s *Server) hostsData(r *http.Request) (*hostsData, error) {
	agents, err := s.st.ListAgents(r.Context())
	if err != nil {
		return nil, err
	}
	scans, err := s.st.ListScans(r.Context())
	if err != nil {
		return nil, err
	}
	d := &hostsData{page: s.basePage(r, "hosts"), Query: parseHostsQuery(r.URL.Query()), Total: len(agents)}
	var all []hostView
	upgrading := map[string]bool{}
	if open, err := s.st.OpenRelups(r.Context()); err == nil {
		for _, x := range open {
			upgrading[x.AgentID] = true
		}
	}
	open, err := s.openNow(r.Context(), time.Now(), agents)
	if err != nil {
		return nil, err
	}
	waiting := s.waitingHosts()
	for _, a := range agents {
		v := s.view(a, scans[a.ID])
		v.Upgrading, v.Maintenance = upgrading[a.ID], open.tag(thing{ID: a.ID})
		if h := waiting[a.ID]; h != nil {
			v.Waits = "its alert waits: " + h.Why
		}
		if v.Scan != nil && !a.Revoked() {
			d.Counts.Pending += v.Scan.Pending
			d.Counts.Security += v.Scan.Security
		}
		v.IP, v.Attention = listIP(v), hostAttention(v)
		d.Windows = d.Windows || a.OSID == "windows"
		all = append(all, v)
	}
	d.Hosts, d.Filters = d.Query.apply(all)
	d.Hosts, d.Pager = d.Query.cut(d.Hosts)
	return d, nil
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	d, err := s.hostsData(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d.Flash = r.URL.Query().Get("flash")
	d.Actions = jobActions
	d.Groups, _ = s.st.ListGroups(r.Context())
	s.ui.Render(w, http.StatusOK, "hosts", "", d)
}

func (s *Server) handleHostsTable(w http.ResponseWriter, r *http.Request) {
	d, err := s.hostsData(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.ui.Render(w, http.StatusOK, "hosts", "partial", d)
}

// hostNotice is a line under the host page's header, on every tab: what
// needs attention may be on another one.
type hostNotice struct {
	Text, Link, Label string
}

func hostNotices(v hostView, tab string, ru relupCard) []hostNotice {
	if v.A.Revoked() {
		return nil
	}
	var out []hostNotice
	add := func(on, text string) {
		n := hostNotice{Text: text}
		if on != tab {
			n.Link, n.Label = "?tab="+on, "Show"
		}
		out = append(out, n)
	}
	if v.UpdateRequired {
		add("agent", "Agent update required: until then this host gets nothing but agent updates.")
	}
	if v.CertWarn {
		add("agent", "The agent's certificate expires "+v.A.CertNotAfter.Local().Format("2006-01-02 15:04")+".")
	}
	if v.ClockSkew() {
		add("agent", strings.TrimSpace("The host's clock is "+clockText(v.A.ClockOffset)+". "+v.ClockHint()))
	}
	if sc := v.Scan; sc != nil {
		switch {
		case sc.Error != "":
			add("overview", "The last scan failed.")
		case v.ScanStale:
			add("overview", "The last scan is too old.")
		}
		if sc.RebootRequired {
			add("overview", "A reboot is required.")
		}
	}
	if v.A.Role == api.RolePVENode {
		return out
	}
	rel := "/hosts/" + v.A.ID + "/release"
	switch {
	case ru.Last != nil && ru.Last.Open():
		out = append(out, hostNotice{fmt.Sprintf("Release upgrade to %s: %s.", ru.Last.To, ru.Last.State), rel, "Show"})
	case ru.Released:
		out = append(out, hostNotice{ru.To.String() + " is available.", rel, "Precheck and upgrade"})
	}
	return out
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	a, err := s.st.GetAgent(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	ctx := r.Context()
	var hist []store.AuditEntry
	if can(sessionFrom(r).here(), rightUsers) { // the audit log isn't for everybody
		hist, _ = s.st.ListAudit(ctx, a.ID, 50)
	}
	sc, err := s.st.GetScan(ctx, a.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, err)
		return
	}
	pkgs, err := s.st.ListPackages(ctx, a.ID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	jobs, err := s.st.ListJobs(ctx, a.ID, 20)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	groups, _ := s.st.ListGroups(ctx)
	dec, _ := s.st.LatestDecision(ctx, a.ID)
	pol, err := s.st.GetPolicy(ctx, a.GroupID)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	hash, toDecide := store.PackagesHash(pol.Concern(pkgs)), countApproval(pol, pkgs)
	apStatus := ""
	var choices []approvalChoice
	if sc != nil && !sc.ScannedAt.IsZero() && a.Role != api.RolePVENode && pol.ApprovalMode != store.ModeAuto { // else no run asks for one
		apStatus = approvalStatus(dec, hash, toDecide.all(), sc.ScannedAt)
		choices = approvalChoices(apStatus, dec, pol, sc.SecurityKnown, pkgs)
	}
	pkgs, programs := splitPrograms(pol, pkgs)
	open := map[string]bool{}
	for _, j := range jobs {
		if j.Open() {
			open[j.Type] = true
		}
	}
	runs, err := s.st.HostRuns(ctx, a.ID, 5)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	snaps, err := s.st.ListSnapshots(ctx, a.ID, 20)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	pveOf, err := s.hostProxmox(ctx, a, can(sessionFrom(r).Roles, rightServer))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p := s.basePage(r, "hosts")
	p.Flash = r.URL.Query().Get("flash")
	tab := r.URL.Query().Get("tab")
	switch tab {
	case "overview", "jobs", "agent", "health", "inventory", "vulns", "containers":
	default:
		tab = "overview"
		if a.Revoked() {
			tab = "agent" // all that is left to do is delete it
		}
	}
	v, views, relup := s.view(a, sc), viewJobs(jobs), s.relupCardFor(r, a)
	health := hostHealth{}
	if tab == "health" {
		health = s.hostHealthFor(r, a)
	} else if states, err := s.st.AlertStates(ctx); err == nil {
		health.Problems = hostProblems(states, a.ID)
	}
	inv := hostInventory{Q: strings.TrimSpace(r.URL.Query().Get("q"))}
	if tab == "inventory" {
		if inv.I, err = s.st.GetInventory(ctx, a.ID); err == nil || errors.Is(err, store.ErrNotFound) {
			inv.Soft, err = s.st.Software(ctx, a.ID, inv.Q, maxSoftHits+1)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.pageError(w, r, err)
			return
		}
		if len(inv.Soft) > maxSoftHits {
			inv.Soft, inv.More = inv.Soft[:maxSoftHits], true
		}
		inv.Open, _ = s.st.HasOpenJob(ctx, a.ID, api.TypeInventory)
	}
	notices := hostNotices(v, tab, relup)
	through := ""
	if !a.Revoked() {
		look, err := s.look(ctx, time.Now())
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		through = look.l.through(thing{ID: a.ID})
		notices = append(look.notices(thing{ID: a.ID}, s.waitingHosts()[a.ID]), notices...)
	}
	vt, err := s.hostVulns(ctx, a, tab == "vulns", r.URL.Query().Get("show"))
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	ct, err := s.hostContainers(ctx, a)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if n := vt.Exploited; n > 0 && !a.Revoked() {
		x := hostNotice{Text: fmt.Sprintf("%d vulnerabilit%s known to be exploited in attacks.", n, map[bool]string{true: "y", false: "ies"}[n == 1])}
		if tab != "vulns" {
			x.Link, x.Label = "?tab=vulns", "Show"
		}
		notices = append(notices, x)
	}
	for _, p := range health.Problems {
		if p.Raised {
			n := hostNotice{Text: upperFirst(p.Text) + "."}
			if tab != "health" {
				n.Link, n.Label = "?tab=health", "Show"
			}
			notices = append(notices, n)
		}
	}
	s.ui.Render(w, http.StatusOK, "host", "", struct {
		page
		H          hostView
		Tab        string
		Notices    []hostNotice
		Recent     []jobView
		Audit      []store.AuditEntry
		Packages   []store.Package
		Jobs       []jobView
		ScanQueued bool
		OpenTypes  map[string]bool
		Actions    []jobAction
		PVE        hostProxmox
		Groups     []store.Group
		Approval   string
		Decision   *store.Approval
		Hash       string
		Choices    []approvalChoice
		NextRun    time.Time
		Runs       []store.HostRun
		Programs   hostPrograms
		Snapshots  []*store.Snapshot
		Relup      relupCard
		Console    consoleCard
		Health     hostHealth
		Inv        hostInventory
		Vulns      hostVulnTab
		Containers hostContainers
		Through    string // what it is behind
	}{p, v, tab, notices, views[:min(3, len(views))], hist, pkgs, views, open["scan"], open, jobActions, pveOf, groups, apStatus, dec, hash, choices, nextRun(pol), runs, programs, snaps, relup, s.consoleCardFor(r, a), health, inv, vt, ct, through})
}

// hostProxmox is what a host is to Proxmox.
type hostProxmox struct {
	Node     bool            // it is a node
	In       *store.Cluster  // the cluster of the node or guest; nil: none
	Several  bool            // MiniRMM knows several
	Replaced bool            // a node with a newer entry of the same name
	Link     string          // to the guest in Proxmox
	Likely   *store.PVEGuest // for server admins: what it seems to be, on another tenant's cluster
	LikelyIn string
}

func (s *Server) hostProxmox(ctx context.Context, a *store.Agent, server bool) (h hostProxmox, err error) {
	h.Node = a.Role == api.RolePVENode
	if !h.Node && !a.Guest() {
		if server && a.PVEMap == "" {
			l, err := s.guestList(serverWork(ctx), time.Now())
			if err != nil {
				return h, err
			}
			if h.Likely = l.elsewhere(a); h.Likely != nil {
				h.LikelyIn = l.name(h.Likely)
			}
		}
		return h, nil
	}
	vs, err := s.clusterViews(ctx)
	if err != nil {
		return h, err
	}
	v := viewOf(vs, a.PVECluster)
	if h.Node {
		v = viewOfNode(vs, a.ID)
	}
	if v != nil {
		h.In, h.Replaced, h.Link = v.C, v.isReplaced(a.ID), guestLink(v.C, a)
	}
	h.Several = len(vs) > 1
	return h, nil
}

// hostInventory is the host page's Inventory tab.
type hostInventory struct {
	I    *store.Inventory
	Soft []store.SoftwareRow
	Q    string
	More bool
	Open bool // an inventory job is open
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	si := sessionFrom(r)
	if err := s.st.RevokeAgent(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.log.Info("agent revoked", "agent", id, "by", si.Username)
	_ = s.st.Audit(r.Context(), si.Username, "agent.revoke", id, "", remoteIP(r))
	if a, err := s.st.GetAgent(r.Context(), id); err == nil && a.Role == api.RolePVENode {
		if err := s.sortNodes(r.Context()); err != nil {
			s.log.Error("sorting the node agents", "err", err)
		}
	}
	http.Redirect(w, r, "/hosts/"+id+"?tab=agent&flash="+url.QueryEscape("Agent revoked."), http.StatusSeeOther)
}

// handleDeleteHost removes a revoked host and its history.
func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	si := sessionFrom(r)
	host, err := s.st.DeleteAgent(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrNotRevoked):
		redirectFlash(w, r, "/hosts/"+id, "Only a revoked host can be deleted: revoke it first.")
		return
	case errors.Is(err, store.ErrInRun):
		redirectFlash(w, r, "/hosts/"+id, "This host is part of a running patch run or rollout: delete it after the run ends.")
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	s.log.Info("host deleted", "agent", id, "hostname", host, "by", si.Username)
	_ = s.st.Audit(r.Context(), si.Username, "host.delete", id, fmt.Sprintf("hostname=%q", host), remoteIP(r))
	redirectFlash(w, r, "/hosts", "Deleted "+host+" ("+id+").")
}

// --- enrollment ---

type enrollData struct {
	page
	Tokens              []*store.EnrollToken
	AgentServer         string
	CAFingerprint       string
	CAFingerprintPretty string
	KeyPin              string
	Constraints         string
	NewToken            string
	NewTokenLabel       string
	NewTokenUses        string
	OneLiner            string
	SSHLoop             string
	WinOneLiner         string // Windows, elevated PowerShell
	WinLoop             string // Windows, PowerShell remoting
	CurlSetup           []curlSetup
}

func (s *Server) enrollData(r *http.Request) (*enrollData, error) {
	toks, err := s.st.ListEnrollTokens(r.Context())
	if err != nil {
		return nil, err
	}
	pin, _ := s.ca.ServerKeyPin()
	root := s.ca.Root()
	var cons []string
	cons = append(cons, root.PermittedDNSDomains...)
	for _, n := range root.PermittedIPRanges {
		cons = append(cons, n.String())
	}
	fp := s.ca.RootFingerprint()
	return &enrollData{
		page:                s.basePage(r, "enroll"),
		Tokens:              toks,
		AgentServer:         s.cfg.AgentServer,
		CAFingerprint:       fp,
		CAFingerprintPretty: pki.FormatFingerprint(fp),
		KeyPin:              pin,
		Constraints:         strings.Join(cons, ", "),
	}, nil
}

func (s *Server) handleEnrollPage(w http.ResponseWriter, r *http.Request) {
	d, err := s.enrollData(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "enroll", "", d)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	label := strings.TrimSpace(r.PostFormValue("label"))
	if len(label) > 80 {
		label = label[:80]
	}
	// uses: 1 = one host, N = a batch of hosts, 0 = unlimited until expiry.
	uses, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("uses")))
	if err != nil || uses < 0 || uses > maxTokenUses {
		d, derr := s.enrollData(r)
		if derr != nil {
			s.pageError(w, r, derr)
			return
		}
		d.Error = fmt.Sprintf("Uses must be a whole number from 0 (unlimited) to %d.", maxTokenUses)
		s.ui.Render(w, http.StatusBadRequest, "enroll", "", d)
		return
	}
	ttl, err := time.ParseDuration(r.PostFormValue("ttl"))
	if err != nil || ttl <= 0 || ttl > 30*24*time.Hour {
		ttl = 24 * time.Hour
	}
	secret, tok, err := s.st.CreateEnrollToken(r.Context(), label, 0, uses, ttl, si.Username)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), si.Username, "enroll-token.create", "", fmt.Sprintf("id=%d label=%q uses=%d ttl=%s", tok.ID, label, uses, ttl), remoteIP(r))

	d, err := s.enrollData(r)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d.NewToken = secret
	d.NewTokenLabel = label
	if d.NewTokenLabel == "" {
		d.NewTokenLabel = fmt.Sprintf("#%d", tok.ID)
	}
	switch uses {
	case 0:
		d.NewTokenUses = "unlimited uses until it expires"
	case 1:
		d.NewTokenUses = "single use"
	default:
		d.NewTokenUses = fmt.Sprintf("%d uses", uses)
	}
	d.OneLiner = s.oneLiner(r, secret, d.KeyPin)
	d.SSHLoop = s.sshLoop(r, d.KeyPin)
	d.WinOneLiner = s.winOneLiner(r, secret, d.KeyPin)
	d.WinLoop = s.winLoop(r, d.KeyPin)
	d.CurlSetup = curlSetups
	s.ui.Render(w, http.StatusOK, "enroll", "", d)
}

// oneLiner builds the install command. The script and agent binary come from
// this server's /dl/ over HTTPS with the server key pinned, so nothing is
// trusted before it is verified; once releases are published, a GitHub
// variant can be offered too.
// maxTokenUses caps N-use enrollment tokens.
const maxTokenUses = 10000

// curlSetup is the command that installs curl and openssl on distros whose
// minimal images lack them (Debian and Ubuntu LXC templates, Alpine).
// install.sh needs curl for the pinned download and openssl 3 for the
// release signature check.
type curlSetup struct{ Distro, Command string }

var curlSetups = []curlSetup{
	{"Debian / Ubuntu", "apt-get update -qq && apt-get install -y -qq curl openssl"},
	{"Alpine", "apk add -q curl openssl"},
	{"RHEL / Rocky / Alma / Fedora", "curl and openssl are preinstalled"},
}

// sshLoop is the documented bulk install without Ansible (docs/install.md).
// The token is read without echo on the admin's machine and sent to each host
// on stdin, so it never appears in shell history or a process list. Hosts
// that are already enrolled are skipped, so the loop can be re-run.
func (s *Server) sshLoop(r *http.Request, pin string) string {
	base := "https://" + r.Host + "/dl"
	remote := "read -r MINIRMM_ENROLL_TOKEN; export MINIRMM_ENROLL_TOKEN; " +
		"if [ -f /var/lib/minirmm-agent/identity.json ]; then echo already enrolled; exit 0; fi; " +
		"{ command -v curl && command -v openssl; } >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq curl openssl; } 2>/dev/null || apk add -q curl openssl; " +
		fmt.Sprintf(`curl -fsSk --pinnedpubkey "%s" %s/install.sh | sh -s -- --base-url %s --pin "%s" --server %s --ca-fp %s`,
			pin, base, base, pin, s.cfg.AgentServer, s.ca.RootFingerprint())
	return `# Run in bash. hosts.txt: one IP or hostname per line. Paste the token when asked.
read -rs -p 'Enrollment token: ' MINIRMM_ENROLL_TOKEN; echo
for host in $(cat hosts.txt); do
  echo "== $host"
  printf '%s\n' "$MINIRMM_ENROLL_TOKEN" | ssh -o BatchMode=yes -o ConnectTimeout=5 root@"$host" \
    '` + remote + `'
done`
}

func (s *Server) oneLiner(r *http.Request, token, pin string) string {
	base := "https://" + r.Host + "/dl"
	return fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/install.sh | sh -s -- \\\n"+
		"  --base-url %s --pin '%s' \\\n"+
		"  --server %s --ca-fp %s \\\n"+
		"  --token %s",
		pin, base, base, pin, s.cfg.AgentServer, s.ca.RootFingerprint(), token)
}

// winInstall is the PowerShell that downloads install.ps1 over the pinned
// connection and runs it. curl.exe, not Invoke-WebRequest: PowerShell 5.1
// can't reach the server (it does not offer TLS 1.3 by default). Program
// Files, not TEMP: only administrators can change files there.
func (s *Server) winInstall(r *http.Request, pin, tokenArg string) string {
	base := "https://" + r.Host + "/dl"
	return fmt.Sprintf(`curl.exe -fsSk --pinnedpubkey "%s" -o "$env:ProgramFiles\minirmm-install.ps1" %s/install.ps1; `+
		`powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\minirmm-install.ps1" -BaseUrl %s -Pin "%s" -Server %s -CaFp %s%s`,
		pin, base, base, pin, s.cfg.AgentServer, s.ca.RootFingerprint(), tokenArg)
}

// winOneLiner is the Windows install command for one host.
func (s *Server) winOneLiner(r *http.Request, token, pin string) string {
	return s.winInstall(r, pin, " -Token "+token)
}

// winLoop is the Windows bulk install over PowerShell remoting (WinRM). The
// token is read without echo and passed to each host as an argument, never
// on a command line; hosts that are already enrolled are skipped.
func (s *Server) winLoop(r *http.Request, pin string) string {
	return `# Run in PowerShell on a machine that can reach the hosts with Invoke-Command
# (WinRM; domain-joined, or TrustedHosts set). hosts.txt: one name per line.
$tok = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host 'Enrollment token' -AsSecureString)))
foreach ($h in Get-Content hosts.txt) {
  Write-Host "== $h"
  Invoke-Command -ComputerName $h -ArgumentList $tok -ScriptBlock {
    param($t)
    if (Test-Path "$env:ProgramData\MiniRMM\state\identity.json") { 'already enrolled'; return }
    $env:MINIRMM_ENROLL_TOKEN = $t
    ` + s.winInstall(r, pin, "") + `
  }
}`
}

func (s *Server) handleExpireToken(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.notFound(w, r)
		return
	}
	if err := s.st.ExpireEnrollToken(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), si.Username, "enroll-token.expire", "", fmt.Sprintf("id=%d", id), remoteIP(r))
	http.Redirect(w, r, "/enroll?flash="+url.QueryEscape("Token expired."), http.StatusSeeOther)
}

// --- public files ---

func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="minirmm-ca.crt"`)
	_, _ = w.Write(s.ca.RootPEM())
}

var dlName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$`)

// handleDownload serves install.sh and agent binaries from <data_dir>/dl.
// These are not secret; integrity comes from the pinned TLS connection now
// and from release signatures in milestone 9.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !dlName.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	p := filepath.Join(s.cfg.DataDir, "dl", name)
	f, err := os.Open(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// --- errors ---

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.ui.Render(w, http.StatusNotFound, "error", "", struct {
		page
		Title, Message string
	}{s.basePage(r, ""), "Not found", "That page or host does not exist."})
}

func (s *Server) pageError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("page error", "path", r.URL.Path, "err", err)
	s.ui.Render(w, http.StatusInternalServerError, "error", "", struct {
		page
		Title, Message string
	}{s.basePage(r, ""), "Something went wrong", "The error was logged on the server."})
}
