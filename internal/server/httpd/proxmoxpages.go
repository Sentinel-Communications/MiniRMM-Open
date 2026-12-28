package httpd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- a cluster's settings ---

// clusterForm reads what an admin entered for a cluster. The secret stays
// apart, so that no page shows it again. problem is for the admin.
func clusterForm(r *http.Request, c *store.Cluster) (secret, problem string) {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	c.Label, c.URL = v("label"), v("url")
	c.KeepDays, _ = strconv.Atoi(v("retention_days"))
	c.KeepRelupDays, _ = strconv.Atoi(v("relup_retention_days"))
	if c.Token() {
		c.TokenID, c.Fingerprint, secret = v("token_id"), v("fingerprint"), v("secret")
		n, err := pve.Check(pve.Config{URL: c.URL, TokenID: c.TokenID, Fingerprint: c.Fingerprint})
		if err != nil {
			return secret, err.Error()
		}
		c.URL, c.Fingerprint = n.URL, n.Fingerprint
	} else if u, err := url.Parse(c.URL); c.URL != "" && (err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "") {
		return "", "The address of the web interface starts with https://, or stays empty."
	}
	switch {
	case len([]rune(c.Label)) > 64:
		return secret, "A name can have up to 64 characters."
	case c.KeepDays < 1 || c.KeepDays > 365 || c.KeepRelupDays < 1 || c.KeepRelupDays > 365:
		return secret, "Delete snapshots after 1 to 365 days."
	}
	return secret, ""
}

// connect asks which cluster answers at an address that an admin entered.
func (s *Server) connect(ctx context.Context, c *store.Cluster, secret string) (*pve.Client, *pve.Identity, error) {
	cl, err := pve.New(pve.Config{URL: c.URL, TokenID: c.TokenID, Secret: secret, Fingerprint: c.Fingerprint, RootCAs: s.pveRoots})
	if err != nil {
		return nil, nil, err
	}
	id, err := cl.Identity(ctx)
	if err != nil {
		return nil, nil, errors.New(connectProblem(ctx, c.URL, err))
	}
	return cl, id, nil
}

// connectProblem explains why a connection failed. If it is the
// certificate, it says which one is there.
func connectProblem(ctx context.Context, address string, err error) string {
	e := "Connection failed: " + err.Error()
	if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "fingerprint") {
		if fp, ferr := serverFingerprint(ctx, address); ferr == nil {
			e += " — the server presents a certificate with SHA-256 fingerprint " + fp +
				". Compare it with the one Proxmox shows (node → System → Certificates) before pasting it into the fingerprint field."
		}
	}
	return e
}

// syncNow reads a cluster's guests after a change, and says how that went.
func (s *Server) syncNow(ctx context.Context, id int64) string {
	if !lockWithin(&s.pveMu, 5*time.Second) {
		return "Its guests are read within 10 minutes: MiniRMM is busy with Proxmox at this moment."
	}
	defer s.pveMu.Unlock()
	vs, err := s.syncClusters(ctx, id, time.Now())
	if err != nil {
		return "Reading its guests failed: " + err.Error()
	}
	v := viewOf(vs, id)
	if v == nil {
		return ""
	}
	if v.C.SyncError != "" {
		return "Reading its guests failed: " + v.C.SyncError
	}
	guests, hosts, err := s.countGuests(ctx)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("It has %d guest%s; MiniRMM has %d of them as hosts.", guests[id], plural(guests[id]), hosts[id])
}

// countGuests counts every cluster's guests, and the hosts among them.
func (s *Server) countGuests(ctx context.Context) (guests, hosts map[int64]int, err error) {
	gs, err := s.st.ListGuests(ctx)
	if err != nil {
		return nil, nil, err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return nil, nil, err
	}
	guests, hosts = map[int64]int{}, map[int64]int{}
	for _, g := range gs {
		guests[g.Cluster]++
	}
	for _, a := range agents {
		if a.Guest() && !a.Revoked() {
			hosts[a.PVECluster]++
		}
	}
	return guests, hosts, nil
}

type clusterSettingsData struct {
	page
	Openings []openingRow
	V        *clusterView
	C        *store.Cluster // as entered
}

func (s *Server) clusterSettingsPage(w http.ResponseWriter, r *http.Request, code int, v *clusterView, c *store.Cluster, errMsg string) {
	open, err := s.openingRows(r, v.C)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := clusterSettingsData{page: s.basePage(r, "cluster"), Openings: open, V: v, C: c}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	s.ui.Render(w, code, "clustersettings", "", d)
}

func (s *Server) handleClusterSettings(w http.ResponseWriter, r *http.Request) {
	if v := s.clusterFromPath(w, r); v != nil {
		s.clusterSettingsPage(w, r, http.StatusOK, v, v.C, "")
	}
}

// handleSaveCluster: POST /cluster/{id}/settings. An empty secret field
// keeps the stored secret.
func (s *Server) handleSaveCluster(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), answerWithin)
	defer cancel()
	old, c := v.C, *v.C
	c.Updates, c.Method = r.PostFormValue("updates") == "1", ""
	if r.PostFormValue("method") == store.MethodToken {
		c.Method = store.MethodToken
	}
	secret, problem := clusterForm(r, &c)
	switch {
	case problem != "":
	case !c.Token() && len(v.Nodes) == 0:
		problem = "No node agent reports from there, so MiniRMM needs the API token. If you don't want it any more, remove the cluster."
	case !c.Token():
		c.TokenID, c.Secret, c.Fingerprint = "", "", ""
	case secret != "":
	case !old.Token():
		problem = "Enter the API token's secret."
	case c.URL != old.URL || c.TokenID != old.TokenID || c.Fingerprint != old.Fingerprint:
		problem = "The URL, token ID or fingerprint changed: enter the API token's secret again, so the stored one can't be sent to another address."
	}
	if problem != "" {
		s.clusterSettingsPage(w, r, http.StatusBadRequest, v, &c, problem)
		return
	}
	if secret != "" {
		_, id, err := s.connect(ctx, &c, secret)
		if err != nil {
			s.clusterSettingsPage(w, r, http.StatusBadRequest, v, &c, err.Error())
			return
		}
		all, err := s.st.ListClusters(ctx)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		// Without node agents, nothing else tells of a new root certificate.
		renewed := len(v.Nodes) == 0 && old.Token() && c.Name != "" && c.Name == id.Name && share(c.Members, id.Nodes)
		if why := otherThan(&c, id, all); why != "" && !renewed {
			s.clusterSettingsPage(w, r, http.StatusBadRequest, v, &c, "Not saved: "+why+".")
			return
		}
		if len(v.Nodes) == 0 {
			takeIdentity(&c, id)
			if err := s.st.SaveClusterIdent(ctx, &c); err != nil {
				s.pageError(w, r, err)
				return
			}
		}
		if c.Secret, err = s.box.Seal(secret, clusterSecret(c.ID)); err != nil {
			s.pageError(w, r, err)
			return
		}
	}
	if err := s.st.SaveCluster(ctx, &c); err != nil {
		s.pageError(w, r, err)
		return
	}
	s.auditCluster(r, "cluster.settings", &c, secret != "")
	redirectFlash(w, r, clusterPath(c.ID)+"/settings", "Saved. "+s.syncNow(ctx, c.ID))
}

func (s *Server) auditCluster(r *http.Request, action string, c *store.Cluster, secret bool) {
	detail := fmt.Sprintf("cluster=%q updates=%t method=%s url=%s token_id=%s fingerprint=%t retention_days=%d relup_retention_days=%d",
		c.Title(), c.Updates, cmp.Or(c.Method, "agent"), c.URL, c.TokenID, c.Fingerprint != "", c.KeepDays, c.KeepRelupDays)
	if secret {
		detail += " secret=changed"
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, action, "", detail, remoteIP(r))
}

// handleTestCluster: POST /cluster/{id}/test tries the saved connection.
func (s *Server) handleTestCluster(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	back := clusterPath(v.C.ID) + "/settings"
	if !v.C.Token() {
		if v.Latest == nil {
			s.clusterSettingsPage(w, r, http.StatusOK, v, v.C, "No node agent reports from there now.")
			return
		}
		redirectFlash(w, r, back, fmt.Sprintf("Node agents on %d of %d nodes (%s); %d guests in their facts.",
			len(v.Nodes), max(len(v.Latest.Nodes), len(v.Nodes)), strings.Join(nodeNames(v), ", "), len(v.Latest.Guests)))
		return
	}
	msg, err := s.testToken(ctx, v)
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "proxmox.test", "", fmt.Sprintf("cluster=%q ok=%t", v.C.Title(), err == nil), remoteIP(r))
	if err != nil {
		s.clusterSettingsPage(w, r, http.StatusOK, v, v.C, connectProblem(ctx, v.C.URL, err))
		return
	}
	redirectFlash(w, r, back, msg)
}

func (s *Server) testToken(ctx context.Context, v *clusterView) (string, error) {
	cl, err := s.pveClient(v.C)
	if err != nil {
		return "", err
	}
	ver, err := cl.Version(ctx)
	if err != nil {
		return "", err
	}
	all, err := s.st.ListClusters(ctx)
	if err != nil {
		return "", err
	}
	if err := s.checkIdentity(ctx, cl, v, all); err != nil {
		return "", err
	}
	gs, err := cl.Guests(ctx)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected: Proxmox VE %s, %d guests visible to the token.", ver, len(gs)) + tokenRightsNote(ctx, cl, len(gs)), nil
}

// handleRemoveCluster: POST /cluster/{id}/remove.
func (s *Server) handleRemoveCluster(w http.ResponseWriter, r *http.Request) {
	v := s.clusterFromPath(w, r)
	if v == nil {
		return
	}
	err := s.st.RemoveCluster(r.Context(), v.C.ID)
	if errors.Is(err, store.ErrClusterInUse) {
		redirectFlash(w, r, clusterPath(v.C.ID)+"/settings", "Not removed: node agents report from there, or a node update is going. Revoke its node agents first.")
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "cluster.remove", "", fmt.Sprintf("cluster=%q", v.C.Title()), remoteIP(r))
	redirectFlash(w, r, "/settings/proxmox", v.C.Title()+" is removed. Its hosts stay, without snapshots.")
}

// --- Settings: Proxmox ---

type pveSettingsData struct {
	page
	Clusters []clusterRow
	C        *store.Cluster // the form to add one, as entered
}

func (s *Server) pveSettingsPage(w http.ResponseWriter, r *http.Request, code int, c *store.Cluster, errMsg string) {
	rows, err := s.clusterRows(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := pveSettingsData{page: s.basePage(r, "settings"), Clusters: rows, C: c}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	s.ui.Render(w, code, "pvesettings", "", d)
}

func (s *Server) handlePVESettings(w http.ResponseWriter, r *http.Request) {
	s.pveSettingsPage(w, r, http.StatusOK, &store.Cluster{KeepDays: 7, KeepRelupDays: 7}, "")
}

// handleAddCluster: POST /settings/proxmox adds a cluster by its API token.
// One that is known from its node agents gets the token.
func (s *Server) handleAddCluster(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), answerWithin)
	defer cancel()
	c := &store.Cluster{Method: store.MethodToken, Updates: true}
	secret, problem := clusterForm(r, c)
	if problem == "" && secret == "" {
		problem = "Enter the API token's secret."
	}
	if problem != "" {
		s.pveSettingsPage(w, r, http.StatusBadRequest, c, problem)
		return
	}
	cl, id, err := s.connect(ctx, c, secret)
	if err != nil {
		s.pveSettingsPage(w, r, http.StatusBadRequest, c, err.Error())
		return
	}
	known, sure, err := s.knownAs(ctx, cl, id)
	if err != nil {
		s.pveSettingsPage(w, r, http.StatusBadRequest, c, connectProblem(ctx, c.URL, err))
		return
	}
	msg := "Added. "
	switch {
	case known == nil:
		takeIdentity(c, id)
		if err := s.st.AddCluster(ctx, c); err != nil { // the secret is sealed for its ID
			s.pageError(w, r, err)
			return
		}
	case known.Token() || !sure:
		is := map[bool]string{true: "This is ", false: "This looks like "}[sure]
		s.pveSettingsPage(w, r, http.StatusBadRequest, c, is+known.Title()+", which MiniRMM knows already: enter the token in the settings of that "+known.Kind()+".")
		return
	default:
		msg = "MiniRMM knew " + known.Title() + " by its node agents. Now it uses the API token there. "
		known.Method, known.URL, known.TokenID, known.Fingerprint = c.Method, c.URL, c.TokenID, c.Fingerprint
		known.Label, known.KeepDays, known.KeepRelupDays = cmp.Or(c.Label, known.Label), c.KeepDays, c.KeepRelupDays
		c = known
	}
	if c.Secret, err = s.box.Seal(secret, clusterSecret(c.ID)); err == nil {
		err = s.st.SaveCluster(ctx, c)
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.auditCluster(r, "cluster.add", c, true)
	msg += s.syncNow(ctx, c.ID)
	if privs, err := cl.Privileges(ctx, "/vms"); err == nil && (!privs["VM.Audit"] || !privs["VM.Snapshot"]) {
		msg += tokenRightsNote(ctx, cl, 0)
	}
	redirectFlash(w, r, clusterPath(c.ID)+"/settings", msg)
}

// knownAs finds the cluster that answers among those that MiniRMM knows; nil:
// it is none of them. If one of the two doesn't tell its identity, it goes by
// the names of the nodes and guests, which is not sure.
func (s *Server) knownAs(ctx context.Context, cl *pve.Client, id *pve.Identity) (c *store.Cluster, sure bool, err error) {
	all, err := s.st.ListClusters(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, c := range all {
		if sameIdentity(c, id) {
			return c, true, nil
		}
	}
	all = slices.DeleteFunc(all, func(c *store.Cluster) bool {
		return id.ID != "" && c.Ident != "" || !slices.Equal(c.Members, id.Nodes)
	})
	if len(all) == 0 {
		return nil, false, nil
	}
	there, err := cl.Guests(ctx)
	if err != nil {
		return nil, false, err
	}
	guests, err := s.st.ListGuests(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, c := range all {
		has := slices.ContainsFunc(guests, func(g store.PVEGuest) bool { return g.Cluster == c.ID })
		if !has && len(there) == 0 || slices.ContainsFunc(guests, func(g store.PVEGuest) bool {
			return g.Cluster == c.ID && slices.ContainsFunc(there, func(o pve.Guest) bool { return o.VMID == g.VMID && o.Name == g.Name })
		}) {
			return c, false, nil
		}
	}
	return nil, false, nil
}

// pveNeeded are the privileges the token needs on /vms: the guest list
// and configs (VM.Audit) and snapshots (VM.Snapshot).
var pveNeeded = []string{"VM.Audit", "VM.Snapshot"}

// tokenRightsNote asks Proxmox what the token may do on /vms and explains
// what is missing. Proxmox answers a guest list the token may not see with
// an empty list, not an error, so without this the cause is invisible.
func tokenRightsNote(ctx context.Context, cl *pve.Client, guests int) string {
	privs, err := cl.Privileges(ctx, "/vms")
	if err != nil {
		if guests == 0 {
			return " No guests: the token probably lacks VM.Audit on / (see the steps above)."
		}
		return ""
	}
	var missing []string
	for _, p := range pveNeeded {
		if !privs[p] {
			missing = append(missing, p)
		}
	}
	note := ""
	if len(missing) > 0 {
		note = " The token is missing " + strings.Join(missing, " and ") + " on /vms, so " +
			map[bool]string{true: "it sees no guests and cannot take snapshots", false: "it cannot take snapshots"}[!privs["VM.Audit"]] +
			". Grant the role on / to the token itself as well as its user if the token has privilege separation on (the default in the web UI)."
	} else {
		note = " Token rights OK (VM.Audit, VM.Snapshot)."
	}
	if !privs["VM.Backup"] {
		note += " Without VM.Backup the vzdump fallback will fail; that only matters if a policy uses it."
	}
	return note
}

// --- the Proxmox page ---

type pveRow struct {
	A     *store.Agent
	Guest *store.PVEGuest
	In    string // its cluster, if there are several
	Link  string
}

type pveData struct {
	page
	Clusters []*clusterGuests
	Several  bool
	Failed   bool // a cluster couldn't be read
	Hosts    []pveRow
	Unmapped []pveGuestRow // guests no host is mapped to
	Many     bool          // too many to list every guest for every host
	Mapped   int
	Total    int
	SyncAt   time.Time // the last one, if there is one cluster only
}

// clusterGuests are the guests of a cluster, to choose from.
type clusterGuests struct {
	C      *store.Cluster
	Guests []pveGuestRow
}

type pveGuestRow struct {
	store.PVEGuest
	In    string // its cluster, if there are several
	Value string // what the forms send for it
}

func (s *Server) handlePVE(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clusters, err := s.st.ListClusters(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	guests, err := s.st.ListGuests(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := pveData{page: s.basePage(r, "proxmox"), Several: len(clusters) > 1, Total: len(guests)}
	byID := map[int64]*clusterGuests{}
	for _, c := range clusters {
		cg := &clusterGuests{C: c}
		d.Clusters = append(d.Clusters, cg)
		byID[c.ID] = cg
		d.Failed = d.Failed || c.SyncError != ""
		if !d.Several {
			d.SyncAt = c.SyncAt
		}
	}
	in := func(id int64) string {
		if cg := byID[id]; cg != nil && d.Several {
			return cg.C.Title()
		}
		return ""
	}
	used := map[guestKey]bool{}
	byKey := map[guestKey]*store.PVEGuest{}
	for i := range guests {
		byKey[keyOf(&guests[i])] = &guests[i]
	}
	for _, a := range agents {
		if a.Revoked() || a.Role == api.RolePVENode {
			continue
		}
		row := pveRow{A: a}
		if a.Guest() {
			k := guestKey{a.PVECluster, a.PVEVMID}
			used[k] = true
			row.Guest, row.In = byKey[k], in(a.PVECluster)
			if cg := byID[a.PVECluster]; cg != nil {
				row.Link = guestLink(cg.C, a)
			}
			d.Mapped++
		}
		d.Hosts = append(d.Hosts, row)
	}
	d.Many = len(d.Hosts)*len(guests) > 5000
	for i := range guests {
		g := pveGuestRow{PVEGuest: guests[i], In: in(guests[i].Cluster), Value: fmt.Sprintf("%d:%d", guests[i].Cluster, guests[i].VMID)}
		if cg := byID[g.Cluster]; cg != nil {
			cg.Guests = append(cg.Guests, g)
		}
		if !used[keyOf(&g.PVEGuest)] {
			d.Unmapped = append(d.Unmapped, g)
		}
	}
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "proxmox", "", d)
}

// handlePVESync: POST /proxmox/sync reads all clusters now.
func (s *Server) handlePVESync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), answerWithin)
	defer cancel()
	// Deleting old snapshots holds this lock too, and can take minutes.
	if !s.pveMu.TryLock() {
		redirectFlash(w, r, "/proxmox", "MiniRMM is busy with Proxmox at this moment (syncing or deleting old snapshots). Try again in a minute.")
		return
	}
	vs, err := s.syncClusters(ctx, 0, time.Now())
	s.pveMu.Unlock()
	var failed []string
	for _, v := range vs {
		if v.C.SyncError == "" {
			continue
		}
		if len(vs) > 1 {
			failed = append(failed, v.C.Title()+": "+v.C.SyncError)
		} else {
			failed = append(failed, v.C.SyncError)
		}
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "proxmox.sync", "", fmt.Sprintf("ok=%t", err == nil && len(failed) == 0), remoteIP(r))
	switch {
	case err != nil:
		redirectFlash(w, r, "/proxmox", "Sync failed: "+err.Error())
		return
	case len(vs) == 0:
		redirectFlash(w, r, "/proxmox", "MiniRMM knows no Proxmox cluster yet: Settings → Proxmox.")
		return
	case len(failed) > 0:
		redirectFlash(w, r, "/proxmox", "Sync failed: "+strings.Join(failed, "; "))
		return
	}
	guests, hosts, err := s.countGuests(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	g, h := 0, 0
	for _, v := range vs {
		g, h = g+guests[v.C.ID], h+hosts[v.C.ID]
	}
	from := ""
	if !slices.ContainsFunc(vs, func(v *clusterView) bool { return v.C.Token() }) {
		from = " from the node agents' last reports"
	}
	redirectFlash(w, r, "/proxmox", fmt.Sprintf("Synced%s: %d guests, %d hosts mapped.", from, g, h))
}

// only leaves the guests that a host can be.
func (l *guestList) only(a *store.Agent) {
	maps.DeleteFunc(l.byKey, func(k guestKey, _ *store.PVEGuest) bool { may, _ := l.may(a, k.cluster); return !may })
}

// choose finds the guest that an admin entered: its number, with the name of
// the cluster behind it if there are several, or "3:101" from a list.
func (l *guestList) choose(v string) (*store.PVEGuest, string) {
	num, in, _ := strings.Cut(v, " ")
	cluster := int64(0)
	if c, n, ok := strings.Cut(num, ":"); ok {
		cluster, _ = strconv.ParseInt(c, 10, 64)
		if num = n; cluster <= 0 {
			return nil, "That is no guest."
		}
	}
	vmid, err := strconv.Atoi(num)
	if err != nil || vmid < 100 || vmid > 999999999 {
		return nil, "A VMID is a number from 100 up."
	}
	in = strings.TrimSpace(in)
	var found []*store.PVEGuest
	for k, g := range l.byKey {
		if k.vmid == vmid && (cluster == 0 || k.cluster == cluster) && (in == "" || strings.EqualFold(l.title[k.cluster], in)) {
			found = append(found, g)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Sprintf("Guest %s was not in the last sync. Sync on the Proxmox page first.", strings.TrimSpace(num+" "+in))
	case 1:
		return found[0], ""
	}
	return nil, fmt.Sprintf("There are several guests with this number (%s): enter the cluster's name too, like \"%d %s\".", l.names(found), vmid, l.title[found[0].Cluster])
}

// handleHostPVE: POST /hosts/{id}/pve sets a host's mapping by hand:
// vmid=<guest> (see choose), none (not a Proxmox guest) or auto.
func (s *Server) handleHostPVE(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	a, err := s.st.GetAgent(ctx, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	back := "/hosts/" + id
	if b := r.PostFormValue("back"); b == "/proxmox" || strings.HasPrefix(b, "/proxmox?tenant=") {
		back = b
	}
	v := strings.TrimSpace(r.PostFormValue("vmid"))
	user := sessionFrom(r).Username
	var msg string
	switch v {
	case "auto", "":
		err = s.st.SetAgentGuest(ctx, id, nil, "", "mapped automatically at the next sync")
		msg = "Mapping set to automatic; it applies at the next sync."
	case "none":
		err = s.st.SetAgentGuest(ctx, id, nil, store.MapNone, "")
		msg = "Marked as not a Proxmox guest: patched without snapshots."
	default:
		if can(sessionFrom(r).Roles, rightServer) { // who may map it to another tenant's cluster, if that is open to it
			ctx = serverWork(ctx)
		}
		l, lerr := s.guestList(ctx, time.Now())
		if lerr != nil {
			s.pageError(w, r, lerr)
			return
		}
		l.only(a)
		g, problem := l.choose(v)
		if g == nil {
			redirectFlash(w, r, back, problem)
			return
		}
		err = s.st.SetAgentGuest(ctx, id, g, store.MapManual, "")
		v = l.name(g)
		msg = fmt.Sprintf("Mapped to %s %s (%s) by hand.", g.Type, v, g.Name)
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "host.pve-map", id, "host="+hostLabel(a)+" vmid="+v, remoteIP(r))
	redirectFlash(w, r, back, msg)
}

func nodeNames(v *clusterView) []string {
	var out []string
	for _, n := range v.Nodes {
		out = append(out, n.Node)
	}
	return out
}
