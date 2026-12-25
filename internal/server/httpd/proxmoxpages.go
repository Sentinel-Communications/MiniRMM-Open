package httpd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- settings ---

type pveSettingsData struct {
	page
	C         *pveSettings
	HasSecret bool
	Sync      pveSync
}

func (s *Server) pveSettingsPage(w http.ResponseWriter, r *http.Request, code int, c *pveSettings, errMsg string) {
	ctx := r.Context()
	if c == nil {
		var err error
		if c, err = s.pveSettings(ctx); err != nil {
			s.pageError(w, r, err)
			return
		}
	}
	d := pveSettingsData{page: s.basePage(r, "settings"), C: c, HasSecret: c.Secret != "", Sync: s.lastSync(ctx)}
	d.Flash = r.URL.Query().Get("flash")
	d.Error = errMsg
	s.ui.Render(w, code, "pvesettings", "", d)
}

func (s *Server) handlePVESettings(w http.ResponseWriter, r *http.Request) {
	s.pveSettingsPage(w, r, http.StatusOK, nil, "")
}

// handleSavePVESettings stores the connection. An empty secret field keeps
// the stored secret.
func (s *Server) handleSavePVESettings(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	old, err := s.pveSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	c := *old
	c.URL, c.TokenID, c.Fingerprint = v("url"), v("token_id"), v("fingerprint")
	c.RetentionDays, _ = strconv.Atoi(v("retention_days"))
	if rd := v("relup_retention_days"); rd != "" {
		c.RelupRetentionDays, _ = strconv.Atoi(rd)
	}
	secretChanged := false
	if sec := v("secret"); sec != "" {
		if c.Secret, err = s.box.Seal(sec, pveSecretAAD); err != nil {
			s.pageError(w, r, err)
			return
		}
		secretChanged = true
	}
	c.Method = ""
	if v("method") == pveMethodAgent {
		c.Method = pveMethodAgent
	}
	// The stored secret goes only where it was entered for.
	moved := c.URL != old.URL || c.TokenID != old.TokenID || c.Fingerprint != old.Fingerprint
	if n, err := pve.Check(pve.Config{URL: c.URL, TokenID: c.TokenID, Fingerprint: c.Fingerprint}); err == nil {
		moved = n.URL != old.URL || n.TokenID != old.TokenID || n.Fingerprint != old.Fingerprint
	}
	if moved && !secretChanged {
		c.Secret = ""
	}
	if r.PostFormValue("remove") == "1" {
		c = pveSettings{RetentionDays: 7, RelupRetentionDays: 7}
	} else if c.agentMode() {
		if c.RetentionDays < 1 || c.RetentionDays > 365 || c.RelupRetentionDays < 1 || c.RelupRetentionDays > 365 {
			s.pveSettingsPage(w, r, http.StatusBadRequest, &c, "Delete snapshots after 1 to 365 days.")
			return
		}
	} else {
		checked, err := pve.Check(pve.Config{URL: c.URL, TokenID: c.TokenID, Fingerprint: c.Fingerprint})
		if err != nil {
			s.pveSettingsPage(w, r, http.StatusBadRequest, &c, err.Error())
			return
		}
		c.URL, c.Fingerprint = checked.URL, checked.Fingerprint
		if c.Secret == "" {
			msg := "Enter the API token's secret."
			if old.Secret != "" {
				msg = "The URL, token ID or fingerprint changed: enter the API token's secret again, so the stored one can't be sent to another address."
			}
			s.pveSettingsPage(w, r, http.StatusBadRequest, &c, msg)
			return
		}
		if c.RetentionDays < 1 || c.RetentionDays > 365 || c.RelupRetentionDays < 1 || c.RelupRetentionDays > 365 {
			s.pveSettingsPage(w, r, http.StatusBadRequest, &c, "Delete snapshots after 1 to 365 days.")
			return
		}
	}
	if err := s.savePVESettings(ctx, &c); err != nil {
		s.pageError(w, r, err)
		return
	}
	detail := fmt.Sprintf("method=%s url=%s token_id=%s fingerprint=%t retention_days=%d relup_retention_days=%d", methodName(&c), c.URL, c.TokenID, c.Fingerprint != "", c.RetentionDays, c.RelupRetentionDays)
	if secretChanged {
		detail += " secret=changed"
	}
	if c.URL == "" && !c.agentMode() {
		detail = "removed"
	}
	_ = s.st.Audit(ctx, si.Username, "settings.proxmox", "", detail, remoteIP(r))
	http.Redirect(w, r, "/settings/proxmox?flash="+url.QueryEscape("Saved. Use Test connection, then sync on the Proxmox page."), http.StatusSeeOther)
}

// handleTestPVE checks the saved connection and token.
func (s *Server) handleTestPVE(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if c, err := s.pveSettings(ctx); err == nil && c.agentMode() {
		v, err := s.clusterView(ctx)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if v.Latest == nil {
			s.pveSettingsPage(w, r, http.StatusOK, nil, "No Proxmox node agent has reported yet: install the agent on the nodes (with pve_host_jobs: true) first.")
			return
		}
		msg := fmt.Sprintf("Node agents on %d of %d nodes (%s); %d guests in their facts.", len(v.Nodes), len(v.Latest.Nodes), strings.Join(nodeNames(v), ", "), len(v.Latest.Guests))
		http.Redirect(w, r, "/settings/proxmox?flash="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	cl, c, err := s.pveClient(ctx)
	if err == nil && cl == nil {
		err = fmt.Errorf("not set up yet: save the URL, token ID and secret first")
	}
	var msg string
	if err == nil {
		var ver string
		var gs []pve.Guest
		if ver, err = cl.Version(ctx); err == nil {
			gs, err = cl.Guests(ctx)
			msg = fmt.Sprintf("Connected: Proxmox VE %s, %d guests visible to the token.", ver, len(gs))
			if err == nil {
				msg += tokenRightsNote(ctx, cl, len(gs))
			}
		}
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "proxmox.test", "", fmt.Sprintf("ok=%t", err == nil), remoteIP(r))
	if err != nil {
		e := "Connection failed: " + err.Error()
		if c != nil && c.URL != "" && (strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "fingerprint")) {
			if fp, ferr := serverFingerprint(ctx, c.URL); ferr == nil {
				e += " — the server presents a certificate with SHA-256 fingerprint " + fp +
					". Compare it with the one Proxmox shows (node → System → Certificates) before pasting it into the fingerprint field."
			}
		}
		s.pveSettingsPage(w, r, http.StatusOK, nil, e)
		return
	}
	http.Redirect(w, r, "/settings/proxmox?flash="+url.QueryEscape(msg), http.StatusSeeOther)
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
	Link  string
}

type pveData struct {
	page
	Configured bool
	Sync       pveSync
	Hosts      []pveRow
	Unmapped   []store.PVEGuest // guests no host is mapped to
	Guests     []store.PVEGuest
	BaseURL    string
	Many       bool // too many to list every guest for every host
}

func (s *Server) handlePVE(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg, err := s.pveSettings(ctx)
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
	d := pveData{page: s.basePage(r, "proxmox"), Configured: cfg.configured() || cfg.agentMode(), Sync: s.lastSync(ctx), Guests: guests, BaseURL: cfg.URL}
	byID := map[int]*store.PVEGuest{}
	for i := range guests {
		byID[guests[i].VMID] = &guests[i]
	}
	used := map[int]bool{}
	for _, a := range agents {
		if a.Revoked() || a.Role == "pve-node" {
			continue
		}
		row := pveRow{A: a}
		if a.Guest() {
			used[a.PVEVMID] = true
			row.Guest = byID[a.PVEVMID]
			if cfg.URL != "" {
				row.Link = pve.GuestURL(cfg.URL, pve.Guest{VMID: a.PVEVMID, Type: a.PVEType})
			}
		}
		d.Hosts = append(d.Hosts, row)
	}
	d.Many = len(d.Hosts)*len(guests) > 5000
	for _, g := range guests {
		if !used[g.VMID] {
			d.Unmapped = append(d.Unmapped, g)
		}
	}
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "proxmox", "", d)
}

// handlePVESync: POST /proxmox/sync.
func (s *Server) handlePVESync(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), answerWithin)
	defer cancel()
	cfg, err := s.pveSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	cl, _, err := s.pveClient(ctx)
	if err == nil && cl == nil && !cfg.agentMode() {
		redirectFlash(w, r, "/proxmox", "Proxmox is not set up: Settings → Proxmox.")
		return
	}
	from := ""
	if err == nil {
		// Deleting old snapshots holds this lock too, and can take minutes.
		if !s.pveMu.TryLock() {
			redirectFlash(w, r, "/proxmox", "MiniRMM is busy with Proxmox at this moment (syncing or deleting old snapshots). Try again in a minute.")
			return
		}
		if cfg.agentMode() {
			from = " from the node agents' last reports"
			if err = s.syncFromFacts(ctx, time.Now()); err == nil {
				if e := s.lastSync(ctx).Error; e != "" {
					err = errors.New(e)
				}
			}
		} else {
			err = s.syncGuests(ctx, cl, time.Now())
		}
		s.pveMu.Unlock()
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "proxmox.sync", "", fmt.Sprintf("ok=%t", err == nil), remoteIP(r))
	if err != nil {
		redirectFlash(w, r, "/proxmox", "Sync failed: "+err.Error())
		return
	}
	st := s.lastSync(r.Context())
	redirectFlash(w, r, "/proxmox", fmt.Sprintf("Synced%s: %d guests, %d hosts mapped.", from, st.Guests, st.Mapped))
}

// handleHostPVE: POST /hosts/{id}/pve sets a host's mapping by hand:
// vmid=<n>, vmid=none (not a Proxmox guest) or vmid=auto.
func (s *Server) handleHostPVE(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	a, err := s.st.GetAgent(ctx, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	back := "/hosts/" + id
	if b := r.PostFormValue("back"); b == "/proxmox" {
		back = b
	}
	v := strings.TrimSpace(r.PostFormValue("vmid"))
	user := sessionFrom(r).Username
	var msg string
	switch v {
	case "auto", "":
		err = s.st.SetAgentGuest(ctx, id, 0, "", "", "", "mapped automatically at the next sync")
		msg = "Mapping set to automatic; it applies at the next sync."
	case "none":
		err = s.st.SetAgentGuest(ctx, id, 0, "", "", store.MapNone, "")
		msg = "Marked as not a Proxmox guest: patched without snapshots."
	default:
		vmid, perr := strconv.Atoi(v)
		if perr != nil || vmid < 100 || vmid > 999999999 {
			redirectFlash(w, r, back, "A VMID is a number from 100 up.")
			return
		}
		guests, gerr := s.st.ListGuests(ctx)
		if gerr != nil {
			s.pageError(w, r, gerr)
			return
		}
		var g *store.PVEGuest
		for i := range guests {
			if guests[i].VMID == vmid {
				g = &guests[i]
			}
		}
		if g == nil {
			redirectFlash(w, r, back, fmt.Sprintf("Guest %d was not in the last sync. Sync on the Proxmox page first.", vmid))
			return
		}
		err = s.st.SetAgentGuest(ctx, id, g.VMID, g.Node, g.Type, store.MapManual, "")
		msg = fmt.Sprintf("Mapped to %s %d (%s) by hand.", g.Type, g.VMID, g.Name)
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "host.pve-map", id, "host="+hostLabel(a)+" vmid="+v, remoteIP(r))
	redirectFlash(w, r, back, msg)
}

func methodName(c *pveSettings) string {
	if c.agentMode() {
		return "agent"
	}
	return "token"
}

func nodeNames(v *clusterView) []string {
	var out []string
	for _, n := range v.Nodes {
		out = append(out, n.Node)
	}
	return out
}
