package httpd

import (
	"encoding/csv"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- settings: tunnel ---

type settingsData struct {
	page
	Tunnel        *tunnelConfig
	HasSecret     bool
	ListenerOn    bool
	ListenAddr    string
	AccessChecked bool
	AccessTeam    string
	TunnelAgents  int
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, code int, errMsg string) {
	ctx := r.Context()
	tc, err := s.tunnelSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := settingsData{
		page:          s.basePage(r, "settings"),
		Tunnel:        tc,
		HasSecret:     tc.ClientSecret != "",
		ListenerOn:    s.cfg.TunnelListen != "",
		ListenAddr:    s.cfg.TunnelListen,
		AccessChecked: s.access != nil,
		AccessTeam:    s.cfg.TunnelAccessTeamDomain,
	}
	for _, a := range agents {
		if !a.Revoked() && a.LastTransport == api.TransportTunnel {
			d.TunnelAgents++
		}
	}
	d.Flash = r.URL.Query().Get("flash")
	d.Error = errMsg
	s.ui.Render(w, code, "settings", "", d)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.settingsPage(w, r, http.StatusOK, "")
}

// handleSaveTunnel stores the tunnel URL and Access service token. Agents
// get the new values on their next check-in. Leaving the secret empty keeps
// the stored one, so the form never shows it.
func (s *Server) handleSaveTunnel(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	tc, err := s.tunnelSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	enabled := r.PostFormValue("enabled") == "on"
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	secret := strings.TrimSpace(r.PostFormValue("client_secret"))
	rawURL := strings.TrimSpace(r.PostFormValue("url"))

	next := *tc
	next.Enabled = enabled
	if rawURL != "" || enabled {
		u, err := api.NormalizeTunnelURL(rawURL)
		if err != nil {
			s.settingsPage(w, r, http.StatusBadRequest, err.Error())
			return
		}
		next.URL = u
	}
	next.ClientID = clientID
	if secret != "" {
		if next.ClientSecret, err = s.box.Seal(secret, tunnelSecretAAD); err != nil {
			s.pageError(w, r, err)
			return
		}
	}
	if enabled && (next.ClientID == "" || next.ClientSecret == "") {
		s.settingsPage(w, r, http.StatusBadRequest, "Turning the tunnel on needs the Access service token's client ID and client secret.")
		return
	}
	if next == *tc {
		http.Redirect(w, r, "/settings?flash="+url.QueryEscape("No changes."), http.StatusSeeOther)
		return
	}
	if next.URL != tc.URL && secret == "" && tc.ClientSecret != "" {
		s.settingsPage(w, r, http.StatusBadRequest, "The URL changed: enter the client secret again, so the stored one can't be sent to another address.")
		return
	}
	if !s.needCode(w, r, "settings.tunnel", "", "/settings") {
		return
	}
	next.Version = tc.Version + 1
	if err := s.saveTunnelSettings(ctx, &next); err != nil {
		s.pageError(w, r, err)
		return
	}
	detail := "enabled=" + strconv.FormatBool(enabled) + " url=" + next.URL + " client_id=" + next.ClientID + " version=" + strconv.Itoa(next.Version)
	if secret != "" {
		detail += " secret=changed"
	}
	s.log.Info("tunnel settings changed", "by", si.Username, "version", next.Version, "enabled", enabled)
	_ = s.st.Audit(ctx, si.Username, "settings.tunnel", "", detail, remoteIP(r))
	s.adminChanged(r, "/settings", "Tunnel settings changed by "+si.Username, "Agents are now sent these tunnel settings: "+detail+".")
	http.Redirect(w, r, "/settings?flash="+url.QueryEscape("Saved. Agents pick up the change on their next check-in."), http.StatusSeeOther)
}

// handleSetTransport sets the transport the server asks an agent to use.
func (s *Server) handleSetTransport(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	id := r.PathValue("id")
	t := r.PostFormValue("transport")
	switch t {
	case "", api.TransportLAN, api.TransportTunnel, api.TransportAuto:
	default:
		http.Error(w, "unknown transport", http.StatusBadRequest)
		return
	}
	if !s.needCode(w, r, "agent.transport", id, "/hosts/"+url.PathEscape(id)+"?tab=agent") {
		return
	}
	if err := s.st.SetTransportOverride(r.Context(), id, t); errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	shown := t
	if t == "" {
		shown = "agent config"
	}
	_ = s.st.Audit(r.Context(), si.Username, "agent.transport", id, "transport="+shown, remoteIP(r))
	name := id
	if a, err := s.st.GetAgent(r.Context(), id); err == nil {
		name = hostLabel(a)
	}
	s.adminChanged(r, "/hosts/"+id+"?tab=agent", name+": transport changed by "+si.Username, si.Username+" set how the agent on "+name+" reaches the server to: "+shown+".")
	http.Redirect(w, r, "/hosts/"+id+"?tab=agent&flash="+url.QueryEscape("Transport set to "+shown+"; the agent applies it on its next check-in."), http.StatusSeeOther)
}

// --- audit ---

func auditFilter(r *http.Request) (store.AuditFilter, url.Values) {
	q := r.URL.Query()
	f := store.AuditFilter{
		Actor:  strings.TrimSpace(q.Get("actor")),
		Action: strings.TrimSpace(q.Get("action")),
		Target: strings.TrimSpace(q.Get("target")),
		Limit:  200,
	}
	if t, err := time.ParseInLocation("2006-01-02", q.Get("since"), time.Local); err == nil {
		f.Since = t
	}
	if t, err := time.ParseInLocation("2006-01-02", q.Get("until"), time.Local); err == nil {
		f.Until = t.AddDate(0, 0, 1) // inclusive day
	}
	keep := url.Values{}
	for _, k := range []string{"actor", "action", "target", "since", "until"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			keep.Set(k, v)
		}
	}
	return f, keep
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	f, keep := auditFilter(r)
	entries, err := s.st.QueryAudit(r.Context(), f)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	// Agents act as "agent:<id>": shown by host name.
	names := map[string]string{}
	if as, err := s.st.ListAgents(r.Context()); err == nil {
		for _, a := range as {
			names[a.ID] = a.Hostname
		}
	}
	s.ui.Render(w, http.StatusOK, "audit", "", struct {
		page
		Audit  []store.AuditEntry
		Names  map[string]string
		F      url.Values
		Query  string
		Capped bool
		Active bool
	}{s.basePage(r, "audit"), entries, names, keep, keep.Encode(), len(entries) == f.Limit, len(keep) > 0})
}

// handleAuditCSV exports matching entries (up to 100,000) as CSV.
func (s *Server) handleAuditCSV(w http.ResponseWriter, r *http.Request) {
	f, _ := auditFilter(r)
	f.Limit = 100_000
	entries, err := s.st.QueryAudit(r.Context(), f)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="minirmm-audit-`+time.Now().Format("20060102-150405")+`.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "time_utc", "actor", "action", "target", "detail", "ip"})
	for _, e := range entries {
		_ = cw.Write([]string{strconv.FormatInt(e.ID, 10), e.At.UTC().Format(time.RFC3339), csvSafe(e.Actor), csvSafe(e.Action), csvSafe(e.Target), csvSafe(e.Detail), csvSafe(e.IP)})
	}
	cw.Flush()
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "audit.export", "", "rows="+strconv.Itoa(len(entries)), remoteIP(r))
}

// csvSafe stops spreadsheet formula injection: audit fields include values
// agents and failed logins control (hostnames, usernames).
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
