package httpd

// Whose alert settings count. The server has some, and a tenant can have
// its own: channels, rules, quiet hours, reports. An alert goes by one of
// the two: its tenant's if there are any, else the server's.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// alertSets are all of them at one moment.
type alertSets struct {
	server *alertSettings
	own    map[int64]*alertSettings
	names  map[int64]string // of the tenants; nil: there is only one
}

// alertSets loads them. It sees every tenant's, so nothing of it goes to a
// page but the names of channels that a tenant's own alerts went to.
func (s *Server) alertSets(ctx context.Context) (*alertSets, error) {
	ctx = serverWork(ctx)
	x := &alertSets{own: map[int64]*alertSettings{}}
	var err error
	if x.server, err = s.alertSettings(ctx); err != nil {
		return nil, err
	}
	raw, err := s.st.TenantSettings(ctx, alertSettingKey)
	if err != nil {
		return nil, err
	}
	for id, v := range raw {
		if x.own[id], err = ownAlertSettings(id, v, x.server); err != nil {
			return nil, err
		}
	}
	list, err := s.st.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) > 1 {
		x.names = map[int64]string{}
		for _, t := range list {
			x.names[t.ID] = t.Name
		}
	}
	return x, nil
}

// ownAlertSettings reads a tenant's. What is about the server itself stays
// the server's.
func ownAlertSettings(tenant int64, raw string, server *alertSettings) (*alertSettings, error) {
	c := &alertSettings{}
	if err := json.Unmarshal([]byte(raw), c); err != nil {
		return nil, fmt.Errorf("alerts setting of tenant %d: %w", tenant, err)
	}
	c.bound()
	c.owner, c.DashboardURL, c.BackupDays = tenant, server.DashboardURL, server.BackupDays
	return c, nil
}

// of returns the settings for a tenant's alerts; 0: the server's own.
func (x *alertSets) of(tenant int64) *alertSettings {
	if c := x.own[tenant]; c != nil {
		return c
	}
	return x.server
}

// channel finds a channel that an alert goes to. The tenant may have got
// settings of its own, or lost them, since the alert was raised.
func (x *alertSets) channel(tenant int64, id string) (*alertSettings, *channel) {
	c := x.of(tenant)
	if ch := c.channel(id); ch != nil || c == x.server {
		return c, ch
	}
	return x.server, x.server.channel(id)
}

// label is a tenant's name for the messages by these settings: those who
// get the server's look after several.
func (x *alertSets) label(c *alertSettings, tenant int64) string {
	if c != x.server || tenant == 0 {
		return ""
	}
	return x.names[tenant]
}

// alertSettingsOf returns the server's settings (0) or a tenant's own;
// store.ErrNotFound if it has none.
func (s *Server) alertSettingsOf(ctx context.Context, owner int64) (*alertSettings, error) {
	server, err := s.alertSettings(ctx)
	if err != nil || owner == 0 {
		return server, err
	}
	raw, err := s.st.GetTenantSetting(ctx, owner, alertSettingKey)
	if err != nil {
		return nil, err
	}
	return ownAlertSettings(owner, raw, server)
}

// --- the pages ---

// alertOwner says on the pages of alert settings whose they are.
type alertOwner struct {
	Owner int64 // 0: the server's
}

// At is what a link needs so that the next page is about the same ones.
func (o alertOwner) At() string {
	if o.Owner == 0 {
		return ""
	}
	return "?tenant=" + strconv.FormatInt(o.Owner, 10)
}

// ownerOf reads whose alert settings a request is about.
func ownerOf(r *http.Request) (alertOwner, error) {
	v := asked(r)
	if v == "" {
		return alertOwner{}, nil
	}
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id < 1 {
		return alertOwner{}, store.ErrNotFound
	}
	return alertOwner{id}, nil
}

// alertSettingsFor loads the ones that a request is about. If there are
// none, it answers and returns nil.
func (s *Server) alertSettingsFor(w http.ResponseWriter, r *http.Request) *alertSettings {
	o, err := ownerOf(r)
	var c *alertSettings
	if err == nil {
		c, err = s.alertSettingsOf(r.Context(), o.Owner)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return c
}

// alertBack is the page of the settings that a request is about.
func alertBack(r *http.Request) string {
	o, _ := ownerOf(r)
	return "/settings/alerts" + o.At()
}

// covers reports whether alerts of a tenant can go by these settings.
func (c *alertSettings) covers(tenant int64) bool { return c.owner == 0 || c.owner == tenant }

// alertPage is the frame of a page about alert settings.
func (s *Server) alertPage(r *http.Request, owner int64) page {
	p := s.basePage(r, "settings")
	if owner != 0 {
		p.TenantID, p.Tenant = owner, p.names[owner]
	}
	return p
}

// serverOnly are the alerts that are only ever about the server itself.
var serverOnly = []string{alertBackupFailed, alertAdminChange, alertConsoleSettings, alertScriptSettings}

// ownRow is a tenant in the choice of alert settings.
type ownRow struct {
	ID   int64
	Name string
	Own  bool
}

// handleOwnAlertSettings: POST /settings/alerts/own. It gives a tenant
// settings of its own, or takes them away.
func (s *Server) handleOwnAlertSettings(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	id, _ := strconv.ParseInt(r.PostFormValue("tenant"), 10, 64)
	i := slices.IndexFunc(si.tenants, func(t store.Tenant) bool { return t.ID == id })
	if i < 0 {
		s.notFound(w, r)
		return
	}
	name, give := si.tenants[i].Name, r.PostFormValue("action") != "drop"
	back := "/settings/alerts"
	if !give {
		back = withTenant(back, id)
	}
	if !s.needCode(w, r, "settings.alerts.own", "", back) {
		return
	}
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	old, err := s.alertSettingsOf(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, err)
		return
	}
	if give == (old != nil) {
		redirectFlash(w, r, "/settings/alerts", "No changes.")
		return
	}
	what := name + " uses the server's alert settings again"
	if give {
		what = name + " has its own alert settings"
		c, err := s.alertSettings(ctx)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		own := *c
		own.owner, own.Channels, own.Rules, own.Ntfy, own.Email, own.Routes = id, nil, nil, nil, nil, nil
		err = s.saveAlertSettings(ctx, &own)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
	} else if err := s.st.DeleteTenantSetting(ctx, id, alertSettingKey); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "settings.alerts.own", "", fmt.Sprintf("tenant=%q own=%t", name, give), remoteIP(r))
	s.adminChanged(r, "/settings/alerts", what, si.Username+" changed it, from "+remoteIP(r)+".")
	if give {
		redirectFlash(w, r, withTenant("/settings/alerts", id), "These settings are for "+name+" only. Until you add a channel and a rule here, its alerts are only kept in the history.")
		return
	}
	redirectFlash(w, r, "/settings/alerts", what+".")
}

// noRule reports whether an alert of this type, about any host, reaches
// nobody by the settings that count for the page.
func (s *Server) noRule(r *http.Request, typ string) bool {
	x, err := s.alertSets(r.Context())
	if err != nil {
		return false
	}
	t, _ := alertTypeOf(typ)
	return len(x.of(sessionFrom(r).one).targets(typ, "", 0, t.Priority)) == 0
}

// tenantName is for what server admins read.
func (s *Server) tenantName(ctx context.Context, id int64) string {
	if t, err := s.st.GetTenant(ctx, id); err == nil {
		return t.Name
	}
	return fmt.Sprintf("tenant %d", id)
}
