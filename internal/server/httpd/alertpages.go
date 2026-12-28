package httpd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- alert history ---

type alertRow struct {
	*store.Alert
	TypeName string
	Held     bool // pending, due later (quiet hours, grouping window or retry)
	Sends    []alertSend
	Opens    bool // the login may open its link
}

type alertSend struct{ Name, State string }

type alertsData struct {
	page
	Alerts  []alertRow
	Types   []alertType
	Type    string
	AgentID string
	Host    string
	Older   int64
}

const alertsPerPage = 100

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	f := store.AlertFilter{Type: q.Get("type"), AgentID: q.Get("host")}
	if f.AgentID != "" && !validID(f.AgentID) {
		f.AgentID = ""
	}
	if _, ok := alertTypeOf(f.Type); !ok {
		f.Type = ""
	}
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	list, err := s.st.ListAlerts(ctx, f, alertsPerPage+1)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := alertsData{page: s.basePage(r, "alerts"), Types: alertTypes, Type: f.Type, AgentID: f.AgentID}
	if len(list) > alertsPerPage {
		list = list[:alertsPerPage]
		d.Older = list[len(list)-1].ID
	}
	now := time.Now()
	sets, err := s.alertSets(ctx) // for the channels' names
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	for _, a := range list {
		t, _ := alertTypeOf(a.Type)
		u, _ := url.Parse(a.URL)
		row := alertRow{Alert: a, Opens: a.URL != "" && (can(d.roles, rightServer) || u != nil && d.May(u.Path)), TypeName: t.Name, Held: a.State == store.AlertPending && a.DueAt.After(now)}
		ids := make([]string, 0, len(a.Deliveries))
		for id := range a.Deliveries {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			name := id + " (deleted channel)"
			if _, ch := sets.channel(a.Tenant, id); ch != nil {
				name = ch.Name
			}
			row.Sends = append(row.Sends, alertSend{Name: name, State: a.Deliveries[id]})
		}
		d.Alerts = append(d.Alerts, row)
	}
	if f.AgentID != "" {
		if a, err := s.st.GetAgent(ctx, f.AgentID); err == nil {
			d.Host = hostLabel(a)
		}
	}
	d.Flash = q.Get("flash")
	s.ui.Render(w, http.StatusOK, "alerts", "", d)
}

// --- alert settings ---

type alertSettingsData struct {
	page
	Of         alertOwner
	Tenants    []ownRow // with several
	C          *alertSettings
	Channels   []channelRow
	Rules      []ruleRow
	DefaultURL string
	ServerTZ   string
	Days       []string
	Unrouted   []string // alert types that go to no channel
	Backup     string   // how MiniRMM's own backups are doing
}

type channelRow struct {
	*channel
	Target string
	Used   int // rules that use it
}

type ruleRow struct {
	*rule
	N         int
	Types     string
	AppliesTo string
	Channels  string
	Last      bool
}

func (s *Server) alertSettingsPage(w http.ResponseWriter, r *http.Request, code int, c *alertSettings, errMsg string) {
	ctx := r.Context()
	if c == nil {
		if c = s.alertSettingsFor(w, r); c == nil {
			return
		}
	}
	d := alertSettingsData{
		page:     s.alertPage(r, c.owner),
		Of:       alertOwner{c.owner},
		C:        c,
		ServerTZ: time.Local.String(),
		Days:     []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"},
	}
	d.DefaultURL = s.dashboardURL(&alertSettings{})
	d.Unrouted = c.unrouted()
	raw, err := s.st.TenantSettings(ctx, alertSettingKey)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if l := sessionFrom(r).tenants; len(l) > 1 || len(raw) > 0 {
		for _, t := range l {
			_, own := raw[t.ID]
			d.Tenants = append(d.Tenants, ownRow{t.ID, t.Name, own})
		}
	}
	if d.Backup, err = s.backupLine(ctx, time.Now()); err != nil {
		s.pageError(w, r, err)
		return
	}
	groups, hosts := s.namesForRules(ctx)
	for i := range c.Channels {
		ch := &c.Channels[i]
		row := channelRow{channel: ch, Target: channelTarget(ch)}
		for _, ru := range c.Rules {
			if slices.Contains(ru.Channels, ch.ID) {
				row.Used++
			}
		}
		d.Channels = append(d.Channels, row)
	}
	for i := range c.Rules {
		ru := &c.Rules[i]
		d.Rules = append(d.Rules, ruleRow{rule: ru, N: i + 1, Types: ruleTypes(ru), AppliesTo: ruleScope(ru, groups, hosts),
			Channels: ruleChannels(c, ru), Last: i == len(c.Rules)-1})
	}
	d.Flash = r.URL.Query().Get("flash")
	d.Error = errMsg
	s.ui.Render(w, code, "alertsettings", "", d)
}

// namesForRules maps group IDs and agent IDs to names for rule summaries.
func (s *Server) namesForRules(ctx context.Context) (map[int64]string, map[string]string) {
	groups, hosts := map[int64]string{}, map[string]string{}
	if gs, err := s.st.ListGroups(ctx); err == nil {
		for _, g := range gs {
			groups[g.ID] = g.Name
		}
	}
	if as, err := s.st.ListAgents(ctx); err == nil {
		for _, a := range as {
			hosts[a.ID] = hostLabel(a)
		}
	}
	return groups, hosts
}

func ruleTypes(ru *rule) string {
	if len(ru.Types) == 0 {
		return "every alert"
	}
	var names []string
	for _, id := range ru.Types {
		if t, ok := alertTypeOf(id); ok {
			names = append(names, t.Name)
		}
	}
	return strings.Join(names, "; ")
}

func ruleScope(ru *rule, groups map[int64]string, hosts map[string]string) string {
	if !ru.filtered() {
		return "all hosts, and alerts not about a host"
	}
	var parts []string
	for _, g := range ru.Groups {
		n := groups[g]
		if n == "" {
			n = fmt.Sprintf("deleted group %d", g)
		}
		parts = append(parts, "group "+n)
	}
	for _, h := range ru.Hosts {
		n := hosts[h]
		if n == "" {
			n = h + " (deleted)"
		}
		parts = append(parts, n)
	}
	return strings.Join(parts, ", ")
}

func ruleChannels(c *alertSettings, ru *rule) string {
	var names []string
	for _, id := range ru.Channels {
		if ch := c.channel(id); ch != nil {
			n := ch.Name
			if !ch.Enabled {
				n += " (off)"
			}
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "no channel"
	}
	return strings.Join(names, ", ")
}

func (s *Server) handleAlertSettings(w http.ResponseWriter, r *http.Request) {
	s.alertSettingsPage(w, r, http.StatusOK, nil, "")
}

// editAlertSettings loads, changes and saves the alert settings under a
// lock, so two admins editing at once do not lose each other's changes.
func (s *Server) editAlertSettings(r *http.Request, f func(c *alertSettings) error) (*alertSettings, error) {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	ctx := r.Context()
	o, err := ownerOf(r)
	if err != nil {
		return nil, err
	}
	c, err := s.alertSettingsOf(ctx, o.Owner)
	if err != nil {
		return nil, err
	}
	if err := f(c); err != nil {
		return c, err
	}
	return c, s.saveAlertSettings(ctx, c)
}

// errForm is a validation error to show on the form.
// changeAlertSettings edits the settings after a fresh authenticator code,
// and tells the channels that got such alerts before the change: turning
// alerts off or away must not go unnoticed. A wrong code is an errForm.
func (s *Server) changeAlertSettings(r *http.Request, what string, f func(c *alertSettings) error) (*alertSettings, error) {
	ctx, si := r.Context(), sessionFrom(r)
	var before []byte
	c, err := s.editAlertSettings(r, func(c *alertSettings) error {
		var err error
		if before, err = json.Marshal(c); err != nil {
			return err
		}
		if err := f(c); err != nil {
			return err
		}
		problem, err := s.freshCode(r) // last, so a typo elsewhere doesn't use up the code
		if err != nil {
			return err
		}
		if problem != "" {
			_ = s.st.Audit(ctx, si.Username, what+".refused", r.PathValue("id"), "wrong code", remoteIP(r))
			return errForm{problem}
		}
		return nil
	})
	if err != nil {
		return c, err
	}
	if after, err := json.Marshal(c); err == nil && !bytes.Equal(before, after) {
		old := &alertSettings{}
		if err := json.Unmarshal(before, old); err != nil {
			return c, err
		}
		if c.owner != 0 { // the server's channels tell of it, and they aren't changed
			s.adminChanged(r, "/audit", "Alert settings of a tenant changed by "+si.Username, si.Username+" changed where or when "+s.tenantName(ctx, c.owner)+"'s alerts are sent, from "+remoteIP(r)+". The audit log has the details.")
			return c, nil
		}
		s.tellBefore(ctx, old, si.Username, remoteIP(r))
	}
	return c, nil
}

// tellBefore sends the alert about changed alert settings at once, by the
// settings from before the change. The alert worker, which knows only the
// new ones, retries what fails.
func (s *Server) tellBefore(ctx context.Context, old *alertSettings, user, ip string) {
	now := time.Now()
	t, _ := alertTypeOf(alertAdminChange)
	a := &store.Alert{Type: alertAdminChange, Key: fmt.Sprint(now.UnixNano()), Title: "Alert settings changed by " + user,
		Body:     user + " changed where or when alerts are sent, from " + ip + ". The audit log has the details. If this wasn't expected, someone may be using an admin's session.",
		Priority: t.Priority, State: store.AlertPending, CreatedAt: now, DueAt: now.Add(2 * time.Minute),
		URL: strings.TrimRight(s.dashboardURL(old), "/") + "/audit", Deliveries: map[string]string{}}
	for _, id := range old.targets(a.Type, "", 0, a.Priority) {
		a.Deliveries[id] = store.DeliveryPending
	}
	if len(a.Deliveries) == 0 {
		a.State = store.AlertLogged
	}
	if err := s.st.InsertAlert(serverWork(ctx), a); err != nil {
		s.log.Error("alert", "type", a.Type, "err", err) // still try to send it
	}
	if a.State == store.AlertLogged {
		return
	}
	msg := s.alertMessage(ctx, a)
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type result struct {
		id  string
		err error
	}
	results := make(chan result, len(a.Deliveries))
	n := len(a.Deliveries)
	for id := range a.Deliveries {
		go func() {
			err := errors.New("sending failed")
			defer func() { results <- result{id, err} }()
			s.safely("alert about alert settings", func() {
				var snd notify.Sender
				if snd, err = s.sender(old.channel(id)); err == nil {
					err = snd.Send(sctx, msg)
				}
			})
		}()
	}
	var errs []string
	for range n {
		if r := <-results; r.err != nil {
			errs = append(errs, r.err.Error())
		} else {
			a.Deliveries[r.id] = store.DeliverySent
		}
	}
	a.Attempts, a.LastError = 1, strings.Join(errs, "; ")
	if len(errs) == 0 {
		a.State, a.SentAt = store.AlertSent, now
	} else {
		s.log.Warn("alert delivery", "alert", a.ID, "type", a.Type, "err", a.LastError)
	}
	if err := s.st.SaveDelivery(ctx, a); err != nil {
		s.log.Error("alert", "type", a.Type, "err", err)
	}
}

type errForm struct{ msg string }

func (e errForm) Error() string { return e.msg }

// handleSaveAlertSettings stores the general settings (quiet hours,
// grouping, reports, links).
func (s *Server) handleSaveAlertSettings(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	c, err := s.changeAlertSettings(r, "settings.alerts", func(c *alertSettings) error { return parseGeneralAlertSettings(r, c) })
	var fe errForm
	switch {
	case errors.As(err, &fe):
		s.alertSettingsPage(w, r, http.StatusBadRequest, c, fe.msg)
		return
	case errors.Is(err, store.ErrNotFound): // a tenant without settings of its own
		s.notFound(w, r)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	s.log.Info("alert settings changed", "by", si.Username)
	_ = s.st.Audit(ctx, si.Username, "settings.alerts", "", fmt.Sprintf("quiet=%t dedup=%dm weekly=%t backup=%dd", c.QuietEnabled, c.DedupMinutes, c.WeeklyEnabled, c.BackupDays), remoteIP(r))
	redirectFlash(w, r, alertBack(r), "Saved.")
}

func parseGeneralAlertSettings(r *http.Request, c *alertSettings) error {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	on := func(k string) bool { return r.PostFormValue(k) == "on" }
	c.QuietEnabled = on("quiet_enabled")
	c.QuietStart, c.QuietEnd, c.TimeZone = v("quiet_start"), v("quiet_end"), v("time_zone")
	c.DedupMinutes, _ = strconv.Atoi(v("dedup_minutes"))
	c.RebootDays, _ = strconv.Atoi(v("reboot_days"))
	if r.PostForm.Has("backup_days") {
		n, err := strconv.Atoi(v("backup_days"))
		if err != nil || n < 0 || n > 365 {
			return errForm{"MiniRMM's own backup: a number of days from 0 to 365"}
		}
		c.BackupDays = n
	}
	c.WeeklyEnabled = on("weekly_enabled")
	c.WeeklyDay, _ = strconv.Atoi(v("weekly_day"))
	c.WeeklyHour, _ = strconv.Atoi(v("weekly_hour"))
	c.DashboardURL = strings.TrimRight(v("dashboard_url"), "/")
	if _, err := parseHHMM(c.QuietStart); err != nil {
		return errForm{"quiet hours: " + err.Error()}
	}
	if _, err := parseHHMM(c.QuietEnd); err != nil {
		return errForm{"quiet hours: " + err.Error()}
	}
	if c.TimeZone != "" {
		if _, err := time.LoadLocation(c.TimeZone); err != nil {
			return errForm{fmt.Sprintf("unknown time zone %q", c.TimeZone)}
		}
	}
	if c.DedupMinutes < 1 || c.DedupMinutes > 24*60 {
		return errForm{"the grouping window must be 1 to 1440 minutes"}
	}
	if c.RebootDays < 1 || c.RebootDays > 365 {
		return errForm{"reboot pending days must be 1 to 365"}
	}
	if c.WeeklyDay < 0 || c.WeeklyDay > 6 || c.WeeklyHour < 0 || c.WeeklyHour > 23 {
		return errForm{"pick a day and an hour for the weekly report"}
	}
	if c.DashboardURL != "" {
		u, err := url.Parse(c.DashboardURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errForm{"the dashboard URL must be an https URL such as https://rmm.example.lan:8443"}
		}
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// --- channels ---

type channelData struct {
	page
	Of        alertOwner
	Ch        *channel
	New       bool
	EmailTo   string
	HasToken  bool
	HasPass   bool
	HasURL    bool
	HasSecret bool
	HasAuth   bool
}

func (s *Server) channelPage(w http.ResponseWriter, r *http.Request, code int, owner int64, ch *channel, isNew bool, errMsg string) {
	d := channelData{page: s.alertPage(r, owner), Of: alertOwner{owner}, Ch: ch, New: isNew}
	switch {
	case ch.Ntfy != nil:
		d.HasToken = ch.Ntfy.Token != ""
	case ch.Email != nil:
		d.HasPass, d.EmailTo = ch.Email.Password != "", strings.Join(ch.Email.To, ", ")
	case ch.Webhook != nil:
		d.HasURL, d.HasSecret, d.HasAuth = ch.Webhook.URL != "", ch.Webhook.Secret != "", ch.Webhook.Auth != ""
	}
	d.Error = errMsg
	d.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, code, "alertchannel", "", d)
}

func newChannel(kind string) *channel {
	ch := &channel{Kind: kind, Enabled: true}
	switch kind {
	case kindNtfy:
		ch.Name, ch.Ntfy = "ntfy", &ntfySettings{Server: "https://ntfy.sh"}
	case kindEmail:
		ch.Name, ch.Email = "Email", &emailSettings{Port: 587, Security: notify.SecuritySTARTTLS}
	case kindWebhook:
		ch.Name, ch.Webhook = "Webhook", &webhookSettings{Format: notify.FormatJSON}
	default:
		return nil
	}
	return ch
}

func (s *Server) handleNewChannel(w http.ResponseWriter, r *http.Request) {
	ch := newChannel(r.URL.Query().Get("kind"))
	if ch == nil { // pick one on the settings page
		http.Redirect(w, r, alertBack(r), http.StatusSeeOther)
		return
	}
	if c := s.alertSettingsFor(w, r); c != nil {
		s.channelPage(w, r, http.StatusOK, c.owner, ch, true, "")
	}
}

func (s *Server) handleChannel(w http.ResponseWriter, r *http.Request) {
	c := s.alertSettingsFor(w, r)
	if c == nil {
		return
	}
	ch := c.channel(r.PathValue("id"))
	if ch == nil {
		s.notFound(w, r)
		return
	}
	s.channelPage(w, r, http.StatusOK, c.owner, ch, false, "")
}

// handleSaveChannel creates (POST /settings/alerts/channels) or updates
// (POST /settings/alerts/channels/{id}) a channel. Empty secret fields keep
// the stored secret; the "clear" boxes remove it.
func (s *Server) handleSaveChannel(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	id := r.PathValue("id")
	isNew := id == ""
	var form *channel
	var changed []string
	c, err := s.changeAlertSettings(r, "settings.alerts.channel", func(c *alertSettings) error {
		var ch *channel
		if isNew {
			ch = newChannel(r.PostFormValue("kind"))
			if ch == nil {
				return errForm{"unknown channel kind"}
			}
			ch.ID = strings.ToLower(store.NewID())[:12]
		} else {
			old := c.channel(id)
			if old == nil {
				return store.ErrNotFound
			}
			cp := *old
			ch = &cp
		}
		form = ch
		var err error
		changed, err = s.parseChannel(r, c, ch)
		if err != nil {
			return err
		}
		if isNew {
			c.Channels = append(c.Channels, *ch)
		} else {
			*c.channel(id) = *ch
		}
		return nil
	})
	var fe errForm
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.As(err, &fe):
		s.channelPage(w, r, http.StatusBadRequest, c.owner, form, isNew, fe.msg)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	action := "settings.alerts.channel-edit"
	if isNew {
		action = "settings.alerts.channel-add"
	}
	detail := fmt.Sprintf("name=%q kind=%s enabled=%t", form.Name, form.Kind, form.Enabled)
	if len(changed) > 0 {
		detail += " " + strings.Join(changed, " ")
	}
	_ = s.st.Audit(ctx, si.Username, action, form.ID, detail, remoteIP(r))
	msg := "Channel saved."
	if isNew {
		msg = "Channel added. Add it to a rule below so alerts reach it."
	}
	if s.sendsSecretInClear(form) {
		msg += " Its password travels over plain http, readable for anyone on the way: use an https address if there is one."
	}
	redirectFlash(w, r, alertBack(r), msg)
}

// sendsSecretInClear reports whether a channel sends a token over http to
// another machine.
func (s *Server) sendsSecretInClear(ch *channel) bool {
	to := ""
	switch {
	case ch.Ntfy != nil && ch.Ntfy.Token != "":
		to = ch.Ntfy.Server
	case ch.Webhook != nil && ch.Webhook.Auth != "":
		to, _ = s.open(ch.ID, "url", ch.Webhook.URL)
	}
	u, err := url.Parse(to)
	if err != nil || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())
}

// parseChannel reads the channel form into ch and validates it.
func (s *Server) parseChannel(r *http.Request, c *alertSettings, ch *channel) ([]string, error) {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	on := func(k string) bool { return r.PostFormValue(k) == "on" }
	var changed []string
	ch.Name = oneLineForm(v("name"))
	ch.Enabled = on("enabled")
	if ch.Name == "" || len(ch.Name) > 64 {
		return nil, errForm{"give the channel a name of up to 64 characters"}
	}
	for _, o := range c.Channels {
		if o.ID != ch.ID && strings.EqualFold(o.Name, ch.Name) {
			return nil, errForm{"another channel is already called " + ch.Name}
		}
	}
	// secret handles one sealed field: a new value replaces it, the clear
	// box removes it.
	secret := func(field, formKey string, cur *string, raw bool) error {
		val := v(formKey)
		if raw {
			val = r.PostFormValue(formKey)
		}
		switch {
		case val != "":
			sealed, err := s.box.Seal(val, sealAAD(ch.ID, field))
			if err != nil {
				return err
			}
			*cur = sealed
			changed = append(changed, field+"=changed")
		case on(formKey+"_clear") && *cur != "":
			*cur = ""
			changed = append(changed, field+"=cleared")
		}
		return nil
	}
	switch ch.Kind {
	case kindNtfy:
		n := *ch.Ntfy
		oldServer, oldToken := n.Server, n.Token
		n.Server, n.Topic = v("ntfy_server"), v("ntfy_topic")
		if err := secret("token", "ntfy_token", &n.Token, false); err != nil {
			return nil, err
		}
		srv, err := notify.CheckNtfy(n.Server, n.Topic)
		if err != nil {
			ch.Ntfy = &n
			return nil, errForm{err.Error()}
		}
		n.Server = srv
		if srv != oldServer && oldToken != "" && n.Token == oldToken {
			ch.Ntfy = &n
			return nil, reenter("access token")
		}
		n.Enabled = ch.Enabled
		ch.Ntfy = &n
	case kindEmail:
		e := *ch.Email
		old := e
		e.Host, e.Security, e.Username, e.From = v("email_host"), v("email_security"), v("email_username"), v("email_from")
		e.Port, _ = strconv.Atoi(v("email_port"))
		to := v("email_to")
		e.To = splitList(to)
		if err := secret("password", "email_password", &e.Password, true); err != nil {
			return nil, err
		}
		list, err := notify.CheckEmail(e.Host, e.Port, e.Security, e.From, to)
		if err != nil {
			ch.Email = &e
			return nil, errForm{err.Error()}
		}
		e.To = list
		if (e.Host != old.Host || e.Port != old.Port || e.Security != old.Security) && old.Password != "" && e.Password == old.Password {
			ch.Email = &e
			return nil, reenter("password")
		}
		e.Enabled = ch.Enabled
		ch.Email = &e
	case kindWebhook:
		wh := *ch.Webhook
		old := wh
		wh.Format = v("webhook_format")
		if u := v("webhook_url"); u != "" {
			if err := notify.CheckWebhook(u, wh.Format); err != nil {
				ch.Webhook = &wh
				return nil, errForm{err.Error()}
			}
			if err := secret("url", "webhook_url", &wh.URL, false); err != nil {
				return nil, err
			}
			wh.Hint = notify.URLHint(u)
		} else if wh.URL == "" {
			ch.Webhook = &wh
			return nil, errForm{"enter the webhook URL"}
		} else if err := notify.CheckWebhook("https://stored.invalid/", wh.Format); err != nil {
			ch.Webhook = &wh
			return nil, errForm{err.Error()}
		}
		if err := secret("secret", "webhook_secret", &wh.Secret, true); err != nil {
			return nil, err
		}
		if err := secret("auth", "webhook_auth", &wh.Auth, true); err != nil {
			return nil, err
		}
		if strings.ContainsAny(r.PostFormValue("webhook_auth"), "\r\n") {
			ch.Webhook = &wh
			return nil, errForm{"the Authorization header value must be one line"}
		}
		if wh.URL != old.URL && old.Auth != "" && wh.Auth == old.Auth {
			was, err := s.box.Open(old.URL, sealAAD(ch.ID, "url"))
			if err != nil || !sameSite(was, v("webhook_url")) {
				ch.Webhook = &wh
				return nil, reenter("Authorization header")
			}
		}
		ch.Webhook = &wh
	}
	return changed, nil
}

// reenter: a stored secret goes only to the address it was entered for.
func reenter(what string) error {
	return errForm{"the address changed: enter the " + what + " again (or clear it), so the stored one can't be sent to another address"}
}

// sameSite reports whether two URLs have the same scheme and host.
func sameSite(a, b string) bool {
	x, err1 := url.Parse(a)
	y, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && x.Scheme == y.Scheme && strings.EqualFold(x.Host, y.Host)
}

// oneLineForm trims a single-line form value and drops control characters.
func oneLineForm(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }), " ")
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	id := r.PathValue("id")
	var name string
	_, err := s.changeAlertSettings(r, "settings.alerts.channel", func(c *alertSettings) error {
		ch := c.channel(id)
		if ch == nil {
			return store.ErrNotFound
		}
		name = ch.Name
		c.Channels = slices.DeleteFunc(c.Channels, func(x channel) bool { return x.ID == id })
		for i := range c.Rules {
			c.Rules[i].Channels = slices.DeleteFunc(c.Rules[i].Channels, func(x string) bool { return x == id })
		}
		return nil
	})
	var fe errForm
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if errors.As(err, &fe) {
		redirectFlash(w, r, alertBack(r), "Not deleted. "+fe.msg)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), si.Username, "settings.alerts.channel-delete", id, fmt.Sprintf("name=%q", name), remoteIP(r))
	redirectFlash(w, r, alertBack(r), "Channel "+name+" deleted; rules no longer use it.")
}

// handleTestChannel sends a test message through one channel right away
// (turned on or not), using its saved settings, and shows the result.
// POST /settings/alerts/channels/{id}/test, or the older
// POST /settings/alerts/test with channel=<id>.
func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	id := r.PathValue("id")
	if id == "" {
		id = r.PostFormValue("channel")
	}
	c := s.alertSettingsFor(w, r)
	if c == nil {
		return
	}
	ch := c.channel(id)
	if ch == nil {
		http.Error(w, "unknown channel", http.StatusBadRequest)
		return
	}
	snd, err := s.sender(ch)
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		err = snd.Send(sctx, notify.Message{
			Title:    "MiniRMM test alert",
			Body:     fmt.Sprintf("This is a test from MiniRMM, sent by %s at %s. If you can read this, the %s channel works.", si.Username, time.Now().Format(time.RFC1123), ch.Name),
			Priority: notify.PriorityDefault,
			URL:      strings.TrimRight(s.dashboardURL(c), "/") + "/alerts",
			Type:     alertTest, TypeName: "Test", Count: 1, Time: time.Now(), Test: true,
		})
		cancel()
	}
	result := "ok"
	if err != nil {
		result = "failed: " + err.Error()
	}
	_ = s.st.Audit(ctx, si.Username, "alerts.test", ch.ID, fmt.Sprintf("channel=%q %s", ch.Name, result), remoteIP(r))
	if err != nil {
		s.alertSettingsPage(w, r, http.StatusOK, nil, "Test message to "+ch.Name+" failed: "+err.Error())
		return
	}
	redirectFlash(w, r, alertBack(r), "Test message sent to "+ch.Name+". Check that it arrived.")
}

// --- rules ---

type ruleData struct {
	page
	Of       alertOwner
	R        *rule
	New      bool
	AllTypes bool
	Types    []checkItem
	Groups   []checkItem
	Hosts    []checkItem
	Channels []checkItem
}

type checkItem struct {
	Value   string
	Label   string
	Note    string
	Checked bool
}

func (s *Server) rulePage(w http.ResponseWriter, r *http.Request, code int, c *alertSettings, ru *rule, isNew bool, errMsg string) {
	ctx := r.Context()
	d := ruleData{page: s.alertPage(r, c.owner), Of: alertOwner{c.owner}, R: ru, New: isNew, AllTypes: len(ru.Types) == 0}
	for _, t := range alertTypes {
		d.Types = append(d.Types, checkItem{Value: t.ID, Label: t.Name, Note: t.Priority, Checked: slices.Contains(ru.Types, t.ID)})
	}
	if gs, err := s.st.ListGroups(ctx); err == nil {
		for _, g := range gs {
			if !c.covers(g.Tenant) {
				continue
			}
			d.Groups = append(d.Groups, checkItem{Value: strconv.FormatInt(g.ID, 10), Label: d.Label(g.Name, g.Tenant), Note: fmt.Sprintf("%d hosts", g.Hosts),
				Checked: slices.Contains(ru.Groups, g.ID)})
		}
	}
	if as, err := s.st.ListAgents(ctx); err == nil {
		for _, a := range as {
			if a.Revoked() && !slices.Contains(ru.Hosts, a.ID) || !c.covers(a.Tenant) {
				continue
			}
			d.Hosts = append(d.Hosts, checkItem{Value: a.ID, Label: d.Label(hostLabel(a), a.Tenant), Note: a.GroupName, Checked: slices.Contains(ru.Hosts, a.ID)})
		}
	}
	for _, ch := range c.Channels {
		note := ch.Kind
		if !ch.Enabled {
			note += ", off"
		}
		d.Channels = append(d.Channels, checkItem{Value: ch.ID, Label: ch.Name, Note: note, Checked: slices.Contains(ru.Channels, ch.ID)})
	}
	d.Error = errMsg
	s.ui.Render(w, code, "alertrule", "", d)
}

func (s *Server) handleRule(w http.ResponseWriter, r *http.Request) {
	c := s.alertSettingsFor(w, r)
	if c == nil {
		return
	}
	id := r.PathValue("id")
	if id == "" {
		s.rulePage(w, r, http.StatusOK, c, &rule{Enabled: true}, true, "")
		return
	}
	_, ru := c.rule(id)
	if ru == nil {
		s.notFound(w, r)
		return
	}
	s.rulePage(w, r, http.StatusOK, c, ru, false, "")
}

func (s *Server) handleSaveRule(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	ctx := r.Context()
	id := r.PathValue("id")
	isNew := id == ""
	ru := &rule{}
	c, err := s.changeAlertSettings(r, "settings.alerts.rule", func(c *alertSettings) error {
		if isNew {
			ru.ID = strings.ToLower(store.NewID())[:12]
		} else if _, old := c.rule(id); old == nil {
			return store.ErrNotFound
		} else {
			ru.ID = old.ID
		}
		if err := s.parseRule(r, c, ru); err != nil {
			return err
		}
		if isNew {
			c.Rules = append(c.Rules, *ru)
		} else {
			_, old := c.rule(id)
			*old = *ru
		}
		return nil
	})
	var fe errForm
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.As(err, &fe):
		s.rulePage(w, r, http.StatusBadRequest, c, ru, isNew, fe.msg)
		return
	case err != nil:
		s.pageError(w, r, err)
		return
	}
	action := "settings.alerts.rule-edit"
	if isNew {
		action = "settings.alerts.rule-add"
	}
	_ = s.st.Audit(ctx, si.Username, action, ru.ID, fmt.Sprintf("enabled=%t types=%s groups=%v hosts=%v channels=%s",
		ru.Enabled, strings.Join(ru.Types, ","), ru.Groups, ru.Hosts, strings.Join(ru.Channels, ",")), remoteIP(r))
	redirectFlash(w, r, alertBack(r), "Rule saved.")
}

// parseRule reads the rule form; every ID must exist.
func (s *Server) parseRule(r *http.Request, c *alertSettings, ru *rule) error {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		return errForm{"bad form"}
	}
	f := r.PostForm
	ru.Enabled = f.Get("enabled") == "on"
	ru.Types, ru.Groups, ru.Hosts, ru.Channels = nil, nil, nil, nil
	if f.Get("all_types") != "on" {
		for _, t := range f["type"] {
			if _, ok := alertTypeOf(t); ok && t != alertTest && routeID(t) == t && !slices.Contains(ru.Types, t) {
				ru.Types = append(ru.Types, t)
			}
		}
		if len(ru.Types) == 0 {
			return errForm{"pick the alert types (or every alert)"}
		}
	}
	for _, g := range f["group"] {
		id, err := strconv.ParseInt(g, 10, 64)
		if err != nil {
			return errForm{"unknown group"}
		}
		if g, err := s.st.GetGroup(ctx, id); err != nil || !c.covers(g.Tenant) {
			return errForm{"unknown group"}
		}
		if !slices.Contains(ru.Groups, id) {
			ru.Groups = append(ru.Groups, id)
		}
	}
	for _, h := range f["host"] {
		if !validID(h) {
			return errForm{"unknown host"}
		}
		if a, err := s.st.GetAgent(ctx, h); err != nil || !c.covers(a.Tenant) {
			return errForm{"unknown host"}
		}
		if !slices.Contains(ru.Hosts, h) {
			ru.Hosts = append(ru.Hosts, h)
		}
	}
	for _, ch := range f["channel"] {
		if c.channel(ch) == nil {
			return errForm{"unknown channel"}
		}
		if !slices.Contains(ru.Channels, ch) {
			ru.Channels = append(ru.Channels, ch)
		}
	}
	if len(ru.Channels) == 0 {
		return errForm{"pick at least one channel"}
	}
	return nil
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	id := r.PathValue("id")
	_, err := s.changeAlertSettings(r, "settings.alerts.rule", func(c *alertSettings) error {
		i, _ := c.rule(id)
		if i < 0 {
			return store.ErrNotFound
		}
		c.Rules = slices.Delete(c.Rules, i, i+1)
		return nil
	})
	var fe errForm
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if errors.As(err, &fe) {
		redirectFlash(w, r, alertBack(r), "Not deleted. "+fe.msg)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(r.Context(), si.Username, "settings.alerts.rule-delete", id, "", remoteIP(r))
	redirectFlash(w, r, alertBack(r), "Rule deleted.")
}

// handleMoveRule moves a rule up or down; order is only for reading, since
// every matching rule fires.
func (s *Server) handleMoveRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	up := r.PostFormValue("dir") == "up"
	_, err := s.editAlertSettings(r, func(c *alertSettings) error {
		i, _ := c.rule(id)
		if i < 0 {
			return store.ErrNotFound
		}
		j := i + 1
		if up {
			j = i - 1
		}
		if j >= 0 && j < len(c.Rules) {
			c.Rules[i], c.Rules[j] = c.Rules[j], c.Rules[i]
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	http.Redirect(w, r, alertBack(r)+"#rules", http.StatusSeeOther)
}
