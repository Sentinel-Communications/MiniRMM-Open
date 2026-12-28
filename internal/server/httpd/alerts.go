package httpd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// --- alert types ---

// Alert type IDs. The ones marked "later" are listed in settings so routing
// can be set up now, but nothing raises them until their milestone.
const (
	alertPatchFailed     = "patch-failed"
	alertRunStopped      = "run-stopped"
	alertNodeRunStopped  = "node-run-stopped"
	alertOffline         = "agent-offline"
	alertOnline          = "agent-online" // "back online"; routed like agent-offline
	alertSnapshotFailed  = "snapshot-failed"
	alertCertExpiring    = "cert-expiring"
	alertCertExpired     = "cert-expired"
	alertRebootPending   = "reboot-pending"
	alertSecurityUpdates = "security-updates"
	alertApproval        = "approval-waiting"
	alertUpdateFailed    = "agent-update-failed"
	alertUpdateRequired  = "agent-update-required"
	alertRunSummary      = "run-summary"
	alertWeekly          = "weekly-report"
	alertTest            = "test"
	alertRelupFailed     = "release-upgrade-failed"
	alertRelupDone       = "release-upgrade-finished"
	alertWUConflict      = "windows-update-conflict"
	alertDeviceDown      = "device-down"
	alertDeviceUp        = "device-up" // routed like device-down
	alertDeviceUPS       = "device-ups"
	alertDeviceUPSOK     = "device-ups-ok" // routed like device-ups
	alertDeviceProblem   = "device-problem"
	alertDeviceOK        = "device-ok" // routed like device-problem
	alertDeviceRestarted = "device-restarted"
	alertConsoleOpened   = "console-opened"
	alertConsoleSettings = "console-settings"
	alertHostHealth      = "host-health"
	alertHostHealthOK    = "host-health-ok" // routed like host-health
	alertScriptRun       = "script-run"
	alertScriptSettings  = "script-settings"
	alertAdminChange     = "admin-change"
	alertVuln            = "vuln-exploited"
	alertBackupFailed    = "backup-failed"
	alertBackupOK        = "backup-ok" // routed like backup-failed
)

type alertType struct {
	ID       string
	Name     string
	Priority string
	Ntfy     bool // default routing
	Email    bool
	Later    bool // not raised yet
}

// alertTypes is the plan's table, in its order.
var alertTypes = []alertType{
	{alertPatchFailed, "Patch job failed", notify.PriorityUrgent, true, true, false},
	{alertRunStopped, "Patch window stopped at failure threshold", notify.PriorityUrgent, true, true, false},
	{alertNodeRunStopped, "Rolling node run stopped", notify.PriorityUrgent, true, true, false},
	{alertOffline, "Agent offline (and back online)", notify.PriorityHigh, true, false, false},
	{alertSnapshotFailed, "Snapshot failed", notify.PriorityHigh, true, true, false},
	{alertCertExpiring, "Certificate expiring within 14 days", notify.PriorityHigh, true, true, false},
	{alertCertExpired, "Agent certificate expired, re-enrollment needed", notify.PriorityHigh, true, true, false},
	{alertRebootPending, "Reboot pending longer than N days", notify.PriorityDefault, true, false, false},
	{alertSecurityUpdates, "New security updates pending", notify.PriorityDefault, true, false, false},
	{alertApproval, "Patches waiting for approval", notify.PriorityDefault, true, false, false},
	{alertUpdateFailed, "Agent update failed or rolled back", notify.PriorityUrgent, true, true, false},
	{alertUpdateRequired, "Agent update required (old protocol)", notify.PriorityDefault, true, false, false},
	{alertRelupFailed, "Release upgrade failed", notify.PriorityUrgent, true, true, false},
	{alertRelupDone, "Release upgrade finished", notify.PriorityDefault, true, true, false},
	{alertWUConflict, "Windows Update settings overridden (Group Policy)", notify.PriorityDefault, true, false, false},
	{alertDeviceDown, "Device down (and back up)", notify.PriorityHigh, true, false, false},
	{alertDeviceUPS, "UPS on battery or battery low (and over)", notify.PriorityUrgent, true, true, false},
	{alertDeviceProblem, "Device limit crossed, port down or SNMP silent (and resolved)", notify.PriorityHigh, true, false, false},
	{alertDeviceRestarted, "Device restarted", notify.PriorityDefault, true, false, false},
	{alertConsoleOpened, "Remote console opened", notify.PriorityHigh, true, false, false},
	{alertConsoleSettings, "Remote console settings changed", notify.PriorityHigh, true, true, false},
	{alertHostHealth, "Host limit crossed, service failed or disk failing (and resolved)", notify.PriorityHigh, true, false, false},
	{alertScriptRun, "Script run started", notify.PriorityHigh, true, false, false},
	{alertScriptSettings, "Script settings changed", notify.PriorityHigh, true, true, false},
	{alertVuln, "Vulnerability known to be exploited found on a host", notify.PriorityHigh, true, true, false},
	{alertAdminChange, "Admin account, tunnel, transport or alert settings changed", notify.PriorityHigh, true, true, false},
	{alertBackupFailed, "MiniRMM's own backup failed or didn't run (and works again)", notify.PriorityHigh, true, true, false},
	{alertRunSummary, "Patch window summary", notify.PriorityLow, false, true, false},
	{alertWeekly, "Weekly report", notify.PriorityNone, false, true, false},
}

func alertTypeOf(id string) (alertType, bool) {
	if route := routeID(id); route != id { // an all-clear
		t, _ := alertTypeOf(route)
		t.ID, t.Priority = id, notify.PriorityDefault
		return t, true
	}
	switch id {
	case alertTest:
		return alertType{ID: alertTest, Name: "Test", Priority: notify.PriorityDefault, Ntfy: true, Email: true}, true
	}
	for _, t := range alertTypes {
		if t.ID == id {
			return t, true
		}
	}
	return alertType{}, false
}

// routeID is the type whose routing applies.
func routeID(typ string) string {
	switch typ {
	case alertOnline:
		return alertOffline
	case alertDeviceUp:
		return alertDeviceDown
	case alertDeviceUPSOK:
		return alertDeviceUPS
	case alertDeviceOK:
		return alertDeviceProblem
	case alertHostHealthOK:
		return alertHostHealth
	case alertBackupOK:
		return alertBackupFailed
	}
	return typ
}

// --- settings ---

const (
	alertSettingKey  = "alerts"
	smtpPasswordAAD  = "setting:alerts.smtp_password"
	ntfyTokenAAD     = "setting:alerts.ntfy_token"
	maxSendAttempts  = 5
	alertsKeptFor    = 90 * 24 * time.Hour
	certWarnBefore   = 14 * 24 * time.Hour
	defaultDedupMins = 60
)

type alertRoute struct {
	Ntfy  bool `json:"ntfy"`
	Email bool `json:"email"`
}

type ntfySettings struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Topic   string `json:"topic"`
	Token   string `json:"token_sealed,omitempty"`
}

type emailSettings struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"`
	Username string   `json:"username"`
	Password string   `json:"password_sealed,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// alertSettings is the "alerts" setting (JSON in the settings table).
// Secrets are sealed with secret.key.
type alertSettings struct {
	// Version 2: channels and rules (the notification manager). Before
	// that, one ntfy and one email channel with per-type routes; those
	// fields are read once, by upgradeLegacy. Version 3: rules know
	// backup-failed.
	Version  int       `json:"version,omitempty"`
	Channels []channel `json:"channels,omitempty"`
	Rules    []rule    `json:"rules,omitempty"`

	Ntfy   *ntfySettings         `json:"ntfy,omitempty"`
	Email  *emailSettings        `json:"email,omitempty"`
	Routes map[string]alertRoute `json:"routes,omitempty"` // missing type: the default

	QuietEnabled bool   `json:"quiet_enabled"`
	QuietStart   string `json:"quiet_start"` // HH:MM
	QuietEnd     string `json:"quiet_end"`
	TimeZone     string `json:"time_zone"` // '' = server time zone

	DedupMinutes  int    `json:"dedup_minutes"`
	RebootDays    int    `json:"reboot_days"`
	BackupDays    int    `json:"backup_days"` // how often MiniRMM's own backup should run; 0: don't check
	WeeklyEnabled bool   `json:"weekly_enabled"`
	WeeklyDay     int    `json:"weekly_day"`  // 0 = Sunday
	WeeklyHour    int    `json:"weekly_hour"` // 0-23 in TimeZone
	DashboardURL  string `json:"dashboard_url"`

	owner int64 // the tenant whose they are; 0: the server's (alertsets.go)
}

func defaultAlertSettings() *alertSettings {
	return &alertSettings{
		Email:         &emailSettings{Port: 587, Security: notify.SecuritySTARTTLS},
		Ntfy:          &ntfySettings{Server: "https://ntfy.sh"},
		QuietStart:    "22:00",
		QuietEnd:      "07:00",
		DedupMinutes:  defaultDedupMins,
		RebootDays:    7,
		BackupDays:    1,
		WeeklyEnabled: true,
		WeeklyDay:     1,
		WeeklyHour:    8,
	}
}

// alertSettings returns the server's.
func (s *Server) alertSettings(ctx context.Context) (*alertSettings, error) {
	c := defaultAlertSettings()
	raw, err := s.st.GetSetting(ctx, alertSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		c.upgradeLegacy()
		return c, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), c); err != nil {
		return nil, fmt.Errorf("alerts setting: %w", err)
	}
	c.upgradeLegacy()
	c.bound()
	return c, nil
}

func (c *alertSettings) bound() {
	if c.DedupMinutes <= 0 {
		c.DedupMinutes = defaultDedupMins
	}
	if c.RebootDays <= 0 {
		c.RebootDays = 7
	}
}

func (s *Server) saveAlertSettings(ctx context.Context, c *alertSettings) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if c.owner != 0 {
		return s.st.SetTenantSetting(ctx, c.owner, alertSettingKey, string(b))
	}
	return s.st.SetSetting(ctx, alertSettingKey, string(b))
}

func (c *alertSettings) location() *time.Location {
	if c.TimeZone != "" {
		if loc, err := time.LoadLocation(c.TimeZone); err == nil {
			return loc
		}
	}
	return time.Local
}

// quietUntil reports whether now is in quiet hours and when they end.
func (c *alertSettings) quietUntil(now time.Time) (time.Time, bool) {
	if !c.QuietEnabled {
		return time.Time{}, false
	}
	start, err1 := parseHHMM(c.QuietStart)
	end, err2 := parseHHMM(c.QuietEnd)
	if err1 != nil || err2 != nil || start == end {
		return time.Time{}, false
	}
	local := now.In(c.location())
	mins := local.Hour()*60 + local.Minute()
	day := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())
	at := func(d time.Time, m int) time.Time {
		return time.Date(d.Year(), d.Month(), d.Day(), m/60, m%60, 0, 0, d.Location())
	}
	if start < end { // same day, e.g. 12:00-14:00
		if mins >= start && mins < end {
			return at(day, end), true
		}
		return time.Time{}, false
	}
	// Past midnight, e.g. 22:00-07:00.
	switch {
	case mins >= start:
		return at(day.AddDate(0, 0, 1), end), true
	case mins < end:
		return at(day, end), true
	}
	return time.Time{}, false
}

func parseHHMM(v string) (int, error) {
	t, err := time.Parse("15:04", v)
	if err != nil {
		return 0, errors.New("times are HH:MM")
	}
	return t.Hour()*60 + t.Minute(), nil
}

// dashboardURL is the base for links in alerts.
func (s *Server) dashboardURL(c *alertSettings) string {
	if c.DashboardURL != "" {
		return c.DashboardURL
	}
	host := s.cfg.Hostname
	if len(s.cfg.DNSNames) > 0 {
		host = s.cfg.DNSNames[0]
	} else if len(s.cfg.IPs) > 0 {
		host = s.cfg.IPs[0]
	}
	_, port, err := net.SplitHostPort(s.cfg.AdminListen)
	if err != nil || port == "" || port == "0" {
		return "https://" + host
	}
	if port == "443" {
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}

// --- raising ---

// alertIn is an alert to raise.
type alertIn struct {
	Type    string
	Key     string // what it is about; repeats with the same type and key are grouped
	AgentID string
	Title   string
	Body    string
	HTML    string
	Path    string // dashboard path for the link, e.g. /hosts/<id>
	// GroupID: the group the alert is about when it has no host (a patch
	// run); otherwise the host's group is used. For routing rules.
	GroupID int64
	// Tenant, if no host, group or device says it. 0: the alert is about the
	// server itself.
	Tenant int64
	// Once: raise only if this type and key were never raised (a
	// certificate serial, a run, a week).
	Once bool
}

// raise records an alert and wakes the sender. Repeats of the same type and
// key within the grouping window become one follow-up message, sent when the
// window ends, with a count. Errors are logged, never returned: an alert
// that cannot be stored must not fail the operation that raised it.
func (s *Server) raise(ctx context.Context, in alertIn) {
	if err := s.raiseAt(ctx, in, time.Now()); err != nil && ctx.Err() == nil {
		s.log.Error("alert", "type", in.Type, "key", in.Key, "err", err)
	}
}

func (s *Server) raiseNow(ctx context.Context, now time.Time, in alertIn) {
	if err := s.raiseAt(ctx, in, now); err != nil && ctx.Err() == nil {
		s.log.Error("alert", "type", in.Type, "key", in.Key, "err", err)
	}
}

func (s *Server) raiseAt(ctx context.Context, in alertIn, now time.Time) error {
	ctx = serverWork(ctx) // who hears of it isn't the business of whose request it was
	t, ok := alertTypeOf(in.Type)
	if !ok {
		return fmt.Errorf("unknown alert type %q", in.Type)
	}
	sets, err := s.alertSets(ctx)
	if err != nil {
		return err
	}
	if in.Tenant == 0 {
		if in.Tenant, err = s.st.AlertTenant(ctx, in.AgentID, in.GroupID, in.Key); err != nil {
			return err
		}
	}
	c := sets.of(in.Tenant)
	in.Title = api.Clip(in.Title, 300)
	if len(in.Body) > 16<<10 {
		in.Body = api.Clip(in.Body, 16<<10) + "\n…"
	}
	// Read-then-write: one raise at a time, so two repeats arriving
	// together are still grouped.
	s.raiseMu.Lock()
	defer s.raiseMu.Unlock()
	latest, err := s.st.LatestAlert(ctx, in.Type, in.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if in.Once && latest != nil {
		return nil
	}
	window := time.Duration(c.DedupMinutes) * time.Minute
	a := &store.Alert{
		Type: in.Type, Key: in.Key, AgentID: in.AgentID, Title: in.Title, Body: in.Body, HTML: in.HTML,
		Priority: t.Priority, State: store.AlertPending, CreatedAt: now, DueAt: now, GroupID: s.alertGroup(ctx, in), Tenant: in.Tenant,
	}
	if in.Path != "" {
		a.URL = strings.TrimRight(s.dashboardURL(c), "/") + in.Path
	}
	// A logged alert went nowhere, so it does not hold back the next one.
	if latest != nil && !in.Once && latest.State != store.AlertLogged && now.Sub(latest.CreatedAt) < window {
		if latest.State == store.AlertPending {
			return s.st.GroupAlert(ctx, latest.ID, in.Title, in.Body, now)
		}
		// Already sent: the repeats wait for the end of the window.
		a.DueAt = latest.CreatedAt.Add(window)
	}
	a.Deliveries = map[string]string{}
	for _, id := range c.targets(in.Type, in.AgentID, a.GroupID, t.Priority) {
		a.Deliveries[id] = store.DeliveryPending
	}
	if len(a.Deliveries) == 0 {
		a.State = store.AlertLogged
	}
	if err := s.st.InsertAlert(ctx, a); err != nil {
		return err
	}
	s.log.Info("alert", "type", in.Type, "key", in.Key, "title", in.Title, "state", a.State, "due", a.DueAt)
	s.kickAlerts()
	return nil
}

// --- sending ---

// alertTick is how often the alert worker runs.
var alertTick = 15 * time.Second

func (s *Server) alertWorker(ctx context.Context) {
	t := time.NewTicker(alertTick)
	defer t.Stop()
	for check := true; ; {
		s.safely("alert worker", func() { s.alertPass(ctx, time.Now(), check) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check = true
		case <-s.alertKick:
			check = false // looking at every host again would take longer than sending
		}
	}
}

// AlertsOnce checks conditions (offline hosts, certificates, reboots, the
// weekly report) and sends what is due (tests call it).
func (s *Server) AlertsOnce(ctx context.Context, now time.Time) { s.alertPass(ctx, now, true) }

func (s *Server) alertPass(ctx context.Context, now time.Time, check bool) {
	s.alertMu.Lock()
	defer s.alertMu.Unlock()
	if check {
		if err := s.checkConditions(ctx, now); err != nil && ctx.Err() == nil {
			s.log.Error("alert checks", "err", err)
		}
	}
	if err := s.sendDue(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Error("alert sending", "err", err)
	}
}

// alertMessage builds the message for an alert, with what webhooks need
// to know about its host and group.
func (s *Server) alertMessage(ctx context.Context, a *store.Alert) notify.Message {
	m := notify.Message{Title: a.Title, Body: a.Body, HTML: a.HTML, Priority: a.Priority, URL: a.URL,
		AlertID: a.ID, Type: a.Type, Count: a.Count, Time: a.CreatedAt, HostID: a.AgentID, Test: a.Type == alertTest}
	if t, ok := alertTypeOf(a.Type); ok {
		m.TypeName = t.Name
	}
	if a.AgentID != "" {
		if ag, err := s.st.GetAgent(ctx, a.AgentID); err == nil {
			m.Host = hostLabel(ag)
		}
	}
	if a.GroupID > 0 {
		if g, err := s.st.GetGroup(ctx, a.GroupID); err == nil {
			m.Group = g.Name
		}
	}
	if a.Count > 1 {
		m.Title = fmt.Sprintf("%s (%d times)", a.Title, a.Count)
	}
	switch a.Priority {
	case notify.PriorityUrgent:
		m.Tags = []string{"rotating_light"}
	case notify.PriorityHigh:
		m.Tags = []string{"warning"}
	}
	if routeID(a.Type) != a.Type {
		m.Tags = []string{"white_check_mark"}
	}
	return m
}

// --- conditions ---

func (s *Server) checkConditions(ctx context.Context, now time.Time) error {
	sets, err := s.alertSets(ctx)
	if err != nil {
		return err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return err
	}
	states, err := s.st.AlertStates(ctx)
	if err != nil {
		return err
	}
	scans, err := s.st.ListScans(ctx)
	if err != nil {
		return err
	}
	// What is behind what, and who is being worked on: only when asked.
	look := sync.OnceValues(func() (*view, error) { return s.lookAt(ctx, now, sets, agents) })
	if err := s.checkOffline(ctx, now, agents, states, look); err != nil {
		return err
	}
	if err := s.checkHealth(ctx, now, agents, states, look); err != nil {
		return err
	}
	if err := s.checkBackup(ctx, now, sets.server, states); err != nil {
		return err
	}
	if l := s.layout.Load(); l != nil && time.Since(l.built) > time.Minute {
		s.layout.CompareAndSwap(l, nil) // nobody needs it now
	}
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		name := hostLabel(a)
		path := "/hosts/" + a.ID
		if !a.CertNotAfter.IsZero() && a.CertSerial != "" {
			switch left := a.CertNotAfter.Sub(now); {
			case left <= 0:
				s.raiseNow(ctx, now, alertIn{Type: alertCertExpired, Key: a.ID + ":" + a.CertSerial, AgentID: a.ID, Path: path, Once: true,
					Title: name + ": agent certificate expired",
					Body: fmt.Sprintf("The agent certificate of %s expired on %s. The agent cannot check in until it is enrolled again: run the install one-liner with a new token on the host.",
						name, a.CertNotAfter.Format(time.RFC1123))})
			case left <= certWarnBefore:
				s.raiseNow(ctx, now, alertIn{Type: alertCertExpiring, Key: a.ID + ":" + a.CertSerial, AgentID: a.ID, Path: path, Once: true,
					Title: fmt.Sprintf("%s: agent certificate expires in %d days", name, int(left.Hours()/24)),
					Body: fmt.Sprintf("The agent certificate of %s expires on %s. Agents renew theirs on their own well before this, so the agent has probably not been able to check in.",
						name, a.CertNotAfter.Format(time.RFC1123))})
			}
		}
		if sc := scans[a.ID]; sc != nil && sc.RebootRequired && !sc.RebootSince.IsZero() &&
			now.Sub(sc.RebootSince) >= time.Duration(sets.of(a.Tenant).RebootDays)*24*time.Hour {
			why := ""
			if len(sc.RebootReasons) > 0 {
				why = "\nReason: " + strings.Join(sc.RebootReasons, ", ")
			}
			s.raiseNow(ctx, now, alertIn{Type: alertRebootPending, Key: a.ID + ":" + strconv.FormatInt(sc.RebootSince.Unix(), 10), AgentID: a.ID, Path: path, Once: true,
				Title: fmt.Sprintf("%s: reboot pending for %d days", name, int(now.Sub(sc.RebootSince).Hours()/24)),
				Body:  fmt.Sprintf("%s has needed a reboot since %s.%s", name, sc.RebootSince.Format(time.RFC1123), why)})
		}
	}
	if cert := s.ca.ServerCert(); cert != nil {
		if left := cert.NotAfter.Sub(now); left <= certWarnBefore {
			s.raiseNow(ctx, now, alertIn{Type: alertCertExpiring, Key: "server:" + cert.SerialNumber.Text(16), Once: true,
				Title: fmt.Sprintf("MiniRMM server certificate expires in %d days", max(0, int(left.Hours()/24))),
				Body:  fmt.Sprintf("The server certificate expires on %s and has not been renewed. The server renews it on its own 30 days before; check the server log for \"server certificate renewal failed\".", cert.NotAfter.Format(time.RFC1123))})
		}
	}
	return s.weeklyReports(ctx, now, sets, agents, scans)
}

// weeklyReports raises the report of every tenant for which it is time.
func (s *Server) weeklyReports(ctx context.Context, now time.Time, sets *alertSets, agents []*store.Agent, scans map[string]*store.Scan) error {
	tenants, err := s.st.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		c := sets.of(t.ID)
		local := now.In(c.location())
		if !c.WeeklyEnabled || int(local.Weekday()) != c.WeeklyDay || local.Hour() < c.WeeklyHour {
			continue
		}
		its, in := agents, ctx
		if len(tenants) > 1 {
			in = store.AsTenants(ctx, t.ID) // what it counts
			its = slices.DeleteFunc(slices.Clone(agents), func(a *store.Agent) bool { return a.Tenant != t.ID })
			if !slices.ContainsFunc(its, func(a *store.Agent) bool { return !a.Revoked() }) {
				continue // nothing to report
			}
		}
		y, w := local.ISOWeek()
		key := fmt.Sprintf("%d-W%02d", y, w)
		if t.ID != store.DefaultTenant { // its key is from before there were others
			key += fmt.Sprintf("/%d", t.ID)
		}
		if _, err := s.st.LatestAlert(ctx, alertWeekly, key); !errors.Is(err, store.ErrNotFound) {
			if err != nil {
				return err
			}
			continue
		}
		backup := ""
		if c == sets.server { // how MiniRMM itself does is no business of a tenant's own channels
			if backup, err = s.backupLine(ctx, now); err != nil {
				return err
			}
		}
		report, err := s.weeklyReport(in, now, its, scans, backup)
		if err != nil {
			return err
		}
		report.Key, report.Once, report.Tenant = key, true, t.ID
		s.raiseNow(ctx, now, report)
	}
	return nil
}

// checkOffline raises "offline" and "back online" alerts. A host is not
// reported offline while it is rebooting in a patch run or has an open
// reboot or agent-update job, nor during the grace period after the server
// starts (the plan: 3 check-in intervals), nor while its alert has to wait
// (outage.go). A host that comes back before its offline alert was sent
// gets neither message.
func (s *Server) checkOffline(ctx context.Context, now time.Time, agents []*store.Agent, states map[string]store.AlertState, look func() (*view, error)) error {
	grace := now.Sub(s.started) < 3*s.cfg.CheckinInterval
	before, waiting := s.waitingHosts(), map[string]*held{}
	for _, a := range agents {
		key := "offline:" + a.ID
		st, wasOff := states[key]
		if a.Revoked() || a.LastSeen.IsZero() {
			if wasOff {
				if err := s.st.DeleteAlertState(ctx, key); err != nil {
					return err
				}
			}
			continue
		}
		off := now.Sub(a.LastSeen) > s.cfg.OfflineAfter()
		name := hostLabel(a)
		switch {
		case off && !wasOff:
			if grace {
				continue
			}
			v, err := look()
			if err != nil {
				return err
			}
			h, err := v.wait(ctx, thing{ID: a.ID}, silence{a.LastSeen, a.LastSeen.Add(s.cfg.CheckinInterval)}, a.LastSeen.Add(s.cfg.OfflineAfter()), before[a.ID])
			if err != nil {
				return err
			}
			if h != nil {
				waiting[a.ID] = h
				continue
			}
			why, err := s.offlineExpected(ctx, a)
			if err != nil {
				return err
			}
			if why != "" {
				continue
			}
			if err := s.raiseAt(ctx, alertIn{Type: alertOffline, Key: a.ID, AgentID: a.ID, Path: "/hosts/" + a.ID,
				Title: name + " is offline",
				Body: fmt.Sprintf("%s has not checked in since %s (%s ago).%s%s", name, a.LastSeen.Format(time.RFC1123), now.Sub(a.LastSeen).Round(time.Second),
					before[a.ID].after(), v.l.inside(thing{ID: a.ID}))}, now); err != nil {
				return err
			}
			id := ""
			if al, err := s.st.LatestAlert(ctx, alertOffline, a.ID); err == nil {
				id = strconv.FormatInt(al.ID, 10)
			}
			if err := s.st.SetAlertState(ctx, key, id, a.LastSeen); err != nil {
				return err
			}
		case !off && wasOff:
			if err := s.st.DeleteAlertState(ctx, key); err != nil {
				return err
			}
			if id, err := strconv.ParseInt(st.Value, 10, 64); err == nil {
				if cleared, err := s.st.ClearAlert(ctx, id, "back online before it was sent"); err != nil {
					return err
				} else if cleared {
					continue
				}
			}
			if err := s.raiseAt(ctx, alertIn{Type: alertOnline, Key: a.ID, AgentID: a.ID, Path: "/hosts/" + a.ID,
				Title: name + " is back online",
				Body:  fmt.Sprintf("%s checked in again at %s after %s offline.", name, a.LastSeen.Format(time.RFC1123), a.LastSeen.Sub(st.Since).Round(time.Second))}, now); err != nil {
				return err
			}
		}
	}
	s.waiting.Store(&waiting)
	return nil
}

// offlineExpected says why a host being offline is expected, or "".
func (s *Server) offlineExpected(ctx context.Context, a *store.Agent) (string, error) {
	jobs, err := s.st.ListAllJobs(ctx, store.JobFilter{AgentID: a.ID, Status: "open"}, 50)
	if err != nil {
		return "", err
	}
	for _, j := range jobs {
		switch j.Type {
		case "reboot":
			return "rebooting", nil
		case typeUpdateAgent:
			return "updating its agent", nil
		case typeRelUpgrade:
			return "upgrading its release", nil
		}
	}
	return "", nil
}

func hostLabel(a *store.Agent) string {
	if a.Hostname != "" {
		return a.Hostname
	}
	return a.ID
}

// --- events raised from elsewhere ---

// jobFinished raises alerts for a failed patch or agent-update job.
func (s *Server) jobFinished(ctx context.Context, jobID string) {
	j, err := s.st.GetJob(ctx, jobID)
	if err != nil || j.Status != "failed" {
		return
	}
	name := j.Hostname
	if name == "" {
		name = j.AgentID
	}
	out := lastLines(j.Output, 15)
	switch j.Type {
	case "patch":
		s.raise(ctx, alertIn{Type: alertPatchFailed, Key: j.AgentID, AgentID: j.AgentID, Path: "/jobs/" + j.ID,
			Title: "Patch failed on " + name,
			Body:  fmt.Sprintf("The patch job on %s failed.\n\n%s", name, out)})
	case typeUpdateAgent:
		s.raise(ctx, alertIn{Type: alertUpdateFailed, Key: j.AgentID, AgentID: j.AgentID, Path: "/jobs/" + j.ID,
			Title: "Agent update failed on " + name,
			Body:  fmt.Sprintf("Updating the agent on %s to %s failed.\n\n%s", name, j.Params["version"], out)})
	}
}

// newSecurityUpdates raises an alert for security updates a scan added.
func (s *Server) newSecurityUpdates(ctx context.Context, a *store.Agent, added []string) {
	if len(added) == 0 {
		return
	}
	sort.Strings(added)
	list := added
	more := ""
	if len(list) > 20 {
		more = fmt.Sprintf("\n… and %d more", len(list)-20)
		list = list[:20]
	}
	name := hostLabel(a)
	s.raise(ctx, alertIn{Type: alertSecurityUpdates, Key: a.ID, AgentID: a.ID, Path: "/hosts/" + a.ID,
		Title: fmt.Sprintf("%s: %d new security update%s", name, len(added), plural(len(added))),
		Body:  fmt.Sprintf("New security updates on %s:\n%s%s", name, strings.Join(list, "\n"), more)})
}

func lastLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = append([]string{"…"}, lines[len(lines)-n:]...)
	}
	return strings.Join(lines, "\n")
}

// wuConflict alerts once per host and conflict when Windows Update's
// settings were changed after the agent set them (Group Policy, usually):
// Windows may then install updates and restart outside the patch windows.
func (s *Server) wuConflict(ctx context.Context, agentID, note string) {
	a, err := s.st.GetAgent(ctx, agentID)
	if err != nil {
		return
	}
	h := sha256.Sum256([]byte(note))
	s.raise(ctx, alertIn{Type: alertWUConflict, Key: agentID + ":" + hex.EncodeToString(h[:8]), AgentID: agentID, Path: "/hosts/" + agentID, Once: true,
		Title: "Windows Update settings overridden on " + hostLabel(a),
		Body:  note})
}
