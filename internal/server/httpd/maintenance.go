package httpd

// Maintenance times: while one is on, alerts about the state of what it
// covers wait (outage.go). And the part of a form that picks groups, hosts
// and devices, which the device form uses too.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	maintenanceKept = 30 * 24 * time.Hour // how long the list shows one that is over
	maintenanceMax  = 31 * 24 * time.Hour
	formTime        = "2006-01-02T15:04" // <input type="datetime-local">
)

// quickHours are the lengths offered on a host's or device's page.
var quickHours = []int{1, 2, 4, 8, 24}

// --- picking groups, hosts and devices ---

type scopeForm struct {
	Nothing bool   // "nothing" can be chosen
	AllText string // what "everything" is called
	Mode    string // none, all or some
	Lists   []scopeList
}

type scopeList struct {
	Title, Name string
	Items       []checkItem
	Ticked      int
}

// scopeForm shows c. self is a device that is left out.
func (s *Server) scopeForm(ctx context.Context, c store.Scope, nothing bool, self, allText string) (scopeForm, error) {
	f := scopeForm{Nothing: nothing, AllText: allText, Mode: "some"}
	if c.All {
		f.Mode = "all"
	} else if c.Empty() && nothing {
		f.Mode = "none"
	}
	groups, err := s.st.ListGroups(ctx)
	if err != nil {
		return f, err
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		return f, err
	}
	devices, err := s.st.ListDevices(ctx)
	if err != nil {
		return f, err
	}
	m := membersOf(0, c)
	add := func(l *scopeList, value, label, note string, ticked bool) {
		l.Items = append(l.Items, checkItem{Value: value, Label: label, Note: note, Checked: ticked})
		if ticked {
			l.Ticked++
		}
	}
	f.Lists = []scopeList{{Title: "Groups", Name: "group"}, {Title: "Hosts", Name: "host"}, {Title: "Devices", Name: "device"}}
	for _, g := range groups {
		add(&f.Lists[0], strconv.FormatInt(g.ID, 10), g.Name, fmt.Sprintf("%d host%s", g.Hosts, plural(g.Hosts)), m.groups[g.ID])
	}
	for _, a := range agents {
		if !a.Revoked() {
			add(&f.Lists[1], a.ID, hostLabel(a), a.GroupName, m.hosts[a.ID])
		}
	}
	for _, d := range devices {
		if d.ID != self {
			add(&f.Lists[2], d.ID, d.Name, deviceKindName(d.Kind), m.devices[d.ID])
		}
	}
	return f, nil
}

// scopeFromForm reads what scopeForm showed. It returns what was ticked
// with an error too, for showing the form again.
func (s *Server) scopeFromForm(r *http.Request) (store.Scope, error) {
	var c store.Scope
	_ = r.ParseForm()
	f := r.PostForm
	c.All = f.Get("scope") == "all"
	groups, err := s.st.ListGroups(r.Context())
	if err != nil {
		return c, err
	}
	l, err := s.newLayout(r.Context(), nil)
	if err != nil {
		return c, err
	}
	for _, x := range f["group"] {
		if id, err := strconv.ParseInt(x, 10, 64); err == nil && !slices.Contains(c.Groups, id) &&
			slices.ContainsFunc(groups, func(g store.Group) bool { return g.ID == id }) {
			c.Groups = append(c.Groups, id)
		}
	}
	for name, to := range map[string]*[]string{"host": &c.Hosts, "device": &c.Devices} {
		for _, id := range f[name] {
			if _, ok := l.places[thing{name == "device", id}]; ok && !slices.Contains(*to, id) {
				*to = append(*to, id)
			}
		}
	}
	ticked := len(c.Groups)+len(c.Hosts)+len(c.Devices) > 0
	switch mode := f.Get("scope"); {
	case mode == "some" && !ticked:
		return c, errForm{"Tick at least one group, host or device."}
	case mode == "some":
	case mode != "all" && mode != "none":
		return c, errForm{"Choose everything, or only what is ticked."}
	case ticked:
		return c, errForm{`Groups, hosts or devices are ticked, but "only what is ticked" isn't chosen. Choose it, or untick them.`}
	}
	return c, nil
}

// scopeText names what c covers.
func scopeText(c store.Scope, groups []store.Group, l *layout) string {
	if c.All {
		return "everything"
	}
	var names []string
	for _, id := range c.Groups {
		n := "a deleted group"
		for _, g := range groups {
			if g.ID == id {
				n = "group " + g.Name
			}
		}
		names = append(names, n)
	}
	named := func(t thing, gone string) {
		n := gone
		if p, ok := l.places[t]; ok {
			n = p.name
		}
		names = append(names, n)
	}
	for _, id := range c.Hosts {
		named(thing{ID: id}, "a deleted host")
	}
	for _, id := range c.Devices {
		named(thing{Device: true, ID: id}, "a deleted device")
	}
	if len(names) == 0 {
		return "nothing"
	}
	return namesText(names)
}

// --- the list ---

type maintenanceRow struct {
	*store.Maintenance
	Covers, When, State string
	On, Over            bool
	at                  time.Time
}

func newMaintenanceRow(m *store.Maintenance, now time.Time) maintenanceRow {
	const layout = "Jan 2, 15:04"
	row := maintenanceRow{Maintenance: m}
	if m.Weekly() {
		row.When = policy.Describe(maintenanceDays(m)) + ", for " + lengthText(m.Minutes)
	} else {
		row.When = m.Start.Local().Format(layout) + " to " + m.End.Local().Format(layout)
	}
	until, on := maintenanceOn(m, now)
	switch {
	case on:
		row.On, row.at, row.State = true, until, "on until "+clock(until, now)
	case m.Weekly():
		row.at, _ = policy.NextSlot(maintenanceDays(m), now)
		row.State = "next: " + row.at.Local().Format("Mon, Jan 2, 15:04")
	case now.Before(m.Start):
		row.at, row.State = m.Start, "starts "+clock(m.Start, now)
	default:
		row.Over, row.at, row.State = true, m.End, "over"
	}
	return row
}

func lengthText(minutes int) string {
	h, m := minutes/60, minutes%60
	switch {
	case h == 0:
		return fmt.Sprintf("%d minutes", m)
	case m == 0:
		return fmt.Sprintf("%d hour%s", h, plural(h))
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// waitingRow is an alert that waits.
type waitingRow struct {
	Name, Link, State, Why string
	Tenant                 int64
}

func (s *Server) handleMaintenanceList(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), time.Now()
	fail := func(err error) bool {
		if err != nil {
			s.pageError(w, r, err)
		}
		return err != nil
	}
	l, err := s.newLayout(ctx, nil)
	if fail(err) {
		return
	}
	groups, err := s.st.ListGroups(ctx)
	if fail(err) {
		return
	}
	devices, err := s.st.ListDevices(ctx)
	if fail(err) {
		return
	}
	d := struct {
		page
		Rows    []maintenanceRow
		Waiting []waitingRow // the first of Total
		Total   int
	}{page: s.basePage(r, "alerts")}
	d.Flash = r.URL.Query().Get("flash")
	for _, m := range l.maintenance {
		row := newMaintenanceRow(m, now)
		row.Covers = scopeText(m.Scope, groups, l)
		d.Rows = append(d.Rows, row)
	}
	slices.SortStableFunc(d.Rows, func(a, b maintenanceRow) int {
		if n := cmp.Or(boolInt(a.Over)-boolInt(b.Over), boolInt(b.On)-boolInt(a.On)); n != 0 {
			return n
		}
		if a.Over {
			return b.at.Compare(a.at)
		}
		return a.at.Compare(b.at)
	})
	for id, h := range s.waitingHosts() {
		if p, ok := l.places[thing{ID: id}]; ok {
			d.Waiting = append(d.Waiting, waitingRow{p.name, "/hosts/" + id, "offline", h.Why, p.tenant})
		}
	}
	for _, x := range devices {
		if st := loadState(x); x.Enabled && st.Status == devDown && st.Held != nil {
			d.Waiting = append(d.Waiting, waitingRow{x.Name, "/devices/" + x.ID, "down", st.Held.Why, x.Tenant})
		}
	}
	slices.SortFunc(d.Waiting, func(a, b waitingRow) int { return cmp.Or(text(a.Name, b.Name), cmp.Compare(a.Link, b.Link)) })
	d.Total = len(d.Waiting)
	d.Waiting = d.Waiting[:min(d.Total, maxRows)]
	s.ui.Render(w, http.StatusOK, "maintenance", "", d)
}

// --- the form ---

// maintenanceInput is what the form shows as it was typed.
type maintenanceInput struct {
	Weekly      bool
	From, Until string
	Minutes     string
}

func (s *Server) maintenancePage(w http.ResponseWriter, r *http.Request, code int, m *store.Maintenance, in maintenanceInput, errMsg string) {
	covers, err := s.scopeForm(r.Context(), m.Scope, false, "", "Everything")
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := struct {
		page
		M        *store.Maintenance
		In       maintenanceInput
		Days     []day
		ServerTZ string
		Scope    scopeForm
	}{s.basePage(r, "alerts"), m, in, nil, time.Local.String(), covers}
	d.Error = errMsg
	for i, n := range policy.DayNames {
		d.Days = append(d.Days, day{1 << i, n, m.Days&(1<<i) != 0})
	}
	s.ui.Render(w, code, "maintenanceform", "", d)
}

func (s *Server) getMaintenance(w http.ResponseWriter, r *http.Request) *store.Maintenance {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	m, err := s.st.GetMaintenance(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return m
}

func (s *Server) handleMaintenanceForm(w http.ResponseWriter, r *http.Request) {
	in := maintenanceInput{Minutes: "120"}
	if r.PathValue("id") == "" {
		m := &store.Maintenance{StartTime: "03:00", Scope: store.Scope{Hosts: pickedIDs(r), Devices: r.URL.Query()["device"]}}
		in.Until = time.Now().Add(2 * time.Hour).Format(formTime)
		s.maintenancePage(w, r, http.StatusOK, m, in, "")
		return
	}
	m := s.getMaintenance(w, r)
	if m == nil {
		return
	}
	if in.Weekly = m.Weekly(); in.Weekly {
		in.Minutes = strconv.Itoa(m.Minutes)
	} else {
		loc, err := policy.Location(m.TimeZone)
		if err != nil {
			loc = time.Local
		}
		m.StartTime = "03:00"
		in.From, in.Until = m.Start.In(loc).Format(formTime), m.End.In(loc).Format(formTime)
	}
	s.maintenancePage(w, r, http.StatusOK, m, in, "")
}

func (s *Server) handleSaveMaintenance(w http.ResponseWriter, r *http.Request) {
	ctx, user := r.Context(), sessionFrom(r).Username
	m, action := &store.Maintenance{CreatedBy: user}, "maintenance.add"
	if r.PathValue("id") != "" {
		if m, action = s.getMaintenance(w, r), "maintenance.edit"; m == nil {
			return
		}
	}
	now := time.Now()
	in, err := s.maintenanceFromForm(r, m, now)
	var bad errForm
	if errors.As(err, &bad) {
		s.maintenancePage(w, r, http.StatusBadRequest, m, in, bad.msg)
		return
	}
	if err == nil {
		err = s.st.SaveMaintenance(ctx, m)
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	row := s.maintenanceChanged(r, action, "", m, now)
	redirectFlash(w, r, "/maintenance", "Saved: "+m.Name+", "+row.State+".")
}

// maintenanceChanged writes the audit entry. target is the host it is
// about, if it is one.
func (s *Server) maintenanceChanged(r *http.Request, action, target string, m *store.Maintenance, now time.Time) maintenanceRow {
	s.layout.Store(nil)
	ctx, row := r.Context(), newMaintenanceRow(m, now)
	groups, err := s.st.ListGroups(ctx)
	if err == nil {
		var l *layout
		if l, err = s.newLayout(ctx, nil); err == nil {
			row.Covers = scopeText(m.Scope, groups, l)
		}
	}
	if err != nil {
		s.log.Error("maintenance", "id", m.ID, "err", err)
	}
	_ = s.st.Audit(ctx, sessionFrom(r).Username, action, target, fmt.Sprintf("name=%q covers=%q when=%q", m.Name, row.Covers, row.When), remoteIP(r))
	return row
}

func (s *Server) maintenanceFromForm(r *http.Request, m *store.Maintenance, now time.Time) (maintenanceInput, error) {
	scope, scopeErr := s.scopeFromForm(r)
	v := func(k string) string { return strings.TrimSpace(r.PostForm.Get(k)) }
	in := maintenanceInput{Weekly: v("repeat") == "weekly", From: v("from"), Until: v("until"), Minutes: v("minutes")}
	old := *m
	m.Name, m.Scope, m.TimeZone, m.StartTime, m.Days = oneLineForm(v("name")), scope, v("time_zone"), v("start_time"), 0
	for _, x := range r.PostForm["day"] {
		if n, _ := strconv.Atoi(x); n > 0 && n <= 64 {
			m.Days |= n
		}
	}
	if m.Name == "" || utf8.RuneCountInString(m.Name) > 100 {
		return in, errForm{"Give it a name of up to 100 characters."}
	}
	loc, err := policy.Location(m.TimeZone)
	if err != nil {
		return in, errForm{fmt.Sprintf("Unknown time zone %q.", m.TimeZone)}
	}
	if in.Weekly {
		m.Start, m.End = time.Time{}, time.Time{}
		m.Minutes, _ = strconv.Atoi(in.Minutes)
		switch _, err := time.Parse("15:04", m.StartTime); {
		case m.Days == 0:
			return in, errForm{"Tick at least one day."}
		case err != nil:
			return in, errForm{"The start time is a time of day such as 03:00."}
		case m.Minutes < 5 || m.Minutes > 24*60:
			return in, errForm{"The length is a number of minutes from 5 to 1440."}
		case m.Days == 127 && m.Minutes == 24*60:
			return in, errForm{"That would be always, and its alerts would never come."}
		}
		if old.Days != m.Days || old.StartTime != m.StartTime || old.Minutes != m.Minutes || old.TimeZone != m.TimeZone {
			m.SkipUntil = time.Time{}
		}
		return in, scopeErr
	}
	at := func(s string) (time.Time, error) {
		if len(s) > len(formTime) { // with seconds
			s = s[:len(formTime)]
		}
		return time.ParseInLocation(formTime, s, loc)
	}
	days, start := m.Days, m.StartTime
	m.Start, m.Days, m.StartTime, m.Minutes, m.SkipUntil = now, 0, "", 0, time.Time{}
	if in.From != "" {
		m.Start, err = at(in.From)
	}
	if err == nil {
		m.End, err = at(in.Until)
	}
	switch {
	case err != nil:
		err = errForm{"Enter from when until when."}
	case !m.End.After(now):
		err = errForm{"It would already be over: enter a later end."}
	case !m.End.After(m.Start):
		err = errForm{"The end must be after the start."}
	case m.End.Sub(m.Start) > maintenanceMax:
		err = errForm{"One maintenance time is at most 31 days long."}
	default:
		err = scopeErr
	}
	if err != nil {
		m.Days, m.StartTime = days, start // for the form
	}
	return in, err
}

// handleStartMaintenance starts one for a single host or device, from its
// page.
func (s *Server) handleStartMaintenance(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), time.Now()
	hours, _ := strconv.Atoi(r.PostFormValue("hours"))
	if !slices.Contains(quickHours, hours) {
		http.Error(w, "choose how long", http.StatusBadRequest)
		return
	}
	m := &store.Maintenance{Start: now, End: now.Add(time.Duration(hours) * time.Hour), CreatedBy: sessionFrom(r).Username}
	host, device, back := r.PostFormValue("host"), r.PostFormValue("device"), ""
	var err error
	if host != "" {
		var a *store.Agent
		if a, err = s.st.GetAgent(ctx, host); err == nil {
			m.Name, m.Scope.Hosts, back = hostLabel(a), []string{a.ID}, "/hosts/"+a.ID
		}
	} else {
		var d *store.Device
		if d, err = s.st.GetDevice(ctx, device); err == nil {
			m.Name, m.Scope.Devices, back = d.Name, []string{d.ID}, "/devices/"+d.ID
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err == nil {
		err = s.st.SaveMaintenance(ctx, m)
	}
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.maintenanceChanged(r, "maintenance.add", host, m, now)
	redirectFlash(w, r, back, "Maintenance started, until "+clock(m.End, now)+".")
}

// handleEndMaintenance ends one that is on. A weekly one comes back.
func (s *Server) handleEndMaintenance(w http.ResponseWriter, r *http.Request) {
	m := s.getMaintenance(w, r)
	if m == nil {
		return
	}
	now := time.Now()
	until, on := maintenanceOn(m, now)
	if !on {
		redirectFlash(w, r, "/maintenance", m.Name+" isn't on.")
		return
	}
	if m.Weekly() {
		m.SkipUntil = until
	} else {
		m.End = now
	}
	if err := s.st.SaveMaintenance(r.Context(), m); err != nil {
		s.pageError(w, r, err)
		return
	}
	s.maintenanceChanged(r, "maintenance.end", "", m, now)
	redirectFlash(w, r, "/maintenance", m.Name+" ended. What is still wrong is reported now.")
}

func (s *Server) handleDeleteMaintenance(w http.ResponseWriter, r *http.Request) {
	m := s.getMaintenance(w, r)
	if m == nil {
		return
	}
	if err := s.st.DeleteMaintenance(r.Context(), m.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.pageError(w, r, err)
		return
	}
	s.maintenanceChanged(r, "maintenance.delete", "", m, time.Now())
	redirectFlash(w, r, "/maintenance", m.Name+" deleted.")
}

// --- on other pages ---

// openNow makes a view if a maintenance time is on, else nil.
func (s *Server) openNow(ctx context.Context, now time.Time, agents []*store.Agent) (*view, error) {
	list, err := s.st.ListMaintenance(ctx)
	if err != nil || !slices.ContainsFunc(list, func(m *store.Maintenance) bool { _, on := maintenanceOn(m, now); return on }) {
		return nil, err
	}
	l, err := s.newLayout(ctx, agents)
	if err != nil {
		return nil, err
	}
	return newView(s, l, nil, now), nil
}

// tag is the text of the "maintenance" tag for t, or "".
func (v *view) tag(t thing) string {
	if v != nil {
		if m := v.maintenance(t); m != nil {
			return m.text(v.now)
		}
	}
	return ""
}

// notices say that alerts about t wait, and why.
func (v *view) notices(t thing, h *held) []hostNotice {
	if m := v.maintenance(t); m != nil {
		return []hostNotice{{"In maintenance (" + m.Name + ") until " + clock(m.Until, v.now) + ". Alerts about its state wait.", "/maintenance", "Show"}}
	}
	if h != nil {
		return []hostNotice{{"Its alert waits: " + h.Why + ".", "/maintenance", "Show"}}
	}
	return nil
}
