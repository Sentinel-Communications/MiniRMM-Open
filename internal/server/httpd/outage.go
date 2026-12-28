package httpd

// Which alerts wait. An alert about the state of a host or device waits
// while someone works on it (maintenance), and "offline" or "down" waits
// while something in front of it is down: one alert for the switch says
// more than forty for the hosts behind it.
//
// What is in front of what: a device can say what is behind it, and a
// Proxmox guest is behind its node. That alone doesn't make the switch the
// cause: its management port may be dead while everything behind it works.
// So an alert only waits for something that went silent at about the same
// time, and only if whoever would get the alert hears about the cause.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const (
	layoutKept   = 10 * time.Second // how long device checks use the same layout
	causeWait    = 5 * time.Minute  // how long an alert waits to know whether something in front is down
	causeRecheck = 10 * time.Second // between checks of what may be the cause
	causeAfter   = 10 * time.Minute // once the cause is back, the rest has this long to follow
	restartTime  = 20 * time.Minute // a node may take this long to shut down and start
	insideNamed  = 20
)

// thing is a host or a device.
type thing struct {
	Device bool   `json:"device,omitempty"`
	ID     string `json:"id"`
}

// place is what the layout knows of a thing.
type place struct {
	name   string
	group  int64 // a host's
	node   thing // a guest's Proxmox node, if it has an agent
	tenant int64 // whose it is; see nameFor
}

// members is a store.Scope, quick to ask.
type members struct {
	tenant  int64 // whose: nothing of another one is in it, even if all is
	all     bool
	groups  map[int64]bool
	hosts   map[string]bool
	devices map[string]bool
}

func set[T comparable](l []T) map[T]bool {
	m := make(map[T]bool, len(l))
	for _, x := range l {
		m[x] = true
	}
	return m
}

func membersOf(tenant int64, c store.Scope) members {
	return members{tenant, c.All, set(c.Groups), set(c.Hosts), set(c.Devices)}
}

func (m *members) has(t thing, p place) bool {
	if p.tenant != m.tenant {
		return false
	}
	if t.Device {
		return m.all || m.devices[t.ID]
	}
	return m.all || m.hosts[t.ID] || m.groups[p.group]
}

// front is a device with something behind it.
type front struct {
	thing
	members
	before map[string]bool // devices it is behind itself: not behind it, even if "everything" is
}

func (f *front) has(t thing, p place) bool {
	return t != f.thing && !(f.all && t.Device && f.before[t.ID]) && f.members.has(t, p)
}

// layout is what is behind what, and every maintenance time.
type layout struct {
	built       time.Time
	places      map[thing]place
	names       []thing // by name
	fronts      []*front
	maintenance []*store.Maintenance

	mu    sync.Mutex
	known map[thing][]thing  // what a thing is behind
	holds map[thing][]string // names of what is behind a thing
}

func (s *Server) newLayout(ctx context.Context, agents []*store.Agent) (*layout, error) {
	l := &layout{built: time.Now(), places: map[thing]place{}, known: map[thing][]thing{}}
	var err error
	if agents == nil {
		if agents, err = s.st.ListAgents(ctx); err != nil {
			return nil, err
		}
	}
	devices, err := s.st.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	if l.maintenance, err = s.st.ListMaintenance(ctx); err != nil {
		return nil, err
	}
	var clusters []*clusterView
	if slices.ContainsFunc(agents, (*store.Agent).Guest) {
		if clusters, err = s.clusterViews(ctx); err != nil {
			return nil, err
		}
	}
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		p := place{name: hostLabel(a), group: a.GroupID, tenant: a.Tenant}
		if v := viewOf(clusters, a.PVECluster); v != nil && a.Guest() {
			if n := v.on[a.PVEVMID]; n != nil && n.AgentID != a.ID {
				p.node = thing{ID: n.AgentID}
			}
		}
		l.places[thing{ID: a.ID}] = p
	}
	for _, d := range devices {
		t := thing{Device: true, ID: d.ID}
		l.places[t] = place{name: d.Name, tenant: d.Tenant}
		if b := d.Config.Behind; b != nil && !b.Empty() {
			l.fronts = append(l.fronts, &front{thing: t, members: membersOf(d.Tenant, *b)})
		}
	}
	// The one with everything behind it comes last: the nearest first. The
	// pages allow only one.
	slices.SortStableFunc(l.fronts, func(a, b *front) int { return boolInt(a.all) - boolInt(b.all) })
	for _, f := range l.fronts {
		if f.all {
			f.before = l.before(f.ID)
		}
	}
	for t := range l.places {
		l.names = append(l.names, t)
	}
	slices.SortFunc(l.names, func(a, b thing) int {
		return strings.Compare(strings.ToLower(l.places[a].name)+a.ID, strings.ToLower(l.places[b].name)+b.ID)
	})
	return l, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// before lists the devices that a device is behind because they name it.
func (l *layout) before(id string) map[string]bool {
	out := map[string]bool{}
	for todo := []string{id}; len(todo) > 0; todo = todo[1:] {
		for _, f := range l.fronts {
			if !f.all && f.devices[todo[0]] && !out[f.ID] {
				out[f.ID] = true
				todo = append(todo, f.ID)
			}
		}
	}
	return out
}

// behind lists what t is behind, the nearest first.
func (l *layout) behind(t thing) []thing {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.look(t)
}

func (l *layout) look(t thing) []thing {
	if out, ok := l.known[t]; ok {
		return out
	}
	var out []thing
	seen := map[thing]bool{t: true}
	add := func(x thing) {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	for i, x := 0, t; ; i++ {
		p := l.places[x]
		if p.node.ID != "" {
			add(p.node)
		}
		for _, f := range l.fronts {
			if f.has(x, p) {
				add(f.thing)
			}
		}
		if i == len(out) {
			break
		}
		x = out[i]
	}
	l.known[t] = out
	return out
}

// nameFor is the name of x in what is said about t. A guest can be behind
// another tenant's Proxmox node, and so behind what is in front of that: its
// people may know that there is such a node, not more.
func (l *layout) nameFor(t, x thing) string {
	switch p := l.places[x]; {
	case p.tenant == l.places[t].tenant:
		return p.name
	case x.Device:
		return "the network of its Proxmox node"
	default:
		return "its Proxmox node"
	}
}

// causes lists what can be the cause when t can't be reached. Two things
// that are behind each other (the pages refuse that) must not both wait for
// the other one.
func (l *layout) causes(t thing) []thing {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(l.look(t)), func(x thing) bool { return slices.Contains(l.look(x), t) })
}

// inside names what is behind t, for its alert.
func (l *layout) inside(t thing) string {
	if names := l.within(t); len(names) > 0 {
		return "\n\nBehind it: " + namesText(names) + "."
	}
	return ""
}

func (l *layout) within(t thing) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.holds == nil {
		l.holds = map[thing][]string{}
		for _, x := range l.names {
			for _, y := range l.look(x) {
				name := l.places[x].name
				if l.places[x].tenant != l.places[y].tenant {
					if name = "hosts of other tenants"; slices.Contains(l.holds[y], name) {
						continue
					}
				}
				l.holds[y] = append(l.holds[y], name)
			}
		}
	}
	return l.holds[t]
}

// through names what t is behind, the nearest first.
func (l *layout) through(t thing) string {
	var names []string
	for _, x := range l.behind(t) {
		names = append(names, l.nameFor(t, x))
	}
	return namesText(names)
}

func namesText(names []string) string {
	if n := len(names) - insideNamed; n > 1 {
		return strings.Join(names[:insideNamed], ", ") + fmt.Sprintf(" and %d more", n)
	}
	return strings.Join(names, ", ")
}

// view is the layout at one moment, with the state of what is asked for.
type view struct {
	s      *Server
	l      *layout
	c      *alertSets
	now    time.Time
	agents map[string]*store.Agent // nil: looked up
	open   []openMaintenance
	states map[thing]*condition
	busy   []string // see updating
	asked  bool
}

// lookAt makes a view for the alert worker, which has the hosts at hand.
func (s *Server) lookAt(ctx context.Context, now time.Time, c *alertSets, agents []*store.Agent) (*view, error) {
	l, err := s.newLayout(ctx, agents)
	if err != nil {
		return nil, err
	}
	s.layout.Store(l)
	v := newView(s, l, c, now)
	v.agents = map[string]*store.Agent{}
	for _, a := range agents {
		v.agents[a.ID] = a
	}
	return v, nil
}

// look makes a view for a device check or a page. When a switch goes down,
// every device behind it asks within seconds, so they share the layout. A
// login that may not see everything gets one of its own.
func (s *Server) look(ctx context.Context, now time.Time) (*view, error) {
	l, shared := s.layout.Load(), store.Everything(ctx)
	if !shared || l == nil || time.Since(l.built) > layoutKept {
		var err error
		if l, err = s.newLayout(ctx, nil); err != nil {
			return nil, err
		}
		if shared {
			s.layout.Store(l)
		}
	}
	c, err := s.alertSets(ctx)
	if err != nil {
		return nil, err
	}
	return newView(s, l, c, now), nil
}

func newView(s *Server, l *layout, c *alertSets, now time.Time) *view {
	v := &view{s: s, l: l, c: c, now: now, states: map[thing]*condition{}}
	for _, m := range l.maintenance {
		if until, on := maintenanceOn(m, now); on {
			v.open = append(v.open, openMaintenance{m, until, membersOf(m.Tenant, m.Scope)})
		}
	}
	return v
}

// openMaintenance is a maintenance time that is on.
type openMaintenance struct {
	*store.Maintenance
	Until time.Time
	members
}

// maintenanceOn reports whether m is on, and until when.
func maintenanceOn(m *store.Maintenance, now time.Time) (until time.Time, on bool) {
	if !m.Weekly() {
		return m.End, !now.Before(m.Start) && now.Before(m.End)
	}
	start, ok := policy.LastSlot(maintenanceDays(m), now)
	until = start.Add(time.Duration(m.Minutes) * time.Minute)
	return until, ok && now.Before(until) && !now.Before(m.SkipUntil)
}

// maintenanceDays is a weekly maintenance time as a schedule.
func maintenanceDays(m *store.Maintenance) store.Policy {
	return store.Policy{Enabled: true, Days: m.Days, StartTime: m.StartTime, TimeZone: m.TimeZone}
}

// maintenance returns the maintenance time that covers t, or something it
// is behind: the one that ends last, or nil.
func (v *view) maintenance(t thing) *openMaintenance {
	if len(v.open) == 0 {
		return nil
	}
	var best *openMaintenance
	around := append([]thing{t}, v.l.behind(t)...)
	for i := range v.open {
		m := &v.open[i]
		if (best == nil || m.Until.After(best.Until)) &&
			slices.ContainsFunc(around, func(x thing) bool { return m.has(x, v.l.places[x]) }) {
			best = m
		}
	}
	if best != nil && best.tenant != v.l.places[t].tenant { // of its Proxmox node
		is := *best.Maintenance
		is.Name = "of its Proxmox node"
		return &openMaintenance{&is, best.Until, best.members}
	}
	return best
}

// silence is when something stopped answering: after From, when it was
// heard from last, and before To, when it was missed.
type silence struct{ From, To time.Time }

// fits reports whether t can have gone silent because cause did: neither
// was heard from well after the other was missed. A dying switch may still
// pass on a check-in or two.
func (t silence) fits(cause silence) bool {
	return !t.From.After(cause.To.Add(3*time.Minute)) && !cause.From.After(t.To.Add(time.Minute))
}

// condition is how something in front of others is.
type condition struct {
	down    bool // known to be down
	maybe   bool // may be down: missed, or not looked at since
	gone    silence
	checked time.Time // a device's last check
	until   time.Time // a node that has just started: when the rest should be back
}

func (v *view) condition(ctx context.Context, x thing) (*condition, error) {
	if k := v.states[x]; k != nil {
		return k, nil
	}
	k := &condition{}
	if x.Device {
		d, err := v.s.st.GetDevice(ctx, x.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err == nil && d.Enabled {
			st := loadState(d)
			k.checked = st.CheckedAt
			switch {
			case st.Status == devDown:
				k.down, k.gone = true, st.silence()
			case st.Status != devUp:
			case st.Fails > 0:
				k.maybe, k.gone = true, st.silence()
			default:
				k.maybe, k.gone = true, silence{st.CheckedAt, v.now}
			}
		}
	} else {
		a, err := v.agent(ctx, x.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err == nil && !a.Revoked() && !a.LastSeen.IsZero() {
			quiet, every := v.now.Sub(a.LastSeen), v.s.cfg.CheckinInterval
			k.gone = silence{a.LastSeen, a.LastSeen.Add(every)}
			k.down = quiet > v.s.cfg.OfflineAfter()
			k.maybe = quiet > every*3/2
			started := a.FactsUpdatedAt.Add(-time.Duration(a.UptimeSec) * time.Second)
			if !k.down && !k.maybe && a.UptimeSec > 0 && v.now.Sub(started) < causeAfter {
				k.down, k.gone, k.until = true, silence{started.Add(-restartTime), started}, started.Add(causeAfter)
			}
		}
	}
	v.states[x] = k
	return k, nil
}

func (v *view) agent(ctx context.Context, id string) (*store.Agent, error) {
	if v.agents == nil {
		return v.s.st.GetAgent(ctx, id)
	}
	if a := v.agents[id]; a != nil {
		return a, nil
	}
	return nil, store.ErrNotFound
}

// told reports whether everyone who would get t's alert gets x's.
func (v *view) told(x, t thing) bool {
	to := v.targets(x)
	return !slices.ContainsFunc(v.targets(t), func(id string) bool { return !slices.Contains(to, id) })
}

func (v *view) targets(t thing) []string {
	typ, id := alertOffline, t.ID
	if t.Device {
		typ, id = alertDeviceDown, ""
	}
	at, _ := alertTypeOf(typ)
	return v.c.of(v.l.places[t].tenant).targets(typ, id, v.l.places[t].group, at.Priority)
}

// held is why an alert waits.
type held struct {
	Why string `json:"why"` // for the pages
	// By is what is in front and down, or was; its ID is "" during a
	// maintenance time, whose name is Name.
	By    thing     `json:"by,omitzero"`
	Name  string    `json:"name"`
	Sure  bool      `json:"sure,omitempty"` // By is known to be down
	Until time.Time `json:"until,omitzero"` // By is back; the rest has until then
}

// after explains an alert that had to wait.
func (h *held) after() string {
	switch {
	case h == nil:
	case h.By.ID == "":
		return fmt.Sprintf(" The alert waited for the end of the maintenance time %q.", h.Name)
	case h.Sure:
		return " It is behind " + h.Name + ", which is back."
	}
	return ""
}

// wait says why the alert that t can't be reached has to wait, or returns
// nil. gone is when t went silent, due when its alert was due, was what
// this said the last time.
func (v *view) wait(ctx context.Context, t thing, gone silence, due time.Time, was *held) (*held, error) {
	if m := v.maintenance(t); m != nil {
		return &held{Why: m.text(v.now), Name: m.Name}, nil
	}
	if p := v.l.places[t]; p.node.ID != "" {
		busy, err := v.updating(ctx)
		if err != nil {
			return nil, err
		}
		if slices.Contains(busy, p.node.ID) {
			name := v.l.nameFor(t, p.node)
			return &held{Why: "its node " + name + " is being updated by a patch run", By: p.node, Name: name, Sure: true}, nil
		}
	}
	var maybe thing
	for _, x := range v.l.causes(t) {
		if !v.told(x, t) {
			continue
		}
		k, err := v.condition(ctx, x)
		if err != nil {
			return nil, err
		}
		if !k.down && !k.maybe || !gone.fits(k.gone) && !(was != nil && was.By == x) {
			continue
		}
		name := v.l.nameFor(t, x)
		switch {
		case k.down && !k.until.IsZero():
			return &held{Why: fmt.Sprintf("it is behind %s, which has just started: it has until %s to come back too", name, clock(k.until, v.now)),
				By: x, Name: name, Sure: true, Until: k.until}, nil
		case k.down:
			return &held{Why: "it is behind " + name + ", which is down", By: x, Name: name, Sure: true}, nil
		case maybe.ID == "":
			maybe = x
			if x.Device && v.now.Sub(k.checked) >= causeRecheck {
				v.s.devSoon.add(x.ID)
			}
		}
	}
	if maybe.ID != "" && v.now.Sub(due) < max(causeWait, 2*v.s.cfg.CheckinInterval) {
		name := v.l.nameFor(t, maybe)
		return &held{Why: "it is behind " + name + ", which is being checked", By: maybe, Name: name, Sure: was != nil && was.Sure && was.By == maybe}, nil
	}
	if was != nil && was.Sure {
		h := *was
		if h.Until.IsZero() {
			h.Until = v.now.Add(causeAfter)
		}
		if v.now.Before(h.Until) {
			h.Why = fmt.Sprintf("it is behind %s, which is back: it has until %s to come back too", h.Name, clock(h.Until, v.now))
			return &h, nil
		}
	}
	return nil, nil
}

// updating returns the agents of the Proxmox nodes that patch runs work on
// now. Every guest behind a node asks.
func (v *view) updating(ctx context.Context) ([]string, error) {
	if !v.asked {
		ids, err := v.s.st.NodesInUpdate(ctx)
		if err != nil {
			return nil, err
		}
		v.busy, v.asked = ids, true
	}
	return v.busy, nil
}

// text says what is going on, for the pages.
func (m *openMaintenance) text(now time.Time) string {
	return fmt.Sprintf("maintenance time %q until %s", m.Name, clock(m.Until, now))
}

// clock is a time of day, with the date if it isn't today.
func clock(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.YearDay() == now.YearDay() && t.Year() == now.Year() {
		return t.Format("15:04")
	}
	return t.Format("Jan 2, 15:04")
}

// waitingHosts are the hosts whose "offline" alert waits.
func (s *Server) waitingHosts() map[string]*held {
	if m := s.waiting.Load(); m != nil {
		return *m
	}
	return nil
}

// soonList is devices to check at once: something behind them went silent.
type soonList struct {
	mu  sync.Mutex
	ids map[string]bool
}

func (l *soonList) add(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ids == nil {
		l.ids = map[string]bool{}
	}
	l.ids[id] = true
}

func (l *soonList) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for id := range l.ids {
		out = append(out, id)
	}
	clear(l.ids)
	return out
}
