package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// A host reports every minute, and what it says is what it said a minute
// ago, or a number that is different every time. Written each time, that was
// nearly all this server ever wrote to its disk: about 100 KB per check-in
// with a month of history, for a thousand hosts 140 GB a day. So check-ins
// wait in memory and are written together:
//
//   - At once if something about the host itself is new: its name, addresses,
//     versions or settings.
//   - Otherwise by Flush, which the server calls every FlushEvery and when
//     it stops; the history once its 15 minutes are over.
//
// Everything that reads hosts, their health or their history adds what still
// waits, so nobody sees old values. After a crash, a host's last check-in is
// up to FlushEvery old until its next one a minute later.
type live struct {
	mu    sync.Mutex
	hosts map[string]*liveHost
	nodes map[string]*nodeReport // Proxmox node facts that wait, by agent
	told  map[string]string      // what they told of their cluster, as in the database (tellsCluster), by agent
	sums  map[history]map[string][]*stretch
}

const (
	// FlushEvery is how often the server writes what waits.
	FlushEvery = 5 * time.Minute
	// maxStretches is how many of an owner wait at most: hours, so there
	// are that many only if the database can't be written.
	maxStretches = 16
)

// liveHost is what is known of a host beyond the database.
type liveHost struct {
	about  [sha256.Size]byte // of the last report written: what may not wait
	mounts []string          // of the last report
	report *report           // waits; nil: nothing does
	seen   time.Time         // heard from since, without a check-in
}

// stretch is the start of 15 minutes, and the values since by metric.
type stretch struct {
	at int64
	by map[string]*sum
}

type sum struct {
	n           int64
	total, peak float64
}

func (a *sum) add(n int64, total, peak float64) {
	if a.n == 0 || peak > a.peak {
		a.peak = peak
	}
	a.n += n
	a.total += total
}

func newLive() *live {
	return &live{hosts: map[string]*liveHost{}, nodes: map[string]*nodeReport{}, told: map[string]string{},
		sums: map[history]map[string][]*stretch{hostHistory: {}, deviceHistory: {}}}
}

// host returns a host's entry, a new one if there is none. l.mu is held.
func (l *live) host(id string) *liveHost {
	h := l.hosts[id]
	if h == nil {
		h = &liveHost{}
		l.hosts[id] = h
	}
	return h
}

// forget drops what waits for a host or device that is deleted or enrolled
// again. It runs inside that transaction, so Flush can't write it after.
func (l *live) forget(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hosts, id)
	delete(l.nodes, id)
	delete(l.told, id)
	for _, m := range l.sums {
		delete(m, id)
	}
}

// waiting is what one host's row in the database lacks.
type waiting struct {
	report *report
	seen   time.Time
}

func (l *live) one(id string) waiting {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hosts[id]; h != nil {
		return waiting{h.report, h.seen}
	}
	return waiting{}
}

// all is taken before the database is read: what Flush writes in between is
// then in both, and the newer one counts.
func (l *live) all() map[string]waiting {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]waiting, len(l.hosts))
	for id, h := range l.hosts {
		if h.report != nil || !h.seen.IsZero() {
			out[id] = waiting{h.report, h.seen}
		}
	}
	return out
}

func (w waiting) agent(a *Agent) {
	if r := w.report; r != nil && r.at.Unix() >= a.FactsUpdatedAt.Unix() {
		f := &r.facts
		a.FactsUpdatedAt, a.ClockOffset = time.Unix(r.at.Unix(), 0), r.offset
		a.LastSeen = a.FactsUpdatedAt
		a.UptimeSec, a.Load1, a.Load5, a.Load15 = f.UptimeSec, f.Load1, f.Load5, f.Load15
		a.MemTotalKB, a.MemAvailKB, a.DiskTotalKB, a.DiskAvailKB = f.MemTotalKB, f.MemAvailKB, f.DiskTotalKB, f.DiskAvailKB
	}
	if !a.Revoked() && w.seen.After(a.LastSeen) {
		a.LastSeen = time.Unix(w.seen.Unix(), 0)
	}
}

// health returns the health facts that wait if they are newer than those of
// a time, or nil.
func (w waiting) health(id string, than int64) *Health {
	r := w.report
	if r == nil || !r.hasHealth || r.at.Unix() < than {
		return nil
	}
	f := &r.facts
	h := &Health{AgentID: id, CPUs: f.CPUs, Disks: slices.Clone(f.Disks), ServicesKnown: f.ServicesKnown, Failed: slices.Clone(f.FailedServices), UpdatedAt: time.Unix(r.at.Unix(), 0)}
	if f.SMART != nil {
		sm := *f.SMART
		sm.Disks = slices.Clone(sm.Disks)
		h.SMART = &sm
	}
	h.Protection = f.Protection // nobody changes it
	return h
}

// report is what a check-in said, cut to size. It doesn't change any more.
type report struct {
	at            time.Time
	offset        time.Duration // of the host's clock
	facts         api.Facts
	ip, transport string
	hasHealth     bool // false: an agent before 0.16
}

// newReport cuts everything to size: every name becomes stored text, and
// each mount a graph of its own, so a misbehaving agent can't fill the
// database.
func newReport(f api.Facts, ip, transport string, now time.Time) *report {
	for _, v := range []*string{&f.Hostname, &f.Role, &f.OSID, &f.OSVersion, &f.OSPretty, &f.Kernel, &f.Arch, &f.Virt, &f.MachineID, &f.SMBIOSUUID, &f.AgentVersion} {
		*v = api.Clip(*v, maxFact)
	}
	f.IPs, f.MACs = clipList(f.IPs, 256), clipList(f.MACs, 256)
	if f.Role == "" {
		f.Role = api.RoleGuest
	}
	if len(f.Console) > 64 {
		f.Console = f.Console[:64]
	}
	switch f.ConsoleMode {
	case "", api.ConsoleOn, api.ConsoleAuto:
	default: // off, or something newer: refuse
		f.ConsoleMode, f.Console = api.ConsoleOff, ""
	}
	switch f.ScriptsMode {
	case "", api.ScriptsOn, api.ScriptsAuto:
	default:
		f.ScriptsMode = api.ScriptsOff
	}
	r := &report{at: now, ip: ip, transport: transport, hasHealth: f.CPUs != 0 || f.Disks != nil}
	if !f.AgentTime.IsZero() {
		r.offset = now.Sub(f.AgentTime).Truncate(time.Millisecond)
	}
	var disks []api.DiskUse
	for _, d := range f.Disks {
		if len(disks) == 32 {
			break
		}
		if d.Mount == "" || len(d.Mount) > maxName {
			continue
		}
		d.FS = api.Clip(d.FS, 32)
		disks = append(disks, d)
	}
	f.Disks = nonNilDisks(disks)
	f.FailedServices = nonNil(slices.Clone(f.FailedServices[:min(len(f.FailedServices), maxFailed)]))
	for i, name := range f.FailedServices {
		f.FailedServices[i] = api.Clip(name, maxName)
	}
	if f.SMART != nil {
		sm := *f.SMART
		sm.At = serverTime(sm.At, r.offset, now)
		sm.Disks = slices.Clone(sm.Disks[:min(len(sm.Disks), 32)])
		sm.Error = api.Clip(sm.Error, 500)
		for i := range sm.Disks {
			d := &sm.Disks[i]
			d.Device, d.Model, d.Serial, d.Note = api.Clip(d.Device, maxName), api.Clip(d.Model, maxName), api.Clip(d.Serial, maxName), api.Clip(d.Note, 500)
		}
		f.SMART = &sm
	}
	if f.Protection = clipProtection(f.Protection); f.Protection != nil {
		f.Protection.At = serverTime(f.Protection.At, r.offset, now)
	}
	r.facts = f
	return r
}

// clipProtection returns a copy of p, cut to size.
func clipProtection(p *api.Protection) *api.Protection {
	if p == nil {
		return nil
	}
	c := *p
	c.Error, c.DefenderError, c.DrivesError = api.Clip(c.Error, 500), api.Clip(c.DefenderError, 500), api.Clip(c.DrivesError, 500)
	if p.Defender != nil {
		d := *p.Defender
		d.Definitions, d.Threats, d.ThreatsError = api.Clip(d.Definitions, 64), clipList(d.Threats, 20), api.Clip(d.ThreatsError, 500)
		c.Defender = &d
	}
	c.Others = slices.Clone(c.Others[:min(len(c.Others), 10)])
	for i := range c.Others {
		c.Others[i].Name = api.Clip(c.Others[i].Name, maxName)
	}
	c.Drives = slices.Clone(c.Drives[:min(len(c.Drives), 32)])
	for i := range c.Drives {
		d := &c.Drives[i]
		d.Drive, d.State, d.Method = api.Clip(d.Drive, 32), api.Clip(d.State, 32), api.Clip(d.Method, 64)
	}
	return &c
}

// about sums up what a report says about the host itself. Other tables' SQL
// uses some of it, so the database has to have it at once.
func (r *report) about() [sha256.Size]byte { return aboutHost(&r.facts, r.ip, r.transport) }

// about is the same for what the database says.
func (a *Agent) about() [sha256.Size]byte {
	return aboutHost(&api.Facts{Hostname: a.Hostname, Role: a.Role, OSID: a.OSID, OSVersion: a.OSVersion, OSPretty: a.OSPretty, Kernel: a.Kernel,
		Arch: a.Arch, Virt: a.Virt, MachineID: a.MachineID, SMBIOSUUID: a.SMBIOSUUID, AgentVersion: a.AgentVersion, Console: a.Console,
		ConsoleMode: a.ConsoleMode, ScriptsMode: a.ScriptsMode, Container: a.Container, IPs: a.IPs, MACs: a.MACs}, a.LastIP, a.LastTransport)
}

func aboutHost(f *api.Facts, ip, transport string) [sha256.Size]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%q %t %q %q %q %q", []string{f.Hostname, f.Role, f.OSID, f.OSVersion, f.OSPretty, f.Kernel, f.Arch, f.Virt,
		f.MachineID, f.SMBIOSUUID, f.AgentVersion, f.Console, f.ConsoleMode, f.ScriptsMode}, f.Container, f.IPs, f.MACs, ip, transport))
}

func mounts(disks []api.DiskUse) []string {
	var out []string
	for _, d := range disks {
		out = append(out, d.Mount)
	}
	return out
}

// values are what goes into the history.
func (r *report) values(graphed func(mount string) bool) map[string]float64 {
	if !r.hasHealth {
		return nil
	}
	f, m := &r.facts, map[string]float64{}
	if f.MemTotalKB > 0 {
		m["mem"] = pct(f.MemTotalKB, f.MemAvailKB)
	}
	if f.OSID != "windows" {
		m["load"] = f.Load1
	}
	for _, d := range f.Disks {
		if d.TotalKB > 0 && graphed(d.Mount) {
			m["disk:"+d.Mount] = pct(d.TotalKB, d.AvailKB)
		}
	}
	return m
}

// saveTx writes a report. seen: it came with a check-in, not with the
// enrollment.
func (r *report) saveTx(ctx context.Context, tx *dbTx, agentID string, seen bool) error {
	f := &r.facts
	ips, _ := json.Marshal(nonNil(f.IPs))
	macs, _ := json.Marshal(nonNil(f.MACs))
	var lastSeen any
	if seen {
		lastSeen = r.at.Unix()
	}
	res, err := tx.ExecContext(ctx, `UPDATE agents SET hostname = ?, role = ?, os_id = ?, os_version = ?, os_pretty = ?, kernel = ?,
		arch = ?, virt = ?, container = ?, machine_id = ?, smbios_uuid = ?, ips = ?, macs = ?, last_transport = ?,
		last_seen = coalesce(?, last_seen), last_ip = ?, clock_offset_ms = ?, agent_version = ?, console = ?, console_mode = ?, scripts_mode = ?,
		pve_confirmed_at = CASE WHEN ? = 'pve-node' THEN pve_confirmed_at END WHERE id = ?`,
		f.Hostname, f.Role, f.OSID, f.OSVersion, f.OSPretty, f.Kernel, f.Arch, f.Virt, f.Container, f.MachineID, f.SMBIOSUUID,
		string(ips), string(macs), r.transport, lastSeen, r.ip, r.offset.Milliseconds(), f.AgentVersion, f.Console, f.ConsoleMode, f.ScriptsMode, f.Role, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO facts (agent_id, updated_at, uptime_sec, load1, load5, load15, mem_total_kb, mem_avail_kb, disk_total_kb, disk_avail_kb)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET updated_at = excluded.updated_at, uptime_sec = excluded.uptime_sec,
			load1 = excluded.load1, load5 = excluded.load5, load15 = excluded.load15,
			mem_total_kb = excluded.mem_total_kb, mem_avail_kb = excluded.mem_avail_kb,
			disk_total_kb = excluded.disk_total_kb, disk_avail_kb = excluded.disk_avail_kb`,
		agentID, r.at.Unix(), f.UptimeSec, f.Load1, f.Load5, f.Load15, f.MemTotalKB, f.MemAvailKB, f.DiskTotalKB, f.DiskAvailKB); err != nil {
		return err
	}
	if !seen || !r.hasHealth {
		return nil
	}
	disks, _ := json.Marshal(f.Disks)
	failed, _ := json.Marshal(f.FailedServices)
	smart := ""
	if f.SMART != nil {
		b, _ := json.Marshal(f.SMART)
		smart = string(b)
	}
	protection := ""
	if f.Protection != nil {
		b, _ := json.Marshal(f.Protection)
		protection = string(b)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO agent_health (agent_id, cpus, disks, services_known, failed, smart, protection, updated_at) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET cpus = excluded.cpus, disks = excluded.disks, services_known = excluded.services_known,
		failed = excluded.failed, smart = excluded.smart, protection = excluded.protection, updated_at = excluded.updated_at`,
		agentID, f.CPUs, string(disks), f.ServicesKnown, string(failed), smart, protection, r.at.Unix())
	return err
}

// RecordCheckin stores the facts from a check-in.
func (s *Store) RecordCheckin(ctx context.Context, agentID string, f api.Facts, remoteIP, transport string) error {
	return s.recordCheckin(ctx, agentID, newReport(f, remoteIP, transport, time.Now()))
}

func (s *Store) recordCheckin(ctx context.Context, agentID string, r *report) error {
	l, about, disks := s.live, r.about(), mounts(r.facts.Disks)
	var last liveHost
	l.mu.Lock()
	if h := l.hosts[agentID]; h != nil {
		last = *h
	}
	l.mu.Unlock()
	if last.about == ([sha256.Size]byte{}) { // the first one since the server started
		a, err := s.GetAgent(ctx, agentID)
		if err != nil {
			return err
		}
		h, err := s.GetHealth(ctx, agentID)
		if err == nil {
			last.mounts = mounts(h.Disks)
			if !a.LastSeen.IsZero() {
				last.about = a.about()
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	known := last.about == about

	graphed := func(string) bool { return true }
	if slices.ContainsFunc(disks, func(m string) bool { return !slices.Contains(last.mounts, m) }) {
		names, err := s.graphs(ctx, agentID)
		if err != nil {
			return err
		}
		graphed = func(mount string) bool {
			if !names["disk:"+mount] && len(names) >= maxGraphs {
				return false
			}
			names["disk:"+mount] = true
			return true
		}
	}
	values := r.values(graphed)

	if !known {
		tx, err := s.db.BeginTx(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := r.saveTx(ctx, tx, agentID, true); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	h := l.host(agentID)
	h.about, h.mounts, h.report = about, disks, r
	if !known {
		h.report = nil
	}
	l.addSums(hostHistory, agentID, r.at, values)
	return nil
}

// maxGraphs is how many different metrics of a host the history holds.
const maxGraphs = 100

// graphs are the metrics a host's history has. A host may add new ones up to
// maxGraphs; one that keeps coming up with names would fill the database.
func (s *Store) graphs(ctx context.Context, agentID string) (map[string]bool, error) {
	names := map[string]bool{}
	for _, x := range s.live.owned(hostHistory, agentID) {
		for m := range x.by {
			names[m] = true
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT metric FROM agent_metrics WHERE agent_id = ? AND step = ?`, agentID, int64(coarseStep/time.Second))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return nil, err
		}
		names[m] = true
	}
	return names, rows.Err()
}

// TouchAgent records that an agent was heard from at t without a check-in:
// an agent running a long job (a patch can take an hour) does not check in
// until it ends, but posts its output every few seconds, so it is not
// offline. Its last sign of life only moves forward.
func (s *Store) TouchAgent(agentID string, t time.Time) {
	s.live.mu.Lock()
	defer s.live.mu.Unlock()
	if h := s.live.host(agentID); t.After(h.seen) {
		h.seen = t
	}
}

// --- history ---

// addSums adds values to an owner's current stretch. l.mu is held.
func (l *live) addSums(h history, owner string, at time.Time, values map[string]float64) {
	for m, v := range values {
		l.sumsAt(h, owner, at.Truncate(fineStep).Unix(), m).add(1, v, v)
	}
}

func (l *live) sumsAt(h history, owner string, at int64, metric string) *sum {
	var x *stretch
	for _, y := range l.sums[h][owner] {
		if y.at == at {
			x = y
		}
	}
	if x == nil {
		x = &stretch{at: at, by: map[string]*sum{}}
		list := l.sums[h][owner]
		if len(list) >= maxStretches {
			list = list[1:]
		}
		l.sums[h][owner] = append(list, x)
	}
	if x.by[metric] == nil {
		x.by[metric] = &sum{}
	}
	return x.by[metric]
}

// owned returns a copy of an owner's sums that aren't written yet.
func (l *live) owned(h history, owner string) []stretch {
	l.mu.Lock()
	defer l.mu.Unlock()
	return copySums(l.sums[h][owner])
}

func copySums(list []*stretch) []stretch {
	var out []stretch
	for _, x := range list {
		c := stretch{at: x.at, by: make(map[string]*sum, len(x.by))}
		for m, v := range x.by {
			d := *v
			c.by[m] = &d
		}
		out = append(out, c)
	}
	return out
}

func (x *stretch) endedBy(t time.Time) bool { return x.at+int64(fineStep/time.Second) <= t.Unix() }

func (l *live) anySums(h history, owners []string, ended time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(owners, func(id string) bool {
		return slices.ContainsFunc(l.sums[h][id], func(x *stretch) bool { return x.endedBy(ended) })
	})
}

// take removes the owners' sums of stretches that ended by a time and
// returns them; untake puts them back.
func (l *live) take(h history, owners []string, ended time.Time) map[string][]*stretch {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string][]*stretch{}
	for _, id := range owners {
		var keep []*stretch
		for _, x := range l.sums[h][id] {
			if x.endedBy(ended) {
				out[id] = append(out[id], x)
			} else {
				keep = append(keep, x)
			}
		}
		if len(keep) == 0 {
			delete(l.sums[h], id)
		} else {
			l.sums[h][id] = keep
		}
	}
	return out
}

func (l *live) untake(h history, sums map[string][]*stretch) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, list := range sums {
		for _, x := range list {
			for m, v := range x.by {
				l.sumsAt(h, id, x.at, m).add(v.n, v.total, v.peak)
			}
		}
	}
}

// --- writing ---

// flushAtOnce is how many hosts one transaction writes, so that nobody who
// wants to write waits long.
const flushAtOnce = 100

// Flush writes what waits: hosts and Proxmox nodes, and the history up to
// ended (a zero time: all of it).
func (s *Store) Flush(ctx context.Context, ended time.Time) error {
	if ended.IsZero() {
		ended = time.Now().Add(100 * 365 * 24 * time.Hour)
	}
	if s.live.idle() {
		return nil
	}
	// In the order of the tables: neighbours are on the same page of the
	// database, which is then written once.
	hosts, err := s.ids(ctx, `SELECT id FROM agents ORDER BY rowid`)
	if err != nil {
		return err
	}
	for part := range slices.Chunk(hosts, flushAtOnce) {
		if err := s.flushHosts(ctx, part); err != nil {
			return err
		}
	}
	for h, table := range map[history]string{hostHistory: "agents", deviceHistory: "devices"} {
		owners, err := s.ids(ctx, `SELECT id FROM `+table+` ORDER BY id`)
		if err != nil {
			return err
		}
		for part := range slices.Chunk(owners, flushAtOnce) {
			if err := s.flushSums(ctx, h, part, ended); err != nil {
				return err
			}
		}
		s.live.drop(h, owners)
	}
	return nil
}

func (l *live) idle() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, h := range l.hosts {
		if h.report != nil || !h.seen.IsZero() {
			return false
		}
	}
	return len(l.nodes) == 0 && len(l.sums[hostHistory]) == 0 && len(l.sums[deviceHistory]) == 0
}

// drop forgets old sums of hosts or devices that no longer exist: something
// that was being recorded while they were deleted.
func (l *live) drop(h history, owners []string) {
	exists := make(map[string]bool, len(owners))
	for _, id := range owners {
		exists[id] = true
	}
	hourAgo := time.Now().Add(-time.Hour)
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, list := range l.sums[h] {
		if !exists[id] && list[0].endedBy(hourAgo) {
			delete(l.sums[h], id)
		}
	}
	for id, x := range l.hosts {
		if h == hostHistory && !exists[id] && (x.report == nil || x.report.at.Before(hourAgo)) {
			delete(l.hosts, id)
		}
	}
}

func (s *Store) flushHosts(ctx context.Context, ids []string) error {
	l := s.live
	any := false
	l.mu.Lock()
	for _, id := range ids {
		h := l.hosts[id]
		any = any || l.nodes[id] != nil || h != nil && (h.report != nil || !h.seen.IsZero())
	}
	l.mu.Unlock()
	if !any {
		return nil
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// What to write is looked up inside the transaction: a host that was
	// deleted or enrolled again before it is forgotten by now.
	type item struct {
		waiting
		node *nodeReport
	}
	items := map[string]item{}
	l.mu.Lock()
	for _, id := range ids {
		x := item{node: l.nodes[id]}
		if h := l.hosts[id]; h != nil {
			x.waiting = waiting{h.report, h.seen}
		}
		if x.report != nil || !x.seen.IsZero() || x.node != nil {
			items[id] = x
		}
	}
	l.mu.Unlock()
	for _, id := range ids {
		x, ok := items[id]
		if !ok {
			continue
		}
		if x.report != nil {
			if err := x.report.saveTx(ctx, tx, id, true); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		if !x.seen.IsZero() {
			if _, err := tx.ExecContext(ctx, `UPDATE agents SET last_seen = max(coalesce(last_seen, 0), ?) WHERE id = ? AND revoked_at IS NULL`, x.seen.Unix(), id); err != nil {
				return err
			}
		}
		if x.node != nil {
			if err := x.node.saveTx(ctx, tx, id); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, x := range items {
		if h := l.hosts[id]; h != nil {
			if h.report == x.report {
				h.report = nil
			}
			if h.seen.Equal(x.seen) {
				h.seen = time.Time{}
			}
		}
		if x.node != nil && l.nodes[id] == x.node {
			delete(l.nodes, id)
		}
	}
	return nil
}

func (s *Store) flushSums(ctx context.Context, h history, ids []string, ended time.Time) (err error) {
	if !s.live.anySums(h, ids, ended) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Inside the transaction, like in flushHosts.
	sums := s.live.take(h, ids, ended)
	defer func() {
		if err != nil {
			s.live.untake(h, sums)
		}
	}()
	for _, id := range ids {
		if err := h.addTx(ctx, tx, id, sums[id]); err != nil {
			return err
		}
	}
	return tx.Commit()
}
