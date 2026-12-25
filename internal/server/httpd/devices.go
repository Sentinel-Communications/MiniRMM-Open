package httpd

// Milestone 14: devices without an agent (switches, UPS units, NAS,
// printers), checked by ping and SNMP from the server.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

var deviceTick = 5 * time.Second // tests shorten it

const (
	deviceCheckMax = 40 * time.Second // the whole check; below the dashboard's write timeout
	devicesAtOnce  = 32
	failingAtOnce  = 16 // devices that didn't (fully) answer the last time
	problemAfter   = 2  // checks in a row before a limit raises an alert
)

// deviceState is what the last check found (devices.state).
type deviceState struct {
	CheckedAt time.Time `json:"checked_at"`
	Status    string    `json:"status"` // devUp, devDown, devUnknown
	Since     time.Time `json:"since"`  // of Status
	Fails     int       `json:"fails"`  // failed checks in a row
	// PingError: the check itself couldn't run, or why a ping failed.
	PingError string             `json:"ping_error,omitempty"`
	RTT       float64            `json:"rtt_ms,omitempty"`
	Lost      int                `json:"lost,omitempty"` // of pingCount
	SNMPError string             `json:"snmp_error,omitempty"`
	Reading   *monitor.Reading   `json:"reading,omitempty"` // the last good one
	Problems  []problem          `json:"problems,omitempty"`
	Web       *monitor.WebResult `json:"web,omitempty"`
	DownAlert int64              `json:"down_alert,omitempty"` // alert ID
	// OKAt is the last check that got an answer, FailedAt the first one
	// since that got none. Held: down, but the alert waits.
	OKAt     time.Time `json:"ok_at,omitzero"`
	FailedAt time.Time `json:"failed_at,omitzero"`
	Held     *held     `json:"held,omitempty"`
}

// silence is when a device that doesn't answer went silent.
func (st *deviceState) silence() silence {
	if st.FailedAt.IsZero() { // stored by an older version
		return silence{To: st.Since}
	}
	return silence{st.OKAt, st.FailedAt}
}

const (
	devUp      = "up"
	devDown    = "down"
	devUnknown = "unknown" // not checked yet, or the server can't check

	pingCount = 3
)

// problem is a limit that is crossed.
type problem struct {
	Key    string    `json:"key"` // section:name
	Text   string    `json:"text"`
	Since  time.Time `json:"since"`
	Checks int       `json:"checks"`
	Raised bool      `json:"raised,omitempty"`
	Alert  int64     `json:"alert,omitempty"`
}

func loadState(d *store.Device) *deviceState {
	st := &deviceState{}
	if d.State != "" {
		_ = json.Unmarshal([]byte(d.State), st)
	}
	if st.Status == "" {
		st.Status = devUnknown
	}
	return st
}

// deviceProbe does the network part of a check (tests replace it).
type deviceProbe struct {
	ping    func(ctx context.Context, address string, count int, timeout time.Duration) (monitor.PingResult, error)
	collect func(ctx context.Context, address, kind string, c monitor.Creds, q []monitor.Query, prev *monitor.Reading) (*monitor.Reading, error)
	web     func(ctx context.Context, c monitor.WebCheck) monitor.WebResult
}

// deviceWorker checks every device when it is due. Devices that didn't
// answer the last time have a lane of their own: each of them takes its
// time to not answer again, and many of them (a switch is down, a site is
// offline) must not keep the working ones from being checked.
func (s *Server) deviceWorker(ctx context.Context) {
	var lanes sync.WaitGroup
	lanes.Go(func() { s.deviceLane(ctx, false, devicesAtOnce) })
	lanes.Go(func() { s.deviceLane(ctx, true, failingAtOnce) })
	lanes.Wait()
}

// deviceLane checks the devices that answered the last time, or those that
// didn't, the longest overdue first.
func (s *Server) deviceLane(ctx context.Context, failing bool, atOnce int) {
	t := time.NewTicker(deviceTick)
	defer t.Stop()
	slots := make(chan struct{}, atOnce)
	var running sync.WaitGroup
	defer running.Wait()
	for {
		s.safely("device checks", func() {
			due, err := s.st.DueDevices(ctx, failing, time.Now(), deviceTick/2)
			if err != nil {
				if ctx.Err() == nil {
					s.log.Error("devices", "err", err)
				}
				return
			}
			if !failing {
				due = append(s.devSoon.take(), due...)
			}
			for _, id := range due {
				if s.devLocks.isBusy(id) {
					continue
				}
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				running.Go(func() {
					defer func() { <-slots }()
					s.safely("device check", func() {
						if err := s.CheckDevice(ctx, id, time.Now()); err != nil && !errors.Is(err, errDeviceBusy) && ctx.Err() == nil {
							s.log.Error("device check", "device", id, "err", err)
						}
					})
				})
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

var errDeviceBusy = errors.New("this device is being checked right now")

// deviceLocks allows one check per device at a time.
type deviceLocks struct {
	mu   sync.Mutex
	busy map[string]bool
}

func (l *deviceLocks) lock(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[id] {
		return false
	}
	if l.busy == nil {
		l.busy = map[string]bool{}
	}
	l.busy[id] = true
	return true
}

func (l *deviceLocks) isBusy(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.busy[id]
}

func (l *deviceLocks) unlock(id string) {
	l.mu.Lock()
	delete(l.busy, id)
	l.mu.Unlock()
}

// CheckDevice checks one device, stores the result and raises alerts.
func (s *Server) CheckDevice(ctx context.Context, id string, now time.Time) error {
	if !s.devLocks.lock(id) {
		return errDeviceBusy
	}
	defer s.devLocks.unlock(id)
	d, err := s.st.GetDevice(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	st := loadState(d)
	prev := *st
	metrics := map[string]float64{}
	s.probe(ctx, d, st, metrics)
	if ctx.Err() != nil {
		return nil // the server is stopping: not the device's fault
	}
	st.CheckedAt = now
	// The config may have changed, or the device may be gone, meanwhile.
	if d, err = s.st.GetDevice(ctx, id); errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	if err := s.judgeDevice(ctx, d, &prev, st, now); err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.st.SaveDeviceCheck(ctx, id, string(b), st.Fails > 0 || st.SNMPError != "", now, metrics); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// probe fills in st from the network. It sets Fails, and Status only to
// say the check couldn't run.
func (s *Server) probe(ctx context.Context, d *store.Device, st *deviceState, metrics map[string]float64) {
	ctx, cancel := context.WithTimeout(ctx, deviceCheckMax)
	defer cancel()
	c := d.Config
	answered, known := false, false
	st.PingError, st.RTT, st.Lost = "", 0, 0
	if d.Kind == monitor.KindWeb {
		res := s.devProbe.web(ctx, monitor.WebCheck{URL: c.URL, Status: c.Status, Text: c.Text})
		if old := st.Web; res.Expires.IsZero() && old != nil {
			// Not reached: the certificate seen last still counts.
			res.Expires, res.Issuer, res.CertError = old.Expires, old.Issuer, old.CertError
		}
		st.Web, st.Reading, known, answered = &res, nil, true, res.Error == ""
		if res.Millis > 0 {
			metrics["web"] = res.Millis
		}
	} else {
		st.Web = nil
	}
	if c.Ping {
		res, err := s.devProbe.ping(ctx, d.Address, pingCount, time.Second)
		if err != nil {
			st.PingError = err.Error()
		}
		if !errors.Is(err, monitor.ErrPingNotAllowed) {
			known, answered = true, res.Received > 0
			st.Lost = pingCount - res.Received
			metrics["loss"] = 100 * float64(st.Lost) / pingCount
			if answered {
				st.RTT = float64(res.RTT.Microseconds()) / 1000
				metrics["rtt"] = st.RTT
			}
		}
	}
	st.SNMPError = ""
	if c.SNMP {
		creds, err := s.deviceCreds(d)
		if err != nil { // secret.key was replaced: says nothing about the device
			st.SNMPError = err.Error()
		} else {
			qs := make([]monitor.Query, len(c.OIDs))
			for i, o := range c.OIDs {
				qs[i] = monitor.Query{Name: o.Name, OID: o.OID, Scale: o.Scale}
			}
			r, err := s.devProbe.collect(ctx, d.Address, d.Kind, creds, qs, st.Reading)
			if err != nil {
				st.SNMPError = err.Error()
			} else {
				st.Reading, answered = r, true
				deviceMetrics(r, c, metrics)
			}
			known = known || !c.Ping
		}
	} else if d.Kind != monitor.KindWeb {
		st.Reading = nil
	}
	switch {
	case answered:
		st.Fails = 0
		st.Status = devUp
		metrics["up"] = 100
	case known:
		st.Fails++
		metrics["up"] = 0
	default:
		st.Status, st.Fails = devUnknown, 0
	}
}

// deviceMetrics picks the values kept for graphs. Traffic is kept only
// for watched ports: a big switch would fill the database.
func deviceMetrics(r *monitor.Reading, c store.DeviceConfig, m map[string]float64) {
	if r.CPU != nil {
		m["cpu"] = *r.CPU
	}
	if r.Mem != nil {
		m["mem"] = r.Mem.Pct()
	}
	for _, d := range r.Disks {
		if len(r.Disks) <= 20 {
			m["disk:"+d.Name] = d.Pct()
		}
	}
	if u := r.UPS; u != nil {
		if u.Charge != nil {
			m["charge"] = *u.Charge
		}
		if u.Load != nil {
			m["load"] = *u.Load
		}
	}
	for _, p := range r.Ports {
		if p.HasRate && slices.Contains(c.Ports, p.Name) {
			m["in:"+p.Name], m["out:"+p.Name] = p.InBps, p.OutBps
		}
	}
	for _, v := range r.Values {
		if v.Num != nil {
			m["oid:"+v.Name] = *v.Num
		}
	}
}

func deviceAAD(id, field string) string { return "device:" + id + ":" + field }

func (s *Server) deviceCreds(d *store.Device) (monitor.Creds, error) {
	c := d.Config
	out := monitor.Creds{Port: c.Port, Version: c.Version, User: c.User, AuthProto: c.AuthProto, PrivProto: c.PrivProto}
	for _, x := range []struct {
		field, sealed string
		to            *string
	}{{"community", c.Community, &out.Community}, {"auth", c.AuthPass, &out.AuthPass}, {"priv", c.PrivPass, &out.PrivPass}} {
		if x.sealed == "" {
			continue
		}
		v, err := s.box.Open(x.sealed, deviceAAD(d.ID, x.field))
		if err != nil {
			return out, errors.New("can't decrypt the stored SNMP password (was secret.key replaced?): enter it again")
		}
		*x.to = v
	}
	return out, nil
}

// --- judging ---

// judgeDevice works out the status and the crossed limits, and raises or
// ends their alerts.
func (s *Server) judgeDevice(ctx context.Context, d *store.Device, prev, st *deviceState, now time.Time) error {
	if st.Fails > 0 {
		st.Status = prev.Status
		if st.Fails >= max(1, d.Config.DownAfter) {
			st.Status = devDown
		}
	}
	if st.Status == devUnknown && prev.Status == devDown && st.DownAlert != 0 {
		st.Status = devDown // can't tell any more: keep the open alert
	}
	if st.Status != prev.Status || st.Since.IsZero() {
		st.Since = now
	}
	switch {
	case st.Fails == 1:
		st.FailedAt = now
	case st.Status == devUp && st.Fails == 0:
		st.OKAt, st.FailedAt = now, time.Time{}
	}
	path := "/devices/" + d.ID
	switch {
	case st.Status == devDown && st.DownAlert == 0:
		if err := s.deviceDown(ctx, d, st, now); err != nil {
			return err
		}
	case st.Status == devUp && prev.Status == devDown:
		if st.DownAlert != 0 {
			if err := s.endAlert(ctx, now, st.DownAlert, alertIn{Type: alertDeviceUp, Key: d.ID, Path: path,
				Title: d.Name + " is back up", Body: fmt.Sprintf("%s (%s) %s again after %s.", d.Name, d.Address, map[bool]string{true: "works", false: "answers"}[st.Web != nil], now.Sub(prev.Since).Round(time.Second))}); err != nil {
				return err
			}
		}
		st.DownAlert = 0
	}
	if st.Status != devDown || st.DownAlert != 0 {
		st.Held = nil
	}
	// Restarts: the uptime went back. A 32-bit counter of hundredths of a
	// second starts over after 497 days, which isn't a restart.
	if p, r := prev.Reading, st.Reading; p != nil && r != nil && st.SNMPError == "" && d.Config.SNMP &&
		r.UptimeSec > 0 && p.UptimeSec > 0 && r.UptimeSec+60 < p.UptimeSec && p.UptimeSec < 496*24*3600 && !s.maintained(ctx, d.ID, now) {
		s.raiseNow(ctx, now, alertIn{Type: alertDeviceRestarted, Key: d.ID, Path: path,
			Title: d.Name + " restarted",
			Body:  fmt.Sprintf("%s (%s) has been up for %s; before, it had been up for %s.", d.Name, d.Address, upFor(r.UptimeSec), upFor(p.UptimeSec))})
	}
	return s.judgeProblems(ctx, d, st, now)
}

// deviceDown raises the alert for a device that is down, or notes why that
// has to wait.
func (s *Server) deviceDown(ctx context.Context, d *store.Device, st *deviceState, now time.Time) error {
	v, err := s.look(ctx, now)
	if err != nil {
		return err
	}
	t := thing{Device: true, ID: d.ID}
	was := st.Held
	if st.Held, err = v.wait(ctx, t, st.silence(), st.Since, was); err != nil || st.Held != nil {
		return err
	}
	why := "It doesn't answer " + checkedBy(d.Config) + "."
	if st.Web != nil {
		why = "Last: " + st.Web.Error + "."
	}
	if st.PingError != "" {
		why += "\nPing: " + st.PingError
	}
	if st.SNMPError != "" {
		why += "\nSNMP: " + st.SNMPError
	}
	if s := was.after(); s != "" {
		why = "Down since " + st.Since.Format(time.RFC1123) + "." + s + " " + why
	}
	st.DownAlert, err = s.raiseID(ctx, now, alertIn{Type: alertDeviceDown, Key: d.ID, Path: "/devices/" + d.ID,
		Title: d.Name + " is down", Body: fmt.Sprintf("%s (%s) is down: %d checks in a row failed. %s%s", d.Name, d.Address, st.Fails, why, v.l.inside(t))})
	return err
}

// maintained reports whether a device is in maintenance.
func (s *Server) maintained(ctx context.Context, id string, now time.Time) bool {
	v, err := s.look(ctx, now)
	if err != nil {
		s.log.Error("maintenance", "device", id, "err", err)
		return false
	}
	return v.maintenance(thing{Device: true, ID: id}) != nil
}

func checkedBy(c store.DeviceConfig) string {
	switch {
	case c.Ping && c.SNMP:
		return "ping or SNMP"
	case c.SNMP:
		return "SNMP"
	}
	return "ping"
}

func upFor(sec int64) string {
	d := time.Duration(sec) * time.Second
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	if d >= time.Hour {
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return d.String()
}

func (s *Server) judgeProblems(ctx context.Context, d *store.Device, st *deviceState, now time.Time) error {
	found, read := findProblems(d, st)
	path := "/devices/" + d.ID
	old := map[string]problem{}
	for _, p := range st.Problems {
		old[p.Key] = p
	}
	var keep []problem
	for _, p := range found {
		o, ok := old[p.Key]
		delete(old, p.Key)
		if ok {
			p.Since, p.Checks, p.Raised, p.Alert = o.Since, o.Checks, o.Raised, o.Alert
		} else {
			p.Since = now
		}
		p.Checks++
		// Losing mains power can't wait for a second check.
		if !p.Raised && (p.Checks >= problemAfter || strings.HasPrefix(p.Key, "ups:")) && !s.maintained(ctx, d.ID, now) {
			typ := alertDeviceProblem
			if strings.HasPrefix(p.Key, "ups:") {
				typ = alertDeviceUPS
			}
			id, err := s.raiseID(ctx, now, alertIn{Type: typ, Key: d.ID + ":" + p.Key, Path: path,
				Title: d.Name + ": " + p.Text, Body: fmt.Sprintf("%s (%s): %s.", d.Name, d.Address, p.Text)})
			if err != nil {
				return err
			}
			p.Raised, p.Alert = true, id
		}
		keep = append(keep, p)
	}
	for _, p := range st.Problems {
		if _, gone := old[p.Key]; !gone {
			continue
		}
		section, _, _ := strings.Cut(p.Key, ":")
		switch {
		case !problemWatched(d, p.Key): // no longer checked: end it quietly
			if p.Alert != 0 {
				if _, err := s.st.ClearAlert(ctx, p.Alert, "no longer checked"); err != nil {
					return err
				}
			}
		case !read[section]:
			keep = append(keep, p) // not read this time: nothing is known
		case p.Raised:
			typ := alertDeviceOK
			if section == "ups" {
				typ = alertDeviceUPSOK
			}
			if err := s.endAlert(ctx, now, p.Alert, alertIn{Type: typ, Key: d.ID + ":" + p.Key, Path: path,
				Title: d.Name + ": resolved: " + p.Text,
				Body:  fmt.Sprintf("%s (%s): no longer the case after %s: %s.", d.Name, d.Address, now.Sub(p.Since).Round(time.Second), p.Text)}); err != nil {
				return err
			}
		}
	}
	st.Problems = keep
	return nil
}

// findProblems compares a check with the device's limits. read says which
// sections were checked: a problem in another one is neither there nor over.
func findProblems(d *store.Device, st *deviceState) (found []problem, read map[string]bool) {
	c := d.Config
	read = map[string]bool{}
	add := func(key, format string, a ...any) {
		if slices.ContainsFunc(found, func(p problem) bool { return p.Key == key }) {
			return // two cartridges with the same name
		}
		found = append(found, problem{Key: key, Text: fmt.Sprintf(format, a...)})
	}
	if w := st.Web; w != nil && !w.Expires.IsZero() {
		read["cert"] = true
		// The checks can be hours apart from the last state: count from now.
		left := time.Until(w.Expires)
		on := w.Expires.Local().Format("Jan 2, 2006")
		if c.CertDays > 0 && left < time.Duration(c.CertDays)*24*time.Hour {
			if left > 0 {
				add("cert:expiry", "the certificate expires in %d days, on %s", int(left.Hours()/24), on)
			} else {
				add("cert:expiry", "the certificate wasn't renewed in time")
			}
		}
		if left <= 0 { // an alert of its own, however long the first one is open
			add("cert:expired", "the certificate expired on %s", on)
		}
		if w.CertError != "" && !c.AnyCert && left > 0 {
			add("cert:invalid", "browsers don't accept the certificate: %s", w.CertError)
		}
	}
	if c.Ping && st.RTT > 0 {
		read["rtt"] = true
		if c.MaxRTT > 0 && st.RTT > float64(c.MaxRTT) {
			add("rtt:", "ping takes %.0f ms (limit %d ms)", st.RTT, c.MaxRTT)
		}
	}
	if !c.SNMP {
		return found, read
	}
	if st.SNMPError != "" {
		// When ping fails as well the device is down, and that is the alert.
		if !c.Ping || st.Lost == pingCount || st.Status == devUnknown {
			return found, read
		}
		read["snmp"] = true
		add("snmp:", "SNMP doesn't answer, but ping does: %s", st.SNMPError)
		return found, read
	}
	read["snmp"] = true
	r := st.Reading
	if r == nil {
		return found, read
	}
	if r.Ports != nil {
		read["port"] = true
		ports := map[string]monitor.Port{}
		for _, p := range r.Ports {
			ports[p.Name] = p
		}
		for _, name := range c.Ports {
			if p, ok := ports[name]; !ok {
				add("port:"+name, "port %s is gone", name)
			} else if !p.Up {
				label := name
				if p.Alias != "" {
					label += " (" + p.Alias + ")"
				}
				add("port:"+name, "port %s is down", label)
			}
		}
	}
	if u := r.UPS; u != nil {
		read["ups"], read["battery"] = true, true
		if u.OnBattery {
			left := ""
			if u.MinutesLeft != nil {
				left = fmt.Sprintf(", about %.0f minutes left", *u.MinutesLeft)
			}
			add("ups:power", "running on battery%s", left)
		}
		if u.BatteryLow {
			add("ups:low", "battery is low")
		}
		if u.Replace {
			add("battery:replace", "battery needs replacing")
		}
		if c.MinBattery > 0 && u.Charge != nil && *u.Charge < float64(c.MinBattery) {
			add("ups:charge", "battery at %.0f%% (limit %d%%)", *u.Charge, c.MinBattery)
		}
	}
	if r.CPU != nil {
		read["cpu"] = true
		if c.MaxCPU > 0 && *r.CPU > float64(c.MaxCPU) {
			add("cpu:", "CPU at %.0f%% (limit %d%%)", *r.CPU, c.MaxCPU)
		}
	}
	if r.Mem != nil {
		read["mem"] = true
		if c.MaxMem > 0 && r.Mem.Pct() > float64(c.MaxMem) {
			add("mem:", "memory at %.0f%% (limit %d%%)", r.Mem.Pct(), c.MaxMem)
		}
	}
	if r.Disks != nil {
		read["disk"] = true
		for _, x := range r.Disks {
			if c.MaxDisk > 0 && x.Pct() > float64(c.MaxDisk) {
				add("disk:"+x.Name, "disk %s at %.0f%% (limit %d%%)", x.Name, x.Pct(), c.MaxDisk)
			}
		}
	}
	if r.Supplies != nil {
		read["supply"] = true
		for _, x := range r.Supplies {
			if c.MinSupply > 0 && x.Pct >= 0 && x.Pct < float64(c.MinSupply) {
				what := "%s at %.0f%% (limit %d%%)"
				if x.Waste {
					what = "%s nearly full, %.0f%% room left (limit %d%%)"
				}
				add("supply:"+x.Name, what, x.Name, x.Pct, c.MinSupply)
			}
		}
	}
	if r.Values != nil {
		read["oid"] = true
		for _, v := range r.Values {
			i := slices.IndexFunc(c.OIDs, func(o store.CustomOID) bool { return o.Name == v.Name })
			if i < 0 || v.Num == nil {
				continue
			}
			if o := c.OIDs[i]; crossed(*v.Num, o.Op, o.Limit) {
				add("oid:"+v.Name, "%s is %s%s (alert when %s %s)", v.Name, v.Text, unitOf(o), o.Op, strconv.FormatFloat(o.Limit, 'f', -1, 64))
			}
		}
	}
	return found, read
}

func unitOf(o store.CustomOID) string {
	if o.Unit == "" {
		return ""
	}
	return " " + o.Unit
}

func crossed(v float64, op string, limit float64) bool {
	switch op {
	case ">":
		return v > limit
	case "<":
		return v < limit
	case "=":
		return v == limit
	case "!=":
		return v != limit
	}
	return false
}

// problemWatched reports whether the device's settings still look for the
// problem. UPS power states are always watched on a UPS.
func problemWatched(d *store.Device, key string) bool {
	c := d.Config
	section, name, _ := strings.Cut(key, ":")
	if section == "cert" {
		return d.Kind == monitor.KindWeb && (name == "expired" || name == "expiry" && c.CertDays > 0 || name == "invalid" && !c.AnyCert)
	}
	if section != "rtt" && !c.SNMP {
		return false
	}
	switch section {
	case "rtt":
		return c.Ping && c.MaxRTT > 0
	case "snmp":
		return c.Ping
	case "port":
		return slices.Contains(c.Ports, name)
	case "ups", "battery":
		return d.Kind == monitor.KindUPS && (name != "charge" || c.MinBattery > 0)
	case "cpu":
		return d.Kind == monitor.KindServer && c.MaxCPU > 0
	case "mem":
		return d.Kind == monitor.KindServer && c.MaxMem > 0
	case "disk":
		return d.Kind == monitor.KindServer && c.MaxDisk > 0
	case "supply":
		return d.Kind == monitor.KindPrinter && c.MinSupply > 0
	case "oid":
		return slices.ContainsFunc(c.OIDs, func(o store.CustomOID) bool { return o.Name == name && o.Op != "" })
	}
	return false
}

// raiseID raises an alert and returns its ID.
func (s *Server) raiseID(ctx context.Context, now time.Time, in alertIn) (int64, error) {
	if err := s.raiseAt(ctx, in, now); err != nil {
		return 0, err
	}
	a, err := s.st.LatestAlert(ctx, in.Type, in.Key)
	if err != nil {
		return 0, err
	}
	return a.ID, nil
}

// endAlert sends the all-clear, or drops the alert if it wasn't sent yet.
func (s *Server) endAlert(ctx context.Context, now time.Time, id int64, ok alertIn) error {
	if id != 0 {
		if cleared, err := s.st.ClearAlert(ctx, id, "over before it was sent"); err != nil || cleared {
			return err
		}
	}
	return s.raiseAt(ctx, ok, now)
}
