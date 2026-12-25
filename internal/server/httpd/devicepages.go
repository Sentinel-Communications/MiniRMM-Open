package httpd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type option struct{ ID, Name string }

var deviceKinds = []option{
	{monitor.KindNetwork, "Network (switch, router, access point)"},
	{monitor.KindUPS, "UPS"},
	{monitor.KindServer, "NAS or server"},
	{monitor.KindPrinter, "Printer"},
	{monitor.KindOther, "Something else"},
}

// deviceKindName includes the kind that has its own form.
func deviceKindName(k string) string {
	if k == monitor.KindWeb {
		return "Website"
	}
	return strings.TrimSuffix(optionName(deviceKinds, k), " (switch, router, access point)")
}

var deviceIntervals = []option{{"30", "30 seconds"}, {"60", "1 minute"}, {"300", "5 minutes"}, {"900", "15 minutes"}}

func optionName(l []option, id string) string {
	for _, o := range l {
		if o.ID == id {
			return o.Name
		}
	}
	return id
}

// --- list ---

type deviceRow struct {
	D        *store.Device
	St       *deviceState
	Dot      string // CSS class
	Status   string
	Kind     string
	Summary  string
	Problems []problem
	Uptime   string // last 24 hours
	// Maintenance is the maintenance time it is in.
	Maintenance string
}

func newDeviceRow(d *store.Device) deviceRow {
	row := deviceRow{D: d, St: loadState(d), Kind: deviceKindName(d.Kind), Uptime: "–"}
	for _, p := range row.St.Problems {
		if p.Raised {
			row.Problems = append(row.Problems, p)
		}
	}
	switch {
	case !d.Enabled:
		row.Dot, row.Status = "never", "paused"
	case row.St.Status == devDown:
		row.Dot, row.Status = "offline", "down"
	case row.St.Status == devUnknown:
		row.Dot, row.Status = "never", "unknown"
	case len(row.Problems) > 0:
		row.Dot, row.Status = "expired", "up, with problems"
	default:
		row.Dot, row.Status = "online", "up"
	}
	if r := row.St.Reading; r != nil {
		row.Summary = readingSummary(r)
	}
	if w := row.St.Web; w != nil && !w.Expires.IsZero() {
		if left := time.Until(w.Expires); left > 0 {
			row.Summary = fmt.Sprintf("certificate: %d days left", int(left.Hours()/24))
		} else {
			row.Summary = "certificate expired"
		}
	}
	return row
}

func readingSummary(r *monitor.Reading) string {
	var l []string
	if n := len(r.Ports); n > 0 {
		up := 0
		for _, p := range r.Ports {
			if p.Up {
				up++
			}
		}
		l = append(l, fmt.Sprintf("%d of %d ports up", up, n))
	}
	if u := r.UPS; u != nil {
		s := "on mains"
		if u.OnBattery {
			s = "on battery"
		}
		if u.Charge != nil {
			s += fmt.Sprintf(", battery %.0f%%", *u.Charge)
		}
		l = append(l, s)
	}
	if r.CPU != nil {
		l = append(l, fmt.Sprintf("CPU %.0f%%", *r.CPU))
	}
	if r.Mem != nil {
		l = append(l, fmt.Sprintf("memory %.0f%%", r.Mem.Pct()))
	}
	if len(r.Disks) > 0 {
		full := slices.MaxFunc(r.Disks, func(a, b monitor.Storage) int { return int(a.Pct()) - int(b.Pct()) })
		l = append(l, fmt.Sprintf("disk %.0f%%", full.Pct()))
	}
	low := -1.0
	for _, s := range r.Supplies {
		if s.Pct >= 0 && (low < 0 || s.Pct < low) {
			low = s.Pct
		}
	}
	if low >= 0 {
		l = append(l, fmt.Sprintf("lowest supply %.0f%%", low))
	}
	return strings.Join(l, " · ")
}

type devicesData struct {
	page
	Rows    []deviceRow
	Down    int
	Problem int
	// NoRule: no alert rule sends "device down" anywhere.
	NoRule bool
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	list, err := s.st.ListDevices(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	up, err := s.st.DeviceAverages(ctx, "", "up", time.Now(), 24*time.Hour)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	open, err := s.openNow(ctx, time.Now(), nil)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := devicesData{page: s.basePage(r, "devices")}
	d.Flash = r.URL.Query().Get("flash")
	for _, x := range list {
		row := newDeviceRow(x)
		row.Maintenance = open.tag(thing{Device: true, ID: x.ID})
		if v, ok := up[x.ID]; ok {
			row.Uptime = fmtUptime(v)
		}
		switch row.Dot {
		case "offline":
			d.Down++
		case "expired":
			d.Problem++
		}
		d.Rows = append(d.Rows, row)
	}
	if c, err := s.alertSettings(ctx); err == nil && len(list) > 0 {
		t, _ := alertTypeOf(alertDeviceDown)
		d.NoRule = len(c.targets(alertDeviceDown, "", 0, t.Priority)) == 0
	}
	s.ui.Render(w, http.StatusOK, "devices", "", d)
}

// fmtUptime never rounds an outage away.
func fmtUptime(pct float64) string {
	if pct >= 100 {
		return "100%"
	}
	return fmt.Sprintf("%.2f%%", math.Floor(pct*100)/100)
}

// --- one device ---

type deviceData struct {
	page
	deviceRow
	Ranges  []option
	Range   string
	Uptimes []option // label, value
	Charts  []chart
	Ports   []portRow
	Values  []valueRow
	Warn    []string

	Since      time.Duration // in this status
	RunningFor string
	Notices    []hostNotice
	Through    string // what it is behind
	Within     string // what is behind it
}

type portRow struct {
	monitor.Port
	Watched bool
	Missing bool
	In, Out string
	Speed   string
}

type valueRow struct {
	monitor.OIDValue
	Unit  string
	Alert string
}

var deviceRanges = []struct {
	id, name string
	span     time.Duration
	step     time.Duration
}{
	{"24h", "24 hours", 24 * time.Hour, 15 * time.Minute},
	{"7d", "7 days", 7 * 24 * time.Hour, 2 * time.Hour},
	{"30d", "30 days", 30 * 24 * time.Hour, 8 * time.Hour},
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) *store.Device {
	d, err := s.st.GetDevice(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return d
}

func (s *Server) handleDevice(w http.ResponseWriter, r *http.Request) {
	dev := s.getDevice(w, r)
	if dev == nil {
		return
	}
	ctx, now := r.Context(), time.Now()
	d := deviceData{page: s.basePage(r, "devices"), deviceRow: newDeviceRow(dev)}
	d.Flash = r.URL.Query().Get("flash")
	look, err := s.look(ctx, now)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	t := thing{Device: true, ID: dev.ID}
	d.Through, d.Within = look.l.through(t), namesText(look.l.within(t))
	if dev.Enabled {
		d.Notices = look.notices(t, d.St.Held)
	}
	rng := deviceRanges[0]
	for _, x := range deviceRanges {
		d.Ranges = append(d.Ranges, option{x.id, x.name})
		if r.URL.Query().Get("range") == x.id {
			rng = x
		}
		up, err := s.st.DeviceAverages(ctx, dev.ID, "up", now, x.span)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if v, ok := up[dev.ID]; ok {
			d.Uptimes = append(d.Uptimes, option{x.name, fmtUptime(v)})
		}
	}
	d.Range = rng.id
	d.Since = now.Sub(d.St.Since)
	if d.St.Reading != nil {
		d.RunningFor = upFor(d.St.Reading.UptimeSec)
	}
	m, err := s.st.DeviceMetrics(ctx, dev.ID, now.Add(-rng.span), rng.step)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d.Charts = deviceCharts(dev, m, now.Add(-rng.span), now, rng.step)
	if w := d.St.Web; w != nil && w.Error != "" {
		d.Warn = append(d.Warn, upperFirst(w.Error)+".")
	}
	if d.St.PingError != "" {
		d.Warn = append(d.Warn, "Ping: "+d.St.PingError)
	}
	if d.St.SNMPError != "" {
		d.Warn = append(d.Warn, "SNMP: "+d.St.SNMPError)
	}
	if rd := d.St.Reading; rd != nil {
		for _, e := range rd.Errors {
			d.Warn = append(d.Warn, "SNMP: couldn't read "+e)
		}
		have := map[string]bool{}
		for _, p := range rd.Ports {
			have[p.Name] = true
			row := portRow{Port: p, Watched: slices.Contains(dev.Config.Ports, p.Name), In: "–", Out: "–", Speed: "–"}
			if p.HasRate {
				row.In, row.Out = fmtBps(p.InBps), fmtBps(p.OutBps)
			}
			if p.SpeedMb > 0 {
				row.Speed = fmtBps(float64(p.SpeedMb) * 1e6)
			}
			d.Ports = append(d.Ports, row)
		}
		if len(rd.Ports) > 0 {
			for _, name := range dev.Config.Ports {
				if !have[name] {
					d.Ports = append(d.Ports, portRow{Port: monitor.Port{Name: name}, Watched: true, Missing: true, In: "–", Out: "–", Speed: "–"})
				}
			}
		}
		for _, v := range rd.Values {
			row := valueRow{OIDValue: v}
			for _, o := range dev.Config.OIDs {
				if o.Name == v.Name {
					row.Unit = o.Unit
					if o.Op != "" {
						row.Alert = "alert when " + o.Op + " " + strconv.FormatFloat(o.Limit, 'f', -1, 64)
					}
				}
			}
			d.Values = append(d.Values, row)
		}
	}
	s.ui.Render(w, http.StatusOK, "device", "", d)
}

// --- charts ---

// chart is one small line graph, drawn as SVG by the server. Each shows
// one series, so it needs no legend.
type chart struct {
	Title, Last string
	Lines       []string // SVG points, one polyline per stretch without a gap
	Dots        [][2]string
	Top, Bottom string
	From, To    string
	Data        string // JSON for the hover text: [[x, y, "time", "value"], …]
	Rows        [][3]string
}

const (
	chartW, chartH = 400.0, 110.0
	chartPad       = 4.0
)

func deviceCharts(d *store.Device, m map[string][]store.MetricPoint, from, to time.Time, step time.Duration) []chart {
	var out []chart
	pct := func(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) + "%" }
	ms := func(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) + " ms" }
	add := func(metric, title string, top float64, f func(float64) string) {
		if p := m[metric]; len(p) > 0 {
			out = append(out, newChart(title, p, from, to, step, top, f))
		}
	}
	add("web", "Answer time", 0, ms)
	add("rtt", "Ping time", 0, ms)
	add("loss", "Lost pings", 100, pct)
	add("charge", "Battery charge", 100, pct)
	add("load", "UPS load", 100, pct)
	add("cpu", "CPU", 100, pct)
	add("mem", "Memory used", 100, pct)
	keys := slices.Sorted(maps.Keys(m))
	for _, k := range keys {
		if name, ok := strings.CutPrefix(k, "disk:"); ok {
			add(k, "Disk "+name+" used", 100, pct)
		}
	}
	if d.Config.SNMP {
		for _, p := range d.Config.Ports {
			add("in:"+p, p+": in", 0, fmtBps)
			add("out:"+p, p+": out", 0, fmtBps)
		}
		for _, o := range d.Config.OIDs {
			add("oid:"+o.Name, o.Name, 0, func(v float64) string { return strconv.FormatFloat(v, 'g', 5, 64) + unitOf(o) })
		}
	}
	return out
}

func newChart(title string, pts []store.MetricPoint, from, to time.Time, step time.Duration, top float64, f func(float64) string) chart {
	lo, hi := 0.0, top
	for _, p := range pts {
		lo = min(lo, p.Avg)
		if top == 0 || p.Avg > top {
			hi = max(hi, niceTop(p.Avg))
		}
	}
	if hi <= lo {
		hi = lo + 1
	}
	layout := "Jan 2 15:04"
	last := "no data now"
	if p := pts[len(pts)-1]; to.Sub(p.At) < 2*step {
		last = f(p.Avg)
	}
	c := chart{Title: title, Last: last, Top: f(hi), Bottom: f(lo),
		From: from.Local().Format(layout), To: "now"}
	var line []string
	var data [][4]any
	flush := func() {
		if len(line) == 1 { // one point alone has no line to draw
			x, y, _ := strings.Cut(line[0], ",")
			c.Dots = append(c.Dots, [2]string{x, y})
		} else if len(line) > 1 {
			c.Lines = append(c.Lines, strings.Join(line, " "))
		}
		line = nil
	}
	for i, p := range pts {
		at := p.At.Add(step / 2) // the middle of what it covers
		x := chartW * min(1, max(0, at.Sub(from).Seconds()/to.Sub(from).Seconds()))
		y := chartPad + (chartH-2*chartPad)*(1-(p.Avg-lo)/(hi-lo))
		if i > 0 && p.At.Sub(pts[i-1].At) > step*3/2 {
			flush() // nothing was measured in between
		}
		line = append(line, fmt.Sprintf("%.1f,%.1f", x, y))
		when := p.At.Local().Format(layout)
		data = append(data, [4]any{math.Round(x*10) / 10, math.Round(y*10) / 10, when, f(p.Avg) + " (peak " + f(p.Peak) + ")"})
		c.Rows = append(c.Rows, [3]string{when, f(p.Avg), f(p.Peak)})
	}
	flush()
	slices.Reverse(c.Rows)
	b, _ := json.Marshal(data)
	c.Data = string(b)
	return c
}

// niceTop rounds up to 1, 2 or 5 times a power of ten.
func niceTop(v float64) float64 {
	if v <= 0 {
		return 0
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, n := range []float64{1, 2, 5, 10} {
		if v <= n*p {
			return n * p
		}
	}
	return v
}

func fmtBps(v float64) string {
	for _, u := range []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s"} {
		if v < 1000 || u == "Gbit/s" {
			return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) + " " + u
		}
		v /= 1000
	}
	return ""
}

// --- editing ---

type deviceFormData struct {
	page
	D          *store.Device
	New        bool
	Kinds      []option
	Intervals  []option
	AuthProtos []string
	PrivProtos []string
	OIDs       []store.CustomOID // with empty rows to fill in
	Ops        []string
	Behind     scopeForm
}

const maxOIDs = 20

func (s *Server) deviceForm(w http.ResponseWriter, r *http.Request, code int, d *store.Device, isNew bool, errMsg string) {
	var c store.Scope
	if d.Config.Behind != nil {
		c = *d.Config.Behind
	}
	behind, err := s.scopeForm(r.Context(), c, true, d.ID, "Everything else (for what the whole network hangs on)")
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if d.Kind == monitor.KindWeb {
		p := s.basePage(r, "devices")
		p.Error = errMsg
		s.ui.Render(w, code, "webform", "", struct {
			page
			D         *store.Device
			New       bool
			Intervals []option
			Behind    scopeForm
		}{p, d, isNew, webIntervals, behind})
		return
	}
	f := deviceFormData{page: s.basePage(r, "devices"), D: d, New: isNew, Kinds: deviceKinds, Intervals: deviceIntervals, Behind: behind,
		AuthProtos: []string{"SHA", "SHA224", "SHA256", "SHA384", "SHA512", "MD5"},
		PrivProtos: []string{"AES", "AES192", "AES256", "AES192C", "AES256C", "DES"},
		Ops:        []string{">", "<", "=", "!="}}
	f.OIDs = append(f.OIDs, d.Config.OIDs...)
	for i := 0; i < 3 && len(f.OIDs) < maxOIDs; i++ {
		f.OIDs = append(f.OIDs, store.CustomOID{})
	}
	f.Error = errMsg
	s.ui.Render(w, code, "deviceform", "", f)
}

func (s *Server) handleDeviceForm(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") == "" && r.URL.Query().Get("kind") == monitor.KindWeb {
		s.deviceForm(w, r, http.StatusOK, &store.Device{Kind: monitor.KindWeb, Enabled: true, Config: store.DeviceConfig{
			IntervalSec: 300, DownAfter: 2, CertDays: 21}}, true, "")
		return
	}
	if r.PathValue("id") == "" {
		s.deviceForm(w, r, http.StatusOK, &store.Device{Kind: monitor.KindNetwork, Enabled: true, Config: store.DeviceConfig{
			IntervalSec: 60, DownAfter: 3, Ping: true, Port: 161, Version: "2c", MaxDisk: 90, MinBattery: 50, MinSupply: 10}}, true, "")
		return
	}
	if d := s.getDevice(w, r); d != nil {
		s.deviceForm(w, r, http.StatusOK, d, false, "")
	}
}

var (
	deviceAddrRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$|^::[A-Fa-f0-9:.]+$`)
	oidRE        = regexp.MustCompile(`^[012](\.(0|[1-9][0-9]{0,9})){2,60}$`)
)

// deviceFromForm reads the form into d. The error is for the admin.
func (s *Server) deviceFromForm(r *http.Request, d *store.Device) error {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	c := &d.Config
	var bad error
	fail := func(format string, a ...any) {
		if bad == nil {
			bad = fmt.Errorf(format, a...)
		}
	}
	number := func(k, what string, lo, hi int) int {
		if v(k) == "" && lo == 0 {
			return 0
		}
		n, err := strconv.Atoi(v(k))
		if err != nil || n < lo || n > hi {
			fail("%s is a number from %d to %d.", what, lo, hi)
		}
		return n
	}
	oldAddress, oldPort := d.Address, c.Port
	d.Name, d.Address, d.Kind = v("name"), v("address"), v("kind")
	if d.Name == "" || utf8.RuneCountInString(d.Name) > 100 {
		fail("Give the device a name of up to 100 characters.")
	}
	if !deviceAddrRE.MatchString(d.Address) {
		fail("Enter the device's IP address or DNS name, without http:// or a port.")
	}
	if !slices.ContainsFunc(deviceKinds, func(o option) bool { return o.ID == d.Kind }) {
		fail("Choose what kind of device it is.")
	}
	d.Enabled = v("enabled") == "1"
	c.Ping, c.SNMP = v("ping") == "1", v("snmp") == "1"
	if !c.Ping && !c.SNMP {
		fail("Turn on ping, SNMP or both.")
	}
	c.IntervalSec = number("interval", "The interval in seconds", 30, 3600)
	c.DownAfter = number("down_after", "Failed checks before the alert", 1, 60)
	c.MaxRTT = number("max_rtt", "The ping time limit", 0, 1000)
	c.MaxCPU = number("max_cpu", "The CPU limit", 0, 100)
	c.MaxMem = number("max_mem", "The memory limit", 0, 100)
	c.MaxDisk = number("max_disk", "The disk limit", 0, 100)
	c.MinBattery = number("min_battery", "The battery limit", 0, 100)
	c.MinSupply = number("min_supply", "The supplies limit", 0, 100)
	c.Port = number("port", "The SNMP port", 1, 65535)
	c.Version, c.User, c.AuthProto, c.PrivProto = v("version"), v("user"), v("auth_proto"), v("priv_proto")
	if c.Version != "3" {
		c.Version = "2c"
	}
	if _, ok := monitor.AuthProtos[c.AuthProto]; !ok {
		c.AuthProto = ""
	}
	if _, ok := monitor.PrivProtos[c.PrivProto]; !ok {
		c.PrivProto = ""
	}
	// Stored passwords go only to the address they were entered for.
	moved := oldAddress != "" && (d.Address != oldAddress || c.Port != oldPort)
	dropped := false
	for _, x := range []struct {
		field string
		to    *string
	}{{"community", &c.Community}, {"auth", &c.AuthPass}, {"priv", &c.PrivPass}} {
		sec := r.PostFormValue(x.field) // spaces may be part of it
		if sec == "" {
			if moved && *x.to != "" {
				*x.to, dropped = "", true
			}
			continue // empty keeps the stored one
		}
		if len(sec) > 255 || x.field != "community" && len(sec) < 8 {
			fail("SNMPv3 passwords have 8 to 255 characters, a community up to 255.")
			continue
		}
		sealed, err := s.box.Seal(sec, deviceAAD(d.ID, x.field))
		if err != nil {
			return errors.New("The password couldn't be stored.")
		}
		*x.to = sealed
	}
	// Keep only what the chosen version uses.
	if c.Version == "3" {
		c.Community = ""
	} else {
		c.User, c.AuthProto, c.PrivProto = "", "", ""
	}
	if c.AuthProto == "" {
		c.AuthPass = ""
	}
	if c.PrivProto == "" {
		c.PrivPass = ""
	}
	if c.SNMP {
		switch {
		case dropped && (c.Version == "2c" && c.Community == "" || c.AuthProto != "" && c.AuthPass == "" || c.PrivProto != "" && c.PrivPass == ""):
			fail("The address or port changed: enter the SNMP community or passwords again, so the stored ones can't be sent to another device.")
		case c.Version == "2c" && c.Community == "":
			fail("Enter the SNMP community.")
		case c.Version == "3" && (c.User == "" || len(c.User) > 32):
			fail("Enter the SNMPv3 user name (up to 32 characters).")
		case c.AuthProto != "" && c.AuthPass == "":
			fail("Enter the SNMPv3 authentication password.")
		case c.PrivProto != "" && c.AuthProto == "":
			fail("SNMPv3 encryption needs authentication too.")
		case c.PrivProto != "" && c.PrivPass == "":
			fail("Enter the SNMPv3 encryption password.")
		}
	}
	c.OIDs = nil
	f := r.PostForm
	at := func(k string, i int) string {
		if i < len(f[k]) {
			return strings.TrimSpace(f[k][i])
		}
		return ""
	}
	float := func(v, what string, i int) float64 {
		if v == "" {
			return 0
		}
		n, err := strconv.ParseFloat(strings.Replace(v, ",", ".", 1), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			fail("OID row %d: the %s must be a number.", i+1, what)
			return 0
		}
		return n
	}
	for i := 0; i < len(f["oid"]) && i < maxOIDs; i++ {
		o := store.CustomOID{Name: at("oid_name", i), OID: strings.TrimPrefix(at("oid", i), "."), Unit: at("oid_unit", i),
			Scale: float(at("oid_scale", i), "factor", i), Op: at("oid_op", i), Limit: float(at("oid_limit", i), "limit", i)}
		if o.Name == "" && o.OID == "" {
			continue
		}
		switch {
		case o.Name == "" || len(o.Name) > 60 || len(o.Unit) > 20:
			fail("OID row %d: give it a name (up to 60 characters; units up to 20).", i+1)
		case !oidRE.MatchString(o.OID):
			fail("OID row %d: enter the OID as numbers, such as 1.3.6.1.2.1.1.3.0.", i+1)
		case slices.ContainsFunc(c.OIDs, func(x store.CustomOID) bool { return x.Name == o.Name }):
			fail("OID row %d: the name %q is already used.", i+1, o.Name)
		case o.Op != "" && !slices.Contains([]string{">", "<", "=", "!="}, o.Op):
			fail("OID row %d: choose a comparison.", i+1)
		case o.Op != "" && at("oid_limit", i) == "":
			fail("OID row %d: enter the limit to compare with.", i+1)
		}
		c.OIDs = append(c.OIDs, o)
	}
	return bad
}

var webIntervals = []option{{"60", "1 minute"}, {"300", "5 minutes"}, {"900", "15 minutes"}, {"3600", "1 hour"}}

// webFromForm reads the website form.
func webFromForm(r *http.Request, d *store.Device) error {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	num := func(k string) int { n, err := strconv.Atoi(v(k)); return map[bool]int{true: n, false: -1}[err == nil] }
	d.Kind, d.Name, d.Enabled = monitor.KindWeb, v("name"), v("enabled") == "1"
	d.Config = store.DeviceConfig{Behind: d.Config.Behind, IntervalSec: num("interval"), DownAfter: num("down_after"), URL: v("url"), Text: v("text"),
		CertDays: num("cert_days"), AnyCert: v("any_cert") == "1"}
	c := &d.Config
	if v("status") != "" {
		c.Status = num("status")
	}
	u, err := monitor.ParseWebURL(c.URL)
	switch {
	case d.Name == "" || utf8.RuneCountInString(d.Name) > 100:
		return errors.New("Give it a name of up to 100 characters.")
	case err != nil:
		return errors.New(upperFirst(err.Error()) + ".")
	case c.IntervalSec < 30 || c.IntervalSec > 3600:
		return errors.New("Choose how often to check.")
	case c.DownAfter < 1 || c.DownAfter > 60:
		return errors.New("Failed checks before the alert is a number from 1 to 60.")
	case v("status") != "" && (c.Status < 100 || c.Status > 599):
		return errors.New("The expected status is a number from 100 to 599, or empty.")
	case utf8.RuneCountInString(c.Text) > 200:
		return errors.New("The expected text has up to 200 characters.")
	case c.CertDays < 0 || c.CertDays > 365:
		return errors.New("The days before the certificate expires are a number from 0 to 365.")
	}
	c.URL, d.Address = u.String(), u.Host
	return nil
}

func (s *Server) handleSaveDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	isNew := r.PathValue("id") == ""
	d := &store.Device{ID: store.NewID()}
	if !isNew {
		if d = s.getDevice(w, r); d == nil {
			return
		}
	}
	read := s.deviceFromForm
	if d.Kind == monitor.KindWeb || isNew && r.PostFormValue("kind") == monitor.KindWeb {
		read = webFromForm
	}
	was := d.Config.Behind
	err := read(r, d)
	if behindErr := s.behindFromForm(r, d); err == nil {
		err = behindErr
	}
	if err != nil {
		s.deviceForm(w, r, http.StatusBadRequest, d, isNew, err.Error())
		return
	}
	if err := s.st.SaveDevice(ctx, d); err != nil {
		s.pageError(w, r, err)
		return
	}
	s.layout.Store(nil)
	detail := fmt.Sprintf("name=%s address=%s kind=%s ping=%t snmp=%t", d.Name, d.Address, d.Kind, d.Config.Ping, d.Config.SNMP)
	if !reflect.DeepEqual(was, d.Config.Behind) {
		detail += fmt.Sprintf(" behind=%q", s.behindText(ctx, d))
	}
	action := "device.edit"
	if isNew {
		action = "device.add"
	}
	_ = s.st.Audit(ctx, sessionFrom(r).Username, action, d.ID, detail, remoteIP(r))
	if !d.Enabled {
		redirectFlash(w, r, "/devices/"+d.ID, "Saved. Checks are paused.")
		return
	}
	redirectFlash(w, r, "/devices/"+d.ID, "Saved. "+s.checkNow(ctx, d.ID))
}

// behindFromForm reads what is behind a device. Older forms don't have it.
func (s *Server) behindFromForm(r *http.Request, d *store.Device) error {
	if !r.PostForm.Has("scope") {
		return nil
	}
	c, err := s.scopeFromForm(r)
	c.Devices = slices.DeleteFunc(c.Devices, func(id string) bool { return id == d.ID })
	d.Config.Behind = nil
	if !c.Empty() {
		d.Config.Behind = &c
	}
	if err != nil {
		return err
	}
	all, err := s.st.ListDevices(r.Context())
	if err != nil {
		return err
	}
	others := map[string]*store.Device{}
	for _, x := range all {
		if x.ID != d.ID {
			others[x.ID] = x
			if c.All && x.Config.Behind != nil && x.Config.Behind.All {
				return errForm{"Everything is behind " + x.Name + " already, and only one device can have that. Tick what is behind this one."}
			}
		}
	}
	// Nothing can be behind itself, by whatever way.
	seen := map[string]bool{}
	for todo := c.Devices; len(todo) > 0; todo = todo[1:] {
		x := others[todo[0]]
		if x == nil || seen[x.ID] || x.Config.Behind == nil {
			continue
		}
		seen[x.ID] = true
		if slices.Contains(x.Config.Behind.Devices, d.ID) {
			return errForm{"That would be a circle: this device is behind " + x.Name + "."}
		}
		todo = append(todo, x.Config.Behind.Devices...)
	}
	return nil
}

func (s *Server) behindText(ctx context.Context, d *store.Device) string {
	groups, err := s.st.ListGroups(ctx)
	if err != nil || d.Config.Behind == nil {
		return "nothing"
	}
	l, err := s.newLayout(ctx, nil)
	if err != nil {
		return ""
	}
	return scopeText(*d.Config.Behind, groups, l)
}

// checkNow checks a device and says how it went.
func (s *Server) checkNow(ctx context.Context, id string) string {
	if err := s.CheckDevice(ctx, id, time.Now()); errors.Is(err, errDeviceBusy) {
		return "It is being checked right now; reload in a moment."
	} else if err != nil {
		s.log.Error("device check", "device", id, "err", err)
		return "The check failed; the error is in the server's log."
	}
	d, err := s.st.GetDevice(ctx, id)
	if err != nil {
		return ""
	}
	st := loadState(d)
	var l []string
	if w := st.Web; w != nil {
		if w.Error != "" {
			return "It doesn't work now: " + w.Error + "."
		}
		return fmt.Sprintf("It answered in %.0f ms.", w.Millis)
	}
	switch {
	case d.Config.Ping && st.RTT > 0:
		l = append(l, fmt.Sprintf("Ping: answered in %.1f ms.", st.RTT))
	case d.Config.Ping && st.PingError != "":
		l = append(l, "Ping: "+st.PingError+".")
	case d.Config.Ping:
		l = append(l, "Ping: no answer.")
	}
	if d.Config.SNMP {
		if st.SNMPError != "" {
			l = append(l, "SNMP: "+st.SNMPError+".")
		} else {
			l = append(l, "SNMP: read.")
		}
	}
	return strings.Join(l, " ")
}

func (s *Server) handleCheckDevice(w http.ResponseWriter, r *http.Request) {
	d := s.getDevice(w, r)
	if d == nil {
		return
	}
	redirectFlash(w, r, "/devices/"+d.ID, s.checkNow(r.Context(), d.ID))
}

// handleDevicePorts saves which ports raise an alert when they go down.
func (s *Server) handleDevicePorts(w http.ResponseWriter, r *http.Request) {
	d := s.getDevice(w, r)
	if d == nil {
		return
	}
	known := map[string]bool{}
	for _, p := range d.Config.Ports {
		known[p] = true
	}
	if rd := loadState(d).Reading; rd != nil {
		for _, p := range rd.Ports {
			known[p.Name] = true
		}
	}
	_ = r.ParseForm()
	d.Config.Ports = nil
	for _, p := range r.PostForm["port"] {
		if known[p] && !slices.Contains(d.Config.Ports, p) {
			d.Config.Ports = append(d.Config.Ports, p)
		}
	}
	if err := s.st.SaveDevice(r.Context(), d); err != nil {
		s.pageError(w, r, err)
		return
	}
	n := len(d.Config.Ports)
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "device.ports", d.ID, fmt.Sprintf("watched=%d", n), remoteIP(r))
	redirectFlash(w, r, "/devices/"+d.ID, fmt.Sprintf("%d port%s watched.", n, plural(n)))
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.getDevice(w, r)
	if d == nil {
		return
	}
	defer s.layout.Store(nil)
	st := loadState(d)
	ids := []int64{st.DownAlert}
	for _, p := range st.Problems {
		ids = append(ids, p.Alert)
	}
	if err := s.st.DeleteDevice(ctx, d.ID); err != nil {
		s.pageError(w, r, err)
		return
	}
	for _, id := range ids {
		if id != 0 {
			_, _ = s.st.ClearAlert(ctx, id, "the device was deleted")
		}
	}
	_ = s.st.Audit(ctx, sessionFrom(r).Username, "device.delete", d.ID, "name="+d.Name, remoteIP(r))
	redirectFlash(w, r, "/devices", d.Name+" deleted.")
}
