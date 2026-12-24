package monitor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// Device kinds. The kind decides which tables are read.
const (
	KindNetwork = "network"
	KindUPS     = "ups"
	KindServer  = "server"
	KindPrinter = "printer"
	KindWeb     = "web" // a website or a certificate: no ping or SNMP
	KindOther   = "other"
)

// Creds is how to talk SNMP to a device.
type Creds struct {
	Port      int
	Version   string // 2c, 3
	Community string
	User      string
	AuthProto string
	AuthPass  string
	PrivProto string
	PrivPass  string
}

// AuthProtos and PrivProtos are the SNMPv3 choices, by the names used in
// the dashboard. AES192/256 exist in two incompatible flavours; the "C"
// ones are Cisco's.
var (
	AuthProtos = map[string]gosnmp.SnmpV3AuthProtocol{"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224,
		"SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512}
	PrivProtos = map[string]gosnmp.SnmpV3PrivProtocol{"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192,
		"AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C}
)

// Reading is what one SNMP check found. A nil part wasn't read: the kind
// doesn't have it, the device doesn't support it, or it failed (Errors).
type Reading struct {
	At          time.Time  `json:"at"`
	Name        string     `json:"name,omitempty"`
	Descr       string     `json:"descr,omitempty"`
	Location    string     `json:"location,omitempty"`
	UptimeSec   int64      `json:"uptime_sec,omitempty"`
	Ports       []Port     `json:"ports,omitempty"`
	UPS         *UPS       `json:"ups,omitempty"`
	CPU         *float64   `json:"cpu,omitempty"` // percent
	Mem         *Storage   `json:"mem,omitempty"`
	Disks       []Storage  `json:"disks,omitempty"`
	Supplies    []Supply   `json:"supplies,omitempty"`
	Trays       []Supply   `json:"trays,omitempty"`
	Pages       int64      `json:"pages,omitempty"`
	Values      []OIDValue `json:"values,omitempty"`
	Unsupported []string   `json:"unsupported,omitempty"` // parts the device has no data for
	Errors      []string   `json:"errors,omitempty"`
}

// Port is a network interface.
type Port struct {
	Index   int    `json:"index"`
	Name    string `json:"name"`
	Alias   string `json:"alias,omitempty"`
	Admin   bool   `json:"admin"` // turned on
	Up      bool   `json:"up"`
	SpeedMb int64  `json:"speed_mb,omitempty"`
	// Counters as the device reports them; Wide: 64 bits.
	InOctets  uint64 `json:"in_octets"`
	OutOctets uint64 `json:"out_octets"`
	Wide      bool   `json:"wide,omitempty"`
	ErrCount  uint64 `json:"err_count"` // in + out, 32-bit counters
	// Since the previous check; HasRate is false on the first one.
	HasRate  bool    `json:"has_rate,omitempty"`
	InBps    float64 `json:"in_bps,omitempty"`
	OutBps   float64 `json:"out_bps,omitempty"`
	ErrPerMn float64 `json:"err_per_min,omitempty"`
}

// UPS is a UPS's state; nil: not reported.
type UPS struct {
	OnBattery   bool     `json:"on_battery"`
	BatteryLow  bool     `json:"battery_low"`
	Replace     bool     `json:"replace,omitempty"` // the UPS asks for a new battery
	Charge      *float64 `json:"charge,omitempty"`  // percent
	MinutesLeft *float64 `json:"minutes_left,omitempty"`
	Load        *float64 `json:"load,omitempty"` // percent
}

// Storage is a disk or memory, in bytes.
type Storage struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Used int64  `json:"used"`
}

// Pct is how full it is.
func (s Storage) Pct() float64 {
	if s.Size <= 0 {
		return 0
	}
	return 100 * float64(s.Used) / float64(s.Size)
}

// Supply is toner, ink or paper. Pct -1: the printer doesn't say how much;
// Waste: a waste container, where full is bad (Pct is the room left).
type Supply struct {
	Name  string  `json:"name"`
	Pct   float64 `json:"pct"`
	Waste bool    `json:"waste,omitempty"`
}

// OIDValue is a custom OID's value.
type OIDValue struct {
	Name  string   `json:"name"`
	Text  string   `json:"text"`
	Num   *float64 `json:"num,omitempty"`
	Error string   `json:"error,omitempty"`
}

// Query is a custom OID to read.
type Query struct {
	Name, OID string
	Scale     float64
}

const (
	maxRows = 2048 // per table column
	maxText = 200
)

type session struct {
	g *gosnmp.GoSNMP
}

// Collect reads a device. prev (may be nil) is the previous reading, for
// traffic rates. An error means the device doesn't answer SNMP at all;
// parts that fail later are listed in Reading.Errors.
func Collect(ctx context.Context, address, kind string, c Creds, queries []Query, prev *Reading) (*Reading, error) {
	ip, err := resolve(ctx, address)
	if err != nil {
		return nil, err
	}
	g := &gosnmp.GoSNMP{Target: ip.String(), Port: uint16(c.Port), Transport: "udp", Context: ctx, Timeout: 2 * time.Second, Retries: 2,
		MaxOids: 20, MaxRepetitions: 20}
	if err := c.apply(g); err != nil {
		return nil, err
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	defer g.Close()
	s := &session{g}
	r := &Reading{At: time.Now()}
	if err := s.system(r, kind); err != nil {
		return nil, explain(err, c)
	}
	part := func(name string, f func(*Reading) (bool, error)) {
		if ctx.Err() != nil {
			r.Errors = append(r.Errors, name+": no time left")
			return
		}
		found, err := f(r)
		switch {
		case err != nil:
			r.Errors = append(r.Errors, name+": "+err.Error())
		case !found:
			r.Unsupported = append(r.Unsupported, name)
		}
	}
	// Short parts first: a slow switch may use up the time on its ports.
	if len(queries) > 0 {
		part("your OIDs", func(r *Reading) (bool, error) { return true, s.custom(r, queries) })
	}
	switch kind {
	case KindUPS:
		part("UPS", s.ups)
	case KindServer:
		part("CPU", s.cpu)
		part("disks and memory", s.storage)
	case KindPrinter:
		part("supplies", s.printer)
	}
	if kind == KindNetwork || kind == KindServer || kind == KindOther {
		part("ports", func(r *Reading) (bool, error) { return s.ports(r, prev) })
	}
	return r, nil
}

func (c Creds) apply(g *gosnmp.GoSNMP) error {
	if c.Version != "3" {
		g.Version, g.Community = gosnmp.Version2c, c.Community
		return nil
	}
	g.Version, g.SecurityModel = gosnmp.Version3, gosnmp.UserSecurityModel
	p := &gosnmp.UsmSecurityParameters{UserName: c.User, AuthenticationProtocol: gosnmp.NoAuth, PrivacyProtocol: gosnmp.NoPriv}
	g.MsgFlags = gosnmp.NoAuthNoPriv
	if c.AuthProto != "" {
		a, ok := AuthProtos[c.AuthProto]
		if !ok {
			return fmt.Errorf("unknown authentication %q", c.AuthProto)
		}
		g.MsgFlags, p.AuthenticationProtocol, p.AuthenticationPassphrase = gosnmp.AuthNoPriv, a, c.AuthPass
		if c.PrivProto != "" {
			e, ok := PrivProtos[c.PrivProto]
			if !ok {
				return fmt.Errorf("unknown encryption %q", c.PrivProto)
			}
			g.MsgFlags, p.PrivacyProtocol, p.PrivacyPassphrase = gosnmp.AuthPriv, e, c.PrivPass
		}
	}
	g.SecurityParameters = p
	return nil
}

// explain turns a failed first request into something to act on.
func explain(err error, c Creds) error {
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, gosnmp.ErrUnknownUsername):
		return errors.New("the device doesn't know this SNMPv3 user")
	case errors.Is(err, gosnmp.ErrWrongDigest):
		return errors.New("wrong SNMPv3 authentication password or protocol")
	case errors.Is(err, gosnmp.ErrDecryption):
		return errors.New("wrong SNMPv3 encryption password or protocol")
	case errors.Is(err, gosnmp.ErrUnknownSecurityLevel):
		return errors.New("the device doesn't accept this SNMPv3 security level for this user")
	case strings.Contains(msg, "not authentic"):
		return errors.New("the SNMPv3 user, authentication password or authentication protocol is wrong")
	case strings.Contains(msg, "refused"):
		return errors.New("nothing is listening on the SNMP port: SNMP is off in the device, or its controller (UniFi, Omada) hasn't sent it the setting yet")
	case strings.Contains(msg, "timeout") || errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded):
		if c.Version == "3" {
			return errors.New("no answer to SNMP: check that SNMPv3 is on, the encryption password and protocol, and that the device allows this server's address")
		}
		return errors.New("no answer to SNMP: check that SNMP v2c is on, the community, and that the device allows this server's address")
	}
	return err
}

// --- requests ---

// get reads single values; missing ones are left out.
func (s *session) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	for len(oids) > 0 {
		n := min(len(oids), s.g.MaxOids)
		p, err := s.g.Get(oids[:n])
		if err != nil {
			return nil, err
		}
		for _, v := range p.Variables {
			if present(v) {
				out[strings.TrimPrefix(v.Name, ".")] = v
			}
		}
		oids = oids[n:]
	}
	return out, nil
}

func present(v gosnmp.SnmpPDU) bool {
	switch v.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null, gosnmp.UnknownType:
		return false
	}
	return v.Value != nil
}

var errTooLong = errors.New("the table is too long")

// column reads a table column by row index (the OID after the column).
func (s *session) column(oid string) (map[string]gosnmp.SnmpPDU, error) {
	out := map[string]gosnmp.SnmpPDU{}
	err := s.g.BulkWalk(oid, func(v gosnmp.SnmpPDU) error {
		if len(out) >= maxRows {
			return errTooLong
		}
		if idx, ok := strings.CutPrefix(strings.TrimPrefix(v.Name, "."), oid+"."); ok && present(v) {
			out[idx] = v
		}
		return nil
	})
	return out, err
}

// columns reads several; the first must work, the others may be missing.
func (s *session) columns(oids ...string) ([]map[string]gosnmp.SnmpPDU, error) {
	out := make([]map[string]gosnmp.SnmpPDU, len(oids))
	for i, oid := range oids {
		c, err := s.column(oid)
		if err != nil {
			return nil, err
		}
		out[i] = c
		if i == 0 && len(c) == 0 {
			return out, nil
		}
	}
	return out, nil
}

// num returns a numeric value. Some devices send numbers as text.
func num(v gosnmp.SnmpPDU) (float64, bool) {
	switch x := v.Value.(type) {
	case nil:
		return 0, false
	case []byte:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(x)), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string: // an OID or IP address
		return 0, false
	case float32:
		return float64(x), !math.IsNaN(float64(x)) && !math.IsInf(float64(x), 0)
	case float64:
		return x, !math.IsNaN(x) && !math.IsInf(x, 0)
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, *big.Int:
		f, _ := new(big.Float).SetInt(gosnmp.ToBigInt(x)).Float64()
		return f, true
	}
	return 0, false
}

func count(v gosnmp.SnmpPDU) uint64 {
	switch v.Value.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, *big.Int:
		if b := gosnmp.ToBigInt(v.Value); b.IsUint64() {
			return b.Uint64()
		}
	}
	return 0
}

// text returns a value for display. It comes from the network: it is cut
// short and stripped of control characters.
func text(v gosnmp.SnmpPDU) string {
	switch x := v.Value.(type) {
	case nil:
		return ""
	case []byte:
		return clean(string(x))
	case string:
		return clean(strings.TrimPrefix(x, "."))
	}
	if f, ok := num(v); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return ""
}

func clean(s string) string {
	s = strings.TrimRight(s, "\x00")
	if !utf8.ValidString(s) {
		printable := true
		r := make([]rune, 0, len(s))
		for i := 0; i < len(s); i++ { // Latin-1, or not text at all
			if s[i] < 0x20 || s[i] >= 0x7f && s[i] < 0xa0 {
				printable = false
				break
			}
			r = append(r, rune(s[i]))
		}
		if !printable {
			return fmt.Sprintf("%x", s[:min(len(s), 32)])
		}
		s = string(r)
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == ' ' }), " ")
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + "…"
	}
	return s
}

// --- parts ---

const (
	oidDescr    = "1.3.6.1.2.1.1.1.0"
	oidUptime   = "1.3.6.1.2.1.1.3.0"
	oidName     = "1.3.6.1.2.1.1.5.0"
	oidLocation = "1.3.6.1.2.1.1.6.0"
	oidHRUptime = "1.3.6.1.2.1.25.1.1.0"
)

func (s *session) system(r *Reading, kind string) error {
	v, err := s.get(oidDescr, oidUptime, oidName, oidLocation, oidHRUptime)
	if err != nil {
		return err
	}
	if len(v) == 0 {
		return errors.New("the device answers SNMP but shows nothing: check which parts (view) this community or user may read, and for SNMPv3 whether the user needs encryption")
	}
	r.Descr, r.Name, r.Location = text(v[oidDescr]), text(v[oidName]), text(v[oidLocation])
	up, _ := num(v[oidUptime])
	// On a computer the first is the SNMP service's own uptime.
	if h, ok := num(v[oidHRUptime]); ok && kind == KindServer {
		up = h
	}
	r.UptimeSec = int64(up / 100)
	return nil
}

func (s *session) custom(r *Reading, qs []Query) error {
	oids := make([]string, len(qs))
	for i, q := range qs {
		oids[i] = q.OID
	}
	v, err := s.get(oids...)
	if err != nil {
		return err
	}
	for _, q := range qs {
		o := OIDValue{Name: q.Name}
		pdu, ok := v[q.OID]
		if !ok {
			o.Error = "the device has no such value"
		} else if f, ok := num(pdu); ok {
			if q.Scale != 0 {
				f *= q.Scale
			}
			f = math.Round(f*1e6) / 1e6
			o.Num, o.Text = &f, strconv.FormatFloat(f, 'f', -1, 64)
		} else {
			o.Text = text(pdu)
		}
		r.Values = append(r.Values, o)
	}
	return nil
}

func (s *session) ports(r *Reading, prev *Reading) (bool, error) {
	const ift, ifx = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."
	c, err := s.columns(ift+"8", ift+"7", ift+"2", ifx+"1", ifx+"18", ifx+"15", ift+"5", ift+"14", ift+"20", ifx+"6", ifx+"10")
	if err != nil {
		return false, err
	}
	oper, admin, descr, name, alias, high, speed, inErr, outErr, hcIn, hcOut := c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10]
	if len(oper) == 0 {
		return false, nil
	}
	at := time.Now()
	wide := len(hcIn) > 0 && len(hcOut) > 0
	in, out := hcIn, hcOut
	if !wide {
		if c, err = s.columns(ift+"10", ift+"16"); err != nil {
			return false, err
		}
		in, out = c[0], c[1]
	}
	seen := map[string]bool{}
	for idx, v := range oper {
		i, err := strconv.Atoi(idx)
		if err != nil {
			continue
		}
		p := Port{Index: i, Name: text(name[idx]), Alias: text(alias[idx]), Wide: wide,
			InOctets: count(in[idx]), OutOctets: count(out[idx]), ErrCount: count(inErr[idx]) + count(outErr[idx])}
		p.Up = count(v) == 1
		p.Admin = count(admin[idx]) != 2
		if p.Name == "" {
			p.Name = text(descr[idx])
		}
		if p.Name == "" {
			p.Name = idx
		}
		if h := count(high[idx]); h > 0 {
			p.SpeedMb = int64(h)
		} else {
			p.SpeedMb = int64(count(speed[idx]) / 1_000_000)
		}
		r.Ports = append(r.Ports, p)
	}
	sort.Slice(r.Ports, func(i, j int) bool { return r.Ports[i].Index < r.Ports[j].Index })
	for i := range r.Ports { // names are the ports' keys: make them unique
		p := &r.Ports[i]
		if seen[p.Name] {
			p.Name += " #" + strconv.Itoa(p.Index)
		}
		seen[p.Name] = true
	}
	r.At = at
	r.rates(prev)
	return true, nil
}

// rates fills in traffic since the previous reading.
func (r *Reading) rates(prev *Reading) {
	if prev == nil || r.UptimeSec < prev.UptimeSec { // restarted: counters are back at 0
		return
	}
	secs := r.At.Sub(prev.At).Seconds()
	if secs < 5 || secs > 3600 {
		return
	}
	old := map[string]Port{}
	for _, p := range prev.Ports {
		old[p.Name] = p
	}
	for i := range r.Ports {
		p := &r.Ports[i]
		o, ok := old[p.Name]
		if !ok || o.Wide != p.Wide || o.Index != p.Index {
			continue
		}
		in, ok1 := delta(o.InOctets, p.InOctets, p.Wide)
		out, ok2 := delta(o.OutOctets, p.OutOctets, p.Wide)
		if !ok1 || !ok2 {
			continue
		}
		p.HasRate, p.InBps, p.OutBps = true, float64(in)*8/secs, float64(out)*8/secs
		if p.ErrCount >= o.ErrCount {
			p.ErrPerMn = float64(p.ErrCount-o.ErrCount) * 60 / secs
		}
		// A port can't carry more than its speed: a counter was reset.
		if limit := float64(p.SpeedMb) * 1e6 * 1.2; limit > 0 && (p.InBps > limit || p.OutBps > limit) {
			p.HasRate, p.InBps, p.OutBps = false, 0, 0
		}
	}
}

// delta is how far a counter moved; a 32-bit one may have wrapped once.
func delta(old, cur uint64, wide bool) (uint64, bool) {
	switch {
	case cur >= old:
		return cur - old, true
	case !wide && old <= math.MaxUint32:
		return cur + (math.MaxUint32 - old) + 1, true
	}
	return 0, false
}

// ups tries the standard UPS MIB, then APC's and CyberPower's own.
func (s *session) ups(r *Reading) (bool, error) {
	pct := func(v gosnmp.SnmpPDU) *float64 {
		if f, ok := num(v); ok && f >= 0 && f <= 1000 {
			return &f
		}
		return nil
	}
	const std = "1.3.6.1.2.1.33.1."
	v, err := s.get(std+"2.1.0", std+"2.3.0", std+"2.4.0", std+"4.1.0")
	if err != nil {
		return false, err
	}
	if src, ok := v[std+"4.1.0"]; ok {
		u := &UPS{OnBattery: count(src) == 5, Charge: pct(v[std+"2.4.0"])}
		if st := count(v[std+"2.1.0"]); st == 3 || st == 4 {
			u.BatteryLow = true
		}
		if f, ok := num(v[std+"2.3.0"]); ok && f >= 0 {
			u.MinutesLeft = &f
		}
		load, err := s.column(std + "4.4.1.5")
		if err != nil {
			return false, err
		}
		for _, l := range load { // the busiest phase
			if f := pct(l); f != nil && (u.Load == nil || *f > *u.Load) {
				u.Load = f
			}
		}
		r.UPS = u
		return true, nil
	}
	for _, m := range []struct{ base, runtime, replace string }{
		{"1.3.6.1.4.1.318.1.1.1.", "2.2.3.0", "2.2.4.0"},  // APC PowerNet
		{"1.3.6.1.4.1.3808.1.1.1.", "2.2.4.0", "2.2.5.0"}, // CyberPower
	} {
		b := m.base
		v, err := s.get(b+"2.1.1.0", b+"2.2.1.0", b+m.runtime, b+m.replace, b+"4.1.1.0", b+"4.2.3.0")
		if err != nil {
			return false, err
		}
		out, ok := v[b+"4.1.1.0"]
		if !ok {
			continue
		}
		u := &UPS{OnBattery: count(out) == 3, BatteryLow: count(v[b+"2.1.1.0"]) == 3, Replace: count(v[b+m.replace]) == 2,
			Charge: pct(v[b+"2.2.1.0"]), Load: pct(v[b+"4.2.3.0"])}
		if f, ok := num(v[b+m.runtime]); ok {
			f = math.Round(f / 6000) // hundredths of a second
			u.MinutesLeft = &f
		}
		r.UPS = u
		return true, nil
	}
	return false, nil
}

func (s *session) cpu(r *Reading) (bool, error) {
	c, err := s.column("1.3.6.1.2.1.25.3.3.1.2")
	if err != nil {
		return false, err
	}
	if len(c) == 0 { // net-snmp's own table: percent idle
		const idle = "1.3.6.1.4.1.2021.11.11.0"
		v, err := s.get(idle)
		if f, ok := num(v[idle]); ok && f >= 0 && f <= 100 {
			f = 100 - f
			r.CPU = &f
		}
		return r.CPU != nil, err
	}
	var sum float64
	for _, v := range c {
		f, _ := num(v)
		sum += f
	}
	sum /= float64(len(c))
	r.CPU = &sum
	return true, nil
}

func (s *session) storage(r *Reading) (bool, error) {
	const hr, types = "1.3.6.1.2.1.25.2.3.1.", "1.3.6.1.2.1.25.2.1."
	c, err := s.columns(hr+"2", hr+"3", hr+"4", hr+"5", hr+"6")
	if err != nil {
		return false, err
	}
	typ, descr, unit, size, used := c[0], c[1], c[2], c[3], c[4]
	seen := map[string]bool{}
	for idx, v := range typ {
		u, _ := num(unit[idx])
		sz, _ := num(size[idx])
		us, _ := num(used[idx])
		// Windows and others report sizes over 2^31 units as negative.
		if sz < 0 {
			sz += 1 << 32
		}
		if us < 0 {
			us += 1 << 32
		}
		st := Storage{Name: text(descr[idx]), Size: int64(sz * u), Used: int64(us * u)}
		if st.Size <= 0 || st.Name == "" {
			continue
		}
		switch text(v) {
		case types + "4": // fixed disk
			if !pseudoMount(st.Name) && !seen[st.Name] {
				seen[st.Name] = true
				r.Disks = append(r.Disks, st)
			}
		case types + "2": // RAM
			if r.Mem == nil || st.Size > r.Mem.Size {
				st.Name = "Memory"
				r.Mem = &st
			}
		}
	}
	sort.Slice(r.Disks, func(i, j int) bool { return r.Disks[i].Name < r.Disks[j].Name })
	// Linux counts its file cache as used above; its own table tells them apart.
	const ucd = "1.3.6.1.4.1.2021.4."
	v, err := s.get(ucd+"5.0", ucd+"6.0", ucd+"14.0", ucd+"15.0")
	if err != nil {
		return false, err
	}
	total, ok1 := num(v[ucd+"5.0"])
	avail, ok2 := num(v[ucd+"6.0"])
	if ok1 && ok2 && total > 0 {
		buf, _ := num(v[ucd+"14.0"])
		cached, _ := num(v[ucd+"15.0"])
		r.Mem = &Storage{Name: "Memory", Size: int64(total * 1024), Used: int64(max(0, total-avail-buf-cached) * 1024)}
	}
	return r.Mem != nil || len(r.Disks) > 0, nil
}

// pseudoMount reports mounts that aren't disks to watch.
func pseudoMount(name string) bool {
	for _, p := range []string{"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker"} {
		if name == p || strings.HasPrefix(name, p+"/") {
			return true
		}
	}
	return false
}

func (s *session) printer(r *Reading) (bool, error) {
	const p = "1.3.6.1.2.1.43."
	c, err := s.columns(p+"11.1.1.9", p+"11.1.1.8", p+"11.1.1.6", p+"11.1.1.4")
	if err != nil {
		return false, err
	}
	for _, idx := range sortedKeys(c[0]) {
		sup := supply(text(c[2][idx]), c[0][idx], c[1][idx], "Supply "+idx)
		if count(c[3][idx]) == 4 { // a container that fills up
			sup.Waste = true
		}
		r.Supplies = append(r.Supplies, sup)
	}
	t, err := s.columns(p+"8.2.1.10", p+"8.2.1.9", p+"8.2.1.13", p+"8.2.1.18")
	if err != nil {
		return false, err
	}
	for _, idx := range sortedKeys(t[0]) {
		name := text(t[2][idx])
		if name == "" {
			name = text(t[3][idx])
		}
		r.Trays = append(r.Trays, supply(name, t[0][idx], t[1][idx], "Tray "+idx))
	}
	pages, err := s.column(p + "10.2.1.4")
	if err != nil {
		return false, err
	}
	for _, v := range pages {
		r.Pages = max(r.Pages, int64(min(count(v), math.MaxInt64)))
	}
	return len(r.Supplies) > 0 || len(r.Trays) > 0, nil
}

// supply turns level and capacity into a percentage. Negative levels mean
// "unknown" (-2) or "some left" (-3).
func supply(name string, level, capacity gosnmp.SnmpPDU, fallback string) Supply {
	if name == "" {
		name = fallback
	}
	l, ok1 := num(level)
	c, ok2 := num(capacity)
	if !ok1 || !ok2 || l < 0 || c <= 0 {
		return Supply{Name: name, Pct: -1}
	}
	return Supply{Name: name, Pct: math.Round(min(100, 100*l/c))}
}

func sortedKeys(m map[string]gosnmp.SnmpPDU) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}
