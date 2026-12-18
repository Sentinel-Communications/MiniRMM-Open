package monitor

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/sentinel-communications/minirmm-open/internal/server/monitor/snmptest"
)

func newAgent(t *testing.T) (*snmptest.Agent, Creds) {
	a := snmptest.New(t)
	a.Set(map[string]any{oidDescr: "Test device", oidName: "sw1", oidLocation: "rack"})
	a.SetPDU(oidUptime, gosnmp.TimeTicks, uint32(360000))
	return a, Creds{Port: a.Port, Version: "2c", Community: "test"}
}

func collect(t *testing.T, kind string, c Creds, q []Query, prev *Reading) *Reading {
	t.Helper()
	r, err := Collect(context.Background(), "127.0.0.1", kind, c, q, prev)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) > 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	return r
}

func TestPorts(t *testing.T) {
	a, c := newAgent(t)
	const ift, ifx = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."
	a.Set(map[string]any{
		ift + "2.1": "GigabitEthernet0/1", ift + "2.2": "GigabitEthernet0/2", ift + "2.30": "lag",
		ift + "7.1": 1, ift + "7.2": 2, ift + "7.30": 1,
		ift + "8.1": 1, ift + "8.2": 2, ift + "8.30": 2,
		ifx + "1.1": "Gi0/1", ifx + "1.2": "Gi0/1", // a name used twice
		ifx + "18.1": "uplink",
		ifx + "15.1": uint32(1000),
		ifx + "6.1":  uint64(1000), ifx + "6.2": uint64(0), ifx + "10.1": uint64(5000), ifx + "10.2": uint64(0),
	})
	r := collect(t, KindNetwork, c, nil, nil)
	if r.Name != "sw1" || r.UptimeSec != 3600 || len(r.Ports) != 3 {
		t.Fatalf("%+v", r)
	}
	p := r.Ports[0]
	if p.Name != "Gi0/1" || p.Alias != "uplink" || !p.Up || !p.Admin || p.SpeedMb != 1000 || p.HasRate || !p.Wide {
		t.Errorf("port 1: %+v", p)
	}
	if p := r.Ports[1]; p.Name != "Gi0/1 #2" || p.Up || p.Admin {
		t.Errorf("port 2: %+v", p)
	}
	if p := r.Ports[2]; p.Name != "lag" || !p.Admin {
		t.Errorf("port 30: %+v", p)
	}
	// 60 seconds later: 750000 bytes in = 100 kbit/s.
	r.At = r.At.Add(-time.Minute)
	a.Set(map[string]any{ifx + "6.1": uint64(751000)})
	r2 := collect(t, KindNetwork, c, nil, r)
	if p := r2.Ports[0]; !p.HasRate || math.Abs(p.InBps-100000) > 500 || p.OutBps != 0 {
		t.Errorf("rate: %+v", p)
	}
	if a.Sets() != 0 {
		t.Error("sent an SNMP SET")
	}
}

func TestDelta(t *testing.T) {
	for _, c := range []struct {
		old, cur uint64
		wide     bool
		want     uint64
		ok       bool
	}{{5, 9, true, 4, true}, {math.MaxUint32 - 1, 3, false, 5, true}, {9, 5, true, 0, false}} {
		if d, ok := delta(c.old, c.cur, c.wide); d != c.want || ok != c.ok {
			t.Errorf("%+v: %d %v", c, d, ok)
		}
	}
	// A restart sets the counters back: no rate, not a huge one.
	now := time.Now()
	prev := &Reading{At: now.Add(-time.Minute), UptimeSec: 9000, Ports: []Port{{Name: "a", InOctets: 4e9, SpeedMb: 1000}}}
	r := &Reading{At: now, UptimeSec: 30, Ports: []Port{{Name: "a", InOctets: 10, SpeedMb: 1000}}}
	if r.rates(prev); r.Ports[0].HasRate {
		t.Errorf("rate across a restart: %+v", r.Ports[0])
	}
}

func TestUPS(t *testing.T) {
	a, c := newAgent(t)
	if r := collect(t, KindUPS, c, nil, nil); r.UPS != nil || len(r.Unsupported) != 1 {
		t.Fatalf("no UPS data: %+v", r)
	}
	// APC's own table.
	const apc = "1.3.6.1.4.1.318.1.1.1."
	a.Set(map[string]any{apc + "2.1.1.0": 2, apc + "2.2.1.0": uint32(87), apc + "2.2.4.0": 2, apc + "4.1.1.0": 3, apc + "4.2.3.0": uint32(22)})
	a.SetPDU(apc+"2.2.3.0", gosnmp.TimeTicks, uint32(25*6000))
	u := collect(t, KindUPS, c, nil, nil).UPS
	if u == nil || !u.OnBattery || u.BatteryLow || !u.Replace || *u.Charge != 87 || *u.MinutesLeft != 25 || *u.Load != 22 {
		t.Fatalf("APC: %+v", u)
	}
	// The standard table wins.
	const std = "1.3.6.1.2.1.33.1."
	a.Set(map[string]any{std + "2.1.0": 3, std + "2.3.0": 4, std + "2.4.0": 15, std + "4.1.0": 3, std + "4.4.1.5.1": 30, std + "4.4.1.5.2": 41})
	u = collect(t, KindUPS, c, nil, nil).UPS
	if u.OnBattery || !u.BatteryLow || *u.Charge != 15 || *u.MinutesLeft != 4 || *u.Load != 41 {
		t.Fatalf("standard: %+v", u)
	}
}

func TestServer(t *testing.T) {
	a, c := newAgent(t)
	const hr, types = "1.3.6.1.2.1.25.2.3.1.", ".1.3.6.1.2.1.25.2.1."
	for i, x := range []struct {
		typ, name  string
		size, used int
	}{{"4", "/volume1", 1000, 910}, {"4", "/proc", 1, 1}, {"4", "/run/lock", 10, 1}, {"2", "Physical memory", 100, 95}, {"4", "/big", -1, 1 << 30}} {
		n := "." + string(rune('1'+i))
		a.SetPDU(hr+"2"+n, gosnmp.ObjectIdentifier, types+x.typ)
		a.Set(map[string]any{hr + "3" + n: x.name, hr + "4" + n: 4096, hr + "5" + n: x.size, hr + "6" + n: x.used})
	}
	a.Set(map[string]any{"1.3.6.1.2.1.25.3.3.1.2.196608": 10, "1.3.6.1.2.1.25.3.3.1.2.196609": 30})
	a.SetPDU(oidHRUptime, gosnmp.TimeTicks, uint32(8640000))
	r := collect(t, KindServer, c, nil, nil)
	if *r.CPU != 20 || r.UptimeSec != 86400 || len(r.Disks) != 2 || r.Disks[1].Name != "/volume1" || r.Disks[1].Pct() != 91 || r.Mem.Pct() != 95 {
		t.Fatalf("%+v", r)
	}
	if r.Disks[0].Size != (1<<32-1)*4096 { // over 2^31 units
		t.Errorf("big disk: %+v", r.Disks[0])
	}
	// Linux: the file cache doesn't count as used.
	const ucd = "1.3.6.1.4.1.2021.4."
	a.Set(map[string]any{ucd + "5.0": 1000, ucd + "6.0": 100, ucd + "14.0": 100, ucd + "15.0": 500})
	if r = collect(t, KindServer, c, nil, nil); r.Mem.Pct() != 30 {
		t.Errorf("memory: %+v", r.Mem)
	}
}

func TestPrinter(t *testing.T) {
	a, c := newAgent(t)
	const s, tr = "1.3.6.1.2.1.43.11.1.1.", "1.3.6.1.2.1.43.8.2.1."
	a.Set(map[string]any{
		s + "4.1.1": 3, s + "6.1.1": "Black Toner\x00", s + "8.1.1": 2000, s + "9.1.1": 100,
		s + "4.1.2": 4, s + "6.1.2": "Waste box", s + "8.1.2": 100, s + "9.1.2": 60,
		s + "4.1.3": 3, s + "6.1.3": "Drum", s + "8.1.3": -2, s + "9.1.3": -3,
		tr + "9.1.1": 250, tr + "10.1.1": 125, tr + "13.1.1": "Tray 1",
	})
	a.SetPDU("1.3.6.1.2.1.43.10.2.1.4.1.1", gosnmp.Counter32, uint32(12345))
	r := collect(t, KindPrinter, c, nil, nil)
	want := []Supply{{"Black Toner", 5, false}, {"Waste box", 60, true}, {"Drum", -1, false}}
	if len(r.Supplies) != 3 || r.Supplies[0] != want[0] || r.Supplies[1] != want[1] || r.Supplies[2] != want[2] {
		t.Errorf("supplies: %+v", r.Supplies)
	}
	if len(r.Trays) != 1 || r.Trays[0] != (Supply{Name: "Tray 1", Pct: 50}) || r.Pages != 12345 {
		t.Errorf("trays %+v, pages %d", r.Trays, r.Pages)
	}
}

func TestCustomAndErrors(t *testing.T) {
	a, c := newAgent(t)
	a.Set(map[string]any{"1.3.6.1.4.1.9.1.0": 215, "1.3.6.1.4.1.9.2.0": "23.5 ", "1.3.6.1.4.1.9.3.0": "ok\n\x1b[31m<b>"})
	r := collect(t, KindPrinter, c, []Query{{"t", "1.3.6.1.4.1.9.1.0", 0.1}, {"s", "1.3.6.1.4.1.9.2.0", 0}, {"x", "1.3.6.1.4.1.9.3.0", 0}, {"none", "1.3.6.1.4.1.9.9.0", 0}}, nil)
	if v := r.Values; *v[0].Num != 21.5 || v[0].Text != "21.5" || *v[1].Num != 23.5 || v[2].Num != nil || v[2].Text != "ok [31m<b>" || v[3].Error == "" {
		t.Errorf("%+v", v)
	}
	c.Community = "wrong"
	if _, err := Collect(context.Background(), "127.0.0.1", KindOther, c, nil, nil); err == nil || !strings.Contains(err.Error(), "community") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("wrong community: %v", err)
	}
}

func TestPing(t *testing.T) {
	r, err := Ping(context.Background(), "127.0.0.1", 2, time.Second)
	if errors.Is(err, ErrPingNotAllowed) {
		t.Skip("ping sockets aren't allowed here")
	}
	if err != nil || r.Sent != 2 || r.Received != 2 || r.RTT <= 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if r, _ := Ping(context.Background(), "192.0.2.1", 1, 200*time.Millisecond); r.Received != 0 {
		t.Fatalf("a documentation address answered: %+v", r)
	}
	if r, err := Ping(context.Background(), "::1", 1, time.Second); err == nil && r.Received != 1 {
		t.Errorf("IPv6: %+v", r)
	}
}
