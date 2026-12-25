package httpd_test

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor/snmptest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func deviceForm(kind string, port int) url.Values {
	return url.Values{"name": {"Rack thing"}, "address": {"127.0.0.1"}, "kind": {kind}, "enabled": {"1"}, "ping": {"1"}, "snmp": {"1"},
		"interval": {"60"}, "down_after": {"3"}, "version": {"2c"}, "port": {strconv.Itoa(port)}, "community": {"test"},
		"min_battery": {"50"}, "max_disk": {"90"}}
}

type m14env struct {
	*m6env
	a    *snmptest.Agent
	ping bool // the device answers
	perr error
	id   string
	now  time.Time
}

func setupM14(t *testing.T, kind string) *m14env {
	e := &m14env{m6env: setupM6(t), a: snmptest.New(t), ping: true, now: time.Now()}
	e.a.Set(map[string]any{"1.3.6.1.2.1.1.1.0": "<script>alert(1)</script>", "1.3.6.1.2.1.1.3.0": uint32(5000000)})
	e.ts.srv.SetDeviceProbe(func(context.Context, string, int, time.Duration) (monitor.PingResult, error) {
		if e.ping {
			return monitor.PingResult{Sent: 3, Received: 3, RTT: 1500 * time.Microsecond}, e.perr
		}
		return monitor.PingResult{Sent: 3}, e.perr
	}, func(ctx context.Context, address, k string, c monitor.Creds, q []monitor.Query, prev *monitor.Reading) (*monitor.Reading, error) {
		if !e.ping { // the whole device is gone; don't wait for real timeouts
			return nil, context.DeadlineExceeded
		}
		return monitor.Collect(ctx, address, k, c, q, prev)
	})
	if kind == "" {
		return e
	}
	r, body := e.b.post("/devices", deviceForm(kind, e.a.Port))
	e.id = strings.TrimPrefix(r.Request.URL.Path, "/devices/")
	if r.StatusCode != http.StatusOK || !strings.Contains(flashOf(r), "Ping: answered in 1.5 ms. SNMP: read.") {
		t.Fatalf("add: %d %q %s", r.StatusCode, flashOf(r), between(body, `class="flash error">`, "<"))
	}
	return e
}

// check runs a check a minute after the last one, and sends alerts.
func (e *m14env) check(t *testing.T) {
	t.Helper()
	e.now = e.now.Add(time.Minute)
	if err := e.ts.srv.CheckDevice(context.Background(), e.id, e.now); err != nil {
		t.Fatal(err)
	}
	e.ts.srv.AlertsOnce(context.Background(), e.now)
}

func (e *m14env) sent(title string) int { return len(ntfyWith(e.ntfy, title)) }

func TestDeviceDownAndUp(t *testing.T) {
	e := setupM14(t, monitor.KindOther)
	e.ping = false
	e.check(t)
	e.check(t)
	if e.sent("is down") != 0 {
		t.Fatal("alert before the third failed check")
	}
	e.check(t)
	e.check(t)
	if m := ntfyWith(e.ntfy, "Rack thing is down"); len(m) != 1 || m[0].Priority != 4 || !strings.Contains(m[0].Message, "3 checks in a row") {
		t.Fatalf("down: %+v", e.ntfy.Messages())
	}
	if _, body := e.b.get("/devices"); !strings.Contains(body, "1 down") {
		t.Error("list doesn't show it down")
	}
	// The server losing the right to ping says nothing about the device.
	e.perr = monitor.ErrPingNotAllowed
	e.check(t)
	if e.sent("is back up") != 0 {
		t.Fatal("back up without an answer")
	}
	e.perr, e.ping = nil, true
	e.check(t)
	if e.sent("Rack thing is back up") != 1 {
		t.Fatalf("up: %+v", e.ntfy.Messages())
	}
	// A short outage sends nothing.
	e.ping = false
	e.check(t)
	e.ping = true
	e.check(t)
	if n := e.sent("Rack thing"); n != 2 {
		t.Errorf("%d messages", n)
	}
}

func TestDevicePingNotAllowed(t *testing.T) {
	e := setupM14(t, "")
	e.ping, e.perr = false, monitor.ErrPingNotAllowed
	f := deviceForm(monitor.KindOther, e.a.Port)
	f.Del("snmp")
	r, _ := e.b.post("/devices", f)
	e.id = strings.TrimPrefix(r.Request.URL.Path, "/devices/")
	if !strings.Contains(flashOf(r), "isn't allowed to send pings") {
		t.Fatalf("flash %q", flashOf(r))
	}
	for range 5 {
		e.check(t)
	}
	if n := e.sent("Rack thing"); n != 0 {
		t.Errorf("%d alerts though nothing could be checked", n)
	}
	if _, body := e.b.get("/devices"); !strings.Contains(body, "unknown") {
		t.Error("not shown as unknown")
	}
}

func TestDeviceProblems(t *testing.T) {
	e := setupM14(t, monitor.KindNetwork)
	const ift, ifx = "1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."
	e.a.Set(map[string]any{ift + "8.1": 1, ift + "8.2": 1, ift + "7.1": 1, ift + "7.2": 1, ifx + "1.1": "Gi1", ifx + "1.2": "Gi2",
		ifx + "6.1": uint64(1), ifx + "6.2": uint64(1), ifx + "10.1": uint64(1), ifx + "10.2": uint64(1)})
	e.check(t)
	if r, _ := e.b.post("/devices/"+e.id+"/ports", url.Values{"port": {"Gi1", "made up"}}); flashOf(r) != "1 port watched." {
		t.Fatalf("ports: %q", flashOf(r))
	}
	e.a.Set(map[string]any{ift + "8.1": 2, ift + "8.2": 2})
	e.check(t)
	if e.sent("port Gi1 is down") != 0 {
		t.Fatal("alert after one check")
	}
	e.check(t)
	e.check(t)
	if e.sent("port Gi1 is down") != 1 || e.sent("Gi2") != 0 {
		t.Fatalf("port: %+v", e.ntfy.Messages())
	}
	// While SNMP is silent nothing is known about the port; that SNMP is
	// silent is an alert of its own, and the device isn't down.
	e.a.SetCommunity("other")
	e.check(t)
	e.check(t)
	if e.sent("resolved: port") != 0 || e.sent("SNMP doesn't answer") != 1 || e.sent("is down") != 1 {
		t.Fatalf("silent: %+v", e.ntfy.Messages())
	}
	e.a.SetCommunity("test")
	e.a.Set(map[string]any{ift + "8.1": 1})
	e.check(t)
	if e.sent("resolved: port Gi1") != 1 || e.sent("resolved: SNMP") != 1 {
		t.Fatalf("resolved: %+v", e.ntfy.Messages())
	}
	// No longer watched: ends without a message.
	e.a.Set(map[string]any{ift + "8.1": 2})
	e.now = e.now.Add(2 * time.Hour) // past the grouping window
	e.check(t)
	e.check(t)
	if e.sent("port Gi1 is down") != 3 { // two alerts and one "resolved"
		t.Fatalf("again: %+v", e.ntfy.Messages())
	}
	e.b.post("/devices/"+e.id+"/ports", url.Values{})
	e.check(t)
	if d, _ := e.ts.st.GetDevice(context.Background(), e.id); strings.Contains(d.State, "port:Gi1") || e.sent("port Gi1") != 3 {
		t.Errorf("unwatched: %+v", e.ntfy.Messages())
	}
	// A restart.
	e.a.Set(map[string]any{"1.3.6.1.2.1.1.3.0": uint32(3000)})
	e.check(t)
	e.check(t)
	if e.sent("Rack thing restarted") != 1 {
		t.Errorf("restart: %+v", e.ntfy.Messages())
	}
	if e.a.Sets() != 0 {
		t.Error("the server sent an SNMP SET")
	}
}

func TestDeviceUPSAlert(t *testing.T) {
	e := setupM14(t, monitor.KindUPS)
	const u = "1.3.6.1.2.1.33.1."
	e.a.Set(map[string]any{u + "2.1.0": 2, u + "2.3.0": 12, u + "2.4.0": 98, u + "4.1.0": 5})
	e.check(t) // at once, as urgent
	if m := ntfyWith(e.ntfy, "running on battery, about 12 minutes left"); len(m) != 1 || m[0].Priority != 5 {
		t.Fatalf("%+v", e.ntfy.Messages())
	}
	e.a.Set(map[string]any{u + "2.3.0": 11})
	e.check(t)
	e.a.Set(map[string]any{u + "4.1.0": 3})
	e.check(t)
	if e.sent("running on battery") != 2 || e.sent("resolved: running on battery") != 1 {
		t.Fatalf("%+v", e.ntfy.Messages())
	}
}

// clearOfQuarterHour waits past the next quarter hour when one is near.
// Readings are kept in 15-minute slots, so checks either side of a slot's
// edge would add a short line to every graph and change what the test
// counts. The test's checks all run within a few seconds of each other.
func clearOfQuarterHour(t *testing.T) {
	t.Helper()
	if d := time.Until(time.Now().Truncate(15 * time.Minute).Add(15 * time.Minute)); d < 30*time.Second {
		t.Logf("waiting %s for the next quarter hour", d.Round(time.Second))
		time.Sleep(d + time.Second)
	}
}

func TestDevicePages(t *testing.T) {
	clearOfQuarterHour(t)
	e := setupM14(t, monitor.KindServer)
	// The check below runs at e.now plus a minute: make that now, in the
	// same 15-minute slot as the check made when the device was added.
	// A minute later could be the next slot, which draws a short extra
	// line on every graph.
	e.now = time.Now().Add(-time.Minute)
	ctx := context.Background()
	// The community is sealed and never shown.
	d, err := e.ts.st.GetDevice(ctx, e.id)
	if err != nil || d.Config.Community == "" || d.Config.Community == "test" {
		t.Fatalf("stored community %q %v", d.Config.Community, err)
	}
	e.a.Set(map[string]any{"1.3.6.1.2.1.25.3.3.1.2.1": 37, "1.3.6.1.4.1.9.1.0": 215})
	f := deviceForm(monitor.KindServer, e.a.Port)
	f.Set("community", "") // keeps the stored one
	f["oid_name"], f["oid"], f["oid_unit"] = []string{"Temp", ""}, []string{".1.3.6.1.4.1.9.1.0", ""}, []string{"°C", ""}
	f["oid_scale"], f["oid_op"], f["oid_limit"] = []string{"0.1", ""}, []string{">", ""}, []string{"20", ""}
	if r, body := e.b.post("/devices/"+e.id, f); !strings.Contains(flashOf(r), "SNMP: read.") {
		t.Fatalf("edit: %q %s", flashOf(r), between(body, `class="flash error">`, "<"))
	}
	e.check(t)
	if e.sent("Temp is 21.5 °C (alert when > 20)") != 1 {
		t.Errorf("OID alert: %+v", e.ntfy.Messages())
	}
	// Two stretches with a gap between them: two lines.
	for _, ago := range []time.Duration{10 * time.Hour, 10*time.Hour - 15*time.Minute, 5 * time.Hour, 5*time.Hour - 15*time.Minute} {
		d, _ := e.ts.st.GetDevice(ctx, e.id)
		if err := e.ts.st.SaveDeviceCheck(ctx, e.id, d.State, false, time.Now().Add(-ago), map[string]float64{"rtt": 2}); err != nil {
			t.Fatal(err)
		}
	}
	_, body := e.b.get("/devices/" + e.id)
	if n := strings.Count(body, "<polyline points="); n != 2 {
		t.Errorf("%d lines", n)
	}
	for _, w := range []string{"37%", "21.5 °C", "&lt;script&gt;", "<polyline points=", "Ping time", "Last 24 hours"} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "ZgotmplZ") || strings.Contains(body, "%!") {
		t.Error("bad output in the page")
	}
	for _, p := range []string{"/devices/" + e.id + "?range=7d", "/devices/" + e.id + "?range=30d", "/devices/" + e.id + "/edit", "/devices/new", "/devices"} {
		if r, body := e.b.get(p); r.StatusCode != http.StatusOK || strings.Contains(body, "template error") {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	// Bad input is refused and nothing is saved.
	for field, bad := range map[string]string{"address": "http://x", "name": "", "kind": "toaster", "interval": "1", "port": "0", "oid": "1.3.x", "max_disk": "101"} {
		f := deviceForm(monitor.KindServer, 161)
		if field == "oid" {
			f.Set("oid_name", "x")
		}
		f.Set(field, bad)
		if r, _ := e.b.post("/devices", f); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s=%q: %d", field, bad, r.StatusCode)
		}
	}
	// v3 needs its passwords, and drops the community.
	f = deviceForm(monitor.KindServer, e.a.Port)
	f.Set("version", "3")
	f.Set("user", "mon")
	f.Set("auth_proto", "SHA")
	if r, _ := e.b.post("/devices/"+e.id, f); r.StatusCode != http.StatusBadRequest {
		t.Errorf("v3 without a password: %d", r.StatusCode)
	}
	if l, _ := e.ts.st.ListDevices(ctx); len(l) != 1 {
		t.Errorf("%d devices", len(l))
	}
	// Not without a session, nor without the CSRF token.
	if r, _ := newBrowser(t, e.ts).get("/devices/" + e.id); r.Request.URL.Path != "/login" {
		t.Errorf("no session: %s", r.Request.URL.Path)
	}
	if r, _ := e.b.post("/devices/"+e.id+"/delete", url.Values{"csrf": {"x"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF token: %d", r.StatusCode)
	}
	e.b.get("/devices")
	e.b.post("/devices/"+e.id+"/delete", url.Values{})
	if _, err := e.ts.st.GetDevice(ctx, e.id); err != store.ErrNotFound {
		t.Errorf("delete: %v", err)
	}
	var n int
	_ = e.ts.st.DB().QueryRow(`SELECT count(*) FROM device_metrics`).Scan(&n)
	if n != 0 {
		t.Errorf("%d history rows left", n)
	}
}
