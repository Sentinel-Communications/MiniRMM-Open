package httpd_test

// Which alerts wait: behind something that is down, and during maintenance.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/monitor"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// network is some hosts that check in every minute and devices that answer
// ping, each until it is switched off, on a clock of its own.
type network struct {
	*testing.T
	ts      *testServer
	b       *browser
	ctx     context.Context
	now     time.Time
	ticks   int
	hosts   []*fakeAgent
	devices []string
	ids     map[string]string // by name
	off     map[string]bool
	seen    int64 // the last alert looked at
}

func newNetwork(t *testing.T, hosts, devices string) *network {
	ts, b := m9Setup(t)
	n := &network{T: t, ts: ts, b: b, ctx: serverCtx, now: time.Now().Add(10 * time.Minute).Truncate(time.Second), ids: map[string]string{}, off: map[string]bool{}}
	ts.srv.SetDeviceProbe(func(_ context.Context, address string, _ int, _ time.Duration) (monitor.PingResult, error) {
		if n.off[address] {
			return monitor.PingResult{Sent: 3}, nil
		}
		return monitor.PingResult{Sent: 3, Received: 3, RTT: time.Millisecond}, nil
	}, nil)
	for i, name := range strings.Fields(hosts) {
		role := api.RoleGuest
		if strings.HasPrefix(name, "pve") {
			role = api.RolePVENode
		}
		a := newFakeAgent(t, ts, name, "0.21.1", role, fmt.Sprintf("02:00:00:00:23:%02x", i))
		a.f.CPUs, a.f.Disks, a.f.UptimeSec = 1, []api.DiskUse{{Mount: "/", FS: "ext4", TotalKB: 100, AvailKB: 90}}, 1e6
		a.checkin()
		n.hosts, n.ids[name] = append(n.hosts, a), a.id
		ts.st.TouchAgent(a.id, n.now)
	}
	for _, name := range strings.Fields(devices) {
		n.devices = append(n.devices, name)
		n.device(name, nil)
	}
	return n
}

// device saves a device with its form.
func (n *network) device(name string, more url.Values) string {
	n.Helper()
	f := url.Values{"name": {name}, "address": {name}, "kind": {"other"}, "enabled": {"1"}, "ping": {"1"}, "interval": {"60"}, "down_after": {"3"},
		"port": {"161"}, "version": {"2c"}}
	for k, v := range more {
		f[k] = v
	}
	path := "/devices"
	if id := n.ids[name]; id != "" {
		path += "/" + id
	}
	r, body := n.b.post(path, f)
	if r.StatusCode != http.StatusOK {
		return between(body, `class="flash error">`, "<")
	}
	n.ids[name] = strings.TrimPrefix(r.Request.URL.Path, "/devices/")
	return ""
}

// behind says what is behind a device: names, or "everything".
func (n *network) behind(name, what string) string {
	n.Helper()
	return n.device(name, n.scope(what))
}

func (n *network) scope(what string) url.Values {
	if what == "everything" {
		return url.Values{"scope": {"all"}}
	}
	f := url.Values{"scope": {"some"}}
	for _, x := range strings.Fields(what) {
		k, id := "host", n.ids[x]
		if slices.Contains(n.devices, x) {
			k = "device"
		} else if g, ok := strings.CutPrefix(x, "group:"); ok {
			k, id = "group", g
		}
		f.Add(k, id)
	}
	return f
}

func (n *network) power(on bool, names string) {
	for _, x := range strings.Fields(names) {
		n.off[x] = !on
	}
}

func (n *network) run(d time.Duration) {
	n.Helper()
	for end := n.now.Add(d); n.now.Before(end); n.ticks++ {
		n.now = n.now.Add(5 * time.Second)
		for i, a := range n.hosts {
			if !n.off[a.f.Hostname] && n.ticks%12 == i%12 {
				n.ts.st.TouchAgent(a.id, n.now)
			}
		}
		soon := n.ts.srv.TakeSoon()
		for i, name := range n.devices {
			if n.ticks%12 == i*5%12 || slices.Contains(soon, n.ids[name]) {
				if err := n.ts.srv.CheckDevice(n.ctx, n.ids[name], n.now); err != nil {
					n.Fatal(err)
				}
			}
		}
		if n.ticks%3 == 0 {
			n.ts.srv.AlertsOnce(n.ctx, n.now)
		}
	}
}

// expect compares the titles of the alerts raised since the last look, in
// any order, and returns their texts.
func (n *network) expect(want ...string) string {
	n.Helper()
	rows, err := n.ts.st.DB().Query(`SELECT id, title, body FROM alerts WHERE id > ? AND (type LIKE 'agent-o%' OR type LIKE 'device-%' OR type LIKE 'host-health%') ORDER BY id`, n.seen)
	if err != nil {
		n.Fatal(err)
	}
	defer rows.Close()
	var titles, texts []string
	for rows.Next() {
		var title, body string
		if err := rows.Scan(&n.seen, &title, &body); err != nil {
			n.Fatal(err)
		}
		titles, texts = append(titles, title), append(texts, body)
	}
	slices.Sort(titles)
	slices.Sort(want)
	if got, w := strings.Join(titles, "\n"), strings.Join(want, "\n"); got != w {
		n.Fatalf("alerts:\n%s\nwant:\n%s\n\n%s", got, w, strings.Join(texts, "\n---\n"))
	}
	return strings.Join(texts, "\n---\n")
}

func (n *network) contains(what, text string, want ...string) {
	n.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			n.Errorf("%s lacks %q:\n%s", what, w, text)
		}
	}
}

func TestOutage(t *testing.T) {
	n := newNetwork(t, "a b c", "router sw1 nas")
	if e := n.behind("sw1", "a b nas") + n.behind("router", "everything"); e != "" {
		t.Fatal(e)
	}
	n.run(10 * time.Minute)
	n.expect()

	// The switch dies, and with it everything behind it: one alert.
	n.power(false, "sw1 a b nas")
	n.run(30 * time.Minute)
	n.contains("the alert", n.expect("sw1 is down"), "Behind it: a, b, nas.")
	_, body := n.b.get("/maintenance")
	n.contains("the page", body, `">a</a></td><td>offline</td><td class="wrap">it is behind sw1, which is down</td>`, `">nas</a></td><td>down</td>`)
	_, body = n.b.get("/hosts/" + n.ids["b"])
	n.contains("the host page", body, "Its alert waits: it is behind sw1, which is down.")
	_, body = n.b.get("/devices/" + n.ids["nas"])
	n.contains("the device page", body, "Its alert waits: it is behind sw1, which is down.", "<dt>Behind</dt><dd>sw1, router</dd>")

	// It works again, but b stays away. It gets ten minutes.
	n.power(true, "sw1 a nas")
	n.run(9 * time.Minute)
	n.expect("sw1 is back up")
	n.run(4 * time.Minute)
	n.contains("the alert", n.expect("b is offline"), "It is behind sw1, which is back.")
	n.power(true, "b")
	n.run(2 * time.Minute)
	n.expect("b is back online")

	// Everything hangs on the router, the switch too.
	n.power(false, "router sw1 a b c nas")
	n.run(20 * time.Minute)
	n.contains("the alert", n.expect("router is down"), "Behind it: a, b, c, nas, sw1.")
	n.power(true, "router sw1 a b c nas")
	n.run(20 * time.Minute)
	n.expect("router is back up")

	// Only the switch's own management answers no more: what is behind it
	// works, and what dies later has its own alert.
	n.power(false, "sw1")
	n.run(20 * time.Minute)
	n.expect("sw1 is down")
	n.power(false, "a")
	n.run(5 * time.Minute)
	if s := n.expect("a is offline"); strings.Contains(s, "sw1") {
		t.Errorf("not the switch's fault: %s", s)
	}
	n.power(true, "sw1 a")
	n.run(3 * time.Minute)
	n.expect("a is back online", "sw1 is back up")

	// A host dies alone: its alert doesn't wait for the switch.
	n.power(false, "b")
	n.run(4*time.Minute + 15*time.Second)
	n.expect("b is offline")
}

// Whether the switch is down takes too long to find out: the alerts behind
// it don't wait for more than five minutes.
func TestOutageUndecided(t *testing.T) {
	n := newNetwork(t, "a", "sw1")
	f := n.scope("a")
	f.Set("down_after", "60")
	n.device("sw1", f)
	n.run(5 * time.Minute)
	n.power(false, "a sw1")
	n.run(7 * time.Minute)
	n.expect()
	_, body := n.b.get("/maintenance")
	n.contains("the page", body, "it is behind sw1, which is being checked")
	n.run(2 * time.Minute)
	n.expect("a is offline")
	n.run(40 * time.Minute)
	n.expect("sw1 is down")
}

// An alert waits only if whoever would get it hears about the cause.
func TestOutageTold(t *testing.T) {
	n := newNetwork(t, "a b", "sw1")
	n.behind("sw1", "a b")
	settings := func(forDevices string) {
		t.Helper()
		// Nothing listens there: whether they arrive doesn't matter.
		ch := func(id string) string {
			return fmt.Sprintf(`{"id":%q,"name":%q,"kind":"ntfy","enabled":true,"ntfy":{"server":"https://127.0.0.1:1","topic":"x"}}`, id, id)
		}
		err := n.ts.st.SetSetting(n.ctx, "alerts", `{"version":3,"dedup_minutes":1,"channels":[`+ch("team")+`,`+ch("net")+`],"rules":[
			{"id":"1","enabled":true,"types":["agent-offline"],"hosts":["`+n.ids["a"]+`"],"channels":["team"]},
			{"id":"2","enabled":true,"types":["device-down"],"channels":[`+forDevices+`]}]}`)
		if err != nil {
			t.Fatal(err)
		}
	}
	settings(`"net"`)
	n.run(5 * time.Minute)
	n.power(false, "sw1 a b")
	n.run(10 * time.Minute)
	n.expect("sw1 is down", "a is offline") // nobody would get the one about b
	n.power(true, "sw1 a b")
	n.run(5 * time.Minute)
	n.expect() // no all-clear for what never got through
	settings(`"net","team"`)
	n.power(false, "sw1 a b")
	n.run(10 * time.Minute)
	n.expect("sw1 is down")
}

func TestOutageForms(t *testing.T) {
	n := newNetwork(t, "a", "sw1 sw2 modem router")
	for _, tc := range []struct{ name, what, want string }{
		{"router", "everything", ""},
		{"sw1", "everything", "Everything is behind router already"},
		{"modem", "router", ""}, // everything is behind the router, but not this
		{"sw1", "sw2 a", ""},
		{"sw2", "modem", ""},
		{"modem", "router sw1", "this device is behind sw2"},
		{"sw1", "", "Tick at least one"},
	} {
		if e := n.behind(tc.name, tc.what); !strings.Contains(e, tc.want) || (e == "") != (tc.want == "") {
			t.Errorf("%s: %s: %q, want %q", tc.name, tc.what, e, tc.want)
		}
	}
	// Not both, and an older form changes nothing.
	f := n.scope("a")
	f.Set("scope", "all")
	if e := n.device("sw2", f); !strings.Contains(e, "isn&#39;t chosen") {
		t.Errorf("everything and a tick: %q", e)
	}
	n.device("sw1", nil)
	get := func(name string) *store.Device {
		d, err := n.ts.st.GetDevice(n.ctx, n.ids[name])
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := get("sw1"); d.Config.Behind == nil || !slices.Equal(d.Config.Behind.Hosts, []string{n.ids["a"]}) || !slices.Equal(d.Config.Behind.Devices, []string{n.ids["sw2"]}) {
		t.Errorf("sw1: %+v", d.Config.Behind)
	}
	_, body := n.b.get("/devices/" + n.ids["sw1"] + "/edit")
	n.contains("the form", body, `value="some" checked`, "Hosts (1 ticked)", `name="device" value="`+n.ids["sw2"]+`" checked`)
	if strings.Contains(body, `value="`+n.ids["sw1"]+`"`) {
		t.Error("the form offers the device itself")
	}
	var detail string
	_ = n.ts.st.DB().QueryRow(`SELECT detail FROM audit WHERE action = 'device.edit' AND target = ? ORDER BY id LIMIT 1`, n.ids["sw1"]).Scan(&detail)
	n.contains("the audit log", detail, `behind="a, sw2"`)
	// A website keeps it too.
	n.ts.srv.SetWebProbe(func(context.Context, monitor.WebCheck) monitor.WebResult {
		return monitor.WebResult{Status: 200, Millis: 1}
	})
	web := url.Values{"kind": {"web"}, "name": {"site"}, "url": {"https://www.example.com/"}, "enabled": {"1"}, "interval": {"60"}, "down_after": {"3"},
		"cert_days": {"0"}, "scope": {"some"}, "host": {n.ids["a"]}}
	r, _ := n.b.post("/devices", web)
	n.ids["site"] = strings.TrimPrefix(r.Request.URL.Path, "/devices/")
	web.Del("scope")
	web.Del("host")
	n.b.post("/devices/"+n.ids["site"], web)
	if d := get("site"); d.Config.Behind == nil || len(d.Config.Behind.Hosts) != 1 {
		t.Errorf("site: %+v", d.Config.Behind)
	}
	// Nothing is behind it any more.
	n.device("sw1", url.Values{"scope": {"none"}})
	if d := get("sw1"); d.Config.Behind != nil {
		t.Errorf("sw1: %+v", d.Config.Behind)
	}
}

// Two devices behind each other, which the form refuses: neither waits for
// the other.
func TestOutageCircle(t *testing.T) {
	n := newNetwork(t, "a", "sw1 sw2")
	for x, y := range map[string]string{"sw1": "sw2", "sw2": "sw1"} {
		d, err := n.ts.st.GetDevice(n.ctx, n.ids[x])
		if err != nil {
			t.Fatal(err)
		}
		d.Config.Behind = &store.Scope{Devices: []string{n.ids[y]}, Hosts: []string{n.ids["a"]}}
		if err := n.ts.st.SaveDevice(n.ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	n.b.post("/devices/"+n.ids["sw1"]+"/check", url.Values{})
	n.run(5 * time.Minute)
	n.power(false, "a sw1 sw2")
	n.run(10 * time.Minute)
	n.expect("sw1 is down", "sw2 is down")
}

// Guests are behind their Proxmox node.
func TestOutageNode(t *testing.T) {
	n := newNetwork(t, "pve1 vm1 vm2 other", "sw1")
	if err := n.ts.st.ConfirmNodeAgent(n.ctx, n.ids["pve1"]); err != nil {
		t.Fatal(err)
	}
	facts := &api.PVEFacts{CollectedAt: time.Now(), Node: "pve1", Nodes: []api.PVENode{{Name: "pve1", Online: true}},
		Guests: []api.PVEVM{{VMID: 101, Node: "pve1", Name: "vm1"}, {VMID: 102, Node: "pve1", Name: "vm2"}}}
	if err := n.ts.srv.SaveNodeFacts(n.ctx, n.ids["pve1"], facts); err != nil {
		t.Fatal(err)
	}
	cluster, err := n.ts.st.NodeCluster(n.ctx, n.ids["pve1"])
	if err != nil || cluster == 0 {
		t.Fatalf("cluster %d, %v", cluster, err)
	}
	for i, vm := range []string{"vm1", "vm2"} {
		if err := n.ts.st.SetAgentGuest(n.ctx, n.ids[vm], &store.PVEGuest{Cluster: cluster, VMID: 101 + i, Node: "pve1", Type: "qemu"}, store.MapManual, ""); err != nil {
			t.Fatal(err)
		}
	}
	// report is a check-in of the node, which has been up for that long.
	report := func(up time.Duration) {
		t.Helper()
		n.ts.st.TouchAgent(n.ids["pve1"], n.now)
		if _, err := n.ts.st.DB().Exec(`UPDATE facts SET updated_at = ?, uptime_sec = ? WHERE agent_id = ?`, n.now.Unix(), int64(up.Seconds()), n.ids["pve1"]); err != nil {
			t.Fatal(err)
		}
	}
	report(1000 * time.Hour)
	n.behind("sw1", "pve1")
	n.run(5 * time.Minute)
	n.expect()

	// The node dies.
	n.power(false, "pve1 vm1 vm2")
	n.run(20 * time.Minute)
	n.contains("the alert", n.expect("pve1 is offline"), "Behind it: vm1, vm2.")
	n.power(true, "pve1 vm1")
	report(time.Minute)
	n.run(8 * time.Minute)
	n.expect("pve1 is back online")
	n.run(3 * time.Minute)
	n.contains("the alert", n.expect("vm2 is offline"), "It is behind pve1, which is back.")
	n.power(true, "vm2")
	n.run(15 * time.Minute)
	n.expect("vm2 is back online")

	// It restarts, faster than its own alert comes, and its guests start
	// after it.
	n.power(false, "pve1 vm1 vm2")
	n.run(90 * time.Second)
	n.power(true, "pve1")
	report(30 * time.Second)
	n.run(4 * time.Minute)
	n.expect()
	_, body := n.b.get("/maintenance")
	n.contains("the page", body, "it is behind pve1, which has just started: it has until")
	n.power(true, "vm1 vm2")
	n.run(20 * time.Minute)
	n.expect()

	// What the node itself is behind counts for its guests too.
	n.power(false, "sw1 pve1 vm1 vm2")
	n.run(20 * time.Minute)
	n.contains("the alert", n.expect("sw1 is down"), "Behind it: pve1, vm1, vm2.")
	n.power(true, "sw1 pve1 vm1 vm2")
	n.run(20 * time.Minute)
	n.expect("sw1 is back up")

	// A patch run works on the node: its guests may be off for as long as
	// that takes, and ten minutes more.
	run := &store.Run{Kind: store.RunKindRolling, GroupName: "Proxmox nodes", Policy: store.DefaultPolicy(2), Trigger: "manual", CreatedBy: "test", StartedAt: n.now, WindowEnd: n.now.Add(time.Hour)}
	if err := n.ts.st.CreateRun(n.ctx, run, []store.RunHost{{AgentID: n.ids["pve1"], Hostname: "pve1", State: store.HostRebooting}}); err != nil {
		t.Fatal(err)
	}
	n.power(false, "vm1 vm2 other")
	n.run(30 * time.Minute)
	n.expect("other is offline")
	_, body = n.b.get("/hosts/" + n.ids["vm1"])
	n.contains("the host page", body, "its node pve1 is being updated by a patch run")
	if err := n.ts.st.FinishRun(n.ctx, run.ID, store.RunDone, ""); err != nil {
		t.Fatal(err)
	}
	n.power(true, "vm1")
	n.run(9 * time.Minute)
	n.expect()
	n.run(2 * time.Minute)
	n.expect("vm2 is offline")
}

func TestMaintenance(t *testing.T) {
	n := newNetwork(t, "a b c", "sw1 nas")
	n.behind("sw1", "b nas")
	n.b.post("/settings/health", url.Values{"enabled": {"on"}, "disk_pct": {"90"}, "mem_pct": {"0"}, "load_per_cpu": {"0"}, "sustain_min": {"0"}})
	n.run(3 * time.Minute)
	started := func(m *store.Maintenance) {
		t.Helper()
		m.CreatedBy = "test"
		if err := n.ts.st.SaveMaintenance(n.ctx, m); err != nil {
			t.Fatal(err)
		}
		n.b.post("/devices/"+n.ids["nas"]+"/check", url.Values{}) // no device check knows the old list
		n.device("sw1", nil)
	}
	full := func(a *fakeAgent, free int64) {
		t.Helper()
		b, _ := json.Marshal([]api.DiskUse{{Mount: "/", FS: "ext4", TotalKB: 100, AvailKB: free}})
		a.f.Disks[0].AvailKB = free
		a.checkin()
		if _, err := n.ts.st.DB().Exec(`UPDATE agent_health SET disks = ?, updated_at = ? WHERE agent_id = ?`, string(b), n.now.Unix(), a.id); err != nil {
			t.Fatal(err)
		}
	}

	// One hour for the switch covers what is behind it.
	started(&store.Maintenance{Name: "new switch", Scope: store.Scope{Devices: []string{n.ids["sw1"]}}, Start: n.now, End: n.now.Add(time.Hour)})
	n.power(false, "sw1 b nas c")
	full(n.hosts[0], 5)
	full(n.hosts[1], 5)
	n.run(50 * time.Minute)
	n.expect("a: disk / is 95% full (limit 90%), 5.0 KiB free", "c is offline")
	n.power(true, "sw1 c")
	n.run(5 * time.Minute)
	n.expect("c is back online")
	n.power(true, "b")
	n.run(4 * time.Minute)
	n.expect()
	// It is over: what is still wrong is told.
	n.run(3 * time.Minute)
	n.contains("the alert", n.expect("nas is down", "b: disk / is 95% full (limit 90%), 5.0 KiB free"), `The alert waited for the end of the maintenance time "new switch".`, "Down since ")

	// Every day, for a group; ended early once.
	n.power(true, "nas")
	full(n.hosts[1], 50)
	n.run(5 * time.Minute)
	n.expect("nas is back up", "b: resolved: disk / is 95% full (limit 90%), 5.0 KiB free")
	from := n.now.Add(10 * time.Minute)
	weekly := &store.Maintenance{Name: "nightly", Scope: store.Scope{Groups: []int64{1}}, Days: 127, StartTime: from.Format("15:04"), Minutes: 60}
	started(weekly)
	n.power(false, "a")
	n.run(6 * time.Minute)
	n.expect("a is offline")
	n.power(true, "a")
	n.run(6 * time.Minute)
	n.expect("a is back online")
	n.power(false, "a nas")
	n.run(20 * time.Minute)
	n.expect("nas is down") // a device is in no group
	weekly.SkipUntil = from.Truncate(time.Minute).Add(time.Hour)
	if err := n.ts.st.SaveMaintenance(n.ctx, weekly); err != nil {
		t.Fatal(err)
	}
	n.run(time.Minute)
	n.contains("the alert", n.expect("a is offline"), `maintenance time "nightly"`)
}

func TestMaintenancePages(t *testing.T) {
	n := newNetwork(t, "a b", "sw1")
	n.behind("sw1", "b")
	last := func() *store.Maintenance {
		t.Helper()
		l, err := n.ts.st.ListMaintenance(n.ctx)
		if err != nil || len(l) == 0 {
			t.Fatalf("%v %v", l, err)
		}
		return l[len(l)-1]
	}
	// From a host's page, and what that shows.
	r, body := n.b.post("/maintenance/now", url.Values{"host": {n.ids["a"]}, "hours": {"2"}})
	m := last()
	if r.Request.URL.Path != "/hosts/"+n.ids["a"] || !strings.HasPrefix(flashOf(r), "Maintenance started, until ") || m.Name != "a" ||
		m.End.Sub(m.Start) != 2*time.Hour || !slices.Equal(m.Scope.Hosts, []string{n.ids["a"]}) || m.CreatedBy != "admin" {
		t.Fatalf("%s %q %+v", r.Request.URL, flashOf(r), m)
	}
	n.contains("the host page", body, "In maintenance (a) until ")
	n.b.post("/maintenance/now", url.Values{"device": {n.ids["sw1"]}, "hours": {"1"}})
	_, body = n.b.get("/devices/" + n.ids["sw1"])
	n.contains("the device page", body, "In maintenance (sw1) until ")
	_, body = n.b.get("/hosts")
	if strings.Count(body, `>maintenance</a>`) != 2 { // a, and b behind sw1
		t.Error("the hosts list lacks the tags")
	}
	_, body = n.b.get("/devices")
	n.contains("the devices list", body, `title="maintenance time &#34;sw1&#34; until `)
	for _, f := range []url.Values{{"host": {n.ids["a"]}, "hours": {"3"}}, {"host": {"nobody"}, "hours": {"1"}}, {"hours": {"1"}}} {
		if r, _ := n.b.post("/maintenance/now", f); r.StatusCode == http.StatusOK {
			t.Errorf("%v accepted", f)
		}
	}
	// Ended, then deleted.
	id := strconv.FormatInt(last().ID, 10)
	if r, _ := n.b.post("/maintenance/"+id+"/end", url.Values{}); !strings.HasPrefix(flashOf(r), "sw1 ended.") {
		t.Errorf("end: %q", flashOf(r))
	}
	if r, _ := n.b.post("/maintenance/"+id+"/end", url.Values{}); flashOf(r) != "sw1 isn't on." {
		t.Errorf("end again: %q", flashOf(r))
	}
	n.b.post("/maintenance/"+id+"/delete", url.Values{})
	if _, err := n.ts.st.GetMaintenance(n.ctx, last().ID+1); !errors.Is(err, store.ErrNotFound) || last().Name != "a" {
		t.Error("not deleted")
	}

	// The form, from the hosts list.
	r, body = n.b.post("/hosts/bulk", url.Values{"action": {"maintenance"}, "id": {n.ids["a"], n.ids["b"]}})
	if r.Request.URL.Path != "/maintenance/new" || !strings.Contains(body, "Hosts (2 ticked)") {
		t.Fatalf("bulk: %s", r.Request.URL)
	}
	at := func(d time.Duration) string { return time.Now().UTC().Add(d).Format("2006-01-02T15:04") }
	form := func(more ...string) url.Values {
		f := url.Values{"name": {"work"}, "repeat": {"once"}, "from": {at(time.Hour)}, "until": {at(3 * time.Hour)}, "time_zone": {"UTC"},
			"start_time": {"03:00"}, "minutes": {"90"}, "day": {"1", "8"}, "scope": {"some"}, "host": {n.ids["a"]}, "group": {"1"}, "device": {n.ids["sw1"]}}
		for i := 0; i+1 < len(more); i += 2 {
			f[more[i]] = strings.Fields(more[i+1])
		}
		return f
	}
	for want, f := range map[string]url.Values{
		"Give it a name":                form("name", ""),
		"Unknown time zone":             form("time_zone", "Mars/Olympus"),
		"Enter from when":               form("until", ""),
		"already be over":               form("from", at(-3*time.Hour), "until", at(-time.Hour)),
		"must be after the start":       form("until", at(30*time.Minute)),
		"at most 31 days":               form("until", at(33*24*time.Hour)),
		"Tick at least one group":       form("host", "", "group", "77", "device", "gone"),
		"Tick at least one day":         form("repeat", "weekly", "day", ""),
		"The start time is":             form("repeat", "weekly", "start_time", "25:00"),
		"from 5 to 1440":                form("repeat", "weekly", "minutes", "4"),
		"That would be always":          form("repeat", "weekly", "minutes", "1440", "day", "1 2 4 8 16 32 64"),
		"Choose everything, or only":    form("scope", ""),
		"&#34;only what is ticked&#34;": form("scope", "all"),
	} {
		r, body := n.b.post("/maintenance", f)
		if r.StatusCode != http.StatusBadRequest || !strings.Contains(between(body, `class="flash error">`, "</p>"), want) {
			t.Errorf("want %q: %d %q", want, r.StatusCode, between(body, `class="flash error">`, "</p>"))
		}
		if want == "from 5 to 1440" {
			n.contains("the form again", body, `value="weekly" checked`, `name="day" value="8" checked`, `value="work"`, "Hosts (1 ticked)", `name="minutes" type="number" min="5" max="1440" value="4"`)
		}
	}
	r, _ = n.b.post("/maintenance", form())
	if m = last(); !strings.HasPrefix(flashOf(r), "Saved: work, starts ") || m.Weekly() || m.End.Sub(m.Start) != 2*time.Hour || m.Start.UTC().Format("2006-01-02T15:04") != at(time.Hour) {
		t.Fatalf("%q %+v", flashOf(r), m)
	}
	page := "/maintenance/" + strconv.FormatInt(m.ID, 10)
	_, body = n.b.get(page)
	n.contains("the form", body, `value="`+at(time.Hour)+`"`, `value="once" checked`, "Groups (1 ticked)", "Devices (1 ticked)")
	r, _ = n.b.post(page, form("repeat", "weekly"))
	if m = last(); !strings.HasPrefix(flashOf(r), "Saved: work, next: ") || m.Days != 9 || m.Minutes != 90 || m.StartTime != "03:00" || !m.Start.IsZero() {
		t.Fatalf("%q %+v", flashOf(r), m)
	}
	_, body = n.b.get("/maintenance")
	n.contains("the list", body, "Sun, Wed 03:00 UTC, for 1 h 30 min", "group Default, a, sw1", "on until ")
	// Now, and for everything; a weekly one that is ended comes back.
	n.b.post("/maintenance", form("from", "", "scope", "all", "host", "", "group", "", "device", ""))
	if m = last(); !m.Scope.All || time.Since(m.Start) > time.Minute {
		t.Errorf("%+v", m)
	}
	now := time.Now().UTC()
	n.b.post(page, form("repeat", "weekly", "start_time", now.Add(-10*time.Minute).Format("15:04"), "day", "1 2 4 8 16 32 64"))
	n.b.post(page+"/end", url.Values{})
	_, body = n.b.get("/maintenance")
	n.contains("the list", body, `>work</a></td>
  <td>next: `)
	// A deleted group or host keeps its place.
	_, _ = n.ts.st.DB().Exec(`UPDATE maintenance SET scope = '{"groups":[99],"hosts":["x"],"devices":["y"]}' WHERE id = ?`, m.ID)
	_, body = n.b.get("/maintenance")
	n.contains("the list", body, "a deleted group, a deleted host, a deleted device")
	if r, _ := n.b.get("/maintenance/12345"); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown: %d", r.StatusCode)
	}
	var audits int
	_ = n.ts.st.DB().QueryRow(`SELECT count(DISTINCT action) FROM audit WHERE action LIKE 'maintenance.%'`).Scan(&audits)
	if audits != 4 {
		t.Errorf("%d kinds of audit entries", audits)
	}
}
