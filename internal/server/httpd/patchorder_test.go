package httpd_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// orderEnv is a group of five hosts with real agents. A host that isn't in
// on is off.
type orderEnv struct {
	*testing.T
	e     *m4env
	ctx   context.Context
	now   time.Time
	gid   int64
	run   string
	hosts map[string]*m5host
	on    map[string]bool
}

func newOrder(t *testing.T) *orderEnv {
	e, h := setupM5(t)
	o := &orderEnv{T: t, e: e, ctx: serverCtx, now: time.Now().Add(10 * time.Minute), hosts: map[string]*m5host{}, on: map[string]bool{}}
	o.gid = createGroup(t, e.b, "ordered")
	for i, name := range []string{"a", "b", "c", "db", "dns"} {
		if i > 0 {
			h = addHost(t, e.ts)
		}
		o.hosts[name], o.on[name] = h, true
		e.b.post("/hosts/"+h.id+"/group", url.Values{"group_id": {strconv.FormatInt(o.gid, 10)}})
	}
	savePolicy(t, e.b, o.gid, url.Values{"approval_mode": {"auto"}, "batch_size": {"2"}, "failure_threshold": {"9"}, "reboot": {"never"}})
	return o
}

func (o *orderEnv) place(name string, place int) {
	o.Helper()
	r, _ := o.e.b.post("/hosts/"+o.hosts[name].id+"/order", url.Values{"place": {strconv.Itoa(place)}})
	if want := "Place in the patch order: " + strconv.Itoa(place); !strings.HasPrefix(flashOf(r), want) {
		o.Fatalf("place of %s: %q", name, flashOf(r))
	}
}

// off switches a host off, long enough ago that it counts as offline.
func (o *orderEnv) off(name string) {
	o.on[name] = false
	o.now = o.now.Add(5 * time.Minute)
}

// start gives every host updates again and starts a run.
func (o *orderEnv) start() {
	o.Helper()
	for _, h := range o.hosts {
		h.fake.pkgs = basePkgs()
		if _, err := o.e.ts.st.QueueJob(o.ctx, h.id, "scan", nil, "test"); err != nil {
			o.Fatal(err)
		}
		if err := h.ag.RunOnce(o.ctx); err != nil {
			o.Fatal(err)
		}
	}
	o.run = runNow(o.T, o.e.b, o.gid)
}

// works checks which hosts are being patched after a pass of the engine.
func (o *orderEnv) works(want ...string) {
	o.Helper()
	for name, h := range o.hosts {
		if o.on[name] {
			o.e.ts.st.TouchAgent(h.id, o.now)
		}
	}
	o.e.ts.srv.RunEngineOnce(o.ctx, o.now)
	o.now = o.now.Add(5 * time.Second)
	var got []string
	for name, h := range o.hosts {
		if runHost(o.T, o.e.ts, o.run, h.id).State == store.HostPatching {
			got = append(got, name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		o.Fatalf("being patched: %v, want %v", got, want)
	}
}

func (o *orderEnv) finish(names ...string) {
	o.Helper()
	for _, n := range names {
		if err := o.hosts[n].ag.RunOnce(o.ctx); err != nil {
			o.Fatal(err)
		}
	}
}

// two returns the hosts being patched out of a, b and c, and the third.
func (o *orderEnv) two() (busy []string, rest string) {
	for _, n := range []string{"a", "b", "c"} {
		if runHost(o.T, o.e.ts, o.run, o.hosts[n].id).State == store.HostPatching {
			busy = append(busy, n)
		} else {
			rest = n
		}
	}
	return busy, rest
}

func TestPatchOrder(t *testing.T) {
	o := newOrder(t)
	b := o.e.b
	policyPage := fmt.Sprintf("/policies/%d", o.gid)
	if _, body := b.get(policyPage); !strings.Contains(body, "Patch order: by name.") {
		t.Error("policy page without an order")
	}
	o.place("db", 1)
	o.place("dns", 9)
	_, body := b.get(policyPage)
	order := between(body, "<p>Patch order:</p>", "</ul>")
	for _, w := range []string{"1 (first)</strong>: <a href=\"/hosts/" + o.hosts["db"].id, "5 (normal)</strong>: <a", "9 (last)</strong>: <a href=\"/hosts/" + o.hosts["dns"].id} {
		if !strings.Contains(order, w) {
			t.Errorf("policy page lacks %q: %s", w, order)
		}
	}
	if _, body := b.get("/hosts/" + o.hosts["dns"].id + "?tab=agent"); !strings.Contains(body, `<option value="9" selected>9 (last)</option>`) {
		t.Error("host page doesn't show the place")
	}

	// One place after the other, two hosts at a time.
	o.start()
	o.works("db")
	_, body = b.get("/runs/" + o.run)
	if n := strings.Count(body, "waiting for its place in the patch order"); n != 4 || !strings.Contains(body, ">Order</th>") {
		t.Errorf("run page: %d hosts wait for their place", n)
	}
	// A run keeps the order it was started with.
	r, _ := b.post("/hosts/"+o.hosts["dns"].id+"/order", url.Values{"place": {"2"}})
	if !strings.Contains(flashOf(r), "The run it is in now keeps the old one") {
		t.Errorf("during a run: %q", flashOf(r))
	}
	o.finish("db")
	o.works(o.wantTwo()...)
	busy, rest := o.two()
	o.finish(busy...)
	o.works(rest)
	o.finish(rest)
	o.works("dns")
	o.finish("dns")
	o.works()
	if run, _ := o.e.ts.st.GetRun(o.ctx, o.run); run.State != store.RunDone || run.Counts[store.HostDone] != 5 {
		t.Fatalf("run: %s %v", run.State, run.Counts)
	}
	o.place("dns", 9)

	// The first one is off at the start: the others don't wait for it. Back
	// again, it is next, and nobody is patched together with it.
	o.start()
	o.off("db")
	o.works(o.wantTwo()...)
	busy, rest = o.two()
	o.on["db"] = true
	o.works(busy...)
	o.finish(busy[0])
	o.works(busy[1]) // not the third one
	o.finish(busy[1])
	o.works("db")
	if h := runHost(t, o.e.ts, o.run, o.hosts["db"].id); strings.Contains(h.Detail, "offline") {
		t.Errorf("db: %q", h.Detail)
	}
	o.off(rest)
	o.finish("db")
	// The third one is off now: the last place goes on without it, and it
	// waits until that is done.
	o.works("dns")
	o.on[rest] = true
	o.works("dns")
	o.finish("dns")
	o.works(rest)

	o.finish(rest)
	o.works()

	// The window ends.
	o.start()
	o.works("db")
	o.now = o.now.Add(3 * time.Hour)
	o.works("db")
	if h := runHost(t, o.e.ts, o.run, o.hosts["dns"].id); h.State != store.HostSkipped || h.Detail != "not started before the window ended (place 1 in the patch order wasn't finished)" {
		t.Errorf("after the window: %s %q", h.State, h.Detail)
	}
}

// wantTwo is what the engine picks out of a, b and c: their host names are
// all the same, so it goes by their IDs.
func (o *orderEnv) wantTwo() []string {
	names := []string{"a", "b", "c"}
	slices.SortFunc(names, func(x, y string) int { return strings.Compare(o.hosts[x].id, o.hosts[y].id) })
	two := names[:2]
	slices.Sort(two)
	return two
}

func TestPatchOrderForms(t *testing.T) {
	ts, b := m9Setup(t)
	h1 := newFakeAgent(t, ts, "one", "0.21.1", api.RoleGuest, "02:00:00:00:24:01")
	h2 := newFakeAgent(t, ts, "two", "0.21.1", api.RoleGuest, "02:00:00:00:24:02")
	for _, bad := range []string{"0", "10", "x", ""} {
		if r, _ := b.post("/hosts/"+h1.id+"/order", url.Values{"place": {bad}}); flashOf(r) != "Choose a place in the patch order." {
			t.Errorf("place %q: %q", bad, flashOf(r))
		}
		if r, _ := b.post("/hosts/bulk", url.Values{"action": {"order"}, "place": {bad}, "id": {h1.id}}); flashOf(r) != "Choose a place in the patch order." {
			t.Errorf("bulk place %q: %q", bad, flashOf(r))
		}
	}
	bulk := func(place string, ids ...string) string {
		r, _ := b.post("/hosts/bulk", url.Values{"action": {"order"}, "place": {place}, "id": ids})
		return flashOf(r)
	}
	if s := bulk("9", h1.id, h2.id); s != "Place 9 (last) in the patch order: set for 2 hosts." {
		t.Errorf("bulk: %q", s)
	}
	if r, _ := b.post("/hosts/"+h1.id+"/order", url.Values{"place": {"3"}}); flashOf(r) != "Place in the patch order: 3." {
		t.Errorf("one: %q", flashOf(r))
	}
	if s := bulk("9", h1.id, h2.id); s != "Place 9 (last) in the patch order: set for 1 host. Skipped 1 (already there): two." {
		t.Errorf("bulk again: %q", s)
	}
	if s := bulk("9"); !strings.HasPrefix(s, "Select at least one host") {
		t.Errorf("none: %q", s)
	}
	if r, _ := b.post("/hosts/nobody/order", url.Values{"place": {"3"}}); r.StatusCode != http.StatusNotFound {
		t.Errorf("unknown host: %d", r.StatusCode)
	}
	b.post("/hosts/"+h2.id+"/revoke", url.Values{})
	if s := bulk("1", h2.id); !strings.Contains(s, "the agent is revoked") {
		t.Errorf("revoked: %q", s)
	}
	var n int
	_ = ts.st.DB().QueryRow(`SELECT count(*) FROM audit WHERE action = 'agent.order' AND target = ?`, h1.id).Scan(&n)
	if n != 3 {
		t.Errorf("%d audit entries", n)
	}
	// Still there after the next check-in.
	h1.checkin()
	if a, _ := ts.st.GetAgent(store.AsServer(t.Context()), h1.id); a.PatchOrder != 9 {
		t.Errorf("place %d", a.PatchOrder)
	}
}

// Rolling updates go by it too, but the node with the MiniRMM server is
// always the last.
func TestPatchOrderNodes(t *testing.T) {
	e := setupM8(t, threeNodes()) // MiniRMM runs on pve2
	id := map[string]string{}
	nf, err := e.ts.st.ListNodeFacts(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nf {
		id[n.Node] = n.AgentID
	}
	for _, x := range []struct{ node, place, want string }{
		{"", "", "pve1, pve3, pve2"},
		{"pve3", "1", "pve3, pve1, pve2"},
		{"pve2", "1", "pve3, pve1, pve2"},
		{"pve3", "9", "pve1, pve3, pve2"},
	} {
		if x.node != "" {
			e.b.post("/hosts/"+id[x.node]+"/order", url.Values{"place": {x.place}})
		}
		run := e.startRolling(t)
		if ev := events(t, e, run); !strings.Contains(ev, "rolling update of "+x.want+" started") {
			t.Errorf("%s in place %s: %s", x.node, x.place, ev)
		}
		ro, err := e.ts.st.GetRolling(e.ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range ro.Nodes {
			for n, i := range id {
				if i == a {
					got = append(got, n)
				}
			}
		}
		if s := strings.Join(got, ", "); s != x.want {
			t.Errorf("%s in place %s: %s", x.node, x.place, s)
		}
		e.b.post("/runs/"+run+"/stop", url.Values{})
	}
	if _, body := e.b.get(fmt.Sprintf("/policies/%d", e.gid)); !strings.Contains(body, "the one with the MiniRMM server always goes last") {
		t.Error("policy page")
	}
}
