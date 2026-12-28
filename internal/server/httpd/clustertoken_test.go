package httpd_test

// Milestone 22: several clusters, each with an API token of its own.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve/pvetest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// customer is a second Proxmox, a cluster of two nodes with a guest 101 that
// is the host db. The first one has a guest 101 too.
func customer(t *testing.T, e *m7env) (*pvetest.PVE, *fakeAgent) {
	t.Helper()
	p := pvetest.New(t)
	p.Name, p.Nodes = "customer", map[string]bool{"cust1": false, "cust2": true}
	p.Add(&pvetest.Guest{VMID: 101, Node: "cust2", Type: "qemu", Name: "db", MACs: []string{"02:00:00:00:77:01"}})
	p.Add(&pvetest.Guest{VMID: 102, Node: "cust2", Type: "lxc", Name: "web"})
	return p, newFakeAgent(t, e.ts, "db", "0.21.0", "", "02:00:00:00:77:01")
}

// add posts a form and returns the flash of the page after it, or the error
// on the form.
func (e *m7env) add(path string, form url.Values) string {
	if form == nil {
		form = url.Values{}
	}
	r, body := e.b.post(path, form)
	if r.StatusCode != http.StatusOK {
		return fmt.Sprintf("%d: %s", r.StatusCode, unescape(between(body, `class="flash error">`, "<")))
	}
	return flashOf(r)
}

func unescape(s string) string {
	return strings.NewReplacer("&#39;", "'", "&#43;", "+", "&amp;", "&").Replace(s)
}

func (e *m7env) guests(t *testing.T, ids ...string) string {
	t.Helper()
	var out []string
	for _, id := range ids {
		a := e.agent(t, id)
		out = append(out, fmt.Sprintf("%d:%d %s", a.PVECluster, a.PVEVMID, a.PVENode))
	}
	return strings.Join(out, ", ")
}

func TestClustersByToken(t *testing.T) {
	e := setupM7(t)
	e.guestFor(t, e.id, 101, "pve1", "qemu")
	other, db := customer(t, e)
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s\nwant %s", what, got, want)
		}
	}
	expect("adding it", e.add("/settings/proxmox", tokenForm(other)), "Added. It has 2 guests; MiniRMM has 1 of them as hosts.")
	const at = "/cluster/2"
	expect("adding it again", e.add("/settings/proxmox", tokenForm(other)),
		"400: This is customer, which MiniRMM knows already: enter the token in the settings of that cluster.")
	expect("sync", e.sync(t), "Synced: 3 guests, 2 hosts mapped.")
	expect("hosts", e.guests(t, e.id, db.id), "1:101 pve1, 2:101 cust2")
	for path, want := range map[string][]string{
		"/cluster":           {">pve1</a>", ">customer</a>", "standalone machine", "API token", "needs agents"},
		at:                   {"Proxmox cluster: customer", "Nodes: cust1, cust2.", ">db</a>", ">web<", "doesn't update the nodes"},
		"/settings/proxmox":  {">customer</a>", "Add a cluster with an API token"},
		at + "/settings":     {"stored, leave empty to keep", "Remove"},
		"/hosts/" + db.id:    {`qemu 101</a> on cust2 in <a href="/cluster/2">customer</a>`},
		"/proxmox":           {`<optgroup label="customer">`, `<option value="2:102" >102 web (lxc, cust2)`},
		"/runs":              nil,
		"/policies/1":        nil,
		at + "/settings?x=1": nil,
	} {
		r, body := e.b.get(path)
		if r.StatusCode != http.StatusOK || strings.Contains(body, other.Secret) {
			t.Errorf("%s: %d, or it shows the secret", path, r.StatusCode)
		}
		for _, w := range want {
			if !strings.Contains(unescape(body), w) {
				t.Errorf("%s has no %q", path, w)
			}
		}
	}

	// A snapshot goes to the host's own cluster.
	gid := createGroup(t, e.b, "customer")
	_ = e.ts.st.SetAgentGroup(e.ctx, db.id, gid)
	savePolicy(t, e.b, gid, url.Values{"approval_mode": {"auto"}, "reboot": {"never"}, "snapshot": {"1"}, "snapshot_keep": {"1"}})
	db.scan(t)
	run := runNow(t, e.b, gid)
	for range 2 {
		e.ts.srv.RunEngineOnce(e.ctx, time.Now())
	}
	if h := runHost(t, e.ts, run, db.id); h.State != store.HostPatching || len(other.SnapNames(101)) != 1 || len(e.pve.SnapNames(101)) != 0 {
		t.Errorf("%s %s; snapshots %v and %v", h.State, h.Detail, e.pve.SnapNames(101), other.SnapNames(101))
	}

	// Each cluster has its own age for them.
	form := tokenForm(other)
	form.Del("secret")
	form.Set("retention_days", "30")
	form.Set("label", "Customer A")
	expect("saving", e.add(at+"/settings", form), "Saved. It has 2 guests; MiniRMM has 1 of them as hosts.")
	for _, p := range []*pvetest.PVE{e.pve, other} {
		p.Do(func() {
			p.Guests[101].Snaps = []pvetest.Snap{{Name: "minirmm-20261101-0300", Time: time.Now().Add(-20 * 24 * time.Hour).Unix()}}
		})
	}
	e.ts.srv.PVEOnce(e.ctx, time.Now())
	if a, b := e.pve.SnapNames(101), other.SnapNames(101); len(a) != 0 || len(b) != 1 {
		t.Errorf("snapshots after 20 days: %v and %v", a, b)
	}

	// One that doesn't answer doesn't hold up the other, and keeps what is
	// known of it.
	other.Do(func() { other.Secret = "another" })
	e.pve.Do(func() { e.pve.Guests[101].Node = "pve2" })
	if f := e.sync(t); !strings.HasPrefix(f, "Sync failed: Customer A: ") || strings.Contains(f, "pve1") {
		t.Errorf("sync: %s", f)
	}
	expect("hosts", e.guests(t, e.id, db.id), "1:101 pve2, 2:101 cust2")
	if _, body := e.b.get("/proxmox"); !strings.Contains(unescape(body), ">Customer A</a> couldn't be read") {
		t.Error("the page doesn't say that one couldn't be read")
	}
	other.Do(func() { other.Secret = form.Get("secret") + tokenForm(e.pve).Get("secret") })

	// Its guests go with it, and its hosts stay.
	expect("removing it", e.add(at+"/remove", nil), "Customer A is removed. Its hosts stay, without snapshots.")
	if a := e.agent(t, db.id); a.Guest() || a.PVENote != "its Proxmox cluster was removed from MiniRMM" {
		t.Errorf("%+v", a.PVENote)
	}
	if r, _ := e.b.get(at); r.StatusCode != http.StatusNotFound {
		t.Errorf("its page: %d", r.StatusCode)
	}
	expect("added again", e.add("/settings/proxmox", tokenForm(other)), "Added. It has 2 guests; MiniRMM has 1 of them as hosts.")
	expect("hosts", e.guests(t, e.id, db.id), "1:101 pve2, 3:101 cust2")
}

// Another cluster at an address has the same guest numbers: MiniRMM must
// not take it for the one that was there.
func TestAnotherClusterAnswers(t *testing.T) {
	e := setupM7(t)
	other, db := customer(t, e)
	if f := e.add("/settings/proxmox", tokenForm(other)); !strings.HasPrefix(f, "Added.") {
		t.Fatal(f)
	}
	const at = "/cluster/2"
	swap := func(ca, name string, nodes map[string]bool) {
		other.Do(func() { other.CA, other.Name, other.Nodes = ca, name, nodes })
	}
	was := other.CA
	gid := createGroup(t, e.b, "customer")
	_ = e.ts.st.SetAgentGroup(e.ctx, db.id, gid)
	db.scan(t)
	snaps := []pvetest.Snap{{Name: "minirmm-20261101-0300", Time: time.Now().Add(-20 * 24 * time.Hour).Unix()}}
	for _, x := range []struct {
		name  string
		ca    string
		nodes map[string]bool
		ok    bool
		again string // what entering the token again says
	}{
		{"cust", strings.Repeat("cd", 32), map[string]bool{"cust1": true}, false, "400: Not saved: another cluster answers at "},
		{"customer", strings.Repeat("cd", 32), map[string]bool{"x": true, "y": true}, false, "400: Not saved: another cluster answers at "},
		{"customer", was, map[string]bool{"x": true, "y": true}, false, "400: Not saved: another cluster answers at "},
		{"customer", "", map[string]bool{"cust2": true, "new": true}, true, ""}, // it doesn't say; the names fit
		{"renamed", was, map[string]bool{"cust2": true, "new": true}, true, ""},
		{"renamed", was, map[string]bool{"new": true, "newer": true}, true, ""}, // the other node left
		// Its root certificate was made anew: only the admin can tell.
		{"renamed", strings.Repeat("ef", 32), map[string]bool{"new": true, "newer": true}, false, "Saved. It has 2 guests; MiniRMM has 1 of them as hosts."},
	} {
		swap(x.ca, x.name, x.nodes)
		other.Do(func() { other.Guests[101].Snaps = snaps })
		calls := other.Count("/qemu/")
		f := e.sync(t)
		c, err := e.ts.st.GetCluster(e.ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		if x.ok != (f == "Synced: 2 guests, 1 hosts mapped.") || x.ok != (c.SyncError == "") || x.ok && c.Name != x.name {
			t.Errorf("%+v: %s; %s %q", x, f, c.Name, c.SyncError)
		}
		if got := e.guests(t, db.id); got != "2:101 cust2" {
			t.Errorf("%+v: the host is %s", x, got)
		}
		if x.ok {
			continue
		}
		if !strings.Contains(f, "another cluster answers at") || !strings.Contains(f, "Nothing was read") {
			t.Errorf("%+v: %s", x, f)
		}
		e.ts.srv.PVEOnce(e.ctx, time.Now())
		if n := other.Count("/qemu/"); n != calls || len(other.SnapNames(101)) != 1 {
			t.Errorf("%+v: %d calls about its guests, snapshots %v", x, n-calls, other.SnapNames(101))
		}
		form := tokenForm(other)
		if f := e.add(at+"/settings", form); !strings.HasPrefix(f, x.again) {
			t.Errorf("%+v, the token again: %s", x, f)
		}
	}
	if f := e.sync(t); f != "Synced: 2 guests, 1 hosts mapped." {
		t.Errorf("in the end: %s", f)
	}
}

// Agents on the nodes of a cluster with an API token, before and after the
// token was entered: one entry.
func TestTokenAndNodeAgents(t *testing.T) {
	e := setupM7(t)
	other, db := customer(t, e)
	node := func(name, clusterID string) *fakeAgent {
		t.Helper()
		a := newFakeAgent(t, e.ts, name, "0.21.0", api.RolePVENode, "02:00:00:00:77:9"+name[len(name)-1:])
		f := &api.PVEFacts{CollectedAt: time.Now(), Node: name, Cluster: "customer", ClusterID: clusterID, Version: "9.1.2",
			Nodes:    []api.PVENode{{Name: "cust1", Online: true}, {Name: "cust2", Online: true}},
			Storages: []api.PVEStor{{Name: "local"}},
			Guests:   []api.PVEVM{{VMID: 101, Type: "qemu", Name: "db", Node: "cust2", Status: "running", MACs: []string{"02:00:00:00:77:01"}}}}
		if err := e.ts.srv.SaveNodeFacts(e.ctx, a.id, f); err != nil {
			t.Fatal(err)
		}
		if r, _ := e.b.post("/hosts/"+a.id+"/node/confirm", url.Values{}); !strings.HasPrefix(flashOf(r), "Node agent confirmed: "+name+" is in the cluster customer.") {
			t.Fatal(flashOf(r))
		}
		return a
	}
	list := func() string {
		t.Helper()
		cs, err := e.ts.st.ListClusters(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range cs {
			out = append(out, fmt.Sprintf("%d %s %s", c.ID, c.Title(), map[bool]string{true: "token", false: "agents"}[c.Token()]))
		}
		return strings.Join(out, ", ")
	}

	// First the agent, then the token.
	one := node("cust1", other.CA)
	if got := list(); got != "2 customer agents, 1 pve1 token" || e.guests(t, db.id) != "2:101 cust2" {
		t.Fatalf("%s; %s", got, e.guests(t, db.id))
	}
	want := "MiniRMM knew customer by its node agents. Now it uses the API token there. It has 2 guests; MiniRMM has 1 of them as hosts."
	if f := e.add("/settings/proxmox", tokenForm(other)); f != want {
		t.Errorf("the token: %s", f)
	}
	if got := list(); got != "2 customer token, 1 pve1 token" || e.guests(t, db.id) != "2:101 cust2" {
		t.Errorf("%s; %s", got, e.guests(t, db.id))
	}
	if f := e.add("/cluster/2/remove", nil); !strings.HasPrefix(f, "Not removed: node agents report from there") {
		t.Errorf("removed: %s", f)
	}
	// Back to its agents: the token is forgotten.
	form := url.Values{"updates": {"1"}, "retention_days": {"7"}, "relup_retention_days": {"7"}, "url": {"https://cust1.example:8006"}}
	if f := e.add("/cluster/2/settings", form); f != "Saved. It has 1 guest; MiniRMM has 1 of them as hosts." {
		t.Errorf("without the token: %s", f)
	}
	if c, _ := e.ts.st.GetCluster(e.ctx, 2); c.Token() || c.Secret != "" || c.TokenID != "" || c.URL != "https://cust1.example:8006" {
		t.Errorf("%+v", c)
	}
	e.add("/cluster/2/settings", tokenForm(other))
	e.b.post("/hosts/"+one.id+"/revoke", url.Values{})
	if got := list(); got != "2 customer token, 1 pve1 token" {
		t.Errorf("without the agent: %s", got)
	}

	// The token first, then the agent, on the other node.
	node("cust2", other.CA)
	if got := list(); got != "2 customer token, 1 pve1 token" {
		t.Errorf("with an agent: %s", got)
	}
	if _, body := e.b.get("/cluster/2"); !strings.Contains(body, "Start rolling update") || !strings.Contains(body, "connected with an API token") {
		t.Error("the page of a cluster with both")
	}

	// A cluster that only looks alike: the token isn't put there unasked.
	twin := pvetest.New(t)
	twin.Name, twin.Nodes, twin.CA = "pve1", map[string]bool{"pve1": true}, ""
	if f := e.add("/settings/proxmox", tokenForm(twin)); f != "400: This looks like pve1, which MiniRMM knows already: enter the token in the settings of that standalone machine." {
		t.Errorf("a twin: %s", f)
	}
	twin.Add(&pvetest.Guest{VMID: 500, Node: "pve1", Type: "qemu", Name: "own"})
	if f := e.add("/settings/proxmox", tokenForm(twin)); f != "Added. It has 1 guest; MiniRMM has 0 of them as hosts." {
		t.Errorf("another machine of that name: %s", f)
	}
	if got := list(); got != "2 customer token, 1 pve1 (#1) token, 3 pve1 (#3) token" {
		t.Errorf("in the end: %s", got)
	}
}
