package httpd_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// startCanaryRollout imports 0.9.1 and starts a rollout with one canary
// and one other guest.
func startCanaryRollout(t *testing.T) (ts *testServer, b *browser, canary, guest *fakeAgent, runID string) {
	t.Helper()
	ts, b = m9Setup(t)
	ctx := context.Background()
	group, _ := ts.st.CreateGroup(ctx, "canary")
	canary = newFakeAgent(t, ts, "canary", "0.9.0", api.RoleGuest, "02:00:00:00:51:01")
	guest = newFakeAgent(t, ts, "guest", "0.9.0", api.RoleGuest, "02:00:00:00:51:02")
	_ = ts.st.SetAgentGroup(ctx, canary.id, group)
	importSigned(t, b, "0.9.1")
	groups, _ := ts.st.ListGroups(ctx)
	for _, g := range groups { // no patch runs by the real clock
		p := store.DefaultPolicy(g.ID)
		p.Enabled = false
		_ = ts.st.SavePolicy(ctx, p, "test")
	}
	b.post("/updates/policy", url.Values{"trigger": {"manual"}, "day": {"1"}, "start_time": {"02:00"},
		"canary_group": {fmt.Sprint(group)}, "soak_hours": {"24"}, "batch_size": {"2"}, "threshold": {"2"}})
	r, _ := b.post("/updates/rollout", url.Values{})
	return ts, b, canary, guest, strings.TrimPrefix(r.Request.URL.Path, "/runs/")
}

func updateVersion(a *fakeAgent) string {
	for _, j := range a.jobs {
		if j.Type == "update-agent" {
			return j.Params[api.ParamVersion]
		}
	}
	return ""
}

// A release imported during a rollout waits for the next one: this
// rollout's canary never ran it.
func TestRolloutKeepsItsVersion(t *testing.T) {
	ts, b, canary, guest, id := startCanaryRollout(t)
	tick := func() { ts.srv.RunEngineOnce(context.Background(), time.Now()); canary.checkin(); guest.checkin() }
	tick()
	if !canary.update(true) {
		t.Fatal("canary not updated")
	}
	tick()
	importSigned(t, b, "0.9.2")
	b.post("/runs/"+id+"/continue", url.Values{})
	tick()
	tick()
	if v := updateVersion(guest); v != "0.9.1" {
		t.Fatalf("the guest is sent %q", v)
	}
	guest.update(true)
	tick()
	tick()
	if run, _ := ts.st.GetRun(context.Background(), id); run.State != store.RunDone {
		t.Errorf("rollout %s", run.State)
	}
}

// Without a canary online nothing goes out until an admin says so.
func TestRolloutWithoutCanaryWaits(t *testing.T) {
	ts, b, canary, guest, id := startCanaryRollout(t)
	canary.offline = true
	if err := ts.st.Flush(context.Background(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	_, _ = ts.st.DB().Exec(`UPDATE agents SET last_seen = last_seen - 3600 WHERE id = ?`, canary.id)
	tick := func() { ts.srv.RunEngineOnce(context.Background(), time.Now()); guest.checkin() }
	for range 4 {
		tick()
	}
	if v := updateVersion(guest); v != "" {
		t.Fatalf("the guest is sent %s though no canary tried it", v)
	}
	if al := alertsOf(t, ts, "run-summary"); len(al) != 1 || !strings.Contains(al[0], "waiting for you") {
		t.Errorf("alerts %q", al)
	}
	b.post("/runs/"+id+"/continue", url.Values{})
	tick()
	tick()
	if v := updateVersion(guest); v != "0.9.1" {
		t.Errorf("after Continue: %q", v)
	}
}

// Alerts can't be turned off with a session alone, and the channels that
// got alerts hear of the change even when it removes them.
func TestAlertSettingsNeedCode(t *testing.T) {
	e := setupM6(t)
	rule := url.Values{"enabled": {"on"}, "all_types": {"on"}, "channel": {"ntfy"}}
	if r, _ := e.b.postCode("/settings/alerts/rules", rule); flashOf(r) != "Rule saved." {
		t.Fatal("rule")
	}
	ctx := context.Background()
	before, _ := e.ts.st.GetSetting(ctx, "alerts")
	off := e.ntfyForm()
	off.Del("enabled")
	quiet := e.alertForm()
	quiet.Set("quiet_enabled", "on")
	posts := map[string]url.Values{"/settings/alerts": quiet, "/settings/alerts/channels/ntfy": off, "/settings/alerts/channels/ntfy/delete": {},
		"/settings/alerts/rules/ntfy": {"all_types": {"on"}, "channel": {"ntfy"}}, "/settings/alerts/rules/ntfy/delete": {}, "/settings/alerts/rules": rule,
		"/settings/alerts/channels": {"kind": {"webhook"}, "name": {"x"}, "webhook_format": {"json"}, "webhook_url": {"https://x.example/"}}}
	for path, v := range posts {
		for _, code := range []string{"", "000000"} {
			e.ts.srv.ResetLimits()
			v.Set("code", code)
			e.b.post(path, v)
			if now, _ := e.ts.st.GetSetting(ctx, "alerts"); now != before {
				t.Fatalf("%s changed with code %q", path, code)
			}
		}
	}
	told := func() int { return len(ntfyWith(e.ntfy, "Alert settings changed by admin")) }
	n := told()
	if r, _ := e.b.postCode("/settings/alerts/channels/ntfy/delete", url.Values{}); !strings.Contains(flashOf(r), "deleted") {
		t.Fatalf("delete: %s", flashOf(r))
	}
	if told() != n+1 {
		t.Error("the deleted channel wasn't told")
	}
	if al := latestAlert(t, e.ts, "admin-change"); al.State == store.AlertLogged {
		t.Errorf("alert %+v", al)
	}
}

// Wrong codes in one session don't lock the admin out of another.
func TestWrongCodesStayInSession(t *testing.T) {
	ts, b := m9Setup(t)
	bad := func() string {
		r, _ := b.post("/users/links", url.Values{"username": {"eve"}, "kind": {"new-user"}, "code": {"000000"}})
		return flashOf(r)
	}
	for range 5 {
		bad()
	}
	if f := bad(); !strings.Contains(f, "Too many wrong codes in this session") {
		t.Errorf("not limited: %q", f)
	}
	if r, _ := b.post("/account/recovery-codes", url.Values{"code": {b.code()}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("another form in the same session: %d", r.StatusCode)
	}
	admin := newBrowser(t, ts)
	if r, _ := admin.login("admin", "correct horse battery", b.code()); r.Request.URL.Path != "/hosts" {
		t.Errorf("the admin is locked out: %s", r.Request.URL)
	}
}

// Hanging up right after sending a change doesn't lose its alert.
func TestChangeOutlivesConnection(t *testing.T) {
	ts, b := m9Setup(t)
	u, _ := url.Parse(b.base)
	if err := httpd.HangUp(ts.srv, b.hc.Jar.Cookies(u)[0], b.csrf); err != nil {
		t.Error("a change is cancelled when the browser goes away")
	}
}

// A host that names ever new images uses up its own lookups only.
func TestImageLookupsPerHost(t *testing.T) {
	ts, b := m9Setup(t)
	defer httpd.SetImageLimit(ts.srv, 3)()
	ctx := context.Background()
	var evil, good atomic.Int32
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/evil/") {
			evil.Add(1)
		} else {
			good.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer reg.Close()
	ts.srv.SetRegistry(&registry.Client{HTTP: reg.Client(), Base: func(string) string { return reg.URL }})
	b.post("/containers", url.Values{"enabled": {"1"}})
	send := func(a *fakeAgent, names ...string) {
		t.Helper()
		inv := &api.Inventory{CollectedAt: time.Now(), Docker: true}
		for _, n := range names {
			inv.Containers = append(inv.Containers, api.Container{Name: "c" + n, Image: "ghcr.io/" + n, Digests: []string{"sha256:" + strings.Repeat("a", 64)}})
		}
		if err := a.c.SendInventory(ctx, inv); err != nil {
			t.Fatal(err)
		}
	}
	bad := newFakeAgent(t, ts, "bad", "0.20.0", "", "02:00:00:00:52:01")
	ok := newFakeAgent(t, ts, "ok", "0.20.0", "", "02:00:00:00:52:02")
	send(ok, "mine/app")
	for i := range 3 {
		send(bad, fmt.Sprintf("evil/a%d", i), fmt.Sprintf("evil/b%d", i))
		if err := ts.srv.ImagesOnce(ctx, time.Now(), false); err != nil {
			t.Fatal(err)
		}
	}
	if evil.Load() != 3 || good.Load() != 1 {
		t.Errorf("%d lookups for one host, %d for the other", evil.Load(), good.Load())
	}
}
