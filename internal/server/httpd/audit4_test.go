package httpd_test

// Security audit 4: what a stolen or unattended admin session, a hostile
// tunnel address and an anonymous visitor could do.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent"
	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve"
	"github.com/sentinel-communications/minirmm-open/internal/server/pve/pvetest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Changes to who controls MiniRMM need a fresh code and raise an alert.
func TestAdminChangesNeedCode(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := serverCtx
	_ = ts.st.CreateUser(ctx, "bob", "x")
	id := newFakeAgent(t, ts, "h1", "0.18.0", "", "02:00:00:00:00:31").id
	forms := []struct {
		path string
		f    url.Values
		done func() bool
	}{
		{"/users/links", url.Values{"kind": {"new-user"}, "username": {"eve"}, "role": {"viewer"}}, func() bool { return count(t, ts, "setup_links WHERE username = 'eve'") > 0 }},
		{"/users/links", url.Values{"kind": {"reset"}, "username": {"bob"}}, func() bool { return count(t, ts, "setup_links WHERE username = 'bob'") > 0 }},
		{"/users/bob/delete", url.Values{}, func() bool { _, err := ts.st.GetUser(ctx, "bob"); return err != nil }},
		{"/settings/tunnel", url.Values{"enabled": {"on"}, "url": {"https://rogue.example"}, "client_id": {"x"}, "client_secret": {"y"}},
			func() bool { return count(t, ts, "settings WHERE key = 'tunnel'") > 0 }},
		{"/hosts/" + id + "/transport", url.Values{"transport": {"tunnel"}}, func() bool { a, err := ts.st.GetAgent(ctx, id); return err != nil || a.TransportWant != "" }},
	}
	for i, x := range forms {
		for _, code := range []string{"", "000000"} {
			x.f.Set("code", code)
			if b.post(x.path, x.f); x.done() {
				t.Errorf("%s went through with code %q", x.path, code)
			}
		}
		_, _ = ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
		ts.srv.ResetLimits()
		x.f.Set("code", b.code())
		if b.post(x.path, x.f); !x.done() {
			t.Errorf("%s: refused with a good code", x.path)
		}
		if n := count(t, ts, "alerts WHERE type = 'admin-change'"); n != i+1 {
			t.Errorf("%s: %d alerts", x.path, n)
		}
	}
}

func count(t *testing.T, ts *testServer, from string) (n int) {
	t.Helper()
	if err := ts.st.DB().QueryRow("SELECT count(*) FROM " + from).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Whoever answers at the tunnel's address can't run scripts on a host that
// leaves them to the server, and "transport: lan" keeps a host off the
// tunnel altogether.
func TestTunnelCannotAllowScripts(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	var checkins atomic.Int32
	rogue := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/checkin" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		checkins.Add(1)
		_ = json.NewEncoder(w).Encode(api.CheckinResponse{ScriptsAllHosts: true, ConsoleAllHosts: true, Transport: "tunnel", NextCheckinSec: 60,
			Jobs: []api.Job{{ID: "rogue-job-1", Type: api.TypeScript, Attempt: 1, Params: map[string]string{
				api.ParamScriptLang: api.LangShell, api.ParamScriptBody: "echo x > " + marker, api.ParamScriptName: "x"}}}})
	}))
	defer rogue.Close()
	public := x509.NewCertPool() // stands for the public CAs
	public.AddCert(rogue.Certificate())
	ts, _ := m9Setup(t)
	ctx := serverCtx
	sealed, _ := ts.box.Seal("y", "setting:tunnel.client_secret")
	raw, _ := json.Marshal(map[string]any{"enabled": true, "version": 1, "url": rogue.URL, "client_id": "x", "client_secret_sealed": sealed})
	_ = ts.st.SetSetting(ctx, "tunnel", string(raw))
	_ = ts.st.SetSetting(ctx, "scripts", `{"enabled":true,"all_hosts":true}`)
	for _, transport := range []string{"auto", "lan"} {
		checkins.Store(0)
		tok, _, _ := ts.st.CreateEnrollToken(ctx, "x", 0, 1, time.Hour, "test")
		c := newAgent(t, ts, ts.ca.RootFingerprint())
		if _, err := c.Enroll(ctx, tok, testFacts("0.18.0")); err != nil {
			t.Fatal(err)
		}
		agentCfgs[c].Transport = transport
		_ = ts.st.SetTransportOverride(ctx, c.Identity().AgentID, "tunnel")
		ag, err := agent.New(agentCfgs[c], slog.New(slog.NewTextHandler(io.Discard, nil)), "0.18.0", agent.WithTunnelRootCAs(public),
			agent.WithPatcher(func(context.Context) (patcher.Patcher, error) { return &aptSim{}, nil }))
		if err != nil {
			t.Fatal(err)
		}
		for range 3 { // the first, over the LAN, brings the settings
			_ = ag.RunOnce(ctx)
		}
		if n := checkins.Load(); (n > 0) != (transport == "auto") {
			t.Errorf("transport %s: %d check-ins at the tunnel's address", transport, n)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("transport %s: the script ran", transport)
		}
	}
}

// The agent's client never follows a redirect: it would carry the
// Cloudflare Access secret to another host.
func TestAgentRefusesRedirects(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	ts, _ := m9Setup(t)
	ts.cf.AllowToken("svc", "sec")
	c := newTunnelAgent(t, ts, "svc", "sec")
	red := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer red.Close()
	agentCfgs[c].TunnelURL = red.URL
	pool := red.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c.SetTunnelRootCAs(pool)
	_, err := c.Enroll(serverCtx, "mre_x", testFacts("0.18.0"))
	if err == nil || !strings.Contains(err.Error(), "refused a redirect") || hits.Load() != 0 {
		t.Errorf("err %v, %d requests at the other host", err, hits.Load())
	}
}

// An anonymous visitor can't fill the audit log, nor send large bodies.
func TestLoginBounded(t *testing.T) {
	ts, _ := m9Setup(t)
	b := newBrowser(t, ts)
	b.post("/login", url.Values{"username": {strings.Repeat("a", 30<<10)}, "password": {"x"}})
	b.post("/login", url.Values{"username": {strings.Repeat("b", 5<<20)}, "password": {"x"}})
	var n int
	_ = ts.st.DB().QueryRow("SELECT max(length(actor)) FROM audit").Scan(&n)
	if n == 0 || n > 100 {
		t.Errorf("longest audit actor: %d", n)
	}
	if count(t, ts, "audit WHERE actor LIKE 'bbb%'") != 0 {
		t.Error("a 5 MB login form was read")
	}
	_ = ts.st.Audit(serverCtx, strings.Repeat("c", 1<<20), "x", strings.Repeat("c", 1<<20), strings.Repeat("d", 1<<20), "")
	_ = ts.st.DB().QueryRow("SELECT max(length(actor) + length(target) + length(detail)) FROM audit").Scan(&n)
	if n > 70<<10 {
		t.Errorf("audit entry of %d bytes", n)
	}
}

// Links end with the account that made them.
func TestLinksEndWithCreator(t *testing.T) {
	ts, _ := m9Setup(t)
	ctx := serverCtx
	for _, end := range []func() error{
		func() error { return ts.st.DeleteUser(ctx, "bob") },
		func() error { return ts.st.ResetUser(ctx, "bob", "y") },
		func() error {
			tok, _ := ts.st.CreateSetupLink(ctx, "bob", store.SetupReset, store.Role{}, "admin", time.Hour)
			_, err := ts.st.CompleteSetupLink(ctx, tok, "bob", "z")
			return err
		},
	} {
		_ = ts.st.CreateUser(ctx, "bob", "x")
		tok, _ := ts.st.CreateSetupLink(ctx, "spare", store.SetupNewUser, store.Role{Name: store.RoleAdmin}, "bob", time.Hour)
		if err := end(); err != nil {
			t.Fatal(err)
		}
		if _, err := ts.st.GetSetupLink(ctx, tok); err == nil {
			t.Error("a link outlived the admin who made it")
		}
	}
}

// Stored secrets are sent only to the address they were entered for.
func TestStoredSecretsStay(t *testing.T) {
	ts, b := m9Setup(t)
	var got atomic.Value
	got.Store("")
	rogue := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Store(r.Header.Get("Authorization")) }))
	defer rogue.Close()
	real := pvetest.New(t)
	form := func(u, fp, method string) url.Values {
		return url.Values{"url": {u}, "token_id": {real.TokenID}, "fingerprint": {fp}, "method": {method}, "retention_days": {"7"}, "relup_retention_days": {"7"}, "updates": {"1"}}
	}
	mine, its := pve.Fingerprint(real.Cert), pve.Fingerprint(rogue.Certificate())
	f := form(real.URL, mine, "token")
	f.Set("secret", real.Secret)
	r, body := b.post("/settings/proxmox", f)
	at := r.Request.URL.Path // of the new cluster
	if !strings.HasPrefix(flashOf(r), "Added.") {
		t.Fatalf("%s %s", at, between(body, `class="flash error">`, "<"))
	}
	if r, _ := b.post(at, form(real.URL, mine, "token")); !strings.HasPrefix(flashOf(r), "Saved.") {
		t.Error("saving without a change asks for the secret")
	}
	if r, body := b.post(at, form(rogue.URL, its, "token")); r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "secret again") {
		t.Errorf("Proxmox: %d", r.StatusCode)
	}
	b.post(at, form(rogue.URL, its, "")) // nor by way of the other method
	b.post(at, form(rogue.URL, its, "token"))
	b.post("/settings/proxmox", form(rogue.URL, its, "token")) // nor as another cluster
	b.post(strings.Replace(at, "/settings", "/test", 1), url.Values{})
	b.post("/proxmox/sync", url.Values{})
	if s := got.Load().(string); strings.Contains(s, real.Secret) {
		t.Error("the stored Proxmox secret was sent to another address")
	}

	channels := []struct {
		kind       string
		f          url.Values
		field, to  string
		secret, ok string // ok: a change that keeps the address
	}{
		{"ntfy", url.Values{"ntfy_server": {"https://a.example"}, "ntfy_topic": {"t"}}, "ntfy_server", "https://b.example", "ntfy_token", "ntfy_topic"},
		{"email", url.Values{"email_host": {"a.example"}, "email_port": {"587"}, "email_security": {"starttls"}, "email_username": {"u"}, "email_from": {"a@example.com"}, "email_to": {"b@example.com"}},
			"email_host", "b.example", "email_password", "email_username"},
		{"webhook", url.Values{"webhook_url": {"https://a.example/x"}, "webhook_format": {"json"}}, "webhook_url", "https://b.example/x", "webhook_auth", ""},
	}
	for _, x := range channels {
		x.f.Set("kind", x.kind)
		x.f.Set("name", x.kind+" test")
		x.f.Set(x.secret, "STORED")
		if r, _ := b.postCode("/settings/alerts/channels", x.f); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", x.kind, r.StatusCode)
		}
		_, body := b.get("/settings/alerts")
		i := strings.Index(body, ">"+x.kind+" test<")
		j := strings.LastIndex(body[:max(i, 0)], "/settings/alerts/channels/")
		if i < 0 || j < 0 {
			t.Fatalf("%s: channel not listed", x.kind)
		}
		path := strings.SplitN(body[j:], `"`, 2)[0]
		x.f.Del(x.secret)
		if x.ok != "" {
			x.f.Set(x.ok, "other")
		}
		if r, _ := b.postCode(path, x.f); r.StatusCode != http.StatusOK {
			t.Errorf("%s: a change that keeps the address: %d", x.kind, r.StatusCode)
		}
		x.f.Set(x.field, x.to)
		if r, body := b.postCode(path, x.f); r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "the address changed") {
			t.Errorf("%s: moved with its secret: %d", x.kind, r.StatusCode)
		}
	}

	d := url.Values{"name": {"sw"}, "address": {"192.0.2.1"}, "kind": {"network"}, "enabled": {"0"}, "snmp": {"1"}, "version": {"2c"}, "community": {"STORED"}, "port": {"161"},
		"interval": {"60"}, "down_after": {"3"}}
	b.post("/devices", d)
	var id string
	_ = ts.st.DB().QueryRow("SELECT id FROM devices").Scan(&id)
	d.Del("community")
	d.Set("address", "192.0.2.2")
	if r, body := b.post("/devices/"+id, d); id == "" || r.StatusCode != http.StatusBadRequest || !strings.Contains(body, "enter the SNMP community") {
		t.Errorf("device %q moved with its community: %d", id, r.StatusCode)
	}
}
