package httpd_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
	"github.com/sentinel-communications/minirmm-open/internal/server/notify/notifytest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type hookReq struct {
	Header http.Header
	Body   []byte
}

type hookSink struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []hookReq
	status int
}

func newHookSink(t *testing.T) *hookSink {
	h := &hookSink{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.reqs = append(h.reqs, hookReq{r.Header.Clone(), b})
		st := h.status
		h.mu.Unlock()
		if st == 0 {
			st = http.StatusNoContent
		}
		w.WriteHeader(st)
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *hookSink) got() []hookReq {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]hookReq(nil), h.reqs...)
}

func (h *hookSink) setStatus(s int) { h.mu.Lock(); h.status = s; h.mu.Unlock() }

// channelID finds a channel's ID by name in the stored settings.
func channelID(t *testing.T, e *m6env, name string) string {
	t.Helper()
	raw, _ := e.ts.st.GetSetting(serverCtx, "alerts")
	var c struct {
		Channels []struct{ ID, Name string }
	}
	_ = json.Unmarshal([]byte(raw), &c)
	for _, ch := range c.Channels {
		if ch.Name == name {
			return ch.ID
		}
	}
	t.Fatalf("no channel %q in %s", name, raw)
	return ""
}

func TestNotificationManager(t *testing.T) {
	needsServer(t, "the alert settings' audit entries")
	e := setupM6(t)
	ctx := serverCtx
	n8n, discord := newHookSink(t), newHookSink(t)

	// Two webhook channels; their URLs, secret and header are sealed.
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"n8n"}, "enabled": {"on"},
		"webhook_format": {"json"}, "webhook_url": {n8n.URL + "/hook/N8NPATHSECRET"}, "webhook_secret": {"whsec_123"}, "webhook_auth": {"Bearer hdr-secret"}})
	e.saveChannel(t, "/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"Discord ops"}, "enabled": {"on"},
		"webhook_format": {"discord"}, "webhook_url": {discord.URL + "/api/webhooks/1/DISCORDTOKEN"}})
	n8nID, discordID := channelID(t, e, "n8n"), channelID(t, e, "Discord ops")
	raw, _ := e.ts.st.GetSetting(ctx, "alerts")
	for _, secret := range []string{"N8NPATHSECRET", "whsec_123", "hdr-secret", "DISCORDTOKEN"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("%s stored in clear", secret)
		}
	}
	_, body := e.b.get("/settings/alerts/channels/" + n8nID)
	if strings.Contains(body, "N8NPATHSECRET") || strings.Contains(body, "whsec_123") || !strings.Contains(body, n8n.URL+"/hook/…") {
		t.Fatal("channel page shows a secret or no URL hint")
	}
	// A bad URL is refused.
	if r, _ := e.b.postCode("/settings/alerts/channels", url.Values{"kind": {"webhook"}, "name": {"bad"}, "webhook_format": {"json"},
		"webhook_url": {"ftp://x"}}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("ftp URL accepted: %d", r.StatusCode)
	}

	// Rules: patch failures and stopped runs in Production → n8n; anything
	// about this host → Discord; a disabled catch-all → n8n.
	prod, err := e.ts.st.CreateGroup(ctx, "Production")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ts.st.SetAgentGroup(ctx, e.id, prod); err != nil {
		t.Fatal(err)
	}
	addRule := func(v url.Values) {
		t.Helper()
		r, body := e.b.postCode("/settings/alerts/rules", v)
		if flashOf(r) != "Rule saved." {
			t.Fatalf("rule: %d %s", r.StatusCode, between(body, `class="flash error">`, "<"))
		}
	}
	addRule(url.Values{"enabled": {"on"}, "type": {"patch-failed", "run-stopped"}, "group": {strconv.FormatInt(prod, 10)}, "channel": {n8nID}})
	addRule(url.Values{"enabled": {"on"}, "all_types": {"on"}, "host": {e.id}, "channel": {discordID}})
	addRule(url.Values{"all_types": {"on"}, "channel": {n8nID}}) // off
	for _, bad := range []url.Values{
		{"enabled": {"on"}, "all_types": {"on"}},                                         // no channel
		{"enabled": {"on"}, "all_types": {"on"}, "channel": {"nosuch"}},                  // unknown channel
		{"enabled": {"on"}, "all_types": {"on"}, "channel": {n8nID}, "group": {"99999"}}, // unknown group
		{"enabled": {"on"}, "channel": {n8nID}},                                          // no types
	} {
		if r, _ := e.b.postCode("/settings/alerts/rules", bad); r.StatusCode != http.StatusBadRequest {
			t.Errorf("bad rule %v accepted: %d", bad, r.StatusCode)
		}
	}

	send := func() { e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second)) }

	// A patch failure in Production: n8n (signed JSON with host and
	// group), Discord, and the default ntfy and email rules.
	e.ts.srv.RaiseAlert("patch-failed", "k1", e.id, 0, "Patch failed on web1", "dpkg: error")
	send()
	if len(n8n.got()) != 1 || len(discord.got()) != 1 {
		t.Fatalf("patch failed: n8n %d, discord %d", len(n8n.got()), len(discord.got()))
	}
	r := n8n.got()[0]
	var p notify.WebhookPayload
	if err := json.Unmarshal(r.Body, &p); err != nil {
		t.Fatal(err)
	}
	ts, _ := strconv.ParseInt(r.Header.Get("X-MiniRMM-Timestamp"), 10, 64)
	if p.Type != "patch-failed" || p.Host == nil || p.Host.ID != e.id || p.Group != "Production" || p.Priority != "urgent" ||
		r.Header.Get("Authorization") != "Bearer hdr-secret" || r.Header.Get("X-MiniRMM-Signature") != notify.Sign("whsec_123", ts, r.Body) ||
		!strings.HasPrefix(p.URL, "https://rmm.example.lan:8443/") {
		t.Fatalf("n8n got %v %s", r.Header, r.Body)
	}
	if !strings.Contains(string(discord.got()[0].Body), `"allowed_mentions":{"parse":[]}`) {
		t.Fatalf("discord got %s", discord.got()[0].Body)
	}
	al := latestAlert(t, e.ts, "patch-failed")
	if al.State != store.AlertSent || len(al.Deliveries) != 4 || al.Deliveries[n8nID] != store.DeliverySent || al.Deliveries["ntfy"] != store.DeliverySent {
		t.Fatalf("deliveries %+v", al)
	}

	// Another type about this host: Discord only (rule 1 is for two types,
	// the catch-all is off).
	e.ts.srv.RaiseAlert("security-updates", "k2", e.id, 0, "New security updates on web1", "openssl")
	send()
	if len(n8n.got()) != 1 || len(discord.got()) != 2 {
		t.Fatalf("security updates: n8n %d, discord %d", len(n8n.got()), len(discord.got()))
	}

	// The host leaves Production: its patch failures no longer go to n8n.
	def, _ := e.ts.st.ListGroups(ctx)
	_ = e.ts.st.SetAgentGroup(ctx, e.id, def[0].ID)
	e.ts.srv.RaiseAlert("patch-failed", "k3", e.id, 0, "Patch failed on web1 again", "dpkg")
	send()
	if len(n8n.got()) != 1 || len(discord.got()) != 3 {
		t.Fatalf("after the group change: n8n %d, discord %d", len(n8n.got()), len(discord.got()))
	}

	// A stopped patch run of Production (no host): n8n, with the group.
	e.ts.srv.RaiseAlert("run-stopped", "run1", "", prod, "Patch run for Production stopped", "2 failures")
	send()
	if len(n8n.got()) != 2 || len(discord.got()) != 3 {
		t.Fatalf("run stopped: n8n %d, discord %d", len(n8n.got()), len(discord.got()))
	}
	p = notify.WebhookPayload{}
	_ = json.Unmarshal(n8n.got()[1].Body, &p)
	if p.Type != "run-stopped" || p.Host != nil || p.Group != "Production" {
		t.Fatalf("run stopped payload %s", n8n.got()[1].Body)
	}

	// Discord fails, then the channel is deleted: the waiting delivery
	// fails at once and rules drop the channel.
	discord.setStatus(http.StatusInternalServerError)
	e.ts.srv.RaiseAlert("security-updates", "k4", e.id, 0, "More security updates", "curl")
	send()
	if al = latestAlert(t, e.ts, "security-updates"); al.State != store.AlertPending || al.Deliveries[discordID] != store.DeliveryPending ||
		!strings.Contains(al.LastError, "500") || strings.Contains(al.LastError, "DISCORDTOKEN") {
		t.Fatalf("discord down: %+v", al)
	}
	if r, _ := e.b.postCode("/settings/alerts/channels/"+discordID+"/delete", url.Values{}); !strings.Contains(flashOf(r), "deleted") {
		t.Fatalf("delete channel: %s", flashOf(r))
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(10*time.Minute))
	if al = latestAlert(t, e.ts, "security-updates"); al.State != store.AlertFailed || al.Deliveries[discordID] != store.DeliveryFailed ||
		!strings.Contains(al.LastError, "deleted") {
		t.Fatalf("after delete: %+v", al)
	}
	_, body = e.b.get("/settings/alerts")
	if strings.Contains(body, "Discord ops") || !strings.Contains(body, "no channel") {
		t.Fatal("deleted channel still listed or its rule not shown as empty")
	}
	_, body = e.b.get("/alerts")
	if !strings.Contains(body, "n8n: sent") || !strings.Contains(body, "(deleted channel): failed") {
		t.Fatal("alert history lacks per-channel deliveries")
	}
	_, body = e.b.get("/audit")
	for _, want := range []string{"settings.alerts.channel-add", "settings.alerts.rule-add", "settings.alerts.channel-delete"} {
		if !strings.Contains(body, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(body, "whsec_123") || strings.Contains(body, "N8NPATHSECRET") {
		t.Fatal("audit shows a secret")
	}

	// The test button works for webhooks too.
	if r, _ := e.b.post("/settings/alerts/channels/"+n8nID+"/test", url.Values{}); !strings.Contains(flashOf(r), "Test message sent to n8n") {
		t.Fatalf("test: %s", flashOf(r))
	}
	p = notify.WebhookPayload{}
	_ = json.Unmarshal(n8n.got()[len(n8n.got())-1].Body, &p)
	if !p.Test || p.Type != "test" {
		t.Fatalf("test payload %+v", p)
	}
}

// Settings saved before the notification manager keep working: the ntfy
// and email channels and their routes become channels and rules, and a
// token sealed by the old version still opens.
func TestLegacyAlertSettingsUpgrade(t *testing.T) {
	e := setupM4(t)
	ctx := serverCtx
	ntfy := notifytest.NewNtfy(t)
	sealed, err := e.ts.box.Seal("tk_legacy", "setting:alerts.ntfy_token")
	if err != nil {
		t.Fatal(err)
	}
	legacy := `{"ntfy":{"enabled":true,"server":"` + ntfy.URL + `","topic":"legacy","token_sealed":"` + sealed + `"},
		"email":{"enabled":false,"host":"","port":587,"security":"starttls"},
		"routes":{"patch-failed":{"ntfy":true,"email":true},"security-updates":{"ntfy":false,"email":true}},
		"quiet_start":"22:00","quiet_end":"07:00","dedup_minutes":60,"reboot_days":7,"weekly_enabled":true,"weekly_day":1,"weekly_hour":8}`
	if err := e.ts.st.SetSetting(ctx, "alerts", legacy); err != nil {
		t.Fatal(err)
	}
	_, body := e.b.get("/settings/alerts")
	for _, want := range []string{">ntfy</a>", ">Email</a>", ntfy.URL + "/legacy", "Patch job failed", "Agent offline"} {
		if !strings.Contains(body, want) {
			t.Errorf("upgraded settings page lacks %q", want)
		}
	}
	send := func() { e.ts.srv.AlertsOnce(ctx, time.Now().Add(time.Second)) }
	e.ts.srv.RaiseAlert("patch-failed", "a", e.id, 0, "Patch failed on x", "")
	e.ts.srv.RaiseAlert("security-updates", "b", e.id, 0, "Security updates on x", "") // ntfy was off for it
	e.ts.srv.RaiseAlert("agent-offline", "c", e.id, 0, "x is offline", "")             // not in routes: the default (ntfy)
	send()
	var titles []string
	for _, m := range ntfy.Messages() {
		titles = append(titles, m.Title)
		if m.Auth != "Bearer tk_legacy" || m.Topic != "legacy" {
			t.Fatalf("legacy token or topic lost: %+v", m)
		}
	}
	if strings.Join(titles, "|") != "Patch failed on x|x is offline" {
		t.Fatalf("sent %q", titles)
	}
	if al := latestAlert(t, e.ts, "security-updates"); al.State != store.AlertLogged {
		t.Fatalf("security updates (email turned off): %+v", al)
	}
	// Alert types that came later and that nobody may miss go where the
	// ones about certificates do.
	for _, ch := range []string{"ntfy", "Email"} {
		if row := between(body, "MiniRMM&#39;s own backup failed", "</tr>"); !strings.Contains(body, "MiniRMM&#39;s own backup failed") || row == "" {
			t.Errorf("%s: no rule sends backup alerts", ch)
		}
	}
	// The first save writes the new format.
	r, _ := e.b.postCode("/settings/alerts", url.Values{"quiet_start": {"22:00"}, "quiet_end": {"07:00"}, "dedup_minutes": {"60"},
		"reboot_days": {"7"}, "weekly_day": {"1"}, "weekly_hour": {"8"}})
	if flashOf(r) != "Saved." {
		t.Fatalf("save: %s", flashOf(r))
	}
	raw, _ := e.ts.st.GetSetting(ctx, "alerts")
	if !strings.Contains(raw, `"version":3`) || strings.Contains(raw, `"routes"`) || !strings.Contains(raw, sealed) {
		t.Fatalf("saved %s", raw)
	}
}
