package httpd_test

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/notify/notifytest"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type m6env struct {
	*m4env
	h    *m5host
	ntfy *notifytest.Ntfy
	smtp *notifytest.SMTP
}

// alertForm is a complete, valid form for the general alert settings.
func (e *m6env) alertForm() url.Values {
	return url.Values{
		"quiet_start": {"22:00"}, "quiet_end": {"07:00"}, "time_zone": {"UTC"},
		"dedup_minutes": {"60"}, "reboot_days": {"7"}, "weekly_enabled": {"on"}, "weekly_day": {"1"}, "weekly_hour": {"8"},
		"dashboard_url": {"https://rmm.example.lan:8443"},
	}
}

// ntfyForm and emailForm set up the two channels every install starts
// with (IDs "ntfy" and "email").
func (e *m6env) ntfyForm() url.Values {
	return url.Values{"name": {"ntfy"}, "enabled": {"on"}, "ntfy_server": {e.ntfy.URL}, "ntfy_topic": {"rmm-test"}, "ntfy_token": {"tk_secret_token"}}
}

func (e *m6env) emailForm() url.Values {
	return url.Values{"name": {"Email"}, "enabled": {"on"}, "email_host": {e.smtp.Host}, "email_port": {strconv.Itoa(e.smtp.Port)},
		"email_security": {"starttls"}, "email_username": {"rmm"}, "email_password": {"smtp-pass-123"},
		"email_from": {"MiniRMM <rmm@example.com>"}, "email_to": {"ops@example.com"}}
}

func (e *m6env) save(t *testing.T, v url.Values) {
	t.Helper()
	r, body := e.b.postCode("/settings/alerts", v)
	if flashOf(r) != "Saved." {
		t.Fatalf("save alert settings: %d %s", r.StatusCode, between(body, `class="flash error">`, "<"))
	}
}

func (e *m6env) saveChannel(t *testing.T, path string, v url.Values) {
	t.Helper()
	r, body := e.b.postCode(path, v)
	if f := flashOf(r); f != "Channel saved." && !strings.HasPrefix(f, "Channel added.") {
		t.Fatalf("save channel %s: %d %s", path, r.StatusCode, between(body, `class="flash error">`, "<"))
	}
}

func setupM6(t *testing.T) *m6env {
	t.Helper()
	e, h := setupM5(t)
	env := &m6env{m4env: e, h: h, ntfy: notifytest.NewNtfy(t), smtp: notifytest.NewSMTP(t, false)}
	e.ts.srv.SetSMTPTLS(env.smtp.ClientTLS)
	env.save(t, env.alertForm())
	env.saveChannel(t, "/settings/alerts/channels/ntfy", env.ntfyForm())
	env.saveChannel(t, "/settings/alerts/channels/email", env.emailForm())
	return env
}

// noReport turns the weekly report off, for tests that count messages: on
// Mondays there would be one more.
func (e *m6env) noReport(t *testing.T) {
	t.Helper()
	v := e.alertForm()
	v.Del("weekly_enabled")
	e.save(t, v)
}

// ntfyWith returns the ntfy messages whose title contains s.
func ntfyWith(n *notifytest.Ntfy, s string) []notifytest.NtfyMessage {
	var out []notifytest.NtfyMessage
	for _, m := range n.Messages() {
		if strings.Contains(m.Title, s) {
			out = append(out, m)
		}
	}
	return out
}

func mailsWith(s *notifytest.SMTP, sub string) []notifytest.Mail {
	var out []notifytest.Mail
	for _, m := range s.Mails() {
		if strings.Contains(m.Data, sub) {
			out = append(out, m)
		}
	}
	return out
}

func TestAlertSettings(t *testing.T) {
	needsServer(t, "the alert settings' audit entries")
	e := setupM6(t)
	ctx := serverCtx

	// Secrets are sealed, never stored or shown in clear.
	raw, err := e.ts.st.GetSetting(ctx, "alerts")
	if err != nil || strings.Contains(raw, "tk_secret_token") || strings.Contains(raw, "smtp-pass-123") || !strings.Contains(raw, "token_sealed") {
		t.Fatalf("stored settings: %v %s", err, raw)
	}
	for _, ch := range []string{"ntfy", "email"} {
		_, body := e.b.get("/settings/alerts/channels/" + ch)
		if strings.Contains(body, "tk_secret_token") || strings.Contains(body, "smtp-pass-123") || !strings.Contains(body, "stored, leave empty to keep") {
			t.Fatalf("%s channel page shows a secret or not that one is stored", ch)
		}
	}
	// The default rules from before the notification manager.
	_, body := e.b.get("/settings/alerts")
	for _, want := range []string{"Patch job failed", "Weekly report", "rmm-test", "ops@example.com via"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}

	// Saving again with empty secret fields keeps them.
	v := e.ntfyForm()
	v.Del("ntfy_token")
	e.saveChannel(t, "/settings/alerts/channels/ntfy", v)
	v = e.emailForm()
	v.Del("email_password")
	e.saveChannel(t, "/settings/alerts/channels/email", v)

	// Test buttons send through each channel with the stored secrets (the
	// older /settings/alerts/test form still works).
	r, _ := e.b.post("/settings/alerts/channels/ntfy/test", url.Values{})
	if !strings.Contains(flashOf(r), "Test message sent to ntfy") {
		t.Fatalf("ntfy test: %s", flashOf(r))
	}
	all := e.ntfy.Messages()
	m := all[len(all)-1]
	if m.Title != "MiniRMM test alert" || m.Auth != "Bearer tk_secret_token" || m.Topic != "rmm-test" || !strings.HasPrefix(m.Click, "https://rmm.example.lan:8443/") {
		t.Fatalf("ntfy test message: %+v", m)
	}
	r, _ = e.b.post("/settings/alerts/test", url.Values{"channel": {"email"}})
	if !strings.Contains(flashOf(r), "Test message sent to Email") {
		t.Fatalf("email test: %s", flashOf(r))
	}
	mails := e.smtp.Mails()
	mail := mails[len(mails)-1]
	if !mail.TLS || mail.User != "rmm" || mail.Password != "smtp-pass-123" || mail.To[0] != "ops@example.com" {
		t.Fatalf("test mail: %+v", mail)
	}
	// A failing channel shows the reason.
	e.ntfy.SetStatus(http.StatusForbidden)
	_, body = e.b.post("/settings/alerts/channels/ntfy/test", url.Values{})
	if !strings.Contains(body, "Test message to ntfy failed") || !strings.Contains(body, "403") {
		t.Fatal("failed test not reported")
	}
	e.ntfy.SetStatus(0)

	// Invalid settings are refused with the reason.
	for field, bad := range map[string]string{
		"ntfy_topic":     "bad/topic",
		"email_security": "none", // to a remote host
		"email_to":       "",
		"name":           "",
	} {
		path, v := "/settings/alerts/channels/ntfy", e.ntfyForm()
		if strings.HasPrefix(field, "email_") {
			path, v = "/settings/alerts/channels/email", e.emailForm()
		}
		v.Set(field, bad)
		if field == "email_security" {
			v.Set("email_host", "mail.example.com")
		}
		r, body := e.b.postCode(path, v)
		if r.StatusCode != http.StatusBadRequest || !strings.Contains(body, `class="flash error"`) {
			t.Errorf("%s=%q accepted (%d)", field, bad, r.StatusCode)
		}
	}
	for field, bad := range map[string]string{
		"quiet_start":   "25:00",
		"time_zone":     "Mars/Olympus",
		"dedup_minutes": "0",
		"dashboard_url": "http://plain",
	} {
		v := e.alertForm()
		v.Set(field, bad)
		r, body := e.b.postCode("/settings/alerts", v)
		if r.StatusCode != http.StatusBadRequest || !strings.Contains(body, `class="flash error"`) {
			t.Errorf("%s=%q accepted (%d)", field, bad, r.StatusCode)
		}
	}
	// Two channels cannot share a name.
	v = e.emailForm()
	v.Set("name", "NTFY")
	if r, _ := e.b.postCode("/settings/alerts/channels/email", v); r.StatusCode != http.StatusBadRequest {
		t.Errorf("duplicate name accepted: %d", r.StatusCode)
	}
	// Clearing a secret.
	v = e.ntfyForm()
	v.Del("ntfy_token")
	v.Set("ntfy_token_clear", "on")
	e.saveChannel(t, "/settings/alerts/channels/ntfy", v)
	raw, _ = e.ts.st.GetSetting(ctx, "alerts")
	if strings.Contains(raw, "token_sealed") {
		t.Fatal("token not cleared")
	}
	// Audit: settings changes and tests, without secrets.
	_, body = e.b.get("/audit")
	if !strings.Contains(body, "settings.alerts") || !strings.Contains(body, "alerts.test") || strings.Contains(body, "smtp-pass-123") {
		t.Fatal("audit")
	}
}

func TestAlertPatchFailedGroupingAndRetry(t *testing.T) {
	e := setupM6(t)
	ctx := serverCtx

	// A failed patch job: urgent, through both channels, with a link to the job.
	e.fake.failWith = errors.New("dpkg: error processing package openssl")
	patchFail := func() {
		t.Helper()
		e.action(t, "patch-all")
		if err := e.h.ag.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if j := e.lastJob(t, "patch"); j.Status != api.JobFailed {
			t.Fatalf("patch job %s", j.Status)
		}
	}
	patchFail()
	// Take "now" after the failure: alerts are due from the second they are
	// raised, so a "now" from before could fall a second short of it.
	now := time.Now()
	e.ts.srv.AlertsOnce(ctx, now)
	msgs := ntfyWith(e.ntfy, "Patch failed on")
	if len(msgs) != 1 || msgs[0].Priority != 5 || !strings.Contains(msgs[0].Message, "dpkg: error processing") || !strings.Contains(msgs[0].Click, "/jobs/") {
		t.Fatalf("patch failed ntfy: %+v", msgs)
	}
	if len(mailsWith(e.smtp, "Patch failed on")) != 1 {
		t.Fatal("patch failed email")
	}

	// Two more failures within the grouping window: one follow-up message
	// when the window ends, with the count.
	patchFail()
	patchFail()
	e.ts.srv.AlertsOnce(ctx, now.Add(time.Minute))
	if n := len(ntfyWith(e.ntfy, "Patch failed on")); n != 1 {
		t.Fatalf("repeats sent at once: %d", n)
	}
	e.ts.srv.AlertsOnce(ctx, now.Add(61*time.Minute))
	msgs = ntfyWith(e.ntfy, "Patch failed on")
	if len(msgs) != 2 || !strings.Contains(msgs[1].Title, "(2 times)") {
		t.Fatalf("grouped follow-up: %+v", msgs)
	}

	// Delivery retries: ntfy is down, email works; ntfy succeeds later.
	e.ntfy.SetStatus(http.StatusBadGateway)
	e.fake.failWith = nil
	// An agent-update failure, raised from the job result (a fake job: no
	// release is needed for that).
	id, err := e.ts.st.QueueJob(ctx, e.id, "update-agent", map[string]string{"version": "9.9.9"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ts.st.DeliverJobs(ctx, e.id); err != nil {
		t.Fatal(err)
	}
	postResult(t, e, api.JobResult{JobID: id, Attempt: 1, Status: api.JobFailed, Output: "rolled-back: the new agent did not check in", StartedAt: now, FinishedAt: now})
	postResult(t, e, api.JobResult{JobID: id, Attempt: 1, Status: api.JobFailed, Output: "rolled-back: the new agent did not check in", StartedAt: now, FinishedAt: now}) // a resend
	e.ts.srv.AlertsOnce(ctx, now.Add(62*time.Minute))
	al := latestAlert(t, e.ts, "agent-update-failed")
	if al.State != store.AlertPending || al.Deliveries["ntfy"] != store.DeliveryPending || al.Deliveries["email"] != store.DeliverySent || al.Attempts != 1 || !strings.Contains(al.LastError, "502") || al.Count != 1 {
		t.Fatalf("after a failed attempt: %+v", al)
	}
	e.ntfy.SetStatus(0)
	e.ts.srv.AlertsOnce(ctx, now.Add(70*time.Minute))
	if al = latestAlert(t, e.ts, "agent-update-failed"); al.State != store.AlertSent || al.Deliveries["ntfy"] != store.DeliverySent {
		t.Fatalf("after retry: %+v", al)
	}
	if n := len(ntfyWith(e.ntfy, "Agent update failed on")); n != 1 {
		t.Fatalf("update failed sent %d times", n)
	}

	// A channel that never comes back: failed after 5 attempts.
	e.ntfy.SetStatus(http.StatusInternalServerError)
	e.fake.failWith = errors.New("E: broken")
	v := e.alertForm()
	v.Set("dedup_minutes", "1")
	e.save(t, v)
	patchFail()
	at := now.Add(3 * time.Hour)
	for i := 0; i < 6; i++ {
		e.ts.srv.AlertsOnce(ctx, at)
		at = at.Add(20 * time.Minute)
	}
	if al = latestAlert(t, e.ts, "patch-failed"); al.State != store.AlertFailed || al.Deliveries["ntfy"] != store.DeliveryFailed || al.Attempts != 5 {
		t.Fatalf("gave up: %+v", al)
	}

	// The alerts page lists them, with the delivery state.
	_, body := e.b.get("/alerts")
	for _, want := range []string{"Patch failed on", "Agent update failed on", "2 times", "ntfy: failed", "5 attempts"} {
		if !strings.Contains(body, want) {
			t.Errorf("alerts page lacks %q", want)
		}
	}
	if _, body = e.b.get("/alerts?type=agent-update-failed&host=" + e.id); strings.Contains(body, "Patch failed on") {
		t.Error("type filter")
	}
}

func postResult(t *testing.T, e *m6env, r api.JobResult) {
	t.Helper()
	if err := e.c.SendResult(serverCtx, r); err != nil {
		t.Fatal(err)
	}
}

func latestAlert(t *testing.T, ts *testServer, typ string) *store.Alert {
	t.Helper()
	l, err := ts.st.ListAlerts(serverCtx, store.AlertFilter{Type: typ}, 1)
	if err != nil || len(l) == 0 {
		t.Fatalf("no %s alert: %v", typ, err)
	}
	return l[0]
}

func TestAlertConditions(t *testing.T) {
	e := setupM6(t)
	ctx := serverCtx

	// New security updates from a scan.
	e.fake.mu.Lock()
	e.fake.pkgs = append(e.fake.pkgs, api.PackageUpdate{Name: "curl", Arch: "amd64", Current: "8.1", Available: "8.2", Security: true, Action: api.ActionUpgrade})
	e.fake.mu.Unlock()
	e.action(t, "scan")
	if err := e.h.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now() // after the scan, as in the patch-failed test
	e.ts.srv.AlertsOnce(ctx, now)
	if m := ntfyWith(e.ntfy, "1 new security update"); len(m) != 1 || !strings.Contains(m[0].Message, "curl 8.2") || m[0].Priority != 3 {
		t.Fatalf("security: %+v", e.ntfy.Messages())
	}
	// The same list again: nothing new.
	e.action(t, "scan")
	_ = e.h.ag.RunOnce(ctx)
	e.ts.srv.AlertsOnce(ctx, now.Add(2*time.Hour))
	if n := len(ntfyWith(e.ntfy, "new security update")); n != 1 {
		t.Fatalf("security alert repeated: %d", n)
	}

	// Offline, then back online.
	off := now.Add(10 * time.Minute)
	e.ts.srv.AlertsOnce(ctx, off)
	if m := ntfyWith(e.ntfy, "is offline"); len(m) != 1 || m[0].Priority != 4 {
		t.Fatalf("offline: %+v", m)
	}
	e.ts.srv.AlertsOnce(ctx, off.Add(time.Minute)) // still offline: no repeat
	if n := len(ntfyWith(e.ntfy, "is offline")); n != 1 {
		t.Fatalf("offline repeated: %d", n)
	}
	if err := e.h.ag.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	e.ts.srv.AlertsOnce(ctx, time.Now())
	if m := ntfyWith(e.ntfy, "is back online"); len(m) != 1 {
		t.Fatalf("back online: %+v", e.ntfy.Messages())
	}

	// Rebooting: no offline alert while a reboot job is open.
	rid, err := e.ts.st.QueueJob(ctx, e.id, "reboot", map[string]string{"mode": "now"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ts.st.DeliverJobs(ctx, e.id); err != nil {
		t.Fatal(err)
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(10*time.Minute))
	if n := len(ntfyWith(e.ntfy, "is offline")); n != 1 {
		t.Fatalf("offline alert while rebooting: %d", n)
	}
	if err := e.ts.st.CancelJob(ctx, rid, "test"); err != nil {
		t.Fatal(err)
	}

	// Quiet hours hold what is not urgent; back online before the held
	// offline alert went out: neither is sent.
	v := e.alertForm()
	v.Set("quiet_enabled", "on")
	q := time.Now().UTC()
	v.Set("quiet_start", q.Add(-time.Hour).Format("15:04"))
	v.Set("quiet_end", q.Add(2*time.Hour).Format("15:04"))
	e.save(t, v)
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(10*time.Minute))
	al := latestAlert(t, e.ts, "agent-offline")
	if al.State != store.AlertPending || !al.DueAt.After(time.Now()) {
		t.Fatalf("not held: %+v", al)
	}
	_, body := e.b.get("/alerts")
	if !strings.Contains(body, "held</span> until") {
		t.Error("held not shown")
	}
	_ = e.h.ag.RunOnce(ctx)
	e.ts.srv.AlertsOnce(ctx, time.Now())
	if al = latestAlert(t, e.ts, "agent-offline"); al.State != store.AlertCleared {
		t.Fatalf("held offline alert not cleared: %+v", al)
	}
	if n := len(ntfyWith(e.ntfy, "is back online")); n != 1 {
		t.Fatalf("back online sent for an unsent offline alert: %d", n)
	}
	// Urgent alerts go out during quiet hours; others wait for the end.
	e.fake.failWith = errors.New("E: held lock")
	e.action(t, "patch-all")
	_ = e.h.ag.RunOnce(ctx)
	e.fake.mu.Lock()
	e.fake.pkgs = append(e.fake.pkgs, api.PackageUpdate{Name: "sudo", Arch: "amd64", Current: "1", Available: "2", Security: true, Action: api.ActionUpgrade})
	e.fake.mu.Unlock()
	e.action(t, "scan")
	_ = e.h.ag.RunOnce(ctx)
	e.ts.srv.AlertsOnce(ctx, time.Now())
	if len(ntfyWith(e.ntfy, "Patch failed on")) != 1 {
		t.Fatal("urgent alert held in quiet hours")
	}
	if n := len(ntfyWith(e.ntfy, "new security update")); n != 1 {
		t.Fatalf("non-urgent alert sent in quiet hours (%d)", n)
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(3*time.Hour))
	if m := ntfyWith(e.ntfy, "new security update"); len(m) != 2 || !strings.Contains(m[1].Message, "sudo 2") {
		t.Fatalf("held alert after quiet hours: %+v", m)
	}
	v = e.alertForm() // quiet hours off again, weekly report off until its check
	v.Del("weekly_enabled")
	e.save(t, v)

	// Reboot pending for more than 7 days; certificate expiring and expired.
	e.fake.mu.Lock()
	e.fake.reboot = true
	e.fake.mu.Unlock()
	e.action(t, "scan")
	_ = e.h.ag.RunOnce(ctx)
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(6*24*time.Hour))
	if len(ntfyWith(e.ntfy, "reboot pending")) != 0 {
		t.Fatal("reboot alert too early")
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(8*24*time.Hour))
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(9*24*time.Hour))
	if m := ntfyWith(e.ntfy, "reboot pending for 8 days"); len(m) != 1 {
		t.Fatalf("reboot pending: %+v", ntfyWith(e.ntfy, "reboot"))
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(80*24*time.Hour))
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(81*24*time.Hour))
	if m := ntfyWith(e.ntfy, "agent certificate expires in"); len(m) != 1 {
		t.Fatalf("cert expiring: %d", len(m))
	}
	e.ts.srv.AlertsOnce(ctx, time.Now().Add(91*24*time.Hour))
	if m := mailsWith(e.smtp, "agent certificate expired"); len(m) != 1 {
		t.Fatalf("cert expired: %d", len(m))
	}

	// The weekly report: Monday 08:00 UTC, once a week, by email only, with
	// an HTML part.
	e.save(t, e.alertForm())
	// The clock jumps above may already have landed on a Monday morning and
	// sent one (it depends on today's date): count only the new ones.
	before := len(mailsWith(e.smtp, "weekly report"))
	mon := time.Date(2030, 1, 7, 8, 30, 0, 0, time.UTC) // a Monday
	e.ts.srv.AlertsOnce(ctx, mon.Add(-24*time.Hour))
	e.ts.srv.AlertsOnce(ctx, mon)
	e.ts.srv.AlertsOnce(ctx, mon.Add(time.Hour))
	reports := mailsWith(e.smtp, "weekly report")[before:]
	if len(reports) != 1 || !strings.Contains(reports[0].Data, "multipart/alternative") || !strings.Contains(reports[0].Data, "Hosts: 1") {
		t.Fatalf("weekly report: %d", len(reports))
	}
	if len(ntfyWith(e.ntfy, "weekly")) != 0 {
		t.Fatal("weekly report went to ntfy")
	}
}

func TestAlertRuns(t *testing.T) {
	e := setupM6(t)
	ctx := serverCtx
	ts, b := e.ts, e.b
	h2 := addHost(t, ts)
	gid := createGroup(t, b, "alerting")
	for _, id := range []string{e.id, h2.id} {
		b.post("/hosts/bulk", url.Values{"action": {"move"}, "group_id": {strconv.FormatInt(gid, 10)}, "id": {id}})
	}

	// Approval mode with nothing approved: one "waiting for approval" alert.
	savePolicy(t, b, gid, url.Values{})
	runNow(t, b, gid)
	ts.srv.RunEngineOnce(ctx, time.Now())
	ts.srv.RunEngineOnce(ctx, time.Now())
	ts.srv.AlertsOnce(ctx, time.Now())
	if m := ntfyWith(e.ntfy, "waiting for approval"); len(m) != 1 || !strings.Contains(m[0].Title, "2 hosts") || !strings.HasSuffix(m[0].Click, "/approvals") {
		t.Fatalf("approval: %+v", e.ntfy.Messages())
	}
	if m := mailsWith(e.smtp, "Patch run for alerting: done"); len(m) != 1 || !strings.Contains(m[0].Data, "waiting-approval") {
		t.Fatalf("summary of the approval run: %d", len(m))
	}

	// Auto mode, threshold 1, every patch fails: stopped-run alert, patch
	// failed alert, and the summary by email with an HTML table.
	savePolicy(t, b, gid, url.Values{"approval_mode": {"auto"}, "batch_size": {"1"}, "failure_threshold": {"1"}, "reboot": {"never"}})
	e.fake.failWith = errors.New("dpkg: error")
	h2.fake.failWith = errors.New("dpkg: error")
	runID := runNow(t, b, gid)
	ts.srv.RunEngineOnce(ctx, time.Now())
	_ = e.h.ag.RunOnce(ctx)
	_ = h2.ag.RunOnce(ctx)
	ts.srv.RunEngineOnce(ctx, time.Now())
	if r, _ := ts.st.GetRun(ctx, runID); r.State != store.RunStopped {
		t.Fatalf("run %s", r.State)
	}
	ts.srv.AlertsOnce(ctx, time.Now())
	if m := ntfyWith(e.ntfy, "stopped after 1 failures"); len(m) != 1 || m[0].Priority != 5 || !strings.HasSuffix(m[0].Click, "/runs/"+runID) {
		t.Fatalf("run stopped: %+v", e.ntfy.Messages())
	}
	if len(ntfyWith(e.ntfy, "Patch failed on")) != 1 {
		t.Fatal("patch failed in a run")
	}
	sum := mailsWith(e.smtp, "Patch run for alerting: stopped")
	if len(sum) != 1 || !strings.Contains(sum[0].Data, "<table") || !strings.Contains(sum[0].Data, "skipped") {
		t.Fatalf("summary email: %d", len(sum))
	}
	if len(ntfyWith(e.ntfy, "Patch run for alerting: ")) != 0 {
		t.Fatal("summary went to ntfy")
	}
}
