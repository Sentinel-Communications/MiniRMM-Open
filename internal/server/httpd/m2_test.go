package httpd_test

// Milestone 2: TOTP login, recovery codes, setup links, admin users, the
// tunnel listener with Cloudflare Access, tunnel and auto agent transports,
// pushed tunnel settings, and the audit filter and CSV export.

import (
	"crypto/tls"
	"encoding/csv"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net/url"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
	"github.com/sentinel-communications/minirmm-open/internal/server/tunnel"
)

// --- browser helper ---

type browser struct {
	t      *testing.T
	ts     *testServer
	hc     *http.Client
	base   string
	csrf   string
	secret string   // TOTP secret after setup
	codes  []string // recovery codes after setup
}

func newBrowser(t *testing.T, ts *testServer) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{
		t: t, ts: ts, base: "https://" + ts.adminAddr,
		hc: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509Pool(ts), ServerName: "127.0.0.1"}}},
	}
}

func (b *browser) note(body string) {
	if c := between(body, `name="csrf" value="`, `"`); c != "" {
		b.csrf = c
	}
}

func (b *browser) get(path string) (*http.Response, string) {
	b.t.Helper()
	resp, err := b.hc.Get(b.base + path)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	b.note(string(body))
	return resp, string(body)
}

func (b *browser) post(path string, form url.Values) (*http.Response, string) {
	b.t.Helper()
	if form.Get("csrf") == "" && b.csrf != "" {
		form.Set("csrf", b.csrf)
	}
	req, _ := http.NewRequest(http.MethodPost, b.base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", b.base)
	resp, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	b.note(string(body))
	return resp, string(body)
}

// loginFirst logs in a user who has no TOTP yet and goes through setup.
func (b *browser) loginFirst(user, pass string) {
	b.t.Helper()
	resp, body := b.post("/login", url.Values{"username": {user}, "password": {pass}})
	if resp.Request.URL.Path != "/login/totp" || !strings.Contains(body, "Set up your authenticator") {
		b.t.Fatalf("after password: %s %d", resp.Request.URL, resp.StatusCode)
	}
	// Half logged in: no dashboard yet.
	if r, _ := b.get("/hosts"); r.Request.URL.Path != "/login/totp" {
		b.t.Fatalf("pending session reached %s", r.Request.URL.Path)
	}
	_, body = b.get("/login/totp")
	setup := html.UnescapeString(between(body, `name="setup" value="`, `"`))
	secret := strings.ReplaceAll(between(body, `Key: <code class="mono">`, `</code>`), " ", "")
	if setup == "" || len(secret) != 32 || !strings.Contains(body, "data:image/png;base64,") {
		b.t.Fatalf("setup page: secret %q", secret)
	}
	// A wrong code is refused.
	if r, _ := b.post("/login/totp/setup?next=/hosts", url.Values{"setup": {setup}, "code": {"000000"}}); r.StatusCode != http.StatusUnauthorized {
		b.t.Fatalf("wrong setup code: %d", r.StatusCode)
	}
	code, _ := auth.TOTPCode(secret, auth.TOTPStep(time.Now()))
	resp, body = b.post("/login/totp/setup?next=/hosts", url.Values{"setup": {setup}, "code": {code}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Save your recovery codes") {
		b.t.Fatalf("setup: %d", resp.StatusCode)
	}
	pre := between(body, `<pre class="codes copy">`, `</pre>`)
	b.codes = strings.Fields(pre)
	if len(b.codes) != auth.RecoveryCodeCount {
		b.t.Fatalf("got %d recovery codes", len(b.codes))
	}
	b.secret = secret
	if r, body := b.get("/hosts"); r.StatusCode != http.StatusOK || !strings.Contains(body, "Hosts") {
		b.t.Fatalf("after setup: %d %s", r.StatusCode, r.Request.URL)
	}
}

// login logs in with password and a code (TOTP or recovery).
func (b *browser) login(user, pass, code string) (*http.Response, string) {
	b.t.Helper()
	resp, _ := b.post("/login", url.Values{"username": {user}, "password": {pass}})
	if resp.Request.URL.Path != "/login/totp" {
		b.t.Fatalf("after password: %s %d", resp.Request.URL, resp.StatusCode)
	}
	return b.post("/login/totp?next=/hosts", url.Values{"code": {code}})
}

// postCode posts a form with a fresh authenticator code.
func (b *browser) postCode(path string, form url.Values) (*http.Response, string) {
	b.t.Helper()
	b.ts.srv.ResetLimits()
	form.Set("code", b.code())
	return b.post(path, form)
}

// code returns an authenticator code that has not been used.
func (b *browser) code() string {
	_, _ = b.ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
	c, _ := auth.TOTPCode(b.secret, auth.TOTPStep(time.Now()))
	return c
}

func (b *browser) logout() {
	b.post("/logout", url.Values{})
}

// --- TOTP login ---

func TestTOTPLogin(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	if err := ts.st.CreateUser(ctx, "alice", hash); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	b.loginFirst("alice", "correct horse battery")

	// The TOTP secret is stored encrypted, never in clear.
	u, _ := ts.st.GetUser(ctx, "alice")
	if !strings.HasPrefix(u.TOTPSealed, "v1:") || strings.Contains(u.TOTPSealed, b.secret) {
		t.Fatalf("TOTP secret stored as %q", u.TOTPSealed)
	}
	if got, err := ts.box.Open(u.TOTPSealed, "totp:alice"); err != nil || got != b.secret {
		t.Fatalf("sealed secret does not open: %v", err)
	}
	b.logout()

	// The code used for setup cannot be replayed: its step is stored.
	setupCode, _ := auth.TOTPCode(b.secret, u.TOTPLastStep)
	if r, _ := b.login("alice", "correct horse battery", setupCode); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed setup code: %d", r.StatusCode)
	}
	// Wrong code.
	if r, _ := b.post("/login/totp?next=/hosts", url.Values{"code": {"123456"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", r.StatusCode)
	}
	// Next step's code (within the ±1 window) works once.
	next, _ := auth.TOTPCode(b.secret, auth.TOTPStep(time.Now())+1)
	if r, _ := b.post("/login/totp?next=/hosts", url.Values{"code": {next}}); r.StatusCode != http.StatusOK || r.Request.URL.Path != "/hosts" {
		t.Fatalf("valid code: %d %s", r.StatusCode, r.Request.URL)
	}
	b.logout()
	if r, _ := b.login("alice", "correct horse battery", next); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("code reused: %d", r.StatusCode)
	}

	// A recovery code works once (any case, spaces instead of dashes).
	rc := strings.ToUpper(strings.ReplaceAll(b.codes[0], "-", " "))
	if r, _ := b.post("/login/totp?next=/hosts", url.Values{"code": {rc}}); r.StatusCode != http.StatusOK || r.Request.URL.Path != "/account" {
		t.Fatalf("recovery code: %d %s", r.StatusCode, r.Request.URL)
	}
	if n, _ := ts.st.UnusedRecoveryCodes(ctx, u.ID); n != auth.RecoveryCodeCount-1 {
		t.Fatalf("codes left: %d", n)
	}
	b.logout()
	if r, _ := b.login("alice", "correct horse battery", b.codes[0]); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("recovery code reused: %d", r.StatusCode)
	}
	// Cancel the pending login: the half session is gone.
	b.post("/login/cancel", url.Values{})
	if r, _ := b.get("/login/totp"); r.Request.URL.Path != "/login" {
		t.Fatalf("after cancel: %s", r.Request.URL.Path)
	}

	// The audit log has the logins with their method and the failures.
	entries, _ := ts.st.QueryAudit(ctx, store.AuditFilter{Actor: "alice"})
	var got []string
	for _, e := range entries {
		got = append(got, e.Action+"/"+e.Detail)
	}
	all := strings.Join(got, " ")
	for _, want := range []string{"login/method=totp-setup", "login/method=totp", "login/method=recovery-code", "login.fail/step=totp", "user.totp-enable/"} {
		if !strings.Contains(all, want) {
			t.Errorf("audit lacks %s: %s", want, all)
		}
	}

	// Five failed codes in a minute lock the TOTP step for this user, even
	// for a well-formed code.
	if r, _ := b.login("alice", "correct horse battery", "000000"); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after repeated failures: %d", r.StatusCode)
	}
}

func TestAdminResetClearsTOTP(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "alice", hash)
	b := newBrowser(t, ts)
	b.loginFirst("alice", "correct horse battery")

	// CLI-style reset clears TOTP, codes and sessions.
	h2, _ := auth.HashPassword("another long password")
	if err := ts.st.ResetUser(ctx, "alice", h2); err != nil {
		t.Fatal(err)
	}
	u, _ := ts.st.GetUser(ctx, "alice")
	if u.TOTPEnabled() {
		t.Fatal("reset kept TOTP")
	}
	if r, _ := b.get("/hosts"); r.Request.URL.Path != "/login" {
		t.Fatal("session survived reset")
	}
	if n, _ := ts.st.UnusedRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatal("reset kept recovery codes")
	}
	b2 := newBrowser(t, ts)
	b2.loginFirst("alice", "another long password") // must set up TOTP again
}

func TestAccountPage(t *testing.T) {
	ts := startServer(t)
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(serverCtx, "bob", hash)
	b := newBrowser(t, ts)
	b.loginFirst("bob", "correct horse battery")

	// New recovery codes need a fresh TOTP code.
	if r, _ := b.post("/account/recovery-codes", url.Values{"code": {"000000"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("regen with bad code: %d", r.StatusCode)
	}
	code, _ := auth.TOTPCode(b.secret, auth.TOTPStep(time.Now())+1)
	r, body := b.post("/account/recovery-codes", url.Values{"code": {code}})
	if r.StatusCode != http.StatusOK || !strings.Contains(body, "Save these now") {
		t.Fatalf("regen: %d", r.StatusCode)
	}
	newCodes := strings.Fields(between(body, `<pre class="codes copy">`, `</pre>`))
	if len(newCodes) != auth.RecoveryCodeCount || newCodes[0] == b.codes[0] {
		t.Fatal("codes not replaced")
	}

	// Password change: wrong current password refused; right one works and
	// keeps this session.
	if r, _ := b.post("/account/password", url.Values{"current": {"nope nope nope"}, "password": {"brand new password"}, "password2": {"brand new password"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong current password: %d", r.StatusCode)
	}
	if r, _ := b.post("/account/password", url.Values{"current": {"correct horse battery"}, "password": {"short"}, "password2": {"short"}}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("short password: %d", r.StatusCode)
	}
	r, _ = b.post("/account/password", url.Values{"current": {"correct horse battery"}, "password": {"brand new password"}, "password2": {"brand new password"}})
	if r.StatusCode != http.StatusOK || r.Request.URL.Path != "/account" {
		t.Fatalf("password change: %d %s", r.StatusCode, r.Request.URL)
	}
	if r, _ := b.get("/hosts"); r.Request.URL.Path != "/hosts" {
		t.Fatal("session lost after own password change")
	}
}

// --- setup links ---

func TestSetupLinks(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx

	// First admin: link made at first start (here, directly).
	tok, err := ts.st.CreateSetupLink(ctx, "", store.SetupFirstAdmin, store.Role{Name: store.RoleAdmin}, "system", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	if _, body := b.get("/login"); !strings.Contains(body, "setup link") {
		t.Fatal("login page does not explain the setup link")
	}
	if r, body := b.get("/setup/" + tok); r.StatusCode != http.StatusOK || !strings.Contains(body, "Create the first admin") {
		t.Fatalf("setup page: %d", r.StatusCode)
	}
	if r, _ := b.post("/setup/"+tok, url.Values{"username": {"root admin"}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad username: %d", r.StatusCode)
	}
	if r, _ := b.post("/setup/"+tok, url.Values{"username": {"carol"}, "password": {"correct horse battery"}, "password2": {"different horse"}}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched passwords: %d", r.StatusCode)
	}
	r, _ := b.post("/setup/"+tok, url.Values{"username": {"carol"}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}})
	if r.Request.URL.Path != "/login" {
		t.Fatalf("setup: %d %s", r.StatusCode, r.Request.URL)
	}
	// Used: dead.
	if r, _ := b.get("/setup/" + tok); r.StatusCode != http.StatusNotFound {
		t.Fatalf("used link: %d", r.StatusCode)
	}
	// A second first-admin link made while an admin exists cannot create one.
	tok2, _ := ts.st.CreateSetupLink(ctx, "", store.SetupFirstAdmin, store.Role{Name: store.RoleAdmin}, "system", time.Hour)
	if r, _ := b.post("/setup/"+tok2, url.Values{"username": {"mallory"}, "password": {"correct horse battery"}, "password2": {"correct horse battery"}}); r.StatusCode != http.StatusNotFound {
		t.Fatalf("first-admin link after an admin exists: %d", r.StatusCode)
	}
	if _, err := ts.st.GetUser(ctx, "mallory"); err == nil {
		t.Fatal("second first-admin created")
	}

	b.loginFirst("carol", "correct horse battery")

	// Carol invites dave from the Users page.
	r, body := b.post("/users/links", url.Values{"kind": {"new-user"}, "username": {"dave"}, "role": {"technician"}, "code": {b.code()}})
	link := html.UnescapeString(between(body, `<pre class="copy">`, `</pre>`))
	if r.StatusCode != http.StatusOK || !strings.Contains(link, "/setup/mrs_") {
		t.Fatalf("invite: %d %q", r.StatusCode, link)
	}
	path := link[strings.Index(link, "/setup/"):]
	d := newBrowser(t, ts)
	if _, body := d.get(path); !strings.Contains(body, "<strong>dave</strong>") {
		t.Fatal("invite page does not fix the username")
	}
	// The username field is ignored for new-user links.
	d.post(path, url.Values{"username": {"evil"}, "password": {"dave's long password"}, "password2": {"dave's long password"}})
	if _, err := ts.st.GetUser(ctx, "dave"); err != nil {
		t.Fatalf("dave not created: %v", err)
	}
	d.loginFirst("dave", "dave's long password")

	// Carol makes a reset link for dave: using it clears dave's TOTP.
	_, body = b.post("/users/links", url.Values{"kind": {"reset"}, "username": {"dave"}, "code": {b.code()}})
	link = html.UnescapeString(between(body, `<pre class="copy">`, `</pre>`))
	path = link[strings.Index(link, "/setup/"):]
	d2 := newBrowser(t, ts)
	d2.post(path, url.Values{"password": {"dave's newer password"}, "password2": {"dave's newer password"}})
	if u, _ := ts.st.GetUser(ctx, "dave"); u.TOTPEnabled() {
		t.Fatal("reset link kept TOTP")
	}
	// Dave's old session was ended by the reset.
	if r, _ := d.get("/hosts"); r.Request.URL.Path != "/login" {
		t.Fatalf("old session survived reset: %s", r.Request.URL.Path)
	}
	d2.loginFirst("dave", "dave's newer password")

	// Delete: not yourself; others yes.
	if r, _ := b.post("/users/carol/delete", url.Values{}); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("self delete: %d", r.StatusCode)
	}
	if r, _ := b.post("/users/dave/delete", url.Values{"code": {b.code()}}); r.Request.URL.Path != "/users" {
		t.Fatalf("delete dave: %d", r.StatusCode)
	}
	if r, _ := d2.get("/hosts"); r.Request.URL.Path != "/login" {
		t.Fatal("deleted user's session still works")
	}
}

// --- tunnel ---

func TestTunnelListenerAuth(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 1, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	id := c.Identity()

	call := func(jwt, agentID, token string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.tunnelOrigin+"/api/agent/checkin", strings.NewReader(`{"facts":{}}`))
		if jwt != "" {
			req.Header.Set(tunnel.Header, jwt)
		}
		req.Header.Set(api.HeaderAgentID, agentID)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Straight to the listener (another process on the server): no Access
	// token, refused even with a valid agent token.
	if s := call("", id.AgentID, id.Token); s != http.StatusForbidden {
		t.Fatalf("no Access token: %d", s)
	}
	if s := call("not.a.jwt", id.AgentID, id.Token); s != http.StatusForbidden {
		t.Fatalf("garbage Access token: %d", s)
	}
	jwt := ts.cf.Sign("svc")
	if s := call(jwt, id.AgentID, "mra_wrong"); s != http.StatusUnauthorized {
		t.Fatalf("bad agent token: %d", s)
	}
	if s := call(jwt, "aaaaaaaaaaaaaaaaaaaaaaaaaa", id.Token); s != http.StatusForbidden {
		t.Fatalf("unknown agent: %d", s)
	}
	if s := call(jwt, id.AgentID, id.Token); s != http.StatusOK {
		t.Fatalf("valid tunnel call: %d", s)
	}
	// The admin UI is not on the tunnel listener.
	resp, err := http.Get(ts.tunnelOrigin + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
		t.Fatalf("admin page on tunnel listener: %d", resp.StatusCode)
	}
}

func adminWithTunnel(t *testing.T, ts *testServer, clientID, secret string) *browser {
	t.Helper()
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(serverCtx, "admin", hash)
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")
	r, body := b.post("/settings/tunnel", url.Values{"enabled": {"on"}, "url": {ts.tunnelURL}, "client_id": {clientID}, "client_secret": {secret}, "code": {b.code()}})
	if r.StatusCode != http.StatusOK || !strings.Contains(body, "Saved.") {
		t.Fatalf("save tunnel: %d", r.StatusCode)
	}
	ts.cf.AllowToken(clientID, secret)
	return b
}

func TestTunnelTransport(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	b := adminWithTunnel(t, ts, "svc1.access", "secret-one")

	// The secret is stored sealed.
	raw, _ := ts.st.GetSetting(ctx, "tunnel")
	if strings.Contains(raw, "secret-one") {
		t.Fatal("tunnel secret stored in clear")
	}
	// The settings page never shows it either.
	if _, body := b.get("/settings"); strings.Contains(body, "secret-one") || !strings.Contains(body, "stored, leave empty to keep") {
		t.Fatal("settings page leaks or lacks the secret state")
	}

	// An auto-mode agent enrolls and checks in on the LAN, and receives the
	// tunnel settings.
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "t", 0, 2, time.Hour, "test")
	c := newAgent(t, ts, ts.ca.RootFingerprint())
	if c.Mode() != api.TransportAuto {
		t.Fatalf("default mode %s", c.Mode())
	}
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	id := c.Identity().AgentID
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	if c.LastPath() != api.TransportLAN {
		t.Fatalf("first check-in via %s", c.LastPath())
	}
	tsx := c.TunnelSettings()
	if tsx == nil || tsx.Version != 1 || tsx.ClientSecret != "secret-one" || tsx.URL != ts.tunnelURL {
		t.Fatalf("pushed settings: %+v", tsx)
	}
	st, err := os.Stat(filepath.Join(stateDirOf(t, c), "transport.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("transport.json: %v %v", err, st)
	}

	// The LAN path breaks: auto falls back to the tunnel.
	breakLAN(c)
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("check-in over tunnel: %v", err)
	}
	if c.LastPath() != api.TransportTunnel {
		t.Fatalf("fallback check-in via %s", c.LastPath())
	}
	a, _ := ts.st.GetAgent(ctx, id)
	if a.LastTransport != api.TransportTunnel || a.LastIP != "203.0.113.7" {
		t.Fatalf("server recorded transport %q ip %q", a.LastTransport, a.LastIP)
	}
	// The host page shows it.
	if _, body := b.get("/hosts/" + id + "?tab=agent"); !strings.Contains(body, "Last check-in via</dt><dd>tunnel") {
		t.Fatal("host page does not show the tunnel")
	}
	// Renewal works over the tunnel (token auth, no client certificate).
	oldSerial := a.CertSerial
	if err := c.Renew(ctx); err != nil {
		t.Fatalf("renew over tunnel: %v", err)
	}
	a, _ = ts.st.GetAgent(ctx, id)
	if a.CertSerial == oldSerial || a.CertSerial != hexSerial(c) {
		t.Fatal("renewal over tunnel not recorded")
	}

	// Rotation: a new service token in Settings reaches the agent over its
	// check-in; Cloudflare accepts both during the switch, then the old
	// one is revoked and the agent keeps working.
	ts.cf.AllowToken("svc2.access", "secret-two")
	b.post("/settings/tunnel", url.Values{"enabled": {"on"}, "url": {ts.tunnelURL}, "client_id": {"svc2.access"}, "client_secret": {"secret-two"}, "code": {b.code()}})
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	if s := c.TunnelSettings(); s.Version != 2 || s.ClientID != "svc2.access" {
		t.Fatalf("rotation not applied: %+v", s)
	}
	ts.cf.RevokeToken("svc1.access")
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatalf("check-in after rotation: %v", err)
	}

	// A wrong service token is refused at the edge; the agent reports the
	// server's answer and does not loop.
	ts.cf.RevokeToken("svc2.access")
	_, err = c.Checkin(ctx, testFacts("test"))
	if !client.IsStatus(err, http.StatusForbidden) {
		t.Fatalf("revoked service token: %v", err)
	}
	ts.cf.AllowToken("svc2.access", "secret-two")

	// The admin pins this agent to tunnel mode from the dashboard.
	b.post("/hosts/"+id+"/transport", url.Values{"transport": {"tunnel"}, "code": {b.code()}})
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	if c.Mode() != api.TransportTunnel {
		t.Fatalf("override not applied: %s", c.Mode())
	}
	// Turning the tunnel off clears the pushed settings on the next LAN
	// check-in.
	b.post("/hosts/"+id+"/transport", url.Values{"transport": {"lan"}, "code": {b.code()}})
	_, _ = c.Checkin(ctx, testFacts("test")) // over the tunnel: gets override lan
	if c.Mode() != api.TransportLAN {
		t.Fatalf("override lan not applied: %s", c.Mode())
	}
	b.post("/settings/tunnel", url.Values{"url": {ts.tunnelURL}, "client_id": {"svc2.access"}, "code": {b.code()}})
	fixLAN(c, ts)
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	if c.TunnelSettings() != nil {
		t.Fatal("tunnel settings kept after the tunnel was turned off")
	}

	// Revocation applies on the tunnel path too.
	b.post("/hosts/"+id+"/revoke", url.Values{})
	if _, err := c.Checkin(ctx, testFacts("test")); !client.IsCode(err, api.CodeRevoked) {
		t.Fatalf("revoked agent: %v", err)
	}

	// The audit log has the settings changes without the secret.
	entries, _ := ts.st.QueryAudit(ctx, store.AuditFilter{Action: "settings."})
	if len(entries) < 3 {
		t.Fatalf("settings audit: %d", len(entries))
	}
	for _, e := range entries {
		if strings.Contains(e.Detail, "secret-") {
			t.Fatal("secret in audit log")
		}
	}
}

// A tunnel-only agent: no LAN address, enrolls and runs through the tunnel.
func TestTunnelOnlyAgent(t *testing.T) {
	ts := startServer(t)
	ctx := serverCtx
	ts.cf.AllowToken("svc.access", "s3cret")
	tok, _, _ := ts.st.CreateEnrollToken(ctx, "remote", 0, 1, time.Hour, "test")

	c := newTunnelAgent(t, ts, "svc.access", "s3cret")
	if _, err := c.Enroll(ctx, tok, testFacts("test")); err != nil {
		t.Fatalf("enroll over tunnel: %v", err)
	}
	if _, err := c.Checkin(ctx, testFacts("test")); err != nil {
		t.Fatal(err)
	}
	a, _ := ts.st.GetAgent(ctx, c.Identity().AgentID)
	if a.LastTransport != api.TransportTunnel {
		t.Fatalf("transport %s", a.LastTransport)
	}

	// A wrong pin still fails for a tunnel-only agent: the root the server
	// returns at enrollment must match.
	tok2, _, _ := ts.st.CreateEnrollToken(ctx, "remote2", 0, 1, time.Hour, "test")
	bad := newTunnelAgentFP(t, ts, "svc.access", "s3cret", strings.Repeat("cd", 32))
	if _, err := bad.Enroll(ctx, tok2, testFacts("test")); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("tunnel enroll with wrong pin: %v", err)
	}
}

// --- audit ---

func TestAuditFilterAndCSV(t *testing.T) {
	needsServer(t, "logins in the audit log")
	ts := startServer(t)
	ctx := serverCtx
	hash, _ := auth.HashPassword("correct horse battery")
	_ = ts.st.CreateUser(ctx, "admin", hash)
	_ = ts.st.Audit(ctx, "agent:x", "agent.enroll", "x", "hostname==cmd|' /C calc'!A0", "10.0.0.9")
	_ = ts.st.Audit(ctx, "cli", "user.reset", "", "user=admin", "")
	b := newBrowser(t, ts)
	b.loginFirst("admin", "correct horse battery")

	_, body := b.get("/audit?action=agent.")
	if !strings.Contains(body, "agent.enroll") || strings.Contains(body, "user.reset") {
		t.Fatal("action filter")
	}
	_, body = b.get("/audit?actor=cli")
	if !strings.Contains(body, "user.reset") || strings.Contains(body, "agent.enroll") {
		t.Fatal("actor filter")
	}
	r, body := b.get("/audit.csv?action=agent.")
	if r.Header.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("csv type %q", r.Header.Get("Content-Type"))
	}
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(rows) != 2 || rows[0][0] != "id" {
		t.Fatalf("csv: %v %v", err, rows)
	}
	if rows[1][5] != "hostname==cmd|' /C calc'!A0" {
		t.Fatalf("detail column: %q", rows[1][5])
	}
	// Formula injection: a value starting with = is prefixed.
	_ = ts.st.Audit(ctx, "=HYPERLINK(\"x\")", "login.fail", "", "", "")
	_, body = b.get("/audit.csv?action=login.fail")
	rows, _ = csv.NewReader(strings.NewReader(body)).ReadAll()
	if len(rows) < 2 || !strings.HasPrefix(rows[1][2], "'=") {
		t.Fatalf("formula not neutralized: %v", rows)
	}
	// Not logged in: no CSV.
	if r, _ := newBrowser(t, ts).get("/audit.csv"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("csv without login: %d", r.StatusCode)
	}
}
