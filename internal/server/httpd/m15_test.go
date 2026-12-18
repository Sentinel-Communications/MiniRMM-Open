package httpd_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	agentcfg "github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/agent/console"
	"github.com/sentinel-communications/minirmm-open/internal/agent/facts"
	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/httpd"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

type m15env struct {
	t    *testing.T
	ts   *testServer
	b    *browser
	c    *client.Client
	id   string
	stop context.CancelFunc // the agent
	user string
}

func (e *m15env) settings(v map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(v)
	if err := e.ts.st.SetSetting(context.Background(), "console", string(b)); err != nil {
		e.t.Fatal(err)
	}
}

// code returns an authenticator code that has not been used.
func (e *m15env) code() string {
	_, _ = e.ts.st.DB().Exec(`UPDATE users SET totp_last_step = 0`)
	c, _ := auth.TOTPCode(e.b.secret, auth.TOTPStep(time.Now()))
	return c
}

func (e *m15env) checkin(account string) {
	e.t.Helper()
	f := facts.Collect("0.15.0")
	f.Hostname, f.Console = "shellhost", account
	if _, err := e.c.Checkin(context.Background(), f); err != nil {
		e.t.Fatal(err)
	}
}

// setupM15 starts a server and an agent that allows consoles as the user
// running the tests, with a real shell. tunnel: the agent comes in through
// the (fake) Cloudflare tunnel.
func setupM15(t *testing.T, tunnel bool) *m15env {
	t.Helper()
	t.Cleanup(httpd.SetConsoleTimings(5*time.Second, 50*time.Millisecond))
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if f, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0); err != nil {
		t.Skip("no pseudo terminals here: ", err)
	} else {
		f.Close()
	}
	e := &m15env{t: t, user: u.Username}
	e.ts, e.b = m9Setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.stop = cancel
	tok, _, _ := e.ts.st.CreateEnrollToken(ctx, "x", 0, 1, time.Hour, "test")
	e.c = newAgent(t, e.ts, e.ts.ca.RootFingerprint())
	if _, err := e.c.Enroll(ctx, tok, facts.Collect("0.15.0")); err != nil {
		t.Fatal(err)
	}
	e.id = e.c.Identity().AgentID
	if tunnel {
		e.ts.cf.AllowToken("svc.access", "s3cret")
		cfg := agentCfgs[e.c]
		cfg.Transport, cfg.TunnelURL, cfg.TunnelClientID, cfg.TunnelClientSecret = "tunnel", e.ts.tunnelURL, "svc.access", "s3cret"
	}
	e.checkin(e.user)
	if tunnel && e.c.LastPath() != api.TransportTunnel {
		t.Fatalf("agent came over %q", e.c.LastPath())
	}
	on := true
	m := console.New(agentcfg.RemoteConsole{Enabled: &on, User: e.user}, e.c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go m.Run(ctx)
	e.settings(map[string]any{"enabled": true})
	return e
}

// request asks for a console and returns the page with the terminal.
func (e *m15env) request() (page, wsPath string) {
	e.t.Helper()
	r, body := e.b.post("/hosts/"+e.id+"/console", url.Values{"code": {e.code()}})
	p := strings.ReplaceAll(between(body, `data-live="`, `"`), "&amp;", "&")
	if !strings.HasPrefix(r.Request.URL.Path, "/console/") || p == "" {
		e.t.Fatalf("no terminal: %s %s", r.Request.URL, between(body, `<p class="flash">`, "<"))
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "script-src") {
		e.t.Errorf("CSP %q", csp)
	}
	return r.Request.URL.Path, p
}

func (e *m15env) dial(b *browser, path, origin string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, e.ts.wsBase()+path, &websocket.DialOptions{HTTPClient: b.hc, HTTPHeader: h})
}

func (ts *testServer) wsBase() string { return "https://" + ts.adminAddr }

type term struct {
	t    *testing.T
	ws   *websocket.Conn
	seen string
	end  string
}

func (e *m15env) open() *term {
	e.t.Helper()
	_, p := e.request()
	ws, _, err := e.dial(e.b, p, e.b.base)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { ws.CloseNow() })
	tm := &term{t: e.t, ws: ws}
	tm.send(api.ConsoleResizeMessage(97, 31))
	return tm
}

func (tm *term) send(m []byte) {
	tm.t.Helper()
	if err := tm.ws.Write(context.Background(), websocket.MessageBinary, m); err != nil {
		tm.t.Fatal(err)
	}
}
func (tm *term) typ(s string) { tm.t.Helper(); tm.send(api.ConsoleMessage(api.ConsoleData, []byte(s))) }

// until reads until the output holds want, or ("") the session ends.
func (tm *term) until(want string) string {
	tm.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for want == "" || !strings.Contains(tm.seen, want) {
		_, m, err := tm.ws.Read(ctx)
		if err != nil {
			tm.t.Fatalf("waiting for %q: %v\nseen: %q", want, err, tm.seen)
		}
		switch m[0] {
		case api.ConsoleData:
			tm.seen += string(m[1:])
		case api.ConsoleClose:
			tm.end = string(m[1:])
			go tm.ws.Close(websocket.StatusNormalClosure, "") // a real browser answers the closing handshake
			if want != "" {
				tm.t.Fatalf("ended (%s) while waiting for %q: %q", tm.end, want, tm.seen)
			}
			return tm.end
		}
	}
	return ""
}

func (e *m15env) last() *store.ConsoleSession {
	e.t.Helper()
	for range 200 {
		l, err := e.ts.st.ListConsoles(context.Background(), "", 1)
		if err != nil {
			e.t.Fatal(err)
		}
		if len(l) == 1 && !l[0].Live() && e.ts.srv.LiveConsoles() == 0 {
			return l[0]
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatal("session never ended")
	return nil
}

func TestConsoleEndToEnd(t *testing.T) {
	for name, tunnel := range map[string]bool{"lan": false, "tunnel": true} {
		t.Run(name, func(t *testing.T) {
			e := setupM15(t, tunnel)
			tm := e.open()
			tm.until("opened by admin as " + e.user + ". This session is recorded.")
			tm.typ("stty size; echo sum-$((20+22)) ünï\n")
			tm.until("31 97")
			tm.until("sum-42 ünï")
			tm.send(api.ConsoleResizeMessage(120, 40))
			tm.typ("sleep 0.8; stty size\n")
			tm.until("40 120")
			// Much output arrives whole and in order.
			tm.typ("seq 1 20000 | tail -c 100000 | md5sum; seq 1 20000; echo fin-$((1+1))\n")
			tm.until("19999\r\n20000\r\nfin-2")
			// A secret typed at a prompt without echo is not recorded.
			tm.typ("stty -echo; read -r x; stty echo; echo got-${#x}\n")
			time.Sleep(300 * time.Millisecond)
			tm.typ("hunter2secret\n")
			tm.until("got-13")
			tm.typ("exit 7\n")
			if why := tm.until(""); why != "the shell ended with exit code 7" {
				t.Errorf("ended: %q", why)
			}
			s := e.last()
			if s.State != store.ConsoleClosed || s.Admin != "admin" || s.Hostname != "shellhost" || s.Account != e.user || s.BytesIn == 0 || s.BytesOut < 100000 || s.Recording < 100000 || s.Cut {
				t.Errorf("record %+v", s)
			}
			path := filepath.Join(e.ts.dataDir, "recordings", s.ID+".cast")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
				t.Errorf("mode %v", fi.Mode())
			}
			text := ""
			for i, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if i == 0 {
					continue
				}
				var ev []any
				if err := json.Unmarshal([]byte(l), &ev); err != nil || len(ev) != 3 {
					t.Fatalf("line %d: %q", i, l)
				}
				if ev[1] == "o" {
					text += ev[2].(string)
				}
			}
			if !strings.Contains(text, "sum-42 ünï") || strings.Contains(text, "hunter2") || !strings.Contains(string(b), `"r","120x40"`) {
				t.Error("recording is wrong")
			}
			// Pages, and the audit trail.
			for _, p := range []string{"/consoles", "/consoles?host=" + e.id, "/consoles/" + s.ID, "/hosts/" + e.id, "/settings/console"} {
				if r, body := e.b.get(p); r.StatusCode != 200 || !strings.Contains(body, "shellhost") {
					t.Errorf("%s: %d", p, r.StatusCode)
				}
			}
			if r, body := e.b.get("/consoles/" + s.ID + "/recording"); r.StatusCode != 200 || body != string(b) {
				t.Errorf("recording: %d", r.StatusCode)
			}
			l, _ := e.ts.st.ListAudit(context.Background(), e.id, 50)
			acts := ""
			for _, a := range l {
				acts += a.Action + " "
			}
			for _, w := range []string{"console.request", "console.open ", "console.close", "console.recording-view"} {
				if !strings.Contains(acts, w) {
					t.Errorf("audit lacks %s: %s", w, acts)
				}
			}
			if a := latestAlert(t, e.ts, "console-opened"); a == nil || !strings.Contains(a.Title, "shellhost: remote console opened by admin") {
				t.Errorf("alert %+v", a)
			}
			// Retention.
			e.ts.srv.PruneConsoles(time.Now().AddDate(0, 0, 89))
			if _, err := os.Stat(path); err != nil {
				t.Error("recording deleted early")
			}
			e.ts.srv.PruneConsoles(time.Now().AddDate(0, 0, 91))
			if _, err := os.Stat(path); err == nil {
				t.Error("recording kept too long")
			}
			if r, _ := e.b.get("/consoles/" + s.ID + "/recording"); r.StatusCode != http.StatusNotFound {
				t.Errorf("deleted recording: %d", r.StatusCode)
			}
		})
	}
}

// The browser settles its size while the host is still connecting: that
// must not get lost, or the shell wraps lines at the wrong column.
func TestConsoleEarlyResize(t *testing.T) {
	e := setupM15(t, false)
	for range 5 {
		tm := e.open()
		tm.send(api.ConsoleResizeMessage(151, 43))
		tm.until("opened by admin")
		time.Sleep(50 * time.Millisecond)
		tm.typ("stty size; exit\n")
		tm.until("43 151")
		tm.until("")
		e.last()
	}
}

func TestConsoleRefusals(t *testing.T) {
	e := setupM15(t, false)
	ctx := context.Background()
	open := "/hosts/" + e.id + "/console"
	want := func(what, flash string, f url.Values) {
		t.Helper()
		if r, _ := e.b.post(open, f); !strings.Contains(flashOf(r), flash) || r.Request.URL.Path != "/hosts/"+e.id {
			t.Errorf("%s: %s %q", what, r.Request.URL.Path, flashOf(r))
		}
	}
	// With a wrong, a used and a recovery code.
	want("wrong code", "Wrong or already used", url.Values{"code": {"000000"}})
	want("recovery code", "Wrong or already used", url.Values{"code": {e.b.codes[0]}})
	code := e.code()
	_, p := e.b.post(open, url.Values{"code": {code}})
	first := strings.ReplaceAll(between(p, `data-live="`, `"`), "&amp;", "&")
	want("used code", "Wrong or already used", url.Values{"code": {code}})

	// The socket: no or a foreign Origin, another login, a wrong ticket.
	for _, o := range []string{"", "https://evil.example", "http://" + e.ts.adminAddr, "null"} {
		if _, r, err := e.dial(e.b, first, o); err == nil || r == nil || r.StatusCode != http.StatusForbidden {
			t.Errorf("origin %q: %v", o, err)
		}
	}
	hash, _ := auth.HashPassword("correct horse battery")
	_ = e.ts.st.CreateUser(ctx, "eve", hash)
	eve := newBrowser(t, e.ts)
	eve.loginFirst("eve", "correct horse battery")
	if _, r, err := e.dial(eve, first, e.b.base); err == nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("another login's socket: %v", err)
	}
	if r, _ := eve.get(strings.TrimSuffix(strings.Split(first, "?")[0], "/ws")); !strings.HasPrefix(r.Request.URL.Path, "/consoles/") {
		t.Errorf("another login got the terminal page: %s", r.Request.URL.Path)
	}
	if _, _, err := e.dial(newBrowser(t, e.ts), first, e.b.base); err == nil {
		t.Error("socket without a login")
	}
	if _, r, err := e.dial(e.b, strings.Split(first, "?")[0]+"?ticket=x", e.b.base); err == nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("wrong ticket: %v", err)
	}
	// The page shows its ticket once.
	if r, _ := e.b.get(strings.TrimSuffix(strings.Split(first, "?")[0], "/ws")); !strings.HasPrefix(r.Request.URL.Path, "/consoles/") {
		t.Errorf("second view: %s", r.Request.URL.Path)
	}
	ws, _, err := e.dial(e.b, first, e.b.base)
	if err != nil {
		t.Fatal(err)
	}
	tm := &term{t: t, ws: ws}
	tm.until("opened by admin")
	if _, r, err := e.dial(e.b, first, e.b.base); err == nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("ticket used twice: %v", err)
	}
	// The host allows one at a time.
	if why := e.open().until(""); !strings.Contains(why, "allows 1 console") {
		t.Errorf("second console: %q", why)
	}
	// Another agent can't attach, nor this one with a guessed token.
	id := strings.Split(strings.Split(first, "/console/")[1], "/")[0]
	other := newFakeAgent(t, e.ts, "other", "0.15.0", api.RoleGuest, "02:00:00:00:00:09")
	if _, err := other.c.DialConsole(ctx, id, "x"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("another agent: %v", err)
	}
	if _, err := e.c.DialConsole(ctx, id, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("no token: %v", err)
	}
	ws.CloseNow()
	e.last()

	// The host's own switch, then the server's.
	e.checkin("")
	want("host off", "doesn't allow", url.Values{"code": {e.code()}})
	e.checkin(e.user)
	e.settings(map[string]any{"enabled": false})
	want("server off", "turned off on the server", url.Values{"code": {e.code()}})
	e.settings(map[string]any{"enabled": true})
	// An agent that doesn't answer.
	e.stop()
	restore := httpd.SetConsoleTimings(300*time.Millisecond, 50*time.Millisecond)
	defer restore()
	time.Sleep(200 * time.Millisecond)
	if why := e.open().until(""); !strings.Contains(why, "did not answer") {
		t.Errorf("stopped agent: %q", why)
	}
	if s := e.last(); s.State != store.ConsoleRefused || s.Recording != 0 {
		t.Errorf("record %+v", s)
	}
}

func TestConsoleEnds(t *testing.T) {
	e := setupM15(t, false)
	ctx := context.Background()
	end := func(what, want string, cfg map[string]any, act func()) {
		t.Helper()
		cfg["enabled"] = true
		e.settings(cfg)
		tm := e.open()
		tm.until("opened by admin")
		act()
		if why := tm.until(""); !strings.Contains(why, want) {
			t.Errorf("%s: %q", what, why)
		}
		if s := e.last(); s.State != store.ConsoleClosed || !strings.Contains(s.Reason, want) {
			t.Errorf("%s: record %+v", what, s)
		}
	}
	end("idle", "no input for 15 minutes", map[string]any{}, func() { e.ts.srv.AgeConsoles(16 * time.Minute) })
	end("idle off", "ended by admin", map[string]any{"idle_min": 0}, func() {
		e.ts.srv.AgeConsoles(16 * time.Hour)
		time.Sleep(200 * time.Millisecond)
		l, _ := e.ts.st.ListConsoles(ctx, "", 1)
		if l[0].State != store.ConsoleOpen {
			t.Errorf("state %s", l[0].State)
		}
		e.b.post("/consoles/"+l[0].ID+"/end", url.Values{})
	})
	end("maximum", "maximum duration", map[string]any{"max_min": 0}, func() {})
	end("unrecorded", "ended by admin", map[string]any{"record": false, "alert": false}, func() {
		l, _ := e.ts.st.ListConsoles(ctx, "", 1)
		e.b.post("/consoles/"+l[0].ID+"/end", url.Values{})
	})
	if s := e.last(); s.Recording != 0 {
		t.Errorf("recorded although off: %+v", s)
	}
	end("switched off", "turned off", map[string]any{}, func() {
		f := url.Values{"record": {"on"}, "alert": {"on"}, "record_days": {"90"}, "record_mib": {"20"}, "idle_min": {"15"}, "max_min": {"240"}, "code": {"000000"}}
		if r, _ := e.b.post("/settings/console", f); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("settings without a code: %d", r.StatusCode)
		}
		f.Set("max_min", "5")
		f.Set("code", e.code())
		if r, _ := e.b.post("/settings/console", f); r.StatusCode != http.StatusBadRequest {
			t.Errorf("bad settings: %d", r.StatusCode)
		}
		f.Set("max_min", "240")
		if r, _ := e.b.post("/settings/console", f); flashOf(r) != "Saved." {
			t.Errorf("settings: %d %q", r.StatusCode, flashOf(r))
		}
	})
	if a := latestAlert(t, e.ts, "console-settings"); a == nil || !strings.Contains(a.Body, "consoles=off") {
		t.Errorf("settings alert %+v", a)
	}
	end("logout", "logged out", map[string]any{}, func() { e.b.logout() })
	if r, _ := e.b.login("admin", "correct horse battery", e.code()); r.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", r.StatusCode)
	}
	end("revoked", "revoked", map[string]any{}, func() { _ = e.ts.st.RevokeAgent(ctx, e.id) })
}

func TestConsoleServerStops(t *testing.T) {
	e := setupM15(t, false)
	tm := e.open()
	tm.until("opened by admin")
	done := make(chan struct{})
	go func() { e.ts.srv.StopConsoles(); close(done) }()
	if why := tm.until(""); why != "the server is stopping" {
		t.Errorf("ended: %q", why)
	}
	select {
	case <-done:
	case <-time.After(7 * time.Second):
		t.Error("stopping hangs")
	}
	if s := e.last(); s.State != store.ConsoleClosed {
		t.Errorf("%+v", s)
	}
}

func TestRecorder(t *testing.T) {
	p := filepath.Join(t.TempDir(), "recordings", "x.cast")
	r, err := httpd.NewRecorder(p, 80, 24, 2000, time.Now(), "h")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte("a€😀b\xffc") { // byte by byte, with one that is no UTF-8
		r.Output([]byte{b})
	}
	for range 100 {
		r.Output([]byte(strings.Repeat("x", 100)))
	}
	size, cut := r.Close()
	b, _ := os.ReadFile(p)
	if !cut || size != int64(len(b)) || size > 2200 {
		t.Errorf("size %d of %d, cut %v", size, len(b), cut)
	}
	text := ""
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
		var ev []any
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatal(err)
		}
		if ev[1] == "o" {
			text += ev[2].(string)
		}
	}
	if !strings.HasPrefix(text, "a€😀b\ufffdcxxx") || !strings.Contains(string(b), "size limit") {
		t.Errorf("text %q", text[:20])
	}
}

// The "all hosts" setting reaches hosts that don't say, at a check-in, and
// never one that refuses.
func TestConsoleAllHosts(t *testing.T) {
	e := setupM15(t, false)
	e.stop() // the agent that allows consoles itself
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	agent := func(cfg agentcfg.RemoteConsole) (checkin func() bool) {
		m := console.New(cfg, e.c, slog.New(slog.NewTextHandler(io.Discard, nil)))
		go m.Run(ctx)
		return func() bool {
			t.Helper()
			f := facts.Collect("0.15.0")
			f.Hostname, f.ConsoleMode = "shellhost", cfg.Mode()
			if f.ConsoleMode != api.ConsoleOff {
				f.Console = cfg.Account()
			}
			r, err := e.c.Checkin(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			m.SetAllHosts(r.ConsoleAllHosts)
			return r.ConsoleAllHosts
		}
	}
	listening := func(want bool) {
		t.Helper()
		for range 100 {
			_, body := e.b.get("/hosts/" + e.id)
			if strings.Contains(body, "Open console as") && !strings.Contains(body, "waiting for consoles") == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Errorf("listening is not %v", want)
	}
	refused := func(flash string) {
		t.Helper()
		if r, _ := e.b.post("/hosts/"+e.id+"/console", url.Values{"code": {e.code()}}); !strings.Contains(flashOf(r), flash) {
			t.Errorf("%s %q", r.Request.URL.Path, flashOf(r))
		}
	}
	auto := agent(agentcfg.RemoteConsole{User: e.user})
	if auto() {
		t.Error("all hosts by default")
	}
	refused("doesn't allow")

	// On, from the settings page.
	f := url.Values{"enabled": {"on"}, "all_hosts": {"on"}, "record": {"on"}, "alert": {"on"}, "record_days": {"90"}, "record_mib": {"20"}, "idle_min": {"15"}, "max_min": {"240"}, "code": {"000000"}}
	if r, _ := e.b.post("/settings/console", f); r.StatusCode != http.StatusUnauthorized || auto() {
		t.Errorf("without a code: %d", r.StatusCode)
	}
	f.Set("code", e.code())
	if r, _ := e.b.post("/settings/console", f); flashOf(r) != "Saved." {
		t.Fatalf("save: %d %q", r.StatusCode, flashOf(r))
	}
	if a := latestAlert(t, e.ts, "console-settings"); a == nil || !strings.Contains(a.Body, "all_hosts=on") {
		t.Errorf("alert %+v", a)
	}
	if !auto() {
		t.Fatal("the agent isn't told")
	}
	listening(true)
	tm := e.open()
	tm.until("opened by admin")

	// Off again: the open console ends, and no other opens.
	f.Del("all_hosts")
	f.Set("code", e.code())
	e.b.post("/settings/console", f)
	if why := tm.until(""); !strings.Contains(why, "all hosts were turned off") {
		t.Errorf("ended: %q", why)
	}
	e.last()
	refused("doesn't allow")
	if auto() {
		t.Error("still told all hosts")
	}

	// The main switch off counts as off for everyone.
	e.settings(map[string]any{"enabled": false, "all_hosts": true})
	if auto() {
		t.Error("told all hosts while consoles are off")
	}

	// A host that refuses.
	e.settings(map[string]any{"enabled": true, "all_hosts": true})
	no := false
	off := agent(agentcfg.RemoteConsole{Enabled: &no, User: e.user})
	off()
	refused("doesn't allow")
	if _, body := e.b.get("/hosts/" + e.id); !strings.Contains(body, "This host refuses consoles") {
		t.Error("host page")
	}
	if _, body := e.b.get("/settings/console"); !strings.Contains(body, "Refused by the host itself") {
		t.Error("settings page")
	}

	// An agent too old for it.
	e.checkin("")
	refused("doesn't allow")
	if _, body := e.b.get("/settings/console"); !strings.Contains(body, "1 more needs an") {
		t.Error("old agent not counted")
	}
}
