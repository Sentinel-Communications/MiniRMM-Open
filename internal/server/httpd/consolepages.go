package httpd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"encoding/json"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/auth"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// consoleCard is the host page's part.
type consoleCard struct {
	Enabled   bool // on the server
	AllHosts  bool
	Allowed   bool // here, now
	Listening bool
}

func (s *Server) consoleCardFor(r *http.Request, a *store.Agent) consoleCard {
	c, err := s.consoleSettings(r.Context())
	if err != nil {
		s.log.Error("console settings", "err", err)
	}
	return consoleCard{Enabled: err == nil && c.Enabled, AllHosts: c.AllHosts, Allowed: err == nil && c.allows(a), Listening: s.consoles.listening(a.ID)}
}

// freshCode checks an authenticator code outside the login, with the
// login's limits and replay guard. Recovery codes don't count here. The
// text says what is wrong, for the user.
func (s *Server) freshCode(r *http.Request) (problem string, err error) {
	si, ctx := sessionFrom(r), serverWork(r.Context()) // users are nobody's to see
	// Counted per session, apart from logins: whoever holds a stolen
	// session can't lock the admin out by entering wrong codes.
	g := s.sessionTake(r)
	if g == nil {
		return "Too many wrong codes in this session. Wait, or log out and in again.", nil
	}
	defer g.done()
	u, err := s.st.GetUserByID(ctx, si.UserID)
	if err != nil {
		return "", err
	}
	secret, err := s.box.Open(u.TOTPSealed, "totp:"+u.Username)
	if err != nil {
		return "", err
	}
	step, ok := auth.VerifyTOTP(secret, strings.TrimSpace(r.PostFormValue("code")), time.Now(), u.TOTPLastStep)
	if ok {
		if ok, err = s.st.UseTOTPStep(ctx, u.ID, step); err != nil {
			return "", err
		}
	}
	if !ok {
		g.wrong = true
		s.sessionFailed(r)
		return "Wrong or already used authenticator code. A code works once: if you just logged in, wait for the next one.", nil
	}
	return "", nil
}

// sessionTake counts a code or password entered inside a session; nil when
// there were too many.
func (s *Server) sessionTake(r *http.Request) *guess {
	c := sessionFrom(r).cookie
	return take(budget{s.codeMin, c}, budget{s.codeHour, c})
}

// sessionFailed notes a wrong one that used up the session's budget.
func (s *Server) sessionFailed(r *http.Request) {
	si := sessionFrom(r)
	if s.codeHour.Blocked(si.cookie) {
		s.log.Warn("codes locked for an hour in one session after repeated failures: someone may be using an admin's session", "user", si.Username, "ip", remoteIP(r))
		_ = s.st.Audit(r.Context(), si.Username, "session.codes-locked", "", "", remoteIP(r))
	}
}

// needCode asks for a fresh authenticator code before a change that could
// hand control to someone else: a session left open, or stolen, must not be
// enough. Without one it audits the refusal, goes back and returns false.
func (s *Server) needCode(w http.ResponseWriter, r *http.Request, what, target, back string) bool {
	problem, err := s.freshCode(r)
	if err != nil {
		s.pageError(w, r, err)
		return false
	}
	if problem != "" {
		_ = s.st.Audit(r.Context(), sessionFrom(r).Username, what+".refused", target, "wrong code", remoteIP(r))
		redirectFlash(w, r, back, "Not changed. "+problem)
		return false
	}
	return true
}

// adminChanged alerts on a change to who or what controls MiniRMM.
func (s *Server) adminChanged(r *http.Request, path, title, body string) {
	s.raise(r.Context(), alertIn{Type: alertAdminChange, Key: fmt.Sprint(time.Now().UnixNano()), Path: path, Title: title,
		Body: body + " If this wasn't expected, someone may be using an admin's session."})
}

// handleOpenConsole starts a session and goes to its terminal.
func (s *Server) handleOpenConsole(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	a, err := s.st.GetAgent(ctx, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	} else if err != nil {
		s.pageError(w, r, err)
		return
	}
	back := "/hosts/" + a.ID
	cfg, err := s.consoleSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	switch {
	case !cfg.Enabled:
		redirectFlash(w, r, back, "Remote consoles are turned off on the server (Settings).")
		return
	case isServerHost(a):
		redirectFlash(w, r, back, "This host runs the MiniRMM server: the dashboard never opens a console on it.")
		return
	case !cfg.allows(a):
		redirectFlash(w, r, back, "This host doesn't allow remote consoles.")
		return
	}
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		_ = s.st.Audit(ctx, si.Username, "console.refused", a.ID, "wrong code", remoteIP(r))
		redirectFlash(w, r, back, problem)
		return
	}
	c, err := s.newConsole(ctx, a, si, remoteIP(r), cfg)
	if err != nil {
		redirectFlash(w, r, back, "Console not opened: "+err.Error())
		return
	}
	http.Redirect(w, r, "/console/"+c.rec.ID, http.StatusSeeOther)
}

var hostHeaderRE = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)

// terminalCSP is the CSP of pages with a terminal: xterm.js makes <style>
// elements at run time. Scripts stay this server's own only. Some browsers
// don't count wss: to this host as 'self'.
func terminalCSP(w http.ResponseWriter, r *http.Request) {
	connect := "'self'"
	if hostHeaderRE.MatchString(r.Host) {
		connect += " wss://" + r.Host
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src "+connect+
		"; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

var buildRE = regexp.MustCompile(`^10\.0\.(\d+)`)

// liveConsole is a session that isn't over, if the caller may see it. The
// hub itself knows nothing of tenants; only the hosts' side asks it directly.
func (s *Server) liveConsole(ctx context.Context, id string) *console {
	c := s.consoles.get(id)
	if c == nil {
		return nil
	}
	if _, err := s.st.GetConsole(ctx, c.rec.ID); err != nil {
		return nil
	}
	return c
}

// handleConsolePage shows the terminal. It carries the one-time ticket, so
// it works once and only in the login session that asked for it; after
// that the session's record is shown.
func (s *Server) handleConsolePage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c := s.liveConsole(r.Context(), id)
	if c == nil || !sameToken(c.cookie, sessionFrom(r).cookie) {
		http.Redirect(w, r, "/consoles/"+url.PathEscape(id), http.StatusSeeOther)
		return
	}
	ticket, ok := c.newTicket()
	if !ok {
		http.Redirect(w, r, "/consoles/"+id, http.StatusSeeOther)
		return
	}
	build := ""
	node := false
	if a, err := s.st.GetAgent(r.Context(), c.rec.AgentID); err == nil {
		node = a.Role == api.RolePVENode
		if m := buildRE.FindStringSubmatch(a.Kernel); m != nil && a.OSID == "windows" {
			build = m[1]
		}
	}
	terminalCSP(w, r)
	s.ui.Render(w, http.StatusOK, "console", "", struct {
		page
		C      *store.ConsoleSession
		Ticket string
		Build  string // Windows build: xterm.js adapts to its pseudo console
		Node   bool
		Record bool
		Until  time.Time
	}{s.basePage(r, "hosts"), &c.rec, ticket, build, node, c.cfg.Record, time.Now().Add(time.Duration(c.cfg.MaxMin) * time.Minute)})
}

func (s *Server) handleConsoles(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	list, err := s.st.ListConsoles(r.Context(), host, 200)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	p := s.basePage(r, "settings")
	p.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "consoles", "", struct {
		page
		List []*store.ConsoleSession
		Host string
	}{p, list, host})
}

func (s *Server) consoleRecord(w http.ResponseWriter, r *http.Request) *store.ConsoleSession {
	c, err := s.st.GetConsole(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	} else if err != nil {
		s.pageError(w, r, err)
		return nil
	}
	return c
}

func (s *Server) handleConsoleSession(w http.ResponseWriter, r *http.Request) {
	c := s.consoleRecord(w, r)
	if c == nil {
		return
	}
	p := s.basePage(r, "settings")
	p.Flash = r.URL.Query().Get("flash")
	terminalCSP(w, r)
	s.ui.Render(w, http.StatusOK, "consolesession", "", struct {
		page
		C *store.ConsoleSession
	}{p, c})
}

func (s *Server) handleConsoleRecording(w http.ResponseWriter, r *http.Request) {
	c := s.consoleRecord(w, r)
	if c == nil {
		return
	}
	f, err := os.Open(s.recordingPath(c.ID))
	if c.Recording == 0 || err != nil {
		if err == nil {
			f.Close()
		}
		s.notFound(w, r)
		return
	}
	defer f.Close()
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "console.recording-view", c.AgentID, "session="+c.ID, remoteIP(r))
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Content-Disposition", `attachment; filename="minirmm-console-`+c.ID+`.cast"`)
	http.ServeContent(w, r, "", c.ClosedAt, f)
}

func (s *Server) handleEndConsole(w http.ResponseWriter, r *http.Request) {
	id, si := r.PathValue("id"), sessionFrom(r)
	c := s.liveConsole(r.Context(), id)
	if c == nil {
		redirectFlash(w, r, "/consoles", "That session has already ended.")
		return
	}
	_ = s.st.Audit(r.Context(), si.Username, "console.end", c.rec.AgentID, "session="+id, remoteIP(r))
	c.end("ended by " + si.Username)
	select {
	case <-c.gone:
	case <-time.After(6 * time.Second):
	}
	redirectFlash(w, r, "/consoles", "Session ended.")
}

// --- settings ---

func (s *Server) consoleSettingsPage(w http.ResponseWriter, r *http.Request, code int, c consoleConfig, errMsg string) {
	agents, err := s.st.ListAgents(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	d := struct {
		page
		C       consoleConfig
		Hosts   []*store.Agent
		Refused []*store.Agent // by their own config
		Old     int            // agents that can't do this yet
		NoRule  bool
	}{page: s.basePage(r, "settings"), C: c}
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		on := c
		on.Enabled = true // list them also while the main switch is off
		switch {
		case on.allows(a):
			d.Hosts = append(d.Hosts, a)
		case a.ConsoleMode == api.ConsoleOff:
			d.Refused = append(d.Refused, a)
		case a.Console == "":
			d.Old++
		}
	}
	if ac, err := s.alertSettings(r.Context()); err == nil && c.Alert {
		t, _ := alertTypeOf(alertConsoleOpened)
		d.NoRule = len(ac.targets(alertConsoleOpened, "", 0, t.Priority)) == 0
	}
	d.Flash, d.Error = r.URL.Query().Get("flash"), errMsg
	s.ui.Render(w, code, "consolesettings", "", d)
}

func (s *Server) handleConsoleSettings(w http.ResponseWriter, r *http.Request) {
	c, err := s.consoleSettings(r.Context())
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	s.consoleSettingsPage(w, r, http.StatusOK, c, "")
}

// handleSaveConsoleSettings needs an authenticator code for every change,
// and is logged and alerted: no safeguard goes off silently.
func (s *Server) handleSaveConsoleSettings(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	old, err := s.consoleSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	next := consoleConfig{Enabled: r.PostFormValue("enabled") != "", AllHosts: r.PostFormValue("all_hosts") != "", Record: r.PostFormValue("record") != "", Alert: r.PostFormValue("alert") != ""}
	problem := ""
	num := func(field, what string, lo, hi int) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(field)))
		if (err != nil || n < lo || n > hi) && problem == "" {
			problem = fmt.Sprintf("%s must be a number from %d to %d.", what, lo, hi)
		}
		return n
	}
	next.RecordDays = num("record_days", "Days to keep recordings", 1, 365)
	next.RecordMiB = num("record_mib", "The recording size limit", 1, 200)
	next.IdleMin = num("idle_min", "The idle timeout", 0, 120)
	next.MaxMin = num("max_min", "The maximum duration", 15, 1440)
	if problem != "" {
		s.consoleSettingsPage(w, r, http.StatusBadRequest, next, problem)
		return
	}
	if next == old {
		redirectFlash(w, r, "/settings/console", "No changes.")
		return
	}
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		s.consoleSettingsPage(w, r, http.StatusUnauthorized, next, problem)
		return
	}
	b, _ := json.Marshal(next)
	if err := s.st.SetSetting(ctx, consoleSettingKey, string(b)); err != nil {
		s.pageError(w, r, err)
		return
	}
	if !next.Enabled {
		s.consoles.endAll("remote consoles were turned off", func(*console) bool { return true })
	} else if !next.AllHosts {
		s.consoles.endAll("consoles on all hosts were turned off", func(c *console) bool { return c.auto })
	}
	detail := fmt.Sprintf("consoles=%s all_hosts=%s record=%s days=%d mib=%d alert=%s idle_min=%d max_min=%d",
		onOff(next.Enabled), onOff(next.AllHosts), onOff(next.Record), next.RecordDays, next.RecordMiB, onOff(next.Alert), next.IdleMin, next.MaxMin)
	s.log.Info("console settings changed", "by", si.Username, "settings", detail)
	_ = s.st.Audit(ctx, si.Username, "console.settings", "", detail, remoteIP(r))
	s.raise(ctx, alertIn{Type: alertConsoleSettings, Key: fmt.Sprint(time.Now().UnixNano()), Path: "/settings/console",
		Title: "Remote console settings changed by " + si.Username, Body: "Now: " + detail + "."})
	redirectFlash(w, r, "/settings/console", "Saved.")
}
