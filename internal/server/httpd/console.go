package httpd

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

// Remote console: the server joins two WebSockets, the admin's browser and
// the host's agent, copies bytes between them and records the output.
//
//	browser --(session cookie, one-time ticket)--> server <--(agent auth, one-time token)-- agent
//
// The agent learns of a request through the long poll it keeps open
// (handleSignal). A host's own config can allow or refuse consoles; where
// it doesn't say, the "all hosts" setting decides.

const (
	consoleSettingKey  = "console"
	maxConsoles        = 10               // open at once, all hosts
	consoleTicketLife  = time.Minute      // from the request to the open terminal
	consoleWriteLimit  = 30 * time.Second // a peer slower than this is gone
	consoleRecordsKept = 365 * 24 * time.Hour
)

// Timings tests shorten.
var (
	signalWait      = 45 * time.Second // under the server's 60 s write timeout and Cloudflare's 100 s
	consoleDialWait = 30 * time.Second // for the agent to connect
	consoleTick     = 5 * time.Second
)

// consoleConfig is the setting as stored.
type consoleConfig struct {
	Enabled    bool `json:"enabled"`
	AllHosts   bool `json:"all_hosts"` // also hosts whose config doesn't say
	Record     bool `json:"record"`
	RecordDays int  `json:"record_days"`
	RecordMiB  int  `json:"record_mib"`
	Alert      bool `json:"alert"`
	IdleMin    int  `json:"idle_min"` // 0: no idle timeout
	MaxMin     int  `json:"max_min"`
}

// ownMachineID is the systemd machine ID of the machine the server runs
// on ("" if unknown). Tests replace it.
var ownMachineID = sync.OnceValue(func() string {
	b, _ := os.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(b))
})

// isServerHost reports whether a is the agent on the server's own machine.
// Root there is root over MiniRMM itself (its CA, secret key, admins and
// audit log), so the dashboard never opens a console or runs a script
// there, whatever the settings say. The agent refuses them too.
func isServerHost(a *store.Agent) bool {
	id := ownMachineID()
	return id != "" && strings.EqualFold(strings.TrimSpace(a.MachineID), id)
}

// allows reports whether a console may open on a.
func (c consoleConfig) allows(a *store.Agent) bool {
	return c.Enabled && !a.Revoked() && !isServerHost(a) && a.Console != "" && (a.ConsoleMode != api.ConsoleAuto || c.AllHosts && !overTunnel(a))
}

// overTunnel: the agent last came in through Cloudflare. There it can't
// check that it talks to this server, so it takes the "all hosts" settings
// only over the LAN; the host's own config must allow consoles or scripts.
func overTunnel(a *store.Agent) bool { return a.LastTransport == api.TransportTunnel }

func defaultConsoleConfig() consoleConfig {
	return consoleConfig{Record: true, RecordDays: 90, RecordMiB: 20, Alert: true, IdleMin: 15, MaxMin: 240}
}

func (s *Server) consoleSettings(ctx context.Context) (consoleConfig, error) {
	c := defaultConsoleConfig()
	raw, err := s.st.GetSetting(ctx, consoleSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	} else if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return c, fmt.Errorf("console setting: %w", err)
	}
	return c, nil
}

// --- hub ---

// consoleHub holds the live sessions and the agents' open requests.
type consoleHub struct {
	mu     sync.Mutex
	live   map[string]*console
	agents map[string]*agentSignal
	stop   chan struct{} // closed when the server stops
	once   sync.Once
	wg     sync.WaitGroup
}

// agentSignal is one agent's side of the long poll.
type agentSignal struct {
	queue []api.ConsoleRequest
	wake  chan struct{} // closed to wake the current poll
	polls int
	last  time.Time // when a poll last ended
}

func newConsoleHub() *consoleHub {
	return &consoleHub{live: map[string]*console{}, agents: map[string]*agentSignal{}, stop: make(chan struct{})}
}

func (h *consoleHub) shutdown() {
	h.once.Do(func() { close(h.stop) })
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
	}
}

func (h *consoleHub) get(id string) *console {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.live[id]
}

func (h *consoleHub) add(c *console) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.stop:
		return false
	default:
	}
	if len(h.live) >= maxConsoles {
		return false
	}
	h.live[c.rec.ID] = c
	h.wg.Add(1)
	return true
}

func (h *consoleHub) remove(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.live[id] != nil {
		delete(h.live, id)
		h.wg.Done()
	}
}

// endAll ends every session that match accepts.
func (h *consoleHub) endAll(reason string, match func(*console) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.live {
		if match(c) {
			c.end(reason)
		}
	}
}

func (h *consoleHub) slot(agentID string) *agentSignal {
	a := h.agents[agentID]
	if a == nil {
		a = &agentSignal{wake: make(chan struct{})}
		h.agents[agentID] = a
	}
	return a
}

// listening reports whether the agent has a request open, or is between two.
func (h *consoleHub) listening(agentID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.agents[agentID]
	return a != nil && (a.polls > 0 || time.Since(a.last) < 10*time.Second)
}

func (h *consoleHub) signal(agentID string, r api.ConsoleRequest) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.slot(agentID)
	a.queue = append(a.queue, r)
	close(a.wake)
	a.wake = make(chan struct{})
}

// wait returns the next request for an agent, or nil after signalWait. A
// newer poll replaces an older one, whose connection may be dead.
func (h *consoleHub) wait(ctx context.Context, agentID string) *api.ConsoleRequest {
	h.mu.Lock()
	a := h.slot(agentID)
	close(a.wake)
	a.wake = make(chan struct{})
	wake := a.wake
	a.polls++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		a.polls--
		a.last = time.Now()
		h.mu.Unlock()
	}()
	take := func() *api.ConsoleRequest {
		h.mu.Lock()
		defer h.mu.Unlock()
		for len(a.queue) > 0 {
			r := a.queue[0]
			a.queue = a.queue[1:]
			if h.live[r.ID] != nil { // not given up meanwhile
				return &r
			}
		}
		return nil
	}
	if r := take(); r != nil {
		return r
	}
	t := time.NewTimer(signalWait)
	defer t.Stop()
	select {
	case <-wake:
		return take()
	case <-t.C:
	case <-ctx.Done():
	case <-h.stop:
	}
	return nil
}

// --- session ---

// console is one live session.
type console struct {
	auto   bool                 // allowed by the "all hosts" setting, not by the host itself
	rec    store.ConsoleSession // ID, host and admin; the rest is filled at the end
	cookie string               // the login session it belongs to
	cfg    consoleConfig
	token  string // the agent's, single use
	made   time.Time

	mu         sync.Mutex
	ticket     string // the browser's, single use; "" before the page was shown or once used
	ticketMade bool
	cols, rows int
	agent      *websocket.Conn

	joined chan struct{} // closed when the agent has connected
	ended  chan struct{} // closed by end
	gone   chan struct{} // closed when everything is done
	reason string        // set before ended closes
	once   sync.Once

	lastInput atomic.Int64
	in, out   atomic.Int64
	record    *recorder
}

// end stops the session; the first reason counts.
func (c *console) end(reason string) {
	c.once.Do(func() { c.reason = reason; close(c.ended) })
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sameToken(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// newConsole registers a session and records the request.
func (s *Server) newConsole(ctx context.Context, a *store.Agent, si sessInfo, ip string, cfg consoleConfig) (*console, error) {
	c := &console{
		rec: store.ConsoleSession{ID: randomToken()[:22], AgentID: a.ID, Hostname: a.Hostname, Account: a.Console, Admin: si.Username, IP: ip,
			RequestedAt: time.Now()},
		auto:   a.ConsoleMode == api.ConsoleAuto,
		cookie: si.cookie, cfg: cfg, token: randomToken(), made: time.Now(), cols: 80, rows: 24,
		joined: make(chan struct{}), ended: make(chan struct{}), gone: make(chan struct{}),
	}
	if !s.consoles.add(c) {
		return nil, fmt.Errorf("%d consoles are open already, the most this server allows at once", maxConsoles)
	}
	if err := s.st.InsertConsole(ctx, &c.rec); err != nil {
		s.consoles.remove(c.rec.ID)
		return nil, err
	}
	_ = s.st.Audit(ctx, si.Username, "console.request", a.ID, "session="+c.rec.ID, ip)
	// Give up if the terminal never opens.
	time.AfterFunc(consoleTicketLife, func() {
		c.mu.Lock()
		unused := !c.ticketMade || c.ticket != ""
		c.ticketMade, c.ticket = true, ""
		c.mu.Unlock()
		if unused {
			c.end("the terminal was not opened in time")
			s.finishConsole(c)
		}
	})
	return c, nil
}

// newTicket makes the browser's ticket, once.
func (c *console) newTicket() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ticketMade {
		return "", false
	}
	c.ticketMade, c.ticket = true, randomToken()
	return c.ticket, true
}

func (c *console) useTicket(t string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !sameToken(c.ticket, t) || time.Since(c.made) > consoleTicketLife {
		return false
	}
	c.ticket = ""
	return true
}

// handleConsoleSocket is the browser's end. Browsers apply no same-origin
// rule to WebSockets, so the Origin header is required and checked here, on
// top of the login cookie (SameSite=Strict) and the one-time ticket.
func (s *Server) handleConsoleSocket(w http.ResponseWriter, r *http.Request) {
	si := sessionFrom(r)
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Scheme != "https" || o.Host != r.Host {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	c := s.liveConsole(r.Context(), r.PathValue("id"))
	if c == nil || !sameToken(c.cookie, si.cookie) || !c.useTicket(r.URL.Query().Get("ticket")) {
		http.Error(w, "this console link was used or has expired", http.StatusForbidden)
		return
	}
	defer s.finishConsole(c)
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		c.end("the browser could not connect")
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(api.MaxConsoleMessage + 16)
	s.runConsole(c, conn)
}

// handleSignal is the agent's long poll.
func (s *Server) handleSignal(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	// Only once the body is read does net/http notice a dropped connection.
	_, _ = io.Copy(io.Discard, r.Body)
	writeJSON(w, http.StatusOK, api.SignalResponse{Console: s.consoles.wait(r.Context(), a.ID)})
}

// handleAgentConsole is the agent's end: only the session's own agent, with
// the token it was sent, once.
func (s *Server) handleAgentConsole(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	c := s.consoles.get(r.PathValue("id"))
	if c == nil || c.rec.AgentID != a.ID {
		agentError(w, http.StatusNotFound, "no such console session", "")
		return
	}
	c.mu.Lock()
	ok := sameToken(c.token, r.Header.Get(api.HeaderConsoleToken))
	if ok {
		c.token = ""
	}
	c.mu.Unlock()
	if !ok {
		agentError(w, http.StatusForbidden, "bad console token", "")
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		c.end("the host could not connect")
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(api.MaxConsoleMessage + 16)
	c.mu.Lock()
	c.agent = conn
	c.mu.Unlock()
	close(c.joined)
	<-c.gone
}

func wsSend(conn *websocket.Conn, msg []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), consoleWriteLimit)
	defer cancel()
	return conn.Write(ctx, websocket.MessageBinary, msg)
}

// runConsole runs a session from the browser's connection to its end.
func (s *Server) runConsole(c *console, browser *websocket.Conn) {
	ctx, cancel := context.WithCancel(store.AsServer(context.Background()))
	defer cancel() // closes both connections' readers, at the very end
	status := func(text string) { _ = wsSend(browser, api.ConsoleMessage(api.ConsoleStatus, []byte(text))) }
	c.lastInput.Store(time.Now().UnixNano())

	// The newest size, once the host has connected: one sent while it was
	// still connecting is sent again then.
	var sizeMu sync.Mutex
	sendSize := func() bool {
		sizeMu.Lock()
		defer sizeMu.Unlock()
		c.mu.Lock()
		agent, msg := c.agent, api.ConsoleResizeMessage(c.cols, c.rows)
		c.mu.Unlock()
		return agent == nil || wsSend(agent, msg) == nil
	}

	// Browser to agent.
	var readers sync.WaitGroup
	sized := make(chan struct{})
	readers.Go(func() {
		defer s.consolePanic(c)
		first := true
		for {
			_, msg, err := browser.Read(ctx)
			if err != nil {
				c.end("the browser closed the terminal")
				return
			}
			if len(msg) == 0 {
				continue
			}
			c.mu.Lock()
			agent := c.agent
			c.mu.Unlock()
			switch msg[0] {
			case api.ConsoleData:
				c.lastInput.Store(time.Now().UnixNano())
				if agent == nil {
					continue // typed before the shell runs
				}
				c.in.Add(int64(len(msg) - 1))
			case api.ConsoleResize:
				cols, rows, err := api.ParseConsoleResize(msg[1:])
				if err != nil {
					continue
				}
				c.mu.Lock()
				c.cols, c.rows = cols, rows
				rec := c.record
				c.mu.Unlock()
				if rec != nil {
					rec.resize(cols, rows)
				}
				if first {
					first = false
					close(sized)
				}
				if !sendSize() {
					c.end("the connection to the host was lost")
					return
				}
				continue
			default:
				continue
			}
			if agent != nil && wsSend(agent, msg) != nil {
				c.end("the connection to the host was lost")
				return
			}
		}
	})

	// Ask the agent in, with the browser's terminal size if it comes soon.
	select {
	case <-sized:
	case <-time.After(2 * time.Second):
	case <-c.ended:
	}
	c.mu.Lock()
	req := api.ConsoleRequest{ID: c.rec.ID, Token: c.token, Admin: c.rec.Admin, Cols: c.cols, Rows: c.rows,
		MaxSec: c.cfg.MaxMin * 60, Recorded: c.cfg.Record}
	c.mu.Unlock()
	status("Waiting for " + c.rec.Hostname + "…")
	s.consoles.signal(c.rec.AgentID, req)
	select {
	case <-c.joined:
		sendSize()
		readers.Go(func() {
			defer s.consolePanic(c)
			s.fromAgent(ctx, c, browser, status)
		})
	case <-time.After(consoleDialWait):
		c.end("the host did not answer: its agent may be stopped or busy restarting")
	case <-c.ended:
	case <-s.consoles.stop:
		c.end("the server is stopping")
	}

	tick := time.NewTicker(consoleTick)
	defer tick.Stop()
	started, pinged, warned := time.Now(), time.Now(), false
	for done := false; !done; {
		select {
		case <-c.ended:
			done = true
		case <-s.consoles.stop:
			c.end("the server is stopping")
		case <-tick.C:
			idle := time.Since(time.Unix(0, c.lastInput.Load()))
			limit := time.Duration(c.cfg.IdleMin) * time.Minute
			switch {
			case time.Since(started) > time.Duration(c.cfg.MaxMin)*time.Minute:
				c.end("the session reached its maximum duration")
				continue
			case limit > 0 && idle > limit:
				c.end(fmt.Sprintf("no input for %d minutes", c.cfg.IdleMin))
				continue
			case limit > 0 && idle > limit-time.Minute && !warned && limit > time.Minute:
				warned = true
				status("No input for a while: closing in a minute. Press a key to stay.")
			case warned && idle < limit-time.Minute:
				warned = false
				status("")
			}
			if why := s.consoleForbidden(ctx, c); why != "" {
				c.end(why)
				continue
			}
			if time.Since(pinged) > 30*time.Second {
				pinged = time.Now()
				// Keeps the tunnel and proxies from dropping a quiet line,
				// and notices a peer that is gone.
				go s.pingConsole(ctx, c, browser, "the browser's connection was lost")
				c.mu.Lock()
				agent := c.agent
				c.mu.Unlock()
				if agent != nil {
					go s.pingConsole(ctx, c, agent, "the connection to the host was lost")
				}
			}
		}
	}
	// Tell both sides why, then let go.
	bye := api.ConsoleMessage(api.ConsoleClose, []byte(c.reason))
	c.mu.Lock()
	conns := []*websocket.Conn{browser, c.agent}
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, conn := range conns {
		if conn == nil {
			continue
		}
		wg.Go(func() {
			bctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if conn.Write(bctx, websocket.MessageBinary, bye) == nil {
				_ = conn.Close(websocket.StatusNormalClosure, "") // waits for the other side, 5 s at most
			}
			conn.CloseNow()
		})
	}
	wg.Wait()
	// The record is written next: nothing may still add to it.
	cancel()
	readers.Wait()
}

func (s *Server) consolePanic(c *console) {
	if p := recover(); p != nil {
		s.log.Error("console session failed", "session", c.rec.ID, "panic", fmt.Sprint(p))
		c.end("an error in the server")
	}
}

func (s *Server) pingConsole(ctx context.Context, c *console, conn *websocket.Conn, lost string) {
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := conn.Ping(pctx); err != nil && ctx.Err() == nil {
		c.end(lost)
	}
}

// consoleForbidden looks whether the session may go on: the admin still
// logged in, the host not revoked or deleted. A database error ends nothing.
func (s *Server) consoleForbidden(ctx context.Context, c *console) string {
	ss, err := s.st.GetSession(ctx, c.cookie)
	if errors.Is(err, store.ErrNotFound) || err == nil && !ss.MFAOK {
		return "the admin logged out or the login expired"
	}
	if a, err := s.st.GetAgentAuth(ctx, c.rec.AgentID); errors.Is(err, store.ErrNotFound) || err == nil && a.Revoked {
		return "the host was revoked"
	}
	if err == nil {
		if all, ids := reach(ss.Roles, rightConsole); !all {
			if _, err := s.st.GetAgent(store.AsTenants(ctx, ids...), c.rec.AgentID); errors.Is(err, store.ErrNotFound) {
				return "the account may no longer open consoles on this host"
			}
		}
	}
	return ""
}

// fromAgent copies the host's output to the browser and the recording.
func (s *Server) fromAgent(ctx context.Context, c *console, browser *websocket.Conn, status func(string)) {
	opened := false
	for {
		_, msg, err := c.agent.Read(ctx)
		if err != nil {
			c.end("the connection to the host was lost")
			return
		}
		if len(msg) == 0 {
			continue
		}
		switch msg[0] {
		case api.ConsoleOpened:
			if opened {
				continue
			}
			opened = true
			c.lastInput.Store(time.Now().UnixNano())
			s.consoleOpened(ctx, c, printable(string(msg[1:]), 64))
			status("")
		case api.ConsoleData:
			if !opened {
				continue
			}
			c.out.Add(int64(len(msg) - 1))
			if c.record != nil {
				c.record.output(msg[1:])
			}
			if wsSend(browser, msg) != nil {
				c.end("the browser's connection was lost")
				return
			}
		case api.ConsoleClose:
			c.end(printable(string(msg[1:]), 300))
			return
		}
	}
}

// printable keeps agent-supplied text to one clean line.
func printable(v string, n int) string {
	v = strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(v, "?"))
	if len(v) > n {
		v = strings.ToValidUTF8(v[:n], "") + "…"
	}
	return v
}

func (s *Server) consoleOpened(ctx context.Context, c *console, account string) {
	now := time.Now()
	if err := s.st.OpenConsole(ctx, c.rec.ID, account, now); err != nil {
		s.log.Error("console session", "session", c.rec.ID, "err", err)
	}
	detail := "session=" + c.rec.ID + " account=" + account
	if c.cfg.Record {
		c.mu.Lock()
		cols, rows := c.cols, c.rows
		c.mu.Unlock()
		rec, err := newRecorder(s.recordingPath(c.rec.ID), cols, rows, int64(c.cfg.RecordMiB)<<20, now, c.rec.Hostname)
		if err != nil {
			// Recording is on: without it there is no session.
			s.log.Error("console recording", "session", c.rec.ID, "err", err)
			c.end("the session could not be recorded (see the server's log)")
			return
		}
		c.mu.Lock()
		c.record = rec
		c.mu.Unlock()
	} else {
		detail += " recording=off"
	}
	s.log.Info("console opened", "session", c.rec.ID, "host", c.rec.Hostname, "by", c.rec.Admin, "account", account)
	_ = s.st.Audit(ctx, c.rec.Admin, "console.open", c.rec.AgentID, detail, c.rec.IP)
	if c.cfg.Alert {
		s.raise(ctx, alertIn{Type: alertConsoleOpened, Key: c.rec.ID, AgentID: c.rec.AgentID,
			Title: fmt.Sprintf("%s: remote console opened by %s", c.rec.Hostname, c.rec.Admin),
			Body:  fmt.Sprintf("%s opened a console on %s as %s, from %s.", c.rec.Admin, c.rec.Hostname, account, c.rec.IP),
			Path:  "/consoles/" + c.rec.ID})
	}
}

// finishConsole records the end of a session and frees it.
func (s *Server) finishConsole(c *console) {
	c.end("the browser closed the terminal")
	s.consoles.mu.Lock()
	live := s.consoles.live[c.rec.ID] == c
	s.consoles.mu.Unlock()
	if !live {
		return
	}
	defer s.consoles.remove(c.rec.ID)
	close(c.gone)
	r := c.rec
	r.ClosedAt, r.Reason = time.Now(), c.reason
	r.BytesIn, r.BytesOut = c.in.Load(), c.out.Load()
	c.mu.Lock()
	rec := c.record
	c.mu.Unlock()
	if rec != nil {
		r.Recording, r.Cut = rec.close()
	}
	ctx, cancel := context.WithTimeout(store.AsServer(context.Background()), 5*time.Second)
	defer cancel()
	if err := s.st.CloseConsole(ctx, &r); err != nil {
		s.log.Error("console session", "session", r.ID, "err", err)
	}
	s.log.Info("console closed", "session", r.ID, "host", r.Hostname, "by", r.Admin, "reason", r.Reason)
	_ = s.st.Audit(ctx, r.Admin, "console.close", r.AgentID, fmt.Sprintf("session=%s reason=%q in=%d out=%d recorded=%t", r.ID, r.Reason, r.BytesIn, r.BytesOut, rec != nil), r.IP)
}

// --- recording ---

func (s *Server) recordingPath(id string) string {
	return filepath.Join(s.cfg.DataDir, "recordings", id+".cast")
}

// recorder writes what the terminal showed as an asciinema v2 file: a
// header line, then one JSON array per event. Keystrokes are not recorded,
// so passwords typed at a prompt that doesn't echo are not in it.
type recorder struct {
	mu    sync.Mutex
	f     *os.File
	start time.Time
	size  int64
	limit int64
	cut   bool
	carry []byte // the start of a character split over two messages
}

func newRecorder(path string, cols, rows int, limit int64, now time.Time, title string) (*recorder, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	r := &recorder{f: f, start: now, limit: limit}
	if err := r.line(map[string]any{"version": 2, "width": cols, "height": rows, "timestamp": now.Unix(), "title": title}); err != nil {
		f.Close()
		return nil, err
	}
	return r, nil
}

func (r *recorder) line(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	n, err := r.f.Write(append(b, '\n'))
	r.size += int64(n)
	return err
}

func (r *recorder) event(kind, data string) {
	if r.cut || r.f == nil {
		return
	}
	at := float64(time.Since(r.start).Milliseconds()) / 1000
	if r.size+int64(len(data)) > r.limit {
		r.cut = true
		_ = r.line([]any{at, "m", "recording stopped: size limit"})
		return
	}
	if err := r.line([]any{at, kind, data}); err != nil {
		r.cut = true // disk full: keep what there is, and say it is cut
	}
}

func (r *recorder) output(b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b = append(r.carry, b...)
	// Keep back a character whose last bytes are still to come.
	n := len(b)
	for i := 1; i <= min(3, n); i++ {
		if c := b[n-i]; utf8.RuneStart(c) {
			if c >= 0xc0 && !utf8.FullRune(b[n-i:]) {
				n -= i
			}
			break
		}
	}
	if n > 0 {
		r.event("o", string(b[:n]))
	}
	r.carry = append([]byte(nil), b[n:]...)
}

func (r *recorder) resize(cols, rows int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.event("r", fmt.Sprintf("%dx%d", cols, rows))
}

func (r *recorder) close() (size int64, cut bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		_ = r.f.Close()
		r.f = nil
	}
	return r.size, r.cut
}

// pruneConsoles deletes recordings past their retention, and files no
// session knows (left by an abrupt stop).
func (s *Server) pruneConsoles(ctx context.Context, now time.Time) {
	c, err := s.consoleSettings(ctx)
	if err != nil {
		s.log.Error("console retention", "err", err)
		return
	}
	cutoff := now.AddDate(0, 0, -c.RecordDays)
	old, err := s.st.OldRecordings(ctx, cutoff)
	if err != nil {
		s.log.Error("console retention", "err", err)
		return
	}
	for _, x := range old {
		if err := os.Remove(s.recordingPath(x.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Error("console retention", "session", x.ID, "err", err)
			continue
		}
		_ = s.st.ForgetRecording(ctx, x.ID)
	}
	files, _ := filepath.Glob(s.recordingPath("*"))
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().Before(cutoff) {
			_ = os.Remove(f)
		}
	}
	if err := s.st.PruneConsoles(ctx, now.Add(-consoleRecordsKept)); err != nil {
		s.log.Error("console retention", "err", err)
	}
}
