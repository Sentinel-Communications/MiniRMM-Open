// Package console runs remote consoles: a shell on a terminal of its own,
// connected to the server by a WebSocket. Nothing here runs unless the
// host's own config turns it on, or leaves it to the server and the server
// allows consoles on all hosts.
package console

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/sentinel-communications/minirmm-open/internal/agent/client"
	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Terminal is a shell on a pseudo terminal. Read must be called until it
// fails: on Windows, Close waits for the output to be taken.
type Terminal interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Resize(cols, rows int) error
	// Wait returns the shell's exit code once it has ended.
	Wait() int
	// Close ends the shell and the terminal. It may be called twice.
	Close()
}

// Manager waits for console requests and runs the sessions.
type Manager struct {
	cfg    config.RemoteConsole
	client *client.Client
	log    *slog.Logger
	open   atomic.Int32
	mu     sync.Mutex
	all    bool          // the server allows consoles on all hosts
	change chan struct{} // closed when all changes
	start  func(account string, cols, rows int, id string) (Terminal, error)
}

// New returns a manager; Run does nothing if the config refuses consoles.
func New(cfg config.RemoteConsole, c *client.Client, log *slog.Logger) *Manager {
	return &Manager{cfg: cfg, client: c, log: log, start: startShell, change: make(chan struct{})}
}

// SetAllHosts takes the server's "all hosts" setting from a check-in. It
// matters only while this host's own config doesn't say.
func (m *Manager) SetAllHosts(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.all != v {
		m.all = v
		close(m.change)
		m.change = make(chan struct{})
	}
}

// allowed reports whether consoles are allowed now, and a channel that is
// closed when that may have changed.
func (m *Manager) allowed() (bool, <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mode := m.cfg.Mode()
	return mode == api.ConsoleOn || mode == api.ConsoleAuto && m.all, m.change
}

// Open is the number of sessions running now.
func (m *Manager) Open() int { return int(m.open.Load()) }

// Run waits for requests until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if m.cfg.Mode() == api.ConsoleOff {
		return
	}
	for ctx.Err() == nil {
		ok, change := m.allowed()
		if ok {
			m.log.Info("remote consoles are allowed on this host", "account", m.cfg.Account(), "config", m.cfg.Mode())
			pctx, cancel := context.WithCancel(ctx)
			stop := make(chan struct{})
			go func() {
				select {
				case <-change:
					if m.cfg.Mode() == api.ConsoleAuto {
						cancel()
					}
				case <-stop:
				}
			}()
			m.poll(ctx, pctx)
			close(stop)
			cancel()
			if ctx.Err() == nil {
				m.log.Info("remote consoles are no longer allowed on this host")
			}
			continue
		}
		select {
		case <-ctx.Done():
		case <-change:
		}
	}
}

// poll waits for requests until pctx ends. Sessions run under ctx: the
// server ends those it no longer allows.
func (m *Manager) poll(ctx, pctx context.Context) {
	wait := time.Duration(0)
	for pctx.Err() == nil {
		started := time.Now()
		r, err := m.client.Signal(pctx)
		switch {
		case err == nil:
			wait = 0
			if time.Since(started) < time.Second && r.Console == nil {
				wait = time.Second // never spin, whatever the server does
			}
			if r.Console != nil {
				go m.session(ctx, *r.Console)
			}
		case errors.Is(err, client.ErrNoPath):
			wait = 2 * time.Second
		default:
			wait = min(max(wait*2, 5*time.Second), time.Minute)
			m.log.Debug("waiting for console requests", "err", err, "retry_in", wait)
		}
		select {
		case <-pctx.Done():
		case <-time.After(wait):
		}
	}
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// session runs one console from the server's request to its end.
func (m *Manager) session(ctx context.Context, r api.ConsoleRequest) {
	if !idRE.MatchString(r.ID) {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			m.log.Error("console session failed", "session", r.ID, "panic", fmt.Sprint(p))
		}
	}()
	n := m.open.Add(1)
	defer m.open.Add(-1)

	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, err := m.client.DialConsole(dctx, r.ID, r.Token)
	cancel()
	if err != nil {
		m.log.Warn("console: cannot connect to the server", "session", r.ID, "err", err)
		return
	}
	defer conn.CloseNow()
	admin := clean(r.Admin)
	if int(n) > m.cfg.Sessions() {
		m.log.Warn("console refused: too many open", "session", r.ID, "admin", admin)
		finish(conn, fmt.Sprintf("this host allows %d console(s) at a time, and that many are open", m.cfg.Sessions()))
		return
	}
	cols, rows := api.ClampConsoleSize(r.Cols, r.Rows)
	t, err := m.start(m.cfg.Account(), cols, rows, r.ID)
	if err != nil {
		m.log.Error("console: cannot start a shell", "session", r.ID, "admin", admin, "err", err)
		finish(conn, "cannot start a shell: "+err.Error())
		return
	}
	m.log.Info("console opened", "session", r.ID, "admin", admin, "account", m.cfg.Account())
	started := time.Now()
	limit := m.cfg.Duration()
	if r.MaxSec > 0 {
		limit = min(limit, time.Duration(r.MaxSec)*time.Second)
	}
	rec := ""
	if r.Recorded {
		rec = " This session is recorded."
	}
	banner := fmt.Sprintf("MiniRMM console, opened by %s as %s.%s\r\n\r\n", admin, m.cfg.Account(), rec)
	why := relay(ctx, conn, t, banner, m.cfg.Account(), limit)
	finish(conn, why)
	m.log.Info("console closed", "session", r.ID, "admin", admin, "reason", why, "duration", time.Since(started).Round(time.Second))
}

const writeTimeout = 30 * time.Second

func send(ctx context.Context, conn *websocket.Conn, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return conn.Write(ctx, websocket.MessageBinary, msg)
}

// relay copies between the terminal and the server until either ends, and
// returns why. The shell is gone when it returns.
func relay(ctx context.Context, conn *websocket.Conn, t Terminal, banner, account string, limit time.Duration) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := send(ctx, conn, api.ConsoleMessage(api.ConsoleOpened, []byte(account))); err == nil {
		_ = send(ctx, conn, api.ConsoleMessage(api.ConsoleData, []byte(banner)))
	}
	// Output: read until the terminal is gone, even once the connection is,
	// so that closing it can't block.
	drained := make(chan struct{})
	lost := make(chan struct{}, 1)
	go func() {
		defer close(drained)
		buf := make([]byte, 16<<10)
		ok := true
		for {
			n, err := t.Read(buf)
			if n > 0 && ok {
				if send(ctx, conn, api.ConsoleMessage(api.ConsoleData, buf[:n])) != nil {
					ok = false
					lost <- struct{}{}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	// Input. Writing can block while the program on the terminal doesn't
	// read, so it has its own queue: the end of the session must still be
	// noticed. A queue that stays full loses input, like a real terminal's.
	keys := make(chan []byte, 256)
	go func() {
		for {
			select {
			case b := <-keys:
				if _, err := t.Write(b); err != nil {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	input := make(chan string, 1)
	go func() {
		for {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				input <- "the connection to the server was lost"
				return
			}
			if len(msg) == 0 {
				continue
			}
			switch msg[0] {
			case api.ConsoleData:
				select {
				case keys <- msg[1:]:
				default:
				}
			case api.ConsoleResize:
				if c, r, err := api.ParseConsoleResize(msg[1:]); err == nil {
					_ = t.Resize(c, r)
				}
			case api.ConsoleClose:
				input <- clean(string(msg[1:]))
				return
			}
		}
	}()
	exited := make(chan int, 1)
	go func() { exited <- t.Wait() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()

	var why string
	select {
	case code := <-exited:
		why = "the shell ended"
		if code != 0 {
			why = fmt.Sprintf("the shell ended with exit code %d", code)
		}
		select { // its last output
		case <-drained:
		case <-time.After(500 * time.Millisecond):
		}
	case why = <-input:
		cancel()
	case <-lost:
		why = "the connection to the server was lost"
		cancel()
	case <-timer.C:
		why = "the session reached its maximum duration"
	case <-ctx.Done():
		why = "the agent is stopping"
	}
	t.Close()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	return why
}

// finish tells the server why the session ended.
func finish(conn *websocket.Conn, why string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn.Write(ctx, websocket.MessageBinary, api.ConsoleMessage(api.ConsoleClose, []byte(why))) == nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}
}

// clean makes text from the server safe to print on a terminal or log.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "")
}
