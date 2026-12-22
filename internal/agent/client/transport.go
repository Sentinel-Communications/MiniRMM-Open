package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Transport modes:
//
//   - lan: mutual TLS to cfg.Server, server pinned by CA fingerprint.
//   - tunnel: HTTPS to the Cloudflare hostname (public CA), with the Access
//     service token headers and the agent token; no client certificate.
//   - auto: LAN first. When the LAN path fails at the network level (not an
//     error answer from the server), use the tunnel and retry the LAN every
//     lanRetry. Without tunnel settings, auto behaves like lan.
//
// The mode is the agent's local config unless the server set one for this
// agent in the dashboard. A server-set mode that has not produced a
// successful call for overrideGrace is ignored, so a wrong choice in the
// dashboard (for example lan for an agent that is only reachable through the
// tunnel) cannot cut the agent off for good.
const (
	lanRetry      = 15 * time.Minute
	overrideGrace = time.Hour
)

var (
	errNoLAN    = errors.New("no LAN server address configured (server is empty)")
	errNoTunnel = errors.New("tunnel mode, but no tunnel settings: set tunnel_url, tunnel_client_id and tunnel_client_secret, or check in over the LAN once so the server can send them")
)

// transportState is what the server pushed, kept in transport.json (0600;
// it holds the Access client secret).
type transportState struct {
	Override string              `json:"override,omitempty"`
	Tunnel   *api.TunnelSettings `json:"tunnel,omitempty"`
}

// routeState tracks the auto-mode fallback.
type routeState struct {
	mu           sync.Mutex
	lanDownUntil time.Time
	lastOK       time.Time
	lastPath     string
	lastMode     string
}

func (c *Client) transportPath() string { return filepath.Join(c.cfg.StateDir, "transport.json") }

// noRedirects: the server never redirects an agent. Following one would
// carry the Cloudflare Access secret to another host. It counts as a path
// that doesn't work.
func noRedirects(*http.Request, []*http.Request) error {
	return errors.New("refused a redirect: check the tunnel URL and its Cloudflare Access policy")
}

func (c *Client) initTunnel() {
	c.tunTr = &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConns:        2,
	}
	c.tun = &http.Client{Transport: c.tunTr, Timeout: 60 * time.Second, CheckRedirect: noRedirects}
	c.route.lastOK = time.Now() // grace for a server-set mode starts at startup
}

// SetTunnelRootCAs replaces the roots used for the tunnel's public
// certificate (tests; the default is the system pool).
func (c *Client) SetTunnelRootCAs(p *x509.CertPool) { c.tunTr.TLSClientConfig.RootCAs = p }

func (c *Client) loadTransportState() error {
	b, err := os.ReadFile(c.transportPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var ts transportState
	if err := json.Unmarshal(b, &ts); err != nil {
		return err
	}
	if ts.Tunnel != nil {
		if u, err := api.NormalizeTunnelURL(ts.Tunnel.URL); err != nil {
			ts.Tunnel = nil
		} else {
			ts.Tunnel.URL = u
		}
	}
	c.tmu.Lock()
	c.ts = ts
	c.tmu.Unlock()
	return nil
}

func (c *Client) saveTransportState() error {
	c.tmu.Lock()
	b, err := json.MarshalIndent(c.ts, "", "  ")
	c.tmu.Unlock()
	if err != nil {
		return err
	}
	return writeAtomic(c.transportPath(), b, 0o600)
}

// tunnelSettings returns the settings in use: pushed by the server if any,
// else the local config, else nil.
func (c *Client) tunnelSettings() *api.TunnelSettings {
	c.tmu.Lock()
	defer c.tmu.Unlock()
	if c.ts.Tunnel != nil {
		return c.ts.Tunnel
	}
	if c.cfg.TunnelURL != "" {
		return &api.TunnelSettings{URL: c.cfg.TunnelURL, ClientID: c.cfg.TunnelClientID, ClientSecret: c.cfg.TunnelClientSecret}
	}
	return nil
}

// TunnelSettings returns the tunnel settings in use, or nil.
func (c *Client) TunnelSettings() *api.TunnelSettings { return c.tunnelSettings() }

func (c *Client) pushedTunnelVersion() int {
	c.tmu.Lock()
	defer c.tmu.Unlock()
	if c.ts.Tunnel == nil {
		return 0
	}
	return c.ts.Tunnel.Version
}

// Mode is the transport mode in effect: lan, tunnel or auto.
func (c *Client) Mode() string {
	if c.cfg.Transport == api.TransportLAN {
		return api.TransportLAN // the host's own choice: the server can't move it to the tunnel
	}
	c.tmu.Lock()
	o := c.ts.Override
	c.tmu.Unlock()
	if o != "" {
		c.route.mu.Lock()
		stale := c.nowFn().Sub(c.route.lastOK) > overrideGrace
		c.route.mu.Unlock()
		if !stale {
			return o
		}
	}
	return c.cfg.Transport
}

// LastPath is the path (lan or tunnel) of the last successful call.
func (c *Client) LastPath() string {
	c.route.mu.Lock()
	defer c.route.mu.Unlock()
	return c.route.lastPath
}

// applyCheckin stores what the server pushed in a check-in reply.
func (c *Client) applyCheckin(r *api.CheckinResponse) {
	changed := false
	c.tmu.Lock()
	switch r.Transport {
	case "", api.TransportLAN, api.TransportTunnel, api.TransportAuto:
		if r.Transport != c.ts.Override {
			c.log.Info("server set this agent's transport", "transport", orConfig(r.Transport))
			c.ts.Override, changed = r.Transport, true
		}
	default:
		c.log.Warn("server sent an unknown transport; ignoring", "transport", r.Transport)
	}
	if r.Tunnel != nil {
		if u, err := api.NormalizeTunnelURL(r.Tunnel.URL); err != nil || r.Tunnel.ClientID == "" || r.Tunnel.ClientSecret == "" {
			c.log.Warn("server sent unusable tunnel settings; ignoring", "err", err)
		} else {
			t := *r.Tunnel
			t.URL = u
			c.ts.Tunnel, changed = &t, true
			c.log.Info("received tunnel settings", "version", t.Version, "url", t.URL)
		}
	}
	if r.TunnelCleared && c.ts.Tunnel != nil {
		c.ts.Tunnel, changed = nil, true
		c.log.Info("server turned the tunnel off; dropped pushed tunnel settings")
	}
	c.tmu.Unlock()
	if changed {
		if err := c.saveTransportState(); err != nil {
			c.log.Error("saving transport state", "err", err)
		}
		c.tunTr.CloseIdleConnections()
	}
}

func orConfig(t string) string {
	if t == "" {
		return "agent config"
	}
	return t
}

// isNetErr reports whether err means "the path did not work" rather than
// "the server answered no". Only these make auto mode try the other path.
func isNetErr(err error) bool {
	if err == nil {
		return false
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return false
	}
	return !errors.Is(err, context.Canceled)
}

// do sends over the path the mode picks, falling back in auto mode.
func (r *routeState) do(ctx context.Context, c *Client, path string, body []byte, out any) error {
	mode := c.Mode()
	r.mu.Lock()
	if mode != r.lastMode {
		if r.lastMode != "" {
			c.log.Info("transport mode changed", "from", r.lastMode, "to", mode)
		}
		r.lastMode = mode
	}
	lanDown := c.nowFn().Before(r.lanDownUntil)
	r.mu.Unlock()

	var order []string
	switch mode {
	case api.TransportTunnel:
		order = []string{api.TransportTunnel}
	case api.TransportAuto:
		switch {
		case c.tunnelSettings() == nil || c.cfg.Server == "":
			// Only one path is configured: use it.
			if c.cfg.Server == "" {
				order = []string{api.TransportTunnel}
			} else {
				order = []string{api.TransportLAN}
			}
		case lanDown:
			order = []string{api.TransportTunnel, api.TransportLAN}
		default:
			order = []string{api.TransportLAN, api.TransportTunnel}
		}
	default:
		order = []string{api.TransportLAN}
	}

	var err error
	for i, via := range order {
		err = c.send(ctx, via, path, body, out)
		if err == nil || !isNetErr(err) {
			if err == nil || errors.As(err, new(*APIError)) {
				r.mu.Lock()
				// Any answer from the server means the path works.
				r.lastOK = c.nowFn()
				if r.lastPath != via && r.lastPath != "" {
					c.log.Info("now reaching the server over "+via, "previous", r.lastPath)
				}
				r.lastPath = via
				if via == api.TransportLAN {
					r.lanDownUntil = time.Time{}
				}
				r.mu.Unlock()
			}
			return err
		}
		if via == api.TransportLAN && mode == api.TransportAuto {
			r.mu.Lock()
			if !lanDown {
				c.log.Warn("LAN path failed; using the tunnel", "err", err, "retry_lan_in", lanRetry)
			}
			r.lanDownUntil = c.nowFn().Add(lanRetry)
			r.mu.Unlock()
		}
		if i < len(order)-1 && ctx.Err() == nil {
			continue
		}
	}
	return err
}
