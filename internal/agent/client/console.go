package client

import (
	"context"
	"errors"
	"net/http"

	"github.com/coder/websocket"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// ErrNoPath: no check-in has succeeded yet, so it isn't known which way
// the server can be reached.
var ErrNoPath = errors.New("no successful check-in yet")

// Signal waits for the server to ask for something; the server answers
// after some 45 seconds at the latest. It uses the path of the last
// check-in and never changes the routing: a cut connection here (the server
// restarting) must not send the check-ins over the tunnel.
func (c *Client) Signal(ctx context.Context) (*api.SignalResponse, error) {
	via := c.LastPath()
	if via == "" {
		return nil, ErrNoPath
	}
	var r api.SignalResponse
	if err := c.send(ctx, via, api.SignalPath, []byte("{}"), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// DialConsole opens the WebSocket of a console session.
func (c *Client) DialConsole(ctx context.Context, id, token string) (*websocket.Conn, error) {
	base, hc, h, err := c.endpoint(c.LastPath())
	if err != nil {
		return nil, err
	}
	h.Set(api.HeaderConsoleToken, token)
	noRedirect := *hc
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	conn, _, err := websocket.Dial(ctx, base+api.ConsolePath+id, &websocket.DialOptions{HTTPClient: &noRedirect, HTTPHeader: h})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(api.MaxConsoleMessage + 16)
	return conn, nil
}
