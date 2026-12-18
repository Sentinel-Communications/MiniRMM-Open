package api

import (
	"encoding/binary"
	"errors"
)

// Remote console. An agent whose own config allows consoles keeps one
// request to SignalPath open; the server answers it when an admin opens a
// console, and the agent then opens a WebSocket to ConsolePath+id.

const (
	SignalPath  = "/api/agent/signal"
	ConsolePath = "/api/agent/console/"
	// HeaderConsoleToken carries the one-time token from ConsoleRequest.
	HeaderConsoleToken = "X-MiniRMM-Console"
)

// SignalResponse answers the open request; Console is nil when nothing
// happened and the agent should just ask again.
type SignalResponse struct {
	Console *ConsoleRequest `json:"console,omitempty"`
}

// ConsoleRequest asks the agent to start a shell.
type ConsoleRequest struct {
	ID       string `json:"id"`
	Token    string `json:"token"`
	Admin    string `json:"admin"`
	Cols     int    `json:"cols"`
	Rows     int    `json:"rows"`
	MaxSec   int    `json:"max_sec"`
	Recorded bool   `json:"recorded"`
}

// Console messages: one binary WebSocket message each, the first byte the
// type. The same ones run between browser and server and between server
// and agent.
const (
	ConsoleData   = 0 // terminal input or output
	ConsoleResize = 1 // columns and rows, 16 bits each, big endian
	ConsoleClose  = 2 // the session ends; text: why
	ConsoleOpened = 3 // from the agent: the shell runs; text: its account
	ConsoleStatus = 4 // to the browser; text to show beside the terminal
)

// MaxConsoleMessage bounds one message.
const MaxConsoleMessage = 64 << 10

// ConsoleMessage builds a message.
func ConsoleMessage(typ byte, payload []byte) []byte {
	return append(append(make([]byte, 0, len(payload)+1), typ), payload...)
}

// ConsoleResizeMessage builds a resize message.
func ConsoleResizeMessage(cols, rows int) []byte {
	cols, rows = ClampConsoleSize(cols, rows)
	b := []byte{ConsoleResize, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[1:], uint16(cols))
	binary.BigEndian.PutUint16(b[3:], uint16(rows))
	return b
}

// ParseConsoleResize reads a resize payload.
func ParseConsoleResize(p []byte) (cols, rows int, err error) {
	if len(p) != 4 {
		return 0, 0, errors.New("bad resize message")
	}
	cols, rows = ClampConsoleSize(int(binary.BigEndian.Uint16(p)), int(binary.BigEndian.Uint16(p[2:])))
	return cols, rows, nil
}

// ClampConsoleSize keeps a terminal size sane.
func ClampConsoleSize(cols, rows int) (int, int) {
	return min(max(cols, 10), 1000), min(max(rows, 2), 500)
}
