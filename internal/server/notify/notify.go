// Package notify sends alert messages through ntfy and email (SMTP).
//
// Values in a Message may come from agents (host names, package names), so
// both senders treat them as untrusted text: ntfy gets them in a JSON body,
// never in headers, and email strips control characters from the subject
// and encodes it per RFC 2047.
package notify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// Priorities, as ntfy names them. PriorityNone means "never through ntfy".
const (
	PriorityNone    = "none"
	PriorityLow     = "low"
	PriorityDefault = "default"
	PriorityHigh    = "high"
	PriorityUrgent  = "urgent"
)

// Message is one alert, ready to send.
type Message struct {
	Title    string
	Body     string // plain text
	HTML     string // optional HTML version for email (summaries, reports)
	Priority string
	Tags     []string
	// URL opens the alert's subject in the dashboard (ntfy button and
	// click action; a line in emails).
	URL string

	// For webhooks: what the alert is about. Host and Group come from the
	// database (Host is agent-reported text).
	AlertID  int64
	Type     string // alert type ID, e.g. patch-failed
	TypeName string
	Count    int
	HostID   string
	Host     string
	Tenant   string // if the channel gets those of several
	Group    string
	Time     time.Time
	Test     bool
}

// Sender delivers a message through one channel.
type Sender interface {
	Name() string
	Send(ctx context.Context, m Message) error
}

// ntfyPriority maps a priority name to ntfy's 1-5 scale.
func ntfyPriority(p string) int {
	switch p {
	case PriorityLow:
		return 2
	case PriorityHigh:
		return 4
	case PriorityUrgent:
		return 5
	default:
		return 3
	}
}

// oneLine removes control characters and collapses whitespace, for titles
// and subjects.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return cut(s, 200)
}

// statusError is an HTTP answer other than 2xx.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

// Down reports whether err says that the channel itself doesn't work right
// now (no connection, no answer in time, overloaded), so that the next
// message wouldn't get through either.
func Down(err error) bool {
	if se := new(statusError); errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne)
}
