package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Email security modes.
const (
	SecuritySTARTTLS = "starttls" // plain connection upgraded with STARTTLS (usually port 587)
	SecurityTLS      = "tls"      // implicit TLS (usually port 465)
	SecurityNone     = "none"     // no TLS: only for a relay on localhost
)

// Email sends through an SMTP server.
type Email struct {
	Host     string
	Port     int
	Security string
	Username string
	Password string
	From     string
	To       []string
	// TLSConfig is for tests; nil verifies the server against the system
	// roots.
	TLSConfig *tls.Config
	// Timeout covers the whole conversation; 0 means 30 seconds.
	Timeout time.Duration
}

// CheckEmail validates addresses and the mode, returning the normalized
// recipient list.
func CheckEmail(host string, port int, security, from string, to string) ([]string, error) {
	if strings.TrimSpace(host) == "" || strings.ContainsAny(host, " /:") {
		return nil, errors.New("the SMTP host must be a host name or address")
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("the SMTP port must be 1-65535")
	}
	switch security {
	case SecuritySTARTTLS, SecurityTLS:
	case SecurityNone:
		if !isLoopback(host) {
			return nil, errors.New("SMTP without TLS is allowed only to a relay on this machine (localhost)")
		}
	default:
		return nil, errors.New("SMTP security must be starttls, tls or none")
	}
	if _, err := mail.ParseAddress(from); err != nil {
		return nil, fmt.Errorf("From address: %v", err)
	}
	list, err := mail.ParseAddressList(to)
	if err != nil || len(list) == 0 {
		return nil, errors.New("give at least one valid To address, separated by commas")
	}
	if len(list) > 20 {
		return nil, errors.New("at most 20 To addresses")
	}
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.Address
	}
	return out, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (e *Email) Name() string { return "email" }

// Send delivers m to every recipient in one SMTP transaction.
func (e *Email) Send(ctx context.Context, m Message) error {
	msg, err := e.build(m, time.Now())
	if err != nil {
		return err
	}
	timeout := e.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	tlsConf := e.TLSConfig
	if tlsConf == nil {
		tlsConf = &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	}
	d := net.Dialer{Deadline: deadline}
	var conn net.Conn
	if e.Security == SecurityTLS {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: tlsConf}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp: %w", err)
	}
	defer c.Close()
	if err := c.Hello(helloName()); err != nil {
		return fmt.Errorf("smtp hello: %w", err)
	}
	if e.Security == SecuritySTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp: the server does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if e.Username != "" {
		// PlainAuth refuses to send the password over an unencrypted
		// connection to anything but localhost.
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	from, _ := mail.ParseAddress(e.From)
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("smtp RCPT TO %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	return c.Quit()
}

func helloName() string {
	return "minirmm.localhost"
}

// build writes the message: plain text, or multipart/alternative when an
// HTML version is given.
func (e *Email) build(m Message, now time.Time) ([]byte, error) {
	from, err := mail.ParseAddress(e.From)
	if err != nil {
		return nil, fmt.Errorf("From address: %w", err)
	}
	var b bytes.Buffer
	hdr := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	hdr("From", from.String())
	tos := make([]string, len(e.To))
	for i, t := range e.To {
		tos[i] = (&mail.Address{Address: t}).String()
	}
	hdr("To", strings.Join(tos, ", "))
	hdr("Subject", mime.QEncoding.Encode("utf-8", oneLine(m.Title)))
	hdr("Date", now.Format(time.RFC1123Z))
	hdr("Message-ID", "<"+randHex(12)+"@minirmm>")
	hdr("MIME-Version", "1.0")
	hdr("Auto-Submitted", "auto-generated")
	if p := xPriority(m.Priority); p != "" {
		hdr("X-Priority", p)
	}
	text := m.Body
	if m.URL != "" {
		text += "\n\n" + m.URL
	}
	text += "\n\n-- \nMiniRMM\n"
	if m.HTML == "" {
		hdr("Content-Type", `text/plain; charset="utf-8"`)
		hdr("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		writeQP(&b, text)
		return b.Bytes(), nil
	}
	boundary := "minirmm-" + randHex(12)
	hdr("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writeQP(&b, text)
	b.WriteString("\r\n--" + boundary + "\r\nContent-Type: text/html; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writeQP(&b, m.HTML)
	b.WriteString("\r\n--" + boundary + "--\r\n")
	return b.Bytes(), nil
}

func writeQP(b *bytes.Buffer, s string) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", "\r\n")
	w := quotedprintable.NewWriter(b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
}

func xPriority(p string) string {
	switch p {
	case PriorityUrgent, PriorityHigh:
		return "1"
	case PriorityLow, PriorityNone:
		return "5"
	}
	return ""
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
