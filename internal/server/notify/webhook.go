package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Webhook formats.
const (
	FormatJSON    = "json"    // MiniRMM's own JSON body (WebhookPayload)
	FormatDiscord = "discord" // a Discord channel webhook
)

// Webhook POSTs alerts to a URL.
//
// The URL itself is treated as a secret (Discord and many other services
// put the credential in it), so errors never include it: net/http's
// *url.Error, which quotes the URL, is unwrapped. Redirects are not
// followed. Agent-reported text only ever goes into the JSON body.
type Webhook struct {
	URL    string
	Format string
	// Secret signs FormatJSON bodies: X-MiniRMM-Signature is
	// "sha256=" + hex(HMAC-SHA256(Secret, timestamp + "." + body)), with
	// the timestamp (Unix seconds) in X-MiniRMM-Timestamp.
	Secret string
	// Auth, if set, is sent as the Authorization header.
	Auth      string
	UserAgent string
	Client    *http.Client
}

// CheckWebhook validates a webhook URL and format. Plain http is allowed
// for receivers on the LAN (Home Assistant, Node-RED).
func CheckWebhook(raw, format string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("the webhook URL must be an http(s) URL without a user name or #fragment")
	}
	if len(raw) > 2048 {
		return errors.New("the webhook URL is too long")
	}
	switch format {
	case FormatJSON, FormatDiscord:
	default:
		return errors.New("unknown webhook format")
	}
	return nil
}

// URLHint shows where a webhook goes without its secret parts:
// scheme://host/first-path-segment/…
func URLHint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	hint := u.Scheme + "://" + u.Host
	if seg := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2); seg[0] != "" {
		hint += "/" + seg[0]
		if len(seg) > 1 || u.RawQuery != "" {
			hint += "/…"
		}
	}
	return hint
}

func (w *Webhook) Name() string { return "webhook" }

// WebhookPayload is the FormatJSON body. Version changes only when a
// field changes meaning or goes away; new fields may be added.
type WebhookPayload struct {
	Version   int          `json:"version"`
	ID        int64        `json:"id,omitempty"`
	Type      string       `json:"type"`
	TypeName  string       `json:"type_name,omitempty"`
	Priority  string       `json:"priority"`
	Title     string       `json:"title"`
	Body      string       `json:"body"`
	URL       string       `json:"url,omitempty"`
	Count     int          `json:"count"`
	Host      *WebhookHost `json:"host,omitempty"`
	Group     string       `json:"group,omitempty"`
	Tenant    string       `json:"tenant,omitempty"` // on a server with several, if the channel gets the alerts of all
	CreatedAt time.Time    `json:"created_at"`
	Test      bool         `json:"test,omitempty"`
}

// WebhookHost is the host an alert is about.
type WebhookHost struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Payload builds the FormatJSON body for m.
func Payload(m Message) WebhookPayload {
	p := WebhookPayload{Version: 1, ID: m.AlertID, Type: m.Type, TypeName: m.TypeName, Priority: m.Priority,
		Title: m.Title, Body: m.Body, URL: m.URL, Count: m.Count, Group: m.Group, Tenant: m.Tenant, CreatedAt: m.Time.UTC(), Test: m.Test}
	if p.Count < 1 {
		p.Count = 1
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	if m.HostID != "" {
		p.Host = &WebhookHost{ID: m.HostID, Name: m.Host}
	}
	return p
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	URL         string         `json:"url,omitempty"`
	Color       int            `json:"color"`
	Timestamp   string         `json:"timestamp,omitempty"`
	Footer      *discordFooter `json:"footer,omitempty"`
}

type discordFooter struct {
	Text string `json:"text"`
}

type discordBody struct {
	Username string         `json:"username"`
	Embeds   []discordEmbed `json:"embeds"`
	// AllowedMentions with no parse list stops "@everyone" or role
	// mentions in agent-reported text from pinging anyone.
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

// discordColors by priority.
var discordColors = map[string]int{
	PriorityUrgent: 0xE74C3C, PriorityHigh: 0xE67E22, PriorityDefault: 0x3498DB, PriorityLow: 0x95A5A6, PriorityNone: 0x95A5A6,
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return api.Clip(s, n) + "…"
}

// DiscordBody builds the FormatDiscord body for m.
func DiscordBody(m Message) ([]byte, error) {
	e := discordEmbed{Title: cut(oneLine(m.Title), 250), Description: cut(m.Body, 3900), Color: discordColors[m.Priority]}
	if e.Color == 0 {
		e.Color = discordColors[PriorityDefault]
	}
	if u, err := url.Parse(m.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
		e.URL = m.URL
	}
	if !m.Time.IsZero() {
		e.Timestamp = m.Time.UTC().Format(time.RFC3339)
	}
	foot := []string{"MiniRMM"}
	if m.TypeName != "" {
		foot = append(foot, m.TypeName)
	}
	if m.Host != "" {
		foot = append(foot, m.Host)
	}
	e.Footer = &discordFooter{Text: cut(oneLine(strings.Join(foot, " · ")), 200)}
	b := discordBody{Username: "MiniRMM", Embeds: []discordEmbed{e}}
	b.AllowedMentions.Parse = []string{}
	return json.Marshal(b)
}

// Sign returns the X-MiniRMM-Signature value for body at ts.
func Sign(secret string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Send POSTs m. Any 2xx is success; anything else, a redirect included,
// is an error with the status and the start of the reply.
func (w *Webhook) Send(ctx context.Context, m Message) error {
	var body []byte
	var err error
	switch w.Format {
	case FormatDiscord:
		body, err = DiscordBody(m)
	default:
		body, err = json.Marshal(Payload(m))
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook: invalid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	ua := w.UserAgent
	if ua == "" {
		ua = "MiniRMM"
	}
	req.Header.Set("User-Agent", ua)
	if w.Format != FormatDiscord {
		req.Header.Set("X-MiniRMM-Event", m.Type)
		if w.Secret != "" {
			ts := time.Now().Unix()
			req.Header.Set("X-MiniRMM-Timestamp", strconv.FormatInt(ts, 10))
			req.Header.Set("X-MiniRMM-Signature", Sign(w.Secret, ts, body))
		}
	}
	if w.Auth != "" {
		req.Header.Set("Authorization", w.Auth)
	}
	c := w.Client
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	noRedirect := *c
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL from the message
		}
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		msg := "webhook: " + resp.Status
		if resp.StatusCode/100 == 3 {
			msg += " (redirects are not followed: use the final URL)"
		}
		if d := oneLine(string(detail)); d != "" {
			msg += ": " + d
		}
		return &statusError{resp.StatusCode, msg}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}
