package httpd

// Notification manager: alerts go to named channels (ntfy, email,
// webhooks), chosen by rules. A rule matches alert types, optionally only
// for some groups or hosts, and names the channels to use. Every matching
// rule adds its channels.
//
// Settings from before the manager (one ntfy and one email channel and a
// per-type tick box for each) become two channels with the IDs "ntfy" and
// "email", plus one rule per channel with the types that were ticked, so
// nothing changes until an admin edits them.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
)

// Channel kinds.
const (
	kindNtfy    = "ntfy"
	kindEmail   = "email"
	kindWebhook = "webhook"
)

var channelKinds = []string{kindNtfy, kindEmail, kindWebhook}

// channel is one place alerts can go.
type channel struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Kind    string           `json:"kind"`
	Enabled bool             `json:"enabled"`
	Ntfy    *ntfySettings    `json:"ntfy,omitempty"`
	Email   *emailSettings   `json:"email,omitempty"`
	Webhook *webhookSettings `json:"webhook,omitempty"`
}

type webhookSettings struct {
	URL    string `json:"url_sealed"` // sealed: services like Discord put the credential in the URL
	Hint   string `json:"url_hint"`   // scheme://host/first-segment/… for display
	Format string `json:"format"`     // notify.FormatJSON, notify.FormatDiscord
	Secret string `json:"secret_sealed,omitempty"`
	Auth   string `json:"auth_sealed,omitempty"` // Authorization header value
}

// rule routes alerts to channels.
type rule struct {
	ID       string   `json:"id"`
	Enabled  bool     `json:"enabled"`
	Types    []string `json:"types"`            // alert type IDs; empty = every type
	Groups   []int64  `json:"groups,omitempty"` // with Hosts: only alerts about these groups or hosts
	Hosts    []string `json:"hosts,omitempty"`
	Channels []string `json:"channels"`
}

// filtered reports whether the rule is limited to some groups or hosts.
func (r rule) filtered() bool { return len(r.Groups) > 0 || len(r.Hosts) > 0 }

// matches reports whether an alert of type typ about agentID (may be "")
// in groupID (0: none) falls under the rule.
func (r rule) matches(typ, agentID string, groupID int64) bool {
	if !r.Enabled {
		return false
	}
	if len(r.Types) > 0 && !slices.Contains(r.Types, routeID(typ)) {
		return false
	}
	if !r.filtered() {
		return true
	}
	return (agentID != "" && slices.Contains(r.Hosts, agentID)) || (groupID > 0 && slices.Contains(r.Groups, groupID))
}

func (c *alertSettings) channel(id string) *channel {
	for i := range c.Channels {
		if c.Channels[i].ID == id {
			return &c.Channels[i]
		}
	}
	return nil
}

func (c *alertSettings) rule(id string) (int, *rule) {
	for i := range c.Rules {
		if c.Rules[i].ID == id {
			return i, &c.Rules[i]
		}
	}
	return -1, nil
}

// targets are the enabled channels an alert goes to, in channel order.
// Alerts without ntfy priority (the weekly report) skip ntfy channels.
func (c *alertSettings) targets(typ, agentID string, groupID int64, priority string) []string {
	want := map[string]bool{}
	for _, r := range c.Rules {
		if r.matches(typ, agentID, groupID) {
			for _, id := range r.Channels {
				want[id] = true
			}
		}
	}
	var out []string
	for _, ch := range c.Channels {
		if !want[ch.ID] || !ch.Enabled {
			continue
		}
		if ch.Kind == kindNtfy && priority == notify.PriorityNone {
			continue
		}
		out = append(out, ch.ID)
	}
	return out
}

// upgradeLegacy brings settings from older versions up to date.
func (c *alertSettings) upgradeLegacy() {
	if c.Version < 2 {
		c.useRules()
	}
	if c.Version < 3 {
		// An alert type of its own, but one nobody may miss: a rule for the
		// certificates, the other thing that breaks MiniRMM itself, gets it.
		for i := range c.Rules {
			if r := &c.Rules[i]; slices.Contains(r.Types, alertCertExpiring) && !slices.Contains(r.Types, alertBackupFailed) {
				r.Types = append(r.Types, alertBackupFailed)
			}
		}
		c.Version = 3
	}
}

// useRules turns settings from before the notification manager into
// channels and rules.
func (c *alertSettings) useRules() {
	n, e := c.Ntfy, c.Email
	if n == nil {
		n = &ntfySettings{Server: "https://ntfy.sh"}
	}
	if e == nil {
		e = &emailSettings{Port: 587, Security: notify.SecuritySTARTTLS}
	}
	c.Channels = []channel{
		{ID: "ntfy", Name: "ntfy", Kind: kindNtfy, Enabled: n.Enabled, Ntfy: n},
		{ID: "email", Name: "Email", Kind: kindEmail, Enabled: e.Enabled, Email: e},
	}
	var toNtfy, toEmail []string
	for _, t := range alertTypes {
		r, set := c.Routes[t.ID]
		if !set {
			r = alertRoute{Ntfy: t.Ntfy, Email: t.Email}
		}
		if r.Ntfy && t.Priority != notify.PriorityNone {
			toNtfy = append(toNtfy, t.ID)
		}
		if r.Email {
			toEmail = append(toEmail, t.ID)
		}
	}
	c.Rules = nil
	if len(toNtfy) > 0 {
		c.Rules = append(c.Rules, rule{ID: "ntfy", Enabled: true, Types: toNtfy, Channels: []string{"ntfy"}})
	}
	if len(toEmail) > 0 {
		c.Rules = append(c.Rules, rule{ID: "email", Enabled: true, Types: toEmail, Channels: []string{"email"}})
	}
	c.Ntfy, c.Email, c.Routes = nil, nil, nil
}

// unrouted lists the alert types that go to no channel, by name.
func (c *alertSettings) unrouted() []string {
	var out []string
	for _, t := range alertTypes {
		if c.owner != 0 && slices.Contains(serverOnly, t.ID) {
			continue
		}
		if !slices.ContainsFunc(c.Rules, func(r rule) bool {
			return r.Enabled && (len(r.Types) == 0 || slices.Contains(r.Types, t.ID)) && slices.ContainsFunc(r.Channels, func(id string) bool {
				ch := c.channel(id)
				return ch != nil && ch.Enabled && !(ch.Kind == kindNtfy && t.Priority == notify.PriorityNone)
			})
		}) {
			out = append(out, t.Name)
		}
	}
	return out
}

// sealAAD binds a sealed secret to its channel and field. The two
// migrated channels keep the AADs their secrets were sealed with.
func sealAAD(chID, field string) string {
	switch {
	case chID == "ntfy" && field == "token":
		return ntfyTokenAAD
	case chID == "email" && field == "password":
		return smtpPasswordAAD
	}
	return "setting:alerts.channel." + chID + "." + field
}

func (s *Server) open(chID, field, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	v, err := s.box.Open(sealed, sealAAD(chID, field))
	if err != nil {
		return "", fmt.Errorf("cannot decrypt the %s of this channel (was secret.key replaced?): %w", field, err)
	}
	return v, nil
}

// sender builds the sender for a channel (turned on or not).
func (s *Server) sender(ch *channel) (notify.Sender, error) {
	switch ch.Kind {
	case kindNtfy:
		if ch.Ntfy == nil || ch.Ntfy.Topic == "" {
			return nil, errors.New("not set up")
		}
		tok, err := s.open(ch.ID, "token", ch.Ntfy.Token)
		if err != nil {
			return nil, err
		}
		return &notify.Ntfy{Server: ch.Ntfy.Server, Topic: ch.Ntfy.Topic, Token: tok}, nil
	case kindEmail:
		if ch.Email == nil || ch.Email.Host == "" {
			return nil, errors.New("not set up")
		}
		pw, err := s.open(ch.ID, "password", ch.Email.Password)
		if err != nil {
			return nil, err
		}
		e := ch.Email
		return &notify.Email{Host: e.Host, Port: e.Port, Security: e.Security, Username: e.Username, Password: pw,
			From: e.From, To: e.To, TLSConfig: s.smtpTLS}, nil
	case kindWebhook:
		if ch.Webhook == nil || ch.Webhook.URL == "" {
			return nil, errors.New("not set up")
		}
		w := ch.Webhook
		u, err := s.open(ch.ID, "url", w.URL)
		if err != nil {
			return nil, err
		}
		secret, err := s.open(ch.ID, "secret", w.Secret)
		if err != nil {
			return nil, err
		}
		auth, err := s.open(ch.ID, "auth", w.Auth)
		if err != nil {
			return nil, err
		}
		return &notify.Webhook{URL: u, Format: w.Format, Secret: secret, Auth: auth, UserAgent: "MiniRMM/" + Version,
			Client: s.webhookClient}, nil
	}
	return nil, fmt.Errorf("unknown channel kind %q", ch.Kind)
}

// channelTarget describes where a channel sends, without secrets.
func channelTarget(ch *channel) string {
	switch {
	case ch.Kind == kindNtfy && ch.Ntfy != nil && ch.Ntfy.Topic != "":
		return ch.Ntfy.Server + "/" + ch.Ntfy.Topic
	case ch.Kind == kindEmail && ch.Email != nil && len(ch.Email.To) > 0:
		return strings.Join(ch.Email.To, ", ") + " via " + ch.Email.Host
	case ch.Kind == kindWebhook && ch.Webhook != nil && ch.Webhook.Hint != "":
		f := "JSON"
		if ch.Webhook.Format == notify.FormatDiscord {
			f = "Discord"
		}
		return f + ": " + ch.Webhook.Hint
	}
	return "not set up"
}

// alertGroup is the group an alert is about: the run's, else its host's.
func (s *Server) alertGroup(ctx context.Context, in alertIn) int64 {
	if in.GroupID > 0 {
		return in.GroupID
	}
	if in.AgentID != "" {
		if a, err := s.st.GetAgent(ctx, in.AgentID); err == nil {
			return a.GroupID
		}
	}
	return 0
}

// SetWebhookClient replaces the HTTP client for webhooks (tests: a
// receiver with a self-signed certificate).
func (s *Server) SetWebhookClient(c *http.Client) { s.webhookClient = c }
