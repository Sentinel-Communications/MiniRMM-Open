package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Ntfy publishes to an ntfy server with the JSON API (POST to the server's
// root URL), so no message text goes into HTTP headers.
type Ntfy struct {
	Server string // https://ntfy.sh or a self-hosted URL
	Topic  string
	Token  string // optional access token
	Client *http.Client
}

var topicRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// CheckNtfy validates the server URL and topic.
func CheckNtfy(server, topic string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the ntfy server must be an http(s) URL such as https://ntfy.sh")
	}
	if !topicRE.MatchString(topic) {
		return "", errors.New("the ntfy topic may use letters, digits, - and _ (up to 64)")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (n *Ntfy) Name() string { return "ntfy" }

type ntfyAction struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	URL    string `json:"url"`
}

type ntfyBody struct {
	Topic    string       `json:"topic"`
	Title    string       `json:"title,omitempty"`
	Message  string       `json:"message"`
	Priority int          `json:"priority"`
	Tags     []string     `json:"tags,omitempty"`
	Click    string       `json:"click,omitempty"`
	Actions  []ntfyAction `json:"actions,omitempty"`
}

// Send publishes m. ntfy limits messages to 4096 bytes by default; longer
// bodies are cut.
func (n *Ntfy) Send(ctx context.Context, m Message) error {
	msg := m.Body
	if len(msg) > 3900 {
		msg = api.Clip(msg, 3900) + "\n…"
	}
	body := ntfyBody{
		Topic:    n.Topic,
		Title:    oneLine(m.Title),
		Message:  msg,
		Priority: ntfyPriority(m.Priority),
		Tags:     m.Tags,
	}
	if m.URL != "" {
		body.Click = m.URL
		body.Actions = []ntfyAction{{Action: "view", Label: "Open", URL: m.URL}}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.Server, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	c := n.Client
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	// net/http follows a 301 or 302 with a GET that has no body: the page
	// there answers 200, and the message is lost.
	noRedirect := *c
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return fmt.Errorf("ntfy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 3 {
		return &statusError{resp.StatusCode, fmt.Sprintf("ntfy: %s: the server's address is now %s; enter that one", resp.Status, oneLine(resp.Header.Get("Location")))}
	}
	if resp.StatusCode/100 != 2 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return &statusError{resp.StatusCode, fmt.Sprintf("ntfy: %s: %s", resp.Status, oneLine(string(detail)))}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}
