package notify_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
)

type got struct {
	header http.Header
	body   []byte
}

func receiver(t *testing.T, status int) (*httptest.Server, func() []got) {
	var mu sync.Mutex
	var reqs []got
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, got{r.Header.Clone(), b})
		mu.Unlock()
		if status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("nope"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []got { mu.Lock(); defer mu.Unlock(); return append([]got(nil), reqs...) }
}

var msg = notify.Message{
	Title: "Patch failed on web1", Body: "dpkg: error\n@everyone look", Priority: notify.PriorityUrgent,
	URL: "https://rmm.example.lan:8443/jobs/abc", AlertID: 42, Type: "patch-failed", TypeName: "Patch job failed",
	Count: 2, HostID: "agent1", Host: "web1 <@&123>", Group: "Production", Time: time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
}

func TestWebhookJSONSigned(t *testing.T) {
	srv, reqs := receiver(t, http.StatusNoContent)
	w := &notify.Webhook{URL: srv.URL + "/hook", Format: notify.FormatJSON, Secret: "s3cret", Auth: "Bearer tok", UserAgent: "MiniRMM/test"}
	if err := w.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	r := reqs()[0]
	var p notify.WebhookPayload
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || p.ID != 42 || p.Type != "patch-failed" || p.Priority != "urgent" || p.Count != 2 || p.Host == nil ||
		p.Host.Name != "web1 <@&123>" || p.Group != "Production" || p.URL != msg.URL || !p.CreatedAt.Equal(msg.Time) {
		t.Fatalf("payload %+v", p)
	}
	h := r.header
	if h.Get("Content-Type") != "application/json" || h.Get("Authorization") != "Bearer tok" || h.Get("X-MiniRMM-Event") != "patch-failed" || h.Get("User-Agent") != "MiniRMM/test" {
		t.Fatalf("headers %v", h)
	}
	ts, _ := strconv.ParseInt(h.Get("X-MiniRMM-Timestamp"), 10, 64)
	if time.Since(time.Unix(ts, 0)) > time.Minute || h.Get("X-MiniRMM-Signature") != notify.Sign("s3cret", ts, r.body) {
		t.Fatalf("signature %q at %d", h.Get("X-MiniRMM-Signature"), ts)
	}
	if notify.Sign("other", ts, r.body) == h.Get("X-MiniRMM-Signature") || !strings.HasPrefix(h.Get("X-MiniRMM-Signature"), "sha256=") {
		t.Fatal("signature does not depend on the secret")
	}

	// Without a secret: no signature headers; no host: no host field.
	w.Secret, w.Auth = "", ""
	m := msg
	m.HostID, m.Group = "", ""
	if err := w.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	r = reqs()[1]
	if r.header.Get("X-MiniRMM-Signature") != "" || r.header.Get("Authorization") != "" || strings.Contains(string(r.body), `"host"`) || strings.Contains(string(r.body), `"group"`) {
		t.Fatalf("unsigned: %v %s", r.header, r.body)
	}
}

func TestWebhookDiscord(t *testing.T) {
	srv, reqs := receiver(t, http.StatusNoContent)
	w := &notify.Webhook{URL: srv.URL, Format: notify.FormatDiscord, Secret: "ignored"}
	if err := w.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	r := reqs()[0]
	var b struct {
		Username string `json:"username"`
		Embeds   []struct {
			Title, Description, URL, Timestamp string
			Color                              int
			Footer                             struct{ Text string }
		}
		AllowedMentions *struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	if err := json.Unmarshal(r.body, &b); err != nil {
		t.Fatal(err)
	}
	e := b.Embeds[0]
	if b.Username != "MiniRMM" || len(b.Embeds) != 1 || e.Title != msg.Title || e.Color != 0xE74C3C || e.URL != msg.URL ||
		e.Timestamp != "2026-12-13T12:00:00Z" || !strings.Contains(e.Footer.Text, "Patch job failed") || !strings.Contains(e.Description, "dpkg") {
		t.Fatalf("discord body %s", r.body)
	}
	// No mentions are parsed, so agent text cannot ping anyone.
	if b.AllowedMentions == nil || b.AllowedMentions.Parse == nil || len(b.AllowedMentions.Parse) != 0 || !strings.Contains(string(r.body), `"parse":[]`) {
		t.Fatalf("allowed_mentions: %s", r.body)
	}
	if r.header.Get("X-MiniRMM-Signature") != "" {
		t.Fatal("discord requests are not signed")
	}
	// Long text is cut to Discord's limits.
	long := msg
	long.Title, long.Body = strings.Repeat("t", 400), strings.Repeat("b", 9000)
	if err := w.Send(context.Background(), long); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(reqs()[1].body, &b)
	if len(b.Embeds[0].Title) > 256 || len(b.Embeds[0].Description) > 4096 {
		t.Fatalf("not cut: %d %d", len(b.Embeds[0].Title), len(b.Embeds[0].Description))
	}
}

// Errors carry the status and reply, never the URL (its path is often the
// credential), and redirects are not followed.
func TestWebhookErrors(t *testing.T) {
	const token = "SECRET-TOKEN-IN-PATH"
	srv, reqs := receiver(t, http.StatusUnauthorized)
	w := &notify.Webhook{URL: srv.URL + "/api/webhooks/1/" + token, Format: notify.FormatJSON}
	err := w.Send(context.Background(), msg)
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "nope") || strings.Contains(err.Error(), token) {
		t.Fatalf("401: %v", err)
	}
	red, rreqs := receiver(t, http.StatusFound)
	w.URL = red.URL + "/" + token
	if err := w.Send(context.Background(), msg); err == nil || !strings.Contains(err.Error(), "redirects are not followed") || len(rreqs()) != 1 {
		t.Fatalf("redirect: %v (%d requests)", err, len(rreqs()))
	}
	// Connection refused: the url.Error would quote the URL.
	srv.Close()
	w.URL = srv.URL + "/" + token
	if err := w.Send(context.Background(), msg); err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("refused: %v", err)
	}
	_ = reqs
}

func TestCheckWebhook(t *testing.T) {
	for _, ok := range []string{"https://discord.com/api/webhooks/1/abc", "http://homeassistant.lan:8123/api/webhook/x", "https://n8n.example/hook?x=1"} {
		if err := notify.CheckWebhook(ok, notify.FormatJSON); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "https://", "https://user:pw@x/", "https://x/#frag", "javascript:alert(1)"} {
		if notify.CheckWebhook(bad, notify.FormatJSON) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if notify.CheckWebhook("https://x", "slack") == nil {
		t.Error("unknown format accepted")
	}
	if h := notify.URLHint("https://discord.com/api/webhooks/123/SECRET"); h != "https://discord.com/api/…" || strings.Contains(h, "SECRET") {
		t.Errorf("hint %q", h)
	}
	if h := notify.URLHint("http://ha.lan:8123/hook?token=SECRET"); strings.Contains(h, "SECRET") {
		t.Errorf("hint %q", h)
	}
}
