package notify_test

import (
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/notify"
	"github.com/sentinel-communications/minirmm-open/internal/server/notify/notifytest"
)

func TestNtfy(t *testing.T) {
	f := notifytest.NewNtfy(t)
	n := &notify.Ntfy{Server: f.URL, Topic: "rmm", Token: "tk_abc"}
	err := n.Send(context.Background(), notify.Message{
		Title: "Patch failed on web1\r\nX-Evil: 1", Body: "apt said no", Priority: notify.PriorityUrgent,
		Tags: []string{"warning"}, URL: "https://rmm.lan:8443/hosts/abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	m := f.Messages()[0]
	if m.Topic != "rmm" || m.Priority != 5 || m.Auth != "Bearer tk_abc" || m.Click != "https://rmm.lan:8443/hosts/abc" {
		t.Fatalf("got %+v", m)
	}
	if strings.ContainsAny(m.Title, "\r\n") || m.Title != "Patch failed on web1 X-Evil: 1" {
		t.Fatalf("title %q", m.Title)
	}
	if len(m.Actions) != 1 || m.Actions[0].Action != "view" {
		t.Fatalf("actions %+v", m.Actions)
	}
	f.SetStatus(403)
	if err := n.Send(context.Background(), notify.Message{Title: "x", Body: "y"}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want 403 error, got %v", err)
	}
}

func TestCheckNtfy(t *testing.T) {
	if _, err := notify.CheckNtfy("https://ntfy.sh/", "my-topic_1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"ftp://x", "t"}, {"https://u:p@x", "t"}, {"https://x", "a/b"}, {"https://x", ""}} {
		if _, err := notify.CheckNtfy(c[0], c[1]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestEmailSTARTTLS(t *testing.T) {
	s := notifytest.NewSMTP(t, false)
	e := &notify.Email{Host: s.Host, Port: s.Port, Security: notify.SecuritySTARTTLS, Username: "u", Password: "p",
		From: "MiniRMM <rmm@example.com>", To: []string{"ops@example.com", "b@example.com"}, TLSConfig: s.ClientTLS}
	err := e.Send(context.Background(), notify.Message{Title: "Höst offline\nBcc: x@evil", Body: "line1\nline2", URL: "https://x/hosts/1"})
	if err != nil {
		t.Fatal(err)
	}
	m := s.Mails()[0]
	if !m.TLS || m.User != "u" || m.Password != "p" || m.From != "rmm@example.com" || len(m.To) != 2 {
		t.Fatalf("got %+v", m)
	}
	if strings.Contains(m.Data, "\nBcc:") {
		t.Fatal("header injection through the title")
	}
	var subj string
	for _, l := range strings.Split(m.Data, "\n") {
		if strings.HasPrefix(l, "Subject: ") {
			subj, _ = new(mime.WordDecoder).DecodeHeader(strings.TrimPrefix(l, "Subject: "))
		}
	}
	if subj != "Höst offline Bcc: x@evil" {
		t.Fatalf("subject %q", subj)
	}
	if !strings.Contains(m.Data, "line1\nline2") || !strings.Contains(m.Data, "https://x/hosts/1") {
		t.Fatalf("body %q", m.Data)
	}
}

func TestEmailImplicitTLSAndHTML(t *testing.T) {
	s := notifytest.NewSMTP(t, true)
	e := &notify.Email{Host: s.Host, Port: s.Port, Security: notify.SecurityTLS,
		From: "rmm@example.com", To: []string{"ops@example.com"}, TLSConfig: s.ClientTLS}
	if err := e.Send(context.Background(), notify.Message{Title: "Summary", Body: "text", HTML: "<p>html</p>"}); err != nil {
		t.Fatal(err)
	}
	m := s.Mails()[0]
	if !m.TLS || !strings.Contains(m.Data, "multipart/alternative") || !strings.Contains(m.Data, "<p>html</p>") {
		t.Fatalf("got %+v", m)
	}
	s.Fail = "550 no such user"
	if err := e.Send(context.Background(), notify.Message{Title: "x", Body: "y"}); err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("want 550, got %v", err)
	}
}

func TestEmailNoSTARTTLSOffered(t *testing.T) {
	s := notifytest.NewSMTP(t, true) // TLS server: a plain client sees garbage
	e := &notify.Email{Host: s.Host, Port: s.Port, Security: notify.SecuritySTARTTLS, From: "a@b.c", To: []string{"d@e.f"}, Timeout: time.Second}
	if err := e.Send(context.Background(), notify.Message{Title: "x"}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestCheckEmail(t *testing.T) {
	if _, err := notify.CheckEmail("mail.example.com", 587, "starttls", "a@b.c", "x@y.z, Ops <o@p.q>"); err != nil {
		t.Fatal(err)
	}
	if _, err := notify.CheckEmail("mail.example.com", 25, "none", "a@b.c", "x@y.z"); err == nil {
		t.Fatal("plain SMTP to a remote host accepted")
	}
	if _, err := notify.CheckEmail("127.0.0.1", 25, "none", "a@b.c", "x@y.z"); err != nil {
		t.Fatal(err)
	}
	if _, err := notify.CheckEmail("h", 25, "tls", "a@b.c", ""); err == nil {
		t.Fatal("empty To accepted")
	}
}

// TestNtfyRedirect (F1): an address that redirects is an error, not a
// message that got lost, and the token goes nowhere else.
func TestNtfyRedirect(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		asked := 0
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked++ }))
		old := httptest.NewServer(http.RedirectHandler(app.URL+"/", code))
		n := &notify.Ntfy{Server: old.URL, Topic: "alerts", Token: "tk_x"}
		err := n.Send(context.Background(), notify.Message{Title: "Host is offline", Body: "x"})
		if err == nil || !strings.Contains(err.Error(), "address is now "+app.URL) || asked != 0 {
			t.Errorf("%d: %v, %d requests to the new address", code, err, asked)
		}
		if notify.Down(err) {
			t.Errorf("%d counts as a channel that is down", code)
		}
		app.Close()
		old.Close()
	}
}

// TestDown: which failures mean that the next message would fail too.
func TestDown(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(status.Load())
		if code == 0 {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(code)
	}))
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts, says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	defer srv.Close()
	port := silent.Addr().(*net.TCPAddr).Port
	for _, x := range []struct {
		name   string
		snd    notify.Sender
		status int32
		down   bool
	}{
		{"ntfy refuses the message", &notify.Ntfy{Server: srv.URL, Topic: "t"}, 400, false},
		{"ntfy is overloaded", &notify.Ntfy{Server: srv.URL, Topic: "t"}, 429, true},
		{"ntfy is broken", &notify.Ntfy{Server: srv.URL, Topic: "t"}, 502, true},
		{"ntfy doesn't answer", &notify.Ntfy{Server: srv.URL, Topic: "t"}, 0, true},
		{"nothing listens", &notify.Ntfy{Server: gone.URL, Topic: "t"}, 0, true},
		{"webhook refuses", &notify.Webhook{URL: srv.URL, Format: notify.FormatJSON}, 404, false},
		{"webhook is overloaded", &notify.Webhook{URL: srv.URL, Format: notify.FormatDiscord}, 429, true},
		{"webhook doesn't answer", &notify.Webhook{URL: srv.URL, Format: notify.FormatJSON}, 0, true},
		{"mail server doesn't answer", &notify.Email{Host: "127.0.0.1", Port: port, Security: notify.SecuritySTARTTLS, From: "a@example.org", To: []string{"b@example.org"}}, 0, true},
	} {
		status.Store(x.status)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := x.snd.Send(ctx, notify.Message{Title: "x", Body: "y"})
		cancel()
		if err == nil || notify.Down(err) != x.down {
			t.Errorf("%s: %v counts as down: %v", x.name, err, notify.Down(err))
		}
	}
	if notify.Down(nil) {
		t.Error("success counts as down")
	}
}
