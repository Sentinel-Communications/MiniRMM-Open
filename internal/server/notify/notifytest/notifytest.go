// Package notifytest has a fake SMTP server and a fake ntfy server for
// tests.
package notifytest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mail is one message the fake SMTP server received.
type Mail struct {
	From     string
	To       []string
	Data     string
	User     string
	Password string
	TLS      bool
}

// SMTP is a fake SMTP server with STARTTLS and AUTH PLAIN.
type SMTP struct {
	Addr      string
	Host      string
	Port      int
	ClientTLS *tls.Config // trusts the server's certificate
	// Fail, when set, makes RCPT fail with this reply.
	Fail string

	ln       net.Listener
	tlsConf  *tls.Config
	implicit bool
	mu       sync.Mutex
	mails    []Mail
}

// NewSMTP starts a fake server. implicitTLS makes it speak TLS from the
// first byte (port 465 style); otherwise it offers STARTTLS.
func NewSMTP(t testing.TB, implicitTLS bool) *SMTP {
	t.Helper()
	cert, pool := selfSigned(t)
	s := &SMTP{
		tlsConf:   &tls.Config{Certificates: []tls.Certificate{cert}},
		ClientTLS: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"},
		implicit:  implicitTLS,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if implicitTLS {
		ln = tls.NewListener(ln, s.tlsConf)
	}
	s.ln = ln
	s.Addr = ln.Addr().String()
	s.Host = "127.0.0.1"
	s.Port = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { ln.Close() })
	go s.serve()
	return s
}

// Mails returns what was received so far.
func (s *SMTP) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mail(nil), s.mails...)
}

// Wait waits until n mails have arrived.
func (s *SMTP) Wait(t testing.TB, n int, d time.Duration) []Mail {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if m := s.Mails(); len(m) >= n {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("smtp: wanted %d mails, got %d", n, len(s.Mails()))
	return nil
}

func (s *SMTP) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *SMTP) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	_, isTLS := c.(*tls.Conn)
	tp := textproto.NewConn(c)
	_ = tp.PrintfLine("220 fake ESMTP")
	var m Mail
	m.TLS = isTLS
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		arg := ""
		if i := strings.IndexByte(line, ' '); i > 0 {
			arg = line[i+1:]
		}
		switch cmd {
		case "EHLO", "HELO":
			if m.TLS {
				_ = tp.PrintfLine("250-fake\r\n250 AUTH PLAIN")
			} else {
				_ = tp.PrintfLine("250-fake\r\n250-AUTH PLAIN\r\n250 STARTTLS")
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, s.tlsConf)
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
			tp = textproto.NewConn(tc)
			m.TLS = true
		case "AUTH":
			parts := strings.Fields(arg)
			if len(parts) == 2 && strings.EqualFold(parts[0], "PLAIN") {
				raw, _ := base64.StdEncoding.DecodeString(parts[1])
				f := strings.Split(string(raw), "\x00")
				if len(f) == 3 {
					m.User, m.Password = f[1], f[2]
				}
			}
			_ = tp.PrintfLine("235 ok")
		case "MAIL":
			m.From = trimAddr(arg)
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			if s.Fail != "" {
				_ = tp.PrintfLine("%s", s.Fail)
				continue
			}
			m.To = append(m.To, trimAddr(arg))
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go")
			b, err := io.ReadAll(tp.DotReader())
			if err != nil {
				return
			}
			m.Data = string(b)
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
			m = Mail{TLS: m.TLS}
		case "RSET", "NOOP":
			_ = tp.PrintfLine("250 ok")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 unknown")
		}
	}
}

func trimAddr(arg string) string {
	if i := strings.IndexByte(arg, '<'); i >= 0 {
		if j := strings.IndexByte(arg[i:], '>'); j > 0 {
			return arg[i+1 : i+j]
		}
	}
	return arg
}

func selfSigned(t testing.TB) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fake smtp"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// NtfyMessage is a message the fake ntfy server received.
type NtfyMessage struct {
	Topic    string `json:"topic"`
	Title    string `json:"title"`
	Message  string `json:"message"`
	Priority int    `json:"priority"`
	Tags     []string
	Click    string `json:"click"`
	Actions  []struct {
		Action, Label, URL string
	} `json:"actions"`
	Auth string `json:"-"`
}

// Ntfy is a fake ntfy server.
type Ntfy struct {
	URL string
	// Status, when set, is returned instead of 200.
	Status int

	mu   sync.Mutex
	msgs []NtfyMessage
}

// NewNtfy starts a fake ntfy server.
func NewNtfy(t testing.TB) *Ntfy {
	n := &Ntfy{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		st := n.Status
		n.mu.Unlock()
		if st != 0 {
			http.Error(w, "fake failure", st)
			return
		}
		var m NtfyMessage
		if err := json.NewDecoder(bufio.NewReader(r.Body)).Decode(&m); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		m.Auth = r.Header.Get("Authorization")
		n.mu.Lock()
		n.msgs = append(n.msgs, m)
		n.mu.Unlock()
		w.Write([]byte(`{"id":"x"}`))
	}))
	t.Cleanup(srv.Close)
	n.URL = srv.URL
	return n
}

// SetStatus makes the server fail (or succeed again with 0).
func (n *Ntfy) SetStatus(code int) {
	n.mu.Lock()
	n.Status = code
	n.mu.Unlock()
}

// Messages returns what was received so far.
func (n *Ntfy) Messages() []NtfyMessage {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]NtfyMessage(nil), n.msgs...)
}

// Wait waits until n messages have arrived.
func (n *Ntfy) Wait(t testing.TB, count int, d time.Duration) []NtfyMessage {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if m := n.Messages(); len(m) >= count {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("ntfy: wanted %d messages, got %d", count, len(n.Messages()))
	return nil
}
