package monitor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// WebCheck is a website, or a TLS service whose certificate is watched.
type WebCheck struct {
	URL    string // http://, https://, or tls://host:port (certificate only)
	Status int    // expected; 0 = 200 to 399
	Text   string // the page must contain it; "" = anything
}

// WebResult is what a check found.
type WebResult struct {
	Status int     `json:"status,omitempty"`
	Millis float64 `json:"ms,omitempty"`
	// Error: why it counts as down; "" = up.
	Error string `json:"error,omitempty"`
	// The certificate of the address itself, not of one it redirects to.
	Expires   time.Time `json:"expires,omitzero"`
	Issuer    string    `json:"issuer,omitempty"`
	CertError string    `json:"cert_error,omitempty"` // why browsers don't accept it
}

const (
	webTimeout = 15 * time.Second
	maxWebPage = 1 << 20
)

// ParseWebURL checks an address and returns it normalized.
func ParseWebURL(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || len(s) > 1000 || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return nil, errors.New("enter an address like https://www.example.com/ or tls://mail.example.com:993, without a user name")
	}
	u.Fragment = ""
	switch u.Scheme {
	case "http", "https":
	case "tls":
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "443")
		}
		u.Path, u.RawQuery = "", ""
	default:
		return nil, errors.New("the address starts with https://, http:// or tls://")
	}
	return u, nil
}

// CheckWeb opens the address once. A certificate browsers would refuse is
// reported in CertError; the site still counts as up when it answers.
func CheckWeb(ctx context.Context, c WebCheck) WebResult {
	var r WebResult
	u, err := ParseWebURL(c.URL)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, webTimeout)
	defer cancel()
	var once sync.Once
	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Nothing secret is sent. The certificate is checked below, so a
		// bad one is told apart from a site that is down.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			once.Do(func() { r.certificate(cs.PeerCertificates, u.Hostname()) })
			return nil
		},
	}
	start := time.Now()
	if u.Scheme == "tls" {
		conn, err := (&tls.Dialer{Config: conf}).DialContext(ctx, "tcp", u.Host)
		if err != nil {
			r.Error = webError(err)
			return r
		}
		conn.Close()
		r.Millis = float64(time.Since(start).Microseconds()) / 1000
		return r
	}
	var redirected atomic.Bool
	var from atomic.Int32 // how far inside the address itself is
	from.Store(-1)
	dialer := &net.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return err
		}
		d := depth(ap)
		if !redirected.Load() {
			from.Store(max(d, from.Load()))
			return nil
		}
		if d > from.Load() {
			return errInward
		}
		from.Store(d) // from there, no way back in
		return nil
	}}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: conf, Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	req.Header.Set("User-Agent", "MiniRMM")
	hc := &http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, via []*http.Request) error {
		redirected.Store(true)
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	if c.Status >= 300 && c.Status < 400 { // the redirect itself is expected
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := hc.Do(req)
	if err != nil {
		r.Error = webError(err)
		return r
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxWebPage))
	r.Millis = float64(time.Since(start).Microseconds()) / 1000
	r.Status = resp.StatusCode
	switch {
	case c.Status != 0 && r.Status != c.Status:
		r.Error = fmt.Sprintf("it answers with status %d instead of %d", r.Status, c.Status)
	case c.Status == 0 && (r.Status < 200 || r.Status > 399):
		r.Error = fmt.Sprintf("it answers with status %d", r.Status)
	case rerr != nil:
		r.Error = "the page breaks off: " + webError(rerr)
	case c.Text != "" && !strings.Contains(string(body), c.Text):
		r.Error = "the page doesn't have the expected text"
	}
	return r
}

// errInward: a website must not be able to make the server open addresses
// that only the server's own network can reach.
var errInward = errors.New("it redirects to an address further inside your network; to watch that one, add it as a website of its own")

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// depth is 0 for a public address, 1 for one on a private network and 2
// for this machine and its link (tests replace it).
var depth = func(ap netip.AddrPort) int32 {
	a := ap.Addr().Unmap()
	switch {
	case a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast():
		return 2
	case a.IsPrivate() || cgnat.Contains(a):
		return 1
	}
	return 0
}

func (r *WebResult) certificate(certs []*x509.Certificate, host string) {
	if len(certs) == 0 {
		return
	}
	leaf := certs[0]
	r.Expires = leaf.NotAfter
	r.Issuer = clean(leaf.Issuer.CommonName)
	if len(leaf.Issuer.Organization) > 0 {
		r.Issuer = clean(strings.TrimSpace(leaf.Issuer.Organization[0] + " " + leaf.Issuer.CommonName))
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: webRoots})
	var he x509.HostnameError
	var ua x509.UnknownAuthorityError
	var ie x509.CertificateInvalidError
	switch {
	case err == nil:
	case errors.As(err, &ie) && ie.Reason == x509.Expired:
		r.CertError = "it has expired, or isn't valid yet"
	case errors.As(err, &he):
		r.CertError = "it is for another name"
	case errors.As(err, &ua):
		r.CertError = "it isn't from a public certificate authority, or the server leaves out the intermediate certificate"
	default:
		r.CertError = clean(err.Error())
	}
}

// webRoots replaces the system's certificate authorities (tests).
var webRoots *x509.CertPool

// webError makes a connection error readable.
func webError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	var de *net.DNSError
	switch {
	case errors.Is(err, errInward):
		return errInward.Error()
	case errors.As(err, &de):
		return "its name can't be found"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return fmt.Sprintf("no answer within %d seconds", int(webTimeout.Seconds()))
	case strings.Contains(err.Error(), "refused"):
		return "the connection is refused"
	}
	return clean(err.Error())
}
