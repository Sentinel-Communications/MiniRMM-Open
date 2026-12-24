package monitor

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCheckWeb(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("Welcome home")) })
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	mux.Handle("/moved", http.RedirectHandler("/", http.StatusFound))
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	plain := httptest.NewServer(mux)
	defer plain.Close()
	ctx := context.Background()
	for _, c := range []struct {
		name string
		in   WebCheck
		err  string
	}{
		{"up", WebCheck{URL: srv.URL}, ""},
		{"plain http", WebCheck{URL: plain.URL}, ""},
		{"text", WebCheck{URL: srv.URL, Text: "Welcome"}, ""},
		{"wrong text", WebCheck{URL: srv.URL, Text: "Goodbye"}, "expected text"},
		{"error status", WebCheck{URL: srv.URL + "/broken"}, "status 503"},
		{"expected error status", WebCheck{URL: srv.URL + "/broken", Status: 503}, ""},
		{"redirect followed", WebCheck{URL: srv.URL + "/moved", Text: "Welcome"}, ""},
		{"redirect expected", WebCheck{URL: srv.URL + "/moved", Status: 302}, ""},
		{"certificate only", WebCheck{URL: strings.Replace(srv.URL, "https", "tls", 1)}, ""},
		{"refused", WebCheck{URL: "http://127.0.0.1:1/"}, "refused"},
	} {
		r := CheckWeb(ctx, c.in)
		if (r.Error == "") != (c.err == "") || !strings.Contains(r.Error, c.err) {
			t.Errorf("%s: %+v", c.name, r)
		}
		if strings.HasPrefix(c.in.URL, "http:") == r.Expires.After(time.Now()) {
			t.Errorf("%s: certificate until %v", c.name, r.Expires)
		}
	}
	// A certificate nobody vouches for is a problem of its own, not an outage.
	if r := CheckWeb(ctx, WebCheck{URL: srv.URL}); !strings.Contains(r.CertError, "public certificate authority") {
		t.Errorf("unknown authority: %+v", r)
	}
	webRoots = x509.NewCertPool()
	webRoots.AddCert(srv.Certificate())
	defer func() { webRoots = nil }()
	if r := CheckWeb(ctx, WebCheck{URL: srv.URL}); r.CertError != "" {
		t.Errorf("trusted: %+v", r)
	}
	if r := CheckWeb(ctx, WebCheck{URL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)}); r.CertError != "it is for another name" {
		t.Errorf("other name: %+v", r)
	}
}

func TestParseWebURL(t *testing.T) {
	for in, want := range map[string]string{"example.com": "https://example.com", "tls://mail.example.com": "tls://mail.example.com:443", "HTTP://a.b/x?y#z": "http://a.b/x?y",
		"ftp://x": "", "https://u:p@x/": "", "https://": "", "javascript:alert(1)": "", "file:///etc/passwd": ""} {
		u, err := ParseWebURL(in)
		if (err != nil) != (want == "") || err == nil && u.String() != want {
			t.Errorf("%s: %v %v", in, u, err)
		}
	}
}

// A website can't send the server further into its own network.
func TestWebRedirectInward(t *testing.T) {
	old := depth
	defer func() { depth = old }()
	hits := 0
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer inside.Close()
	site := httptest.NewServer(http.RedirectHandler(inside.URL+"/reboot", http.StatusFound))
	defer site.Close()
	port := func(u string) uint16 { return netip.MustParseAddrPort(strings.TrimPrefix(u, "http://")).Port() }
	set := func(siteDepth, insideDepth int32) {
		depth = func(ap netip.AddrPort) int32 {
			if ap.Port() == port(inside.URL) {
				return insideDepth
			}
			return siteDepth
		}
	}
	for _, c := range []struct {
		site, inside int32
		ok           bool
	}{{0, 1, false}, {0, 2, false}, {1, 2, false}, {0, 0, true}, {1, 1, true}, {2, 2, true}, {1, 0, true}} {
		hits = 0
		set(c.site, c.inside)
		r := CheckWeb(context.Background(), WebCheck{URL: site.URL})
		if (hits == 1) != c.ok || (r.Error == "") != c.ok || !c.ok && !strings.Contains(r.Error, "inside your network") {
			t.Errorf("%+v: %d hits, %+v", c, hits, r)
		}
		if r := CheckWeb(context.Background(), WebCheck{URL: inside.URL}); r.Error != "" {
			t.Errorf("added by itself: %+v", r)
		}
	}
	// Out to a public site, and back in.
	mid := httptest.NewServer(http.RedirectHandler(inside.URL, http.StatusFound))
	defer mid.Close()
	first := httptest.NewServer(http.RedirectHandler(mid.URL, http.StatusFound))
	defer first.Close()
	depth = func(ap netip.AddrPort) int32 {
		if ap.Port() == port(mid.URL) {
			return 0
		}
		return 1
	}
	if r := CheckWeb(context.Background(), WebCheck{URL: first.URL}); r.Error == "" {
		t.Error("a public site sent the check back in")
	}
	depth = old
	for a, want := range map[string]int32{"8.8.8.8": 0, "2606:4700::1": 0, "10.0.0.1": 1, "192.168.1.1": 1, "100.64.0.1": 1, "fd00::1": 1, "::ffff:10.0.0.1": 1,
		"127.0.0.1": 2, "::1": 2, "::ffff:127.0.0.1": 2, "169.254.169.254": 2, "fe80::1": 2, "0.0.0.0": 2, "::": 2} {
		if d := depth(netip.AddrPortFrom(netip.MustParseAddr(a), 80)); d != want {
			t.Errorf("%s: %d", a, d)
		}
	}
}
