package monitor

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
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
