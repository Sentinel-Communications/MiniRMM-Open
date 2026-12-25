package client

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// TestSlowDownload (P3): an agent update over a slow line takes as long as
// it needs; one that stands still ends.
func TestSlowDownload(t *testing.T) {
	old := downloadQuiet
	downloadQuiet = 400 * time.Millisecond
	defer func() { downloadQuiet = old }()
	stop := make(chan struct{})
	mux := http.NewServeMux()
	mode := ""
	mux.HandleFunc("POST /api/agent/update", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(api.HeaderUpdateManifest, base64.StdEncoding.EncodeToString([]byte("manifest")))
		w.Header().Set(api.HeaderUpdateSignature, "sig")
		var out io.Writer = w
		flush := w.(http.Flusher).Flush
		if mode == "packed" {
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Error("the agent doesn't accept gzip")
			}
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			defer z.Close()
			out, flush = z, func() { _ = z.Flush(); w.(http.Flusher).Flush() }
		}
		for i := range 10 {
			if mode == "stalls" && i == 5 {
				select {
				case <-stop:
				case <-r.Context().Done():
				}
				return
			}
			_, _ = io.WriteString(out, "0123456789")
			flush()
			time.Sleep(100 * time.Millisecond)
		}
	})
	mux.HandleFunc("POST /api/agent/progress", func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second) })
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	defer close(stop)

	cfg := config.Defaults()
	cfg.StateDir = t.TempDir()
	cfg.Transport = api.TransportTunnel
	cfg.TunnelURL, cfg.TunnelClientID, cfg.TunnelClientSecret = ts.URL, "id", "secret"
	c, err := New(&cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	c.SetTunnelRootCAs(roots)
	c.tun.Timeout = 300 * time.Millisecond // the limit of every other call
	f, err := os.Create(filepath.Join(cfg.StateDir, "new"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx := context.Background()
	for _, mode = range []string{"plain", "packed"} {
		man, sig, err := c.DownloadUpdate(ctx, api.UpdateRequest{}, f)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		b, _ := os.ReadFile(f.Name())
		if string(b) != strings.Repeat("0123456789", 10) || string(man) != "manifest" || string(sig) != "sig" {
			t.Errorf("%s: %q, %q, %q", mode, b, man, sig)
		}
	}
	mode = "stalls"
	start := time.Now()
	if _, _, err := c.DownloadUpdate(ctx, api.UpdateRequest{}, f); !errors.Is(err, errQuiet) {
		t.Errorf("a download that stands still: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("gave up only after %s", d)
	}
	// Other calls keep their limit.
	if err := c.do(ctx, "/api/agent/progress", struct{}{}, nil); err == nil {
		t.Error("an ordinary call took as long as it liked")
	}
}
