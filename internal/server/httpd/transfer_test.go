package httpd

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSlowTransfers (P3, F5): a transfer over a slow line outlives the
// listener's limits, over HTTP/1.1 and HTTP/2.
func TestSlowTransfers(t *testing.T) {
	const limit, pieces, pause = 400 * time.Millisecond, 10, 100 * time.Millisecond
	mux := http.NewServeMux()
	mux.Handle("POST /up", limitBody(1<<20, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if tooBig := new(http.MaxBytesError); errors.As(err, &tooBig) {
			http.Error(w, "too big", http.StatusRequestEntityTooLarge)
			return
		}
		fmt.Fprintf(w, "%d bytes, %v", len(b), err)
	})))
	mux.HandleFunc("GET /down", func(w http.ResponseWriter, r *http.Request) {
		out := downloadTo(w)
		for range pieces {
			_, _ = io.WriteString(out, "0123456789")
			w.(http.Flusher).Flush()
			time.Sleep(pause)
		}
	})
	mux.HandleFunc("GET /plain", func(w http.ResponseWriter, r *http.Request) {
		for range pieces {
			_, _ = io.WriteString(w, "0123456789")
			w.(http.Flusher).Flush()
			time.Sleep(pause)
		}
	})
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%v", h2), func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewUnstartedServer(mux)
			ts.EnableHTTP2 = h2
			ts.Config.ReadTimeout, ts.Config.WriteTimeout = limit, limit
			ts.StartTLS()
			defer ts.Close()
			hc := ts.Client()

			pr, pw := io.Pipe()
			go func() {
				for range pieces {
					_, _ = io.WriteString(pw, "0123456789")
					time.Sleep(pause)
				}
				pw.Close()
			}()
			resp, err := hc.Post(ts.URL+"/up", "application/octet-stream", pr)
			if err != nil {
				t.Fatalf("upload: %v", err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if (resp.ProtoMajor == 2) != h2 {
				t.Errorf("spoke %s", resp.Proto)
			}
			if string(b) != "100 bytes, <nil>" {
				t.Errorf("upload: %s", b)
			}
			get := func(path string) (int, error) {
				resp, err := hc.Get(ts.URL + path)
				if err != nil {
					return 0, err
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				return len(b), err
			}
			if n, err := get("/down"); n != 10*pieces || err != nil {
				t.Errorf("download: %d bytes, %v", n, err)
			}
			// The limit is real: without the extra time it is cut.
			if n, err := get("/plain"); n == 10*pieces && err == nil {
				t.Error("an ordinary answer took as long as it liked")
			}
			resp, err = hc.Post(ts.URL+"/up", "application/octet-stream", strings.NewReader(strings.Repeat("x", 1<<20+1)))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Errorf("an upload over the limit: %s", resp.Status)
			}
		})
	}
}

// TestSilentTransfer: a transfer that stands still ends.
func TestSilentTransfer(t *testing.T) {
	old := transferQuiet
	transferQuiet = 200 * time.Millisecond
	defer func() { transferQuiet = old }()
	oldStep := transferStep
	transferStep = 50 * time.Millisecond
	defer func() { transferStep = oldStep }()
	got := make(chan error, 1)
	ts := httptest.NewTLSServer(limitBody(1<<20, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		got <- err
	})))
	defer ts.Close()
	c, err := tls.Dial("tcp", strings.TrimPrefix(ts.URL, "https://"), ts.Client().Transport.(*http.Transport).TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nhalf")
	select {
	case err := <-got:
		if ne := net.Error(nil); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}
