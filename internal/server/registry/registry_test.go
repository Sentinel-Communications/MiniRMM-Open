package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentinel-communications/minirmm-open/internal/imageref"
)

func TestDigest(t *testing.T) {
	dig := "sha256:" + strings.Repeat("a", 64)
	realm, elsewhere := "", 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("scope") != "repository:a/app:pull" || r.URL.Query().Get("service") != "reg" {
			t.Errorf("token asked with %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"token":"T"}`)
	})
	mux.HandleFunc("/v2/a/app/manifests/{tag}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("%s: only HEAD costs no download", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer T" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="reg",scope="something:else"`)
			w.WriteHeader(401)
			return
		}
		switch r.PathValue("tag") {
		case "slow":
			w.WriteHeader(429)
		case "none":
			w.WriteHeader(404)
		case "odd":
		default:
			w.Header().Set("Docker-Content-Digest", dig)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Base: func(string) string { return srv.URL }}
	ask := func(tag string) (string, error) {
		return c.Digest(context.Background(), imageref.Ref{Registry: "reg.example", Repo: "a/app", Tag: tag})
	}
	realm = srv.URL + "/token"
	if d, err := ask("latest"); d != dig || err != nil {
		t.Errorf("%q %v", d, err)
	}
	for tag, want := range map[string]error{"slow": ErrLimited, "none": ErrNotFound} {
		if _, err := ask(tag); !errors.Is(err, want) {
			t.Errorf("%s: %v", tag, err)
		}
	}
	if _, err := ask("odd"); err == nil {
		t.Error("no digest, no error")
	}
	// A registry can't send the server to an address of its choosing.
	for _, r := range []string{other.URL + "/token", "file:///etc/passwd", "http://user@" + strings.TrimPrefix(srv.URL, "http://"), ""} {
		realm = r
		if _, err := ask("latest"); err == nil || !strings.Contains(err.Error(), "unexpected address") {
			t.Errorf("realm %q: %v", r, err)
		}
	}
	if elsewhere != 0 {
		t.Error("another host was asked")
	}
}
