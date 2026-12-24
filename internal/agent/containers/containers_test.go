package containers

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	old := Sockets
	defer func() { Sockets = old }()
	sock := filepath.Join(t.TempDir(), "d.sock")
	Sockets = []string{filepath.Join(t.TempDir(), "none"), sock}
	if known, _, err := List(context.Background()); known || err != nil {
		t.Fatalf("without Docker: %t %v", known, err)
	}
	c1, c2, gone := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	dig := "sha256:" + strings.Repeat("1", 64)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	broken := false
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the agent sent %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/containers/json":
			if broken {
				w.WriteHeader(500)
				return
			}
			fmt.Fprintf(w, `[{"Id":%q,"Names":["/web"],"Image":"sha256:123","State":"running","Labels":{"com.docker.compose.project":"site"}},
				{"Id":%q,"Names":["/app"],"Image":"mine","State":"exited"},{"Id":%q,"Names":["/gone"]},{"Id":"../../etc"}]`, c1, c2, gone)
		case "/containers/" + c1 + "/json":
			fmt.Fprintf(w, `{"Image":"sha256:%s","Config":{"Image":"nginx:1.27"}}`, c1)
		case "/containers/" + c2 + "/json":
			fmt.Fprintf(w, `{"Image":"sha256:%s","Config":{"Image":"mine"}}`, c2)
		case "/images/sha256:" + c1 + "/json":
			fmt.Fprintf(w, `{"RepoDigests":["nginx@%s","junk"]}`, dig)
		case "/images/sha256:" + c2 + "/json":
			fmt.Fprint(w, `{"RepoDigests":[]}`)
		default:
			w.WriteHeader(404)
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	known, l, err := List(context.Background())
	if !known || err != nil || len(l) != 2 {
		t.Fatalf("%t %+v %v", known, l, err)
	}
	if l[0].Name != "app" || len(l[0].Digests) != 0 || l[1].Image != "nginx:1.27" || l[1].Project != "site" || len(l[1].Digests) != 1 || l[1].Digests[0] != dig {
		t.Errorf("%+v", l)
	}
	broken = true
	if known, _, err := List(context.Background()); !known || err == nil {
		t.Error("a broken Docker looks like none")
	}
}
