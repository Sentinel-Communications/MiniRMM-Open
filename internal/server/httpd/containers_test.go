package httpd_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/registry"
)

func TestContainers(t *testing.T) {
	ts, b := m9Setup(t)
	ctx := context.Background()
	dig := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	var mu sync.Mutex
	asked, now, broken := []string{}, map[string]string{"/v2/library/nginx/manifests/1.27": dig("a"), "/v2/linuxserver/sonarr/manifests/latest": dig("b")}, false
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.URL.Path)
		if d := now[r.URL.Path]; d != "" && !broken {
			w.Header().Set("Docker-Content-Digest", d)
			return
		}
		w.WriteHeader(500)
	}))
	defer reg.Close()
	var hosts []string
	ts.srv.SetRegistry(&registry.Client{HTTP: reg.Client(), Base: func(h string) string { hosts = append(hosts, h); return reg.URL }})
	a := newFakeAgent(t, ts, "dockerhost", "0.20.0", "", "02:00:00:00:50:01")
	send := func(sonarr string) error {
		return a.c.SendInventory(ctx, &api.Inventory{CollectedAt: time.Now(), Docker: true, Containers: []api.Container{
			{Name: "app", Image: "mine", State: "running", Project: "arr", CanUpdate: true},
			{Name: "sonarr", Image: "lscr.io/linuxserver/sonarr", State: "running", Project: "arr", Digests: []string{sonarr}, CanUpdate: true},
			{Name: "evil", Image: "10.0.0.1:8080/x/y", Digests: []string{dig("c")}, WhyNot: "not started with Docker Compose"},
			{Name: "pin", Image: "nginx@" + dig("d"), Digests: []string{dig("d")}},
			{Name: "<script>alert(1)</script>", Image: "nginx:1.27", Digests: []string{dig("a")}},
			{Name: "p", Image: "x", Project: "portainer", WhyNot: "its file /data/compose/1/docker-compose.yml isn't on this host (made by a tool such as Portainer?)"},
		}})
	}
	if err := send(dig("e")); err != nil {
		t.Fatal(err)
	}
	once := func(at time.Time) {
		t.Helper()
		if err := ts.srv.ImagesOnce(ctx, at, false); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now()
	once(at)
	if len(asked) != 0 {
		t.Fatal("registries asked before the check was turned on")
	}
	if _, body := b.get("/hosts/" + a.id + "?tab=containers"); !strings.Contains(body, "sonarr") || strings.Contains(body, "<script>alert") {
		t.Error("the list shows without the check")
	}
	if r, _ := b.post("/containers", url.Values{"enabled": {"1"}, "registries": {"http://x y/../"}}); !strings.Contains(flashOf(r), "Not saved") {
		t.Errorf("bad registry: %q", flashOf(r))
	}
	b.post("/containers", url.Values{"enabled": {"1"}})
	once(at)
	if len(asked) != 2 || strings.Contains(strings.Join(hosts, " "), "10.0.0.1") {
		t.Errorf("asked %v at %v", asked, hosts)
	}
	_, body := b.get("/containers")
	for _, w := range []string{"1 with a newer image", "newer image available", "up to date", "pinned to one exact image", "built on the host", "10.0.0.1:8080 isn&#39;t in the list", "made by a tool such as Portainer"} {
		if !strings.Contains(body, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("not escaped")
	}
	if _, body := b.get("/hosts/" + a.id + "?tab=containers"); !strings.Contains(body, "Containers (1)") {
		t.Error("host tab")
	}
	if n, h, err := ts.srv.OutdatedContainers(ctx); n != 1 || h != 1 || err != nil {
		t.Errorf("weekly report: %d on %d hosts, %v", n, h, err)
	}
	// Asked once a day; a failure keeps what is known and is tried again.
	once(at.Add(time.Hour))
	if len(asked) != 2 {
		t.Error("asked again within the day")
	}
	broken = true
	once(at.Add(25 * time.Hour))
	broken = false
	if _, body := b.get("/containers"); !strings.Contains(body, "1 with a newer image") {
		t.Error("a failure forgot the result")
	}
	once(at.Add(32 * time.Hour))
	if len(asked) != 6 {
		t.Errorf("%d requests", len(asked))
	}

	// Updating: a project it knows, with a code, once at a time.
	up := func(project, code string) string {
		r, _ := b.post("/hosts/"+a.id+"/containers", url.Values{"project": {project}, "code": {code}})
		return flashOf(r)
	}
	for project, want := range map[string]string{"nope": "no such Compose project", "": "no such Compose project", "portainer": "Portainer"} {
		if f := up(project, b.code()); !strings.Contains(f, want) {
			t.Errorf("%q: %q", project, f)
		}
	}
	if f := up("arr", "000000"); !strings.Contains(f, "Wrong or already used") || count(t, ts, "jobs WHERE type = 'container-update'") != 0 {
		t.Errorf("wrong code: %q", f)
	}
	if f := up("arr", b.code()); !strings.Contains(f, "Queued") {
		t.Errorf("update: %q", f)
	}
	if f := up("arr", b.code()); !strings.Contains(f, "already queued") {
		t.Errorf("twice: %q", f)
	}
	if _, body := b.get("/jobs"); !strings.Contains(body, "container-update (arr)") {
		t.Error("job list")
	}
	if err := send(dig("b")); err != nil {
		t.Fatal(err)
	}
	if _, body := b.get("/containers"); !strings.Contains(body, "none with a newer image") {
		t.Error("after the update")
	}
	bad := &api.Inventory{CollectedAt: time.Now(), Docker: true, Containers: []api.Container{{Name: "x", Digests: []string{"sha256:short"}}}}
	if err := a.c.SendInventory(ctx, bad); err == nil {
		t.Error("a malformed digest was taken")
	}
	b.post("/containers", url.Values{})
	if count(t, ts, "images") != 0 {
		t.Error("turned off, but results are kept")
	}
	if n, _, _ := ts.srv.OutdatedContainers(ctx); n != -1 {
		t.Error("the weekly report counts though the check is off")
	}
}
