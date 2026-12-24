// Package containers lists a host's containers through Docker's local
// socket (or Podman's, which speaks the same language). It only ever sends
// GET requests: nothing is pulled, started, stopped or changed.
package containers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/imageref"
)

// Sockets are looked for in this order (tests change them).
var Sockets = []string{"/var/run/docker.sock", "/run/podman/podman.sock"}

const maxReply = 32 << 20

var idRE = regexp.MustCompile(`^(sha256:)?[0-9a-f]{12,64}$`)

// found is a container as Docker describes it.
type found struct {
	id, name, ref, image, state string
	labels                      map[string]string
	restarts                    int
}

func socket() string {
	for _, s := range Sockets {
		if fi, err := os.Stat(s); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return s
		}
	}
	return ""
}

// dial returns a function that GETs JSON from the socket.
func dial(ctx context.Context, sock string) (get func(path string, v any) error, done func()) {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock)
	}}
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	return func(path string, v any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
		if err != nil {
			return err
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("Docker answers %s", resp.Status)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(v)
	}, tr.CloseIdleConnections
}

// inspect describes every container.
func inspect(ctx context.Context) ([]found, error) {
	sock := socket()
	if sock == "" {
		return nil, errors.New("there is no Docker on this host")
	}
	get, done := dial(ctx, sock)
	defer done()
	return inspectWith(ctx, get)
}

func inspectWith(ctx context.Context, get func(string, any) error) ([]found, error) {
	var all []struct {
		ID     string `json:"Id"`
		Names  []string
		Image  string
		State  string
		Labels map[string]string
	}
	if err := get("/containers/json?all=1", &all); err != nil {
		return nil, err
	}
	var out []found
	for _, x := range all {
		if len(out) >= api.MaxContainers || !idRE.MatchString(x.ID) {
			continue
		}
		// The list shows a bare ID once the tag has moved on; the
		// container itself remembers the name it was made with.
		var d struct {
			Image        string
			RestartCount int
			Config       struct{ Image string }
		}
		if err := get("/containers/"+x.ID+"/json", &d); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // removed meanwhile
		}
		f := found{id: x.ID, name: x.ID[:12], ref: d.Config.Image, image: d.Image, state: x.State, labels: x.Labels, restarts: d.RestartCount}
		if len(x.Names) > 0 {
			f.name = strings.TrimPrefix(x.Names[0], "/")
		}
		if f.ref == "" {
			f.ref = x.Image
		}
		out = append(out, f)
	}
	if len(all) > 0 && len(out) == 0 {
		return nil, errors.New("Docker lists containers but describes none")
	}
	return out, nil
}

// List returns the containers. known is false where there is no Docker.
func List(ctx context.Context) (known bool, list []api.Container, err error) {
	sock := socket()
	if sock == "" {
		return false, nil, nil
	}
	get, done := dial(ctx, sock)
	defer done()
	all, err := inspectWith(ctx, get)
	if err != nil {
		return true, nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].name < all[j].name })
	digests := map[string][]string{} // by image ID
	for _, x := range all {
		if _, ok := digests[x.image]; !ok && idRE.MatchString(x.image) {
			var img struct{ RepoDigests []string }
			if err := get("/images/"+x.image+"/json", &img); err == nil {
				var ds []string
				for _, r := range img.RepoDigests {
					if _, g, ok := strings.Cut(r, "@"); ok && len(ds) < 20 && imageref.ValidDigest(g) {
						ds = append(ds, g)
					}
				}
				sort.Strings(ds)
				digests[x.image] = ds
			}
		}
		o := api.Container{Name: cut(x.name, 200), Image: cut(x.ref, 512), State: cut(x.state, 40), Project: cut(x.labels[labelProject], 200), Digests: digests[x.image]}
		if _, err := projectOf(x.labels); err != nil {
			o.WhyNot = cut(err.Error(), 300)
		} else {
			o.CanUpdate = true
		}
		list = append(list, o)
	}
	return true, list, nil
}

func cut(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
