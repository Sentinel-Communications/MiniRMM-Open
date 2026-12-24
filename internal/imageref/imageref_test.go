package imageref

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"nginx": "docker.io/library/nginx:latest", "nginx:1.27": "docker.io/library/nginx:1.27", "linuxserver/plex": "docker.io/linuxserver/plex:latest",
		"docker.io/library/nginx": "docker.io/library/nginx:latest", "index.docker.io/a/b:c": "docker.io/a/b:c", "ghcr.io/a/b/c:v1.2": "ghcr.io/a/b/c:v1.2",
		"registry.lan:5000/app": "registry.lan:5000/app:latest", "localhost/app:x": "localhost/app:x",
		"nginx@" + d: "docker.io/library/nginx@" + d, "a/b:1@" + d: "docker.io/a/b:1@" + d,
		"": "", "sha256:" + strings.Repeat("ab", 32): "docker.io/library/sha256:" + strings.Repeat("ab", 32), "../x": "", "a b": "", "ghcr.io/../../x": "", "a/b:": "", "a@b": "",
		"evil.com:80@x/y": "", "ghcr.io/a/b?x=1": "", "UPPER/x": "", "ghcr.io/a/b:t/../..": "",
	} {
		r, err := Parse(in)
		if (err != nil) != (want == "") || err == nil && r.String() != want {
			t.Errorf("%q: %q %v, want %q", in, r.String(), err, want)
		}
	}
}
