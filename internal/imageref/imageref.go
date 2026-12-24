// Package imageref reads container image names the way Docker does.
package imageref

import (
	"errors"
	"regexp"
	"strings"
)

// Ref is an image name with its defaults filled in.
type Ref struct {
	Registry string // docker.io, ghcr.io, registry.lan:5000
	Repo     string // library/nginx
	Tag      string // "" when only a digest is given
	Digest   string // sha256:… when pinned to one
}

var (
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?(:[0-9]{1,5})?$`)
	repoRE   = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidDigest reports whether s is a sha256 digest.
func ValidDigest(s string) bool { return digestRE.MatchString(s) }

// ValidHost reports whether s is a registry's host name, with an optional
// port.
func ValidHost(s string) bool { return hostRE.MatchString(s) }

var errRef = errors.New("not an image name")

// Parse reads a name such as nginx, ghcr.io/a/b:1.2 or a/b@sha256:….
func Parse(s string) (Ref, error) {
	var r Ref
	if len(s) > 512 {
		return r, errRef
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s, r.Digest = s[:i], s[i+1:]
		if !ValidDigest(r.Digest) {
			return r, errRef
		}
	}
	// A first part with a dot or port, or "localhost", is a registry.
	r.Registry = "docker.io"
	if first, rest, ok := strings.Cut(s, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry, s = strings.ToLower(first), rest
	}
	if r.Registry == "index.docker.io" || r.Registry == "registry-1.docker.io" {
		r.Registry = "docker.io"
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s, r.Tag = s[:i], s[i+1:]
		if !tagRE.MatchString(r.Tag) {
			return r, errRef
		}
	}
	if r.Registry == "docker.io" && !strings.Contains(s, "/") {
		s = "library/" + s
	}
	r.Repo = s
	if len(s) > 255 || !repoRE.MatchString(s) || !ValidHost(r.Registry) {
		return r, errRef
	}
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}

// String is the full name.
func (r Ref) String() string {
	s := r.Registry + "/" + r.Repo
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
