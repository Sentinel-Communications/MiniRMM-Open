// Package registry asks container registries which image a tag points to
// now. It asks for the digest only, never downloads an image, and logs in
// to nothing: public images need no account.
package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/imageref"
)

// Known registries: image names come from the hosts, and the server must
// not connect to wherever a host's image names point. The value is another
// host that may give out their tokens.
var Known = map[string]string{
	"docker.io":           "auth.docker.io",
	"ghcr.io":             "",
	"lscr.io":             "ghcr.io",
	"quay.io":             "",
	"gcr.io":              "",
	"registry.k8s.io":     "",
	"mcr.microsoft.com":   "",
	"public.ecr.aws":      "",
	"registry.gitlab.com": "gitlab.com",
	"codeberg.org":        "",
}

var errRedirect = errors.New("refused a redirect to a non-HTTPS address")

// Client asks registries.
type Client struct {
	HTTP *http.Client // tests
	Base func(registry string) string
}

// ErrNotFound: the registry has no such image, or keeps it private.
var ErrNotFound = errors.New("not in the registry, or private")

// ErrNoAnswer: the registry can't be reached.
var ErrNoAnswer = errors.New("no answer")

// ErrLimited: the registry wants fewer requests.
var ErrLimited = errors.New("the registry limits how often it can be asked; trying later")

const accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

// Digest returns the digest the tag points to.
func (c *Client) Digest(ctx context.Context, r imageref.Ref) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	base := "https://" + r.Registry
	if r.Registry == "docker.io" {
		base = "https://registry-1.docker.io"
	}
	if c.Base != nil {
		base = c.Base(r.Registry)
	}
	u := base + "/v2/" + r.Repo + "/manifests/" + r.Tag
	resp, err := c.head(ctx, u, "")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		tok, err := c.token(ctx, r, base, resp.Header.Get("WWW-Authenticate"))
		if err != nil {
			return "", err
		}
		if resp, err = c.head(ctx, u, tok); err != nil {
			return "", err
		}
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return "", ErrNotFound
	case http.StatusTooManyRequests:
		return "", ErrLimited
	default:
		return "", fmt.Errorf("the registry answers %d", resp.StatusCode)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if !imageref.ValidDigest(d) {
		return "", errors.New("the registry doesn't say which image it is")
	}
	return d, nil
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errRedirect
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
}

func (c *Client) head(ctx context.Context, u, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "minirmm-server")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoAnswer, short(err))
	}
	resp.Body.Close()
	return resp, nil
}

var paramRE = regexp.MustCompile(`([a-z]+)="([^"]*)"`)

// token gets an anonymous token to read this one image, from the registry
// itself or the host it is known to use.
func (c *Client) token(ctx context.Context, r imageref.Ref, base, challenge string) (string, error) {
	p := map[string]string{}
	kind, rest, _ := strings.Cut(challenge, " ")
	for _, m := range paramRE.FindAllStringSubmatch(rest, -1) {
		p[m[1]] = m[2]
	}
	if !strings.EqualFold(kind, "bearer") {
		return "", ErrNotFound // it wants a password
	}
	realm, err := url.Parse(p["realm"])
	b, berr := url.Parse(base)
	if err != nil || berr != nil || realm.Scheme != b.Scheme || realm.User != nil || realm.Host != b.Host && (Known[r.Registry] == "" || realm.Host != Known[r.Registry]) {
		return "", errors.New("the registry sends to an unexpected address for its token")
	}
	q := url.Values{"scope": {"repository:" + r.Repo + ":pull"}}
	if s := p["service"]; s != "" {
		q.Set("service", s)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "minirmm-server")
	resp, err := c.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoAnswer, short(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return "", ErrLimited
	case resp.StatusCode/100 == 4:
		return "", ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("the registry's token service answers %d", resp.StatusCode)
	}
	var t struct {
		Token  string `json:"token"`
		Access string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return "", errors.New("the registry's token can't be read")
	}
	if t.Token == "" {
		t.Token = t.Access
	}
	if t.Token == "" || strings.ContainsAny(t.Token, "\r\n") {
		return "", errors.New("the registry gives no token")
	}
	return t.Token, nil
}

func short(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
