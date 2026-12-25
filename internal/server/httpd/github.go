package httpd

// Milestone 9: opt-in release fetch from GitHub. Once a day the server
// lists the project's latest releases and imports agent builds it does not
// have yet. Every build goes through the same intake as an upload: its
// signature is checked against the release key before it is stored, so
// GitHub (or anyone in between) can offer nothing the key did not sign.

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

	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const githubKey = "updates.github"

type githubSettings struct {
	Enabled   bool      `json:"enabled"`
	Repo      string    `json:"repo"` // owner/name
	API       string    `json:"api"`  // https://api.github.com
	CheckedAt time.Time `json:"checked_at"`
	Result    string    `json:"result"`
	Failed    bool      `json:"failed"`
	// ServerLatest is the newest server release seen on the last check
	// that can be installed from the dashboard (it has a signed
	// SHA256SUMS and its install-server.sh).
	ServerLatest string `json:"server_latest,omitempty"`
}

var (
	githubEvery = 24 * time.Hour
	repoRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	// Size caps for downloads: an agent binary, a manifest, a signature.
	maxAgentBinary = int64(100 << 20)
	maxSmallAsset  = int64(64 << 10)
)

func (s *Server) githubSettings(ctx context.Context) (githubSettings, error) {
	g := githubSettings{API: "https://api.github.com"}
	raw, err := s.st.GetSetting(ctx, githubKey)
	if errors.Is(err, store.ErrNotFound) {
		return g, nil
	} else if err != nil {
		return g, err
	}
	err = json.Unmarshal([]byte(raw), &g)
	if g.API == "" {
		g.API = "https://api.github.com"
	}
	return g, err
}

func (s *Server) saveGitHub(ctx context.Context, g githubSettings) error {
	b, _ := json.Marshal(g)
	return s.st.SetSetting(ctx, githubKey, string(b))
}

// SetGitHubClient replaces the HTTP client for GitHub (tests).
func (s *Server) SetGitHubClient(c *http.Client) { s.ghClient = c }

func (s *Server) githubClient() *http.Client {
	if s.ghClient != nil {
		return s.ghClient
	}
	return &http.Client{Timeout: 5 * time.Minute, CheckRedirect: httpsRedirectsOnly}
}

// httpsRedirectsOnly keeps release downloads on HTTPS: GitHub redirects
// asset downloads to its CDN, and a redirect to plain HTTP is refused.
func httpsRedirectsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect to a non-HTTPS URL: %s", req.URL.Redacted())
	}
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	return nil
}

// githubWorker checks once a day, when turned on.
func (s *Server) githubWorker(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		s.safely("github fetch", func() {
			if g, err := s.githubSettings(ctx); err == nil && g.Enabled && time.Since(g.CheckedAt) >= githubEvery {
				s.FetchGitHub(ctx)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type ghRelease struct {
	TagName    string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"browser_download_url"`
}

// FetchGitHub checks the project's releases now and records the result.
func (s *Server) FetchGitHub(ctx context.Context) (string, error) {
	if !s.ghRun.TryLock() {
		return "", errors.New("a check is already running")
	}
	defer s.ghRun.Unlock()
	g, err := s.githubSettings(ctx)
	if err != nil {
		return "", err
	}
	if !repoRE.MatchString(g.Repo) {
		return "", errors.New("set the GitHub repository (owner/name) first")
	}
	msg, ferr := s.fetchGitHub(ctx, &g)
	if ferr != nil {
		msg = ferr.Error()
		s.log.Warn("GitHub release check failed", "err", ferr)
	} else {
		s.log.Info("GitHub release check", "result", msg)
	}
	// That took a while. An admin may have changed the settings: only what
	// the check found out is saved, and only if it was about the same
	// repository.
	s.ghMu.Lock()
	defer s.ghMu.Unlock()
	cur, err := s.githubSettings(ctx)
	if err != nil {
		return "", err
	}
	if cur.Repo == g.Repo && cur.API == g.API {
		cur.CheckedAt, cur.Result, cur.Failed, cur.ServerLatest = time.Now(), msg, ferr != nil, g.ServerLatest
		if err := s.saveGitHub(ctx, cur); err != nil {
			return "", err
		}
	}
	return msg, ferr
}

func (s *Server) fetchGitHub(ctx context.Context, g *githubSettings) (string, error) {
	if s.cfg.ReleasePubKey == "" {
		return "", errors.New("no release key: set release_pubkey in server.yaml")
	}
	u := strings.TrimRight(g.API, "/") + "/repos/" + g.Repo + "/releases?per_page=5"
	var rels []ghRelease
	if err := s.ghGet(ctx, u, 1<<20, func(r io.Reader) error { return json.NewDecoder(r).Decode(&rels) }); err != nil {
		return "", err
	}
	var added, already []string
	g.ServerLatest = ""
	for _, rel := range rels {
		if rel.Draft || rel.Prerelease {
			continue
		}
		assets := map[string]ghAsset{}
		for _, a := range rel.Assets {
			assets[a.Name] = a
		}
		if v := strings.TrimPrefix(rel.TagName, "v"); serverInstallable(v, assets) && release.Compare(v, g.ServerLatest) > 0 {
			g.ServerLatest = v
		}
		for _, pl := range release.Platforms {
			// Older ones would only be deleted again (cleanup.go).
			if n, err := s.newerReleases(ctx, pl, strings.TrimPrefix(rel.TagName, "v")); err != nil {
				return "", err
			} else if n >= releasesKept {
				continue
			}
			base := release.BinaryName(pl)
			bin, okB := assets[base]
			man, okM := assets[base+".manifest.json"]
			sig, okS := assets[base+".sig"]
			if !okB || !okM || !okS {
				continue
			}
			if bin.Size > maxAgentBinary {
				return "", fmt.Errorf("%s %s: %d bytes is too big for an agent binary", rel.TagName, bin.Name, bin.Size)
			}
			manB, err := s.ghBytes(ctx, man.URL, maxSmallAsset)
			if err != nil {
				return "", err
			}
			sigB, err := s.ghBytes(ctx, sig.URL, maxSmallAsset)
			if err != nil {
				return "", err
			}
			if known, err := releases.Known(ctx, s.st, string(s.cfg.ReleasePubKey), manB, sigB); err != nil {
				return "", fmt.Errorf("%s %s: %w", rel.TagName, pl, err)
			} else if known {
				already = append(already, rel.TagName+" "+pl)
				continue
			}
			var r *store.Release
			err = s.ghGet(ctx, bin.URL, maxAgentBinary, func(body io.Reader) error {
				var ierr error
				r, ierr = releases.Intake(ctx, s.st, s.cfg.DataDir, string(s.cfg.ReleasePubKey), body, manB, sigB, "github")
				return ierr
			})
			if errors.Is(err, store.ErrExists) {
				already = append(already, rel.TagName+" "+pl)
				continue
			}
			if err != nil {
				return "", fmt.Errorf("%s %s: %w", rel.TagName, pl, err)
			}
			added = append(added, r.Version+" "+r.Platform)
			_ = s.st.Audit(ctx, "system", "release.import", "", fmt.Sprintf("version=%s platform=%s source=github repo=%s", r.Version, r.Platform, g.Repo), "")
		}
	}
	server := ""
	if g.ServerLatest != "" && release.Compare(g.ServerLatest, Version) > 0 {
		server = "; server " + g.ServerLatest + " is available"
	}
	if len(added) == 0 {
		return fmt.Sprintf("nothing new (%d release%s checked)", len(rels), plural(len(rels))) + server, nil
	}
	return "imported " + strings.Join(added, ", ") + server, nil
}

// serverInstallable: a plain release version with what an upgrade from the
// dashboard downloads.
func serverInstallable(v string, assets map[string]ghAsset) bool {
	if !releaseVersion.MatchString(v) || strings.Contains(v, "-") {
		return false
	}
	for _, n := range []string{"SHA256SUMS", "SHA256SUMS.sig", "install-server.sh"} {
		if _, ok := assets[n]; !ok {
			return false
		}
	}
	_, a := assets["minirmm-server-linux-amd64"]
	_, b := assets["minirmm-server-linux-arm64"]
	return a || b
}

func (s *Server) ghBytes(ctx context.Context, u string, limit int64) ([]byte, error) {
	var b []byte
	err := s.ghGet(ctx, u, limit, func(r io.Reader) error {
		var err error
		b, err = io.ReadAll(r)
		return err
	})
	return b, err
}

// ghGet fetches over HTTPS only, with a size cap.
func (s *Server) ghGet(ctx context.Context, u string, limit int64, read func(io.Reader) error) error {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" {
		return fmt.Errorf("refusing a non-HTTPS URL: %s", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json, application/octet-stream")
	req.Header.Set("User-Agent", "minirmm-server")
	resp, err := s.githubClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", pu.Path, resp.Status)
	}
	lr := &io.LimitedReader{R: resp.Body, N: limit + 1}
	if err := read(lr); err != nil {
		return err
	}
	if lr.N <= 0 {
		return fmt.Errorf("GET %s: more than %d bytes", pu.Path, limit)
	}
	return nil
}

// handleSaveGitHub: POST /updates/github (settings, or check=1 to check now).
func (s *Server) handleSaveGitHub(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := sessionFrom(r).Username
	if r.PostFormValue("check") == "1" {
		// New agents may take minutes to download. The check goes on when
		// the page can't wait any longer.
		answer := make(chan string, 1)
		ip := remoteIP(r)
		go s.safely("github fetch", func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
			defer cancel()
			msg, err := s.FetchGitHub(ctx)
			_ = s.st.Audit(ctx, user, "updates.github.check", "", fmt.Sprintf("ok=%t", err == nil), ip)
			if err != nil {
				answer <- "GitHub check failed: " + err.Error()
				return
			}
			answer <- "GitHub: " + msg + "."
		})
		select {
		case msg := <-answer:
			redirectFlash(w, r, "/updates", msg)
		case <-time.After(answerWithin):
			redirectFlash(w, r, "/updates", "The check is still running, probably downloading new agents. Its result shows on this page.")
		}
		return
	}
	s.ghMu.Lock()
	defer s.ghMu.Unlock()
	g, err := s.githubSettings(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if repo := strings.TrimSpace(r.PostFormValue("repo")); repo != g.Repo {
		g.CheckedAt, g.Result, g.Failed, g.ServerLatest = time.Time{}, "", false, "" // another project's
	}
	g.Enabled = r.PostFormValue("enabled") == "1"
	g.Repo = strings.TrimSpace(r.PostFormValue("repo"))
	if g.Repo != "" && !repoRE.MatchString(g.Repo) {
		redirectFlash(w, r, "/updates", "Not saved: the repository is owner/name, like Sentinel-Communications/MiniRMM-Open.")
		return
	}
	if g.Enabled && g.Repo == "" {
		redirectFlash(w, r, "/updates", "Not saved: name the repository to fetch from.")
		return
	}
	if err := s.saveGitHub(ctx, g); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, user, "updates.github", "", fmt.Sprintf("enabled=%t repo=%s", g.Enabled, g.Repo), remoteIP(r))
	redirectFlash(w, r, "/updates", "GitHub release fetch saved.")
}
