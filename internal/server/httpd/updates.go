package httpd

// Agent self-update, the manual part of milestone 9 brought forward:
// signed releases, update-agent jobs for one host or many, the Agent
// updates page. No canary or automatic rollout yet.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/policy"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const typeUpdateAgent = "update-agent"

// maxReleaseUpload caps an upload form (binary, manifest, signature).
const maxReleaseUpload = 160 << 20

func agentPlatform(a *store.Agent) string {
	arch := a.Arch
	if arch == "" {
		arch = "amd64"
	}
	if a.OSID == "windows" {
		return "windows/" + arch
	}
	return "linux/" + arch
}

// updateParams picks the release an update-agent job installs on a host,
// or says why there is none.
//
// With upTo, newer releases are ignored: a rollout installs only what its
// canary ran, whatever is imported meanwhile.
func (s *Server) updateParams(ctx context.Context, a *store.Agent, upTo string) (map[string]string, string, error) {
	if !release.Valid(a.AgentVersion) {
		return nil, fmt.Sprintf("agent %s predates self-update; re-run the install one-liner on the host once", a.AgentVersion), nil
	}
	plat := agentPlatform(a)
	rel, err := s.st.LatestReleaseUpTo(ctx, plat, upTo)
	if err != nil {
		return nil, "", err
	}
	if rel == nil {
		return nil, "no release for " + plat + " has been imported (Agent updates page)", nil
	}
	if release.Compare(rel.Version, a.AgentVersion) <= 0 {
		return nil, fmt.Sprintf("already on %s (latest release %s)", a.AgentVersion, rel.Version), nil
	}
	if busy, err := s.st.InActiveRun(ctx, a.ID); err != nil {
		return nil, "", err
	} else if busy {
		return nil, "it is in a running patch run; update it after the run", nil
	}
	if a.Role == api.RolePVENode {
		if why, err := s.nodeHeld(ctx, a.ID); err != nil {
			return nil, "", err
		} else if why != "" {
			return nil, why + "; update node agents after it", nil
		}
	}
	return map[string]string{api.ParamVersion: rel.Version, api.ParamPlatform: plat}, "", nil
}

// nodeHeld says what a node agent has to wait for before it updates, or "":
// a node update of its cluster, or a run that patches guests there.
func (s *Server) nodeHeld(ctx context.Context, agentID string) (string, error) {
	cluster, err := s.st.NodeCluster(ctx, agentID)
	if err != nil {
		return "", err
	}
	if r, err := s.st.ActiveRolling(ctx, cluster, true); err != nil {
		return "", err
	} else if r != nil {
		return "a rolling node update is running", nil
	}
	id, err := s.st.GuestRunBusy(ctx, cluster)
	if err != nil || id == "" {
		return "", err
	}
	return "guest patch run " + id + " is patching hosts", nil
}

// handleAgentUpdate: POST /api/agent/update. Serves the binary of a
// release, only for an open update-agent job of this agent asking for
// exactly that release. FROZEN (see api.UpdateRequest).
func (s *Server) handleAgentUpdate(w http.ResponseWriter, r *http.Request) {
	a := agentFrom(r.Context())
	var req api.UpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request body", "")
		return
	}
	ctx := r.Context()
	j, err := s.st.GetJob(ctx, req.JobID)
	if err != nil || j.AgentID != a.ID || j.Type != typeUpdateAgent || !j.Open() ||
		j.Params[api.ParamVersion] != req.Version || j.Params[api.ParamPlatform] != req.Platform {
		agentError(w, http.StatusForbidden, "no open update-agent job for this agent and release", "")
		return
	}
	rel, err := s.st.GetRelease(ctx, req.Version, req.Platform)
	if errors.Is(err, store.ErrNotFound) || (err == nil && rel.Withdrawn()) {
		agentError(w, http.StatusGone, "release "+req.Version+" "+req.Platform+" is not available (withdrawn or deleted)", "")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	f, err := os.Open(releases.Path(s.cfg.DataDir, rel.SHA256))
	if err != nil {
		s.internalError(w, fmt.Errorf("release binary %s %s: %w", rel.Version, rel.Platform, err))
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() != rel.Size {
		s.internalError(w, fmt.Errorf("release binary %s %s is damaged on the server (size differs from its manifest)", rel.Version, rel.Platform))
		return
	}
	h, size := w.Header(), rel.Size
	// Compressed it is less than half the size: agents before 0.21 give up
	// after 60 seconds, and every agent downloads it. They all ask for gzip
	// and unpack it (net/http does); the signed checksum is of the binary.
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		if gz, n, err := releases.Compressed(s.cfg.DataDir, rel.SHA256); err != nil {
			s.log.Warn("compressing a release binary; sending it as it is", "version", rel.Version, "platform", rel.Platform, "err", err)
		} else {
			defer gz.Close()
			f, size = gz, n
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set(api.HeaderUpdateManifest, base64.StdEncoding.EncodeToString(rel.Manifest))
	h.Set(api.HeaderUpdateSignature, strings.TrimSpace(rel.Signature))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(downloadTo(w), f); err != nil {
		s.log.Warn("agent update download interrupted", "agent", a.ID, "err", err)
		return
	}
	s.log.Info("agent update downloaded", "agent", a.ID, "version", rel.Version, "platform", rel.Platform)
}

// --- Agent updates page ---

type releaseRow struct {
	Version   string
	Platforms []*store.Release
	Withdrawn bool
}

type versionCount struct {
	Version  string
	Agents   int
	Outdated bool
	Old      bool // predates self-update
}

func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rels, err := s.st.ListReleases(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	var rows []*releaseRow
	for _, rel := range rels {
		if len(rows) == 0 || rows[len(rows)-1].Version != rel.Version {
			rows = append(rows, &releaseRow{Version: rel.Version, Withdrawn: true})
		}
		row := rows[len(rows)-1]
		row.Platforms = append(row.Platforms, rel)
		if !rel.Withdrawn() {
			row.Withdrawn = false
		}
	}
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	latest := map[string]string{}
	for _, p := range release.Platforms {
		if rel, _ := s.st.LatestRelease(ctx, p); rel != nil {
			latest[p] = rel.Version
		}
	}
	counts := map[string]*versionCount{}
	outdated := 0
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		vc := counts[a.AgentVersion]
		if vc == nil {
			vc = &versionCount{Version: a.AgentVersion, Old: !release.Valid(a.AgentVersion)}
			counts[a.AgentVersion] = vc
		}
		vc.Agents++
		if l := latest[agentPlatform(a)]; l != "" && release.Valid(a.AgentVersion) && release.Compare(l, a.AgentVersion) > 0 {
			vc.Outdated = true
			outdated++
		}
	}
	var versions []*versionCount
	for _, vc := range counts {
		versions = append(versions, vc)
	}
	sort.Slice(versions, func(i, j int) bool { return release.Compare(versions[i].Version, versions[j].Version) > 0 })
	pol, err := s.updatePolicy(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	groups, _ := s.st.ListGroups(ctx)
	active, _ := s.st.ActiveRollout(ctx)
	sp := pol.asSchedule()
	var days []day
	for i, n := range policy.DayNames {
		days = append(days, day{Bit: 1 << i, Name: n, On: pol.Days&(1<<i) != 0})
	}
	next, _ := policy.NextSlot(sp, time.Now())
	gh, _ := s.githubSettings(ctx)
	pg := s.basePage(r, "updates")
	pg.Flash = r.URL.Query().Get("flash")
	s.ui.Render(w, http.StatusOK, "updates", "", struct {
		page
		Releases []*releaseRow
		Versions []*versionCount
		Outdated int
		KeySet   bool
		Pol      updatePolicy
		Days     []day
		Groups   []store.Group
		Active   *store.Run
		Next     time.Time
		GitHub   githubSettings
		Server   serverUpgrade
	}{pg, rows, versions, outdated, s.cfg.ReleasePubKey != "", pol, days, groups, active, next, gh, s.serverUpgrade(ctx)})
}

// handleUploadRelease: POST /updates/upload (multipart: binary, manifest,
// signature).
func (s *Server) handleUploadRelease(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	file := func(name string) ([]byte, io.ReadCloser, error) {
		f, _, err := r.FormFile(name)
		if err != nil {
			return nil, nil, fmt.Errorf("choose the %s file", name)
		}
		if name == "binary" {
			return nil, f, nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 64<<10))
		return b, nil, err
	}
	man, _, err1 := file("manifest")
	sig, _, err2 := file("signature")
	_, bin, err3 := file("binary")
	if err := errors.Join(err1, err2, err3); err != nil {
		if bin != nil {
			bin.Close()
		}
		redirectFlash(w, r, "/updates", "Not imported: "+strings.ReplaceAll(err.Error(), "\n", "; ")+".")
		return
	}
	defer bin.Close()
	user := sessionFrom(r).Username
	rel, err := releases.Intake(ctx, s.st, s.cfg.DataDir, string(s.cfg.ReleasePubKey), bin, man, sig, user)
	if errors.Is(err, store.ErrExists) {
		redirectFlash(w, r, "/updates", fmt.Sprintf("%s %s was already imported.", rel.Version, rel.Platform))
		return
	} else if err != nil {
		redirectFlash(w, r, "/updates", "Not imported: "+err.Error()+".")
		return
	}
	_ = s.st.Audit(ctx, user, "release.import", "", fmt.Sprintf("version=%s platform=%s sha256=%s", rel.Version, rel.Platform, rel.SHA256), remoteIP(r))
	redirectFlash(w, r, "/updates", fmt.Sprintf("Imported %s %s; the signature checks out.", rel.Version, rel.Platform))
}

func (s *Server) handleWithdrawRelease(w http.ResponseWriter, r *http.Request) {
	v := r.PathValue("version")
	n, err := s.st.WithdrawRelease(r.Context(), v)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	if n == 0 {
		redirectFlash(w, r, "/updates", "Nothing to withdraw for "+v+".")
		return
	}
	_ = s.st.Audit(r.Context(), sessionFrom(r).Username, "release.withdraw", "", "version="+v, remoteIP(r))
	redirectFlash(w, r, "/updates", "Withdrew "+v+": it is no longer offered, and agents with an update job for it get a refusal.")
}

// handleUpdateAll: POST /updates/all queues update-agent on every
// outdated agent.
func (s *Server) handleUpdateAll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	agents, err := s.st.ListAgents(ctx)
	if err != nil {
		s.pageError(w, r, err)
		return
	}
	act, _ := findAction(typeUpdateAgent)
	user, ip := sessionFrom(r).Username, remoteIP(r)
	queued := 0
	skipped := map[string]int{}
	for _, a := range agents {
		if a.Revoked() {
			continue
		}
		_, refusal, err := s.queueAction(ctx, a, act, user, ip)
		if err != nil {
			s.pageError(w, r, err)
			return
		}
		if refusal != "" {
			if !strings.HasPrefix(refusal, "already on") {
				skipped[shortRefusal(refusal)]++
			}
			continue
		}
		queued++
	}
	msg := fmt.Sprintf("Queued agent updates on %d host%s.", queued, plural(queued))
	keys := make([]string, 0, len(skipped))
	for k := range skipped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		msg += fmt.Sprintf(" Skipped %d: %s.", skipped[k], k)
	}
	redirectFlash(w, r, "/updates", msg)
}

// shortRefusal groups per-host refusals that differ only in a version.
func shortRefusal(s string) string {
	if strings.Contains(s, "predates self-update") {
		return "predate self-update; re-run the install one-liner on them once"
	}
	return s
}
