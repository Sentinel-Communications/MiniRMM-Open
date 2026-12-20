package httpd

// Server upgrades from the dashboard. The server runs as the unprivileged,
// sandboxed minirmm user and can't replace itself. An admin's request, with
// an authenticator code, is only a version number written to
// <data_dir>/upgrade-request. Root's minirmm-upgrade.path unit sees it and
// runs the copy of install-server.sh the last install left, which treats
// the request as untrusted: it downloads that release from GitHub, checks
// its signature against the keys built into the script, refuses anything
// not newer than the installed server, takes a backup and upgrades. Its
// progress goes to UpgradeStatusDir, which only root writes.

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/release"
)

// UpgradeStatusDir is where the root side reports; it exists only where
// install-server.sh set upgrades from the dashboard up. Tests move it.
var UpgradeStatusDir = "/var/lib/minirmm-upgrade"

type upgradeStatus struct {
	State   string // running, ok, failed
	Version string
	Message string
	Time    time.Time
}

type serverUpgrade struct {
	Current   string
	Latest    string // newest installable release on GitHub at the last check
	Newer     bool
	Available bool   // the root side is set up here
	Pending   string // asked for, not picked up yet
	Status    *upgradeStatus
}

func (s *Server) upgradeRequestPath() string { return filepath.Join(s.cfg.DataDir, "upgrade-request") }

func readUpgradeStatus() *upgradeStatus {
	f, err := os.Open(filepath.Join(UpgradeStatusDir, "status"))
	if err != nil {
		return nil
	}
	defer f.Close()
	st := &upgradeStatus{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "state":
			st.State = v
		case "version":
			st.Version = v
		case "message":
			st.Message = v
		case "time":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				st.Time = time.Unix(n, 0)
			}
		}
	}
	if st.State == "" {
		return nil
	}
	return st
}

func (s *Server) serverUpgrade(ctx context.Context) serverUpgrade {
	u := serverUpgrade{Current: Version, Status: readUpgradeStatus()}
	if g, err := s.githubSettings(ctx); err == nil && g.Enabled {
		u.Latest = g.ServerLatest
	}
	u.Newer = u.Latest != "" && release.Compare(u.Latest, Version) > 0
	if fi, err := os.Stat(UpgradeStatusDir); err == nil && fi.IsDir() {
		u.Available = true
	}
	if b, err := os.ReadFile(s.upgradeRequestPath()); err == nil {
		u.Pending = strings.TrimSpace(string(b))
	}
	return u
}

// handleUpgradeServer: POST /updates/server (version, code).
func (s *Server) handleUpgradeServer(w http.ResponseWriter, r *http.Request) {
	ctx, si := r.Context(), sessionFrom(r)
	u := s.serverUpgrade(ctx)
	v := strings.TrimSpace(r.PostFormValue("version"))
	switch {
	case !u.Available:
		redirectFlash(w, r, "/updates", "Upgrades from the dashboard aren't set up on this server: run install-server.sh from a release once.")
		return
	case !u.Newer || v != u.Latest:
		redirectFlash(w, r, "/updates", "Nothing to upgrade to: check GitHub again.")
		return
	case u.Pending != "":
		redirectFlash(w, r, "/updates", "An upgrade to "+u.Pending+" is already waiting to start.")
		return
	case u.Status != nil && u.Status.State == "running" && time.Since(u.Status.Time) < 30*time.Minute:
		redirectFlash(w, r, "/updates", "An upgrade is running.")
		return
	}
	if problem, err := s.freshCode(r); err != nil {
		s.pageError(w, r, err)
		return
	} else if problem != "" {
		_ = s.st.Audit(ctx, si.Username, "server.upgrade.refused", "", "version="+v+" wrong code", remoteIP(r))
		redirectFlash(w, r, "/updates", problem)
		return
	}
	if err := writeRequest(s.upgradeRequestPath(), v); err != nil {
		s.pageError(w, r, err)
		return
	}
	_ = s.st.Audit(ctx, si.Username, "server.upgrade.request", "", fmt.Sprintf("from=%s to=%s", Version, v), remoteIP(r))
	s.log.Info("server upgrade asked for", "user", si.Username, "version", v)
	redirectFlash(w, r, "/updates", "Upgrade to "+v+" asked for. The server takes a backup and restarts within a few minutes; reload this page afterwards.")
}

// writeRequest replaces the request in one step, so the root side never
// reads half of it.
func writeRequest(p, v string) error {
	tmp := p + ".new"
	if err := os.WriteFile(tmp, []byte(v+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
