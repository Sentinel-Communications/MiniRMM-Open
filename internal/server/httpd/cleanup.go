package httpd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/release"
	"github.com/sentinel-communications/minirmm-open/internal/server/backup"
	"github.com/sentinel-communications/minirmm-open/internal/server/releases"
)

const (
	cleanupKey   = "cleanup" // when the last one was
	cleanupEvery = 24 * time.Hour
	cleanupDelay = 5 * time.Minute // after the start, which has enough to do
	// releasesKept is how many versions of the agent are kept per platform.
	releasesKept = 3
	// graphsKept is how far back the graphs of hosts and devices go.
	graphsKept = 30 * 24 * time.Hour
)

// cleanupWorker deletes old history once a day, and right away what a crash
// left half-written.
func (s *Server) cleanupWorker(ctx context.Context) {
	s.safely("leftover files", s.dropLeftovers)
	for {
		t := time.NewTimer(s.NextCleanUp(ctx, time.Now()))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s.safely("clean-up", func() { s.CleanUpOnce(ctx, time.Now()) })
	}
}

// NextCleanUp is how long to wait for the next clean-up. The first one of a
// server that never had one comes after a day: someone who upgraded has the
// time to read of it and to set how long history is kept.
func (s *Server) NextCleanUp(ctx context.Context, now time.Time) time.Duration {
	raw, err := s.st.GetSetting(ctx, cleanupKey)
	last, perr := time.Parse(time.RFC3339, raw)
	if err != nil || perr != nil || last.After(now) {
		last = now
		if err := s.st.SetSetting(ctx, cleanupKey, now.UTC().Format(time.RFC3339)); err != nil {
			s.log.Error("clean-up", "err", err)
		}
	}
	return max(cleanupDelay, last.Add(cleanupEvery).Sub(now))
}

// dropLeftovers deletes files that a crash left half-written. A backup may
// be running next to the server: only what is older than an hour counts.
func (s *Server) dropLeftovers() {
	before, n := time.Now().Add(-time.Hour), 0
	for _, pattern := range append(backup.Leftovers(s.cfg.BackupDir), releases.Leftovers(s.cfg.DataDir), filepath.Join(s.vulnDir(), vulnTemp+"*")) {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if fi, err := os.Lstat(f); err == nil && fi.Mode().IsRegular() && fi.ModTime().Before(before) && os.Remove(f) == nil {
				n++
			}
		}
	}
	if n > 0 {
		s.log.Info("unfinished files of an earlier run deleted", "files", n)
	}
}

// CleanUpOnce does one clean-up (tests call it).
func (s *Server) CleanUpOnce(ctx context.Context, now time.Time) {
	if err := s.st.SetSetting(ctx, cleanupKey, now.UTC().Format(time.RFC3339)); err != nil {
		s.log.Error("clean-up", "err", err)
	}
	audit := int64(0)
	if s.cfg.AuditDays > 0 {
		audit = now.AddDate(0, 0, -s.cfg.AuditDays).Unix()
	}
	jobs, runs, entries, err := s.st.CleanUp(ctx, now.AddDate(0, 0, -s.cfg.HistoryDays).Unix(), audit)
	if err != nil && ctx.Err() == nil {
		s.log.Error("deleting old history", "err", err)
	}
	old, err := s.dropOldReleases(ctx)
	if err != nil && ctx.Err() == nil {
		s.log.Error("deleting old agent releases", "err", err)
	}
	if jobs+runs+entries > 0 || len(old) > 0 {
		s.log.Info("old history deleted", "jobs", jobs, "runs", runs, "audit_entries", entries, "agent_releases", old)
	}
	if err := s.st.PruneMetrics(ctx, now, graphsKept); err != nil && ctx.Err() == nil {
		s.log.Error("deleting old values of graphs", "err", err)
	}
	s.dropLeftovers()
}

// newerReleases counts the releases for a platform that are newer than
// version and not withdrawn.
func (s *Server) newerReleases(ctx context.Context, platform, version string) (int, error) {
	all, err := s.st.ListReleases(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range all {
		if r.Platform == platform && !r.Withdrawn() && release.Compare(r.Version, version) > 0 {
			n++
		}
	}
	return n, nil
}

// dropOldReleases deletes agent binaries beyond the newest few. A version
// that a rollout or an open job installs stays.
func (s *Server) dropOldReleases(ctx context.Context) (dropped []string, err error) {
	all, err := s.st.ListReleases(ctx) // newest first
	if err != nil {
		return nil, err
	}
	used, err := s.st.VersionsInUse(ctx, typeUpdateAgent)
	if err != nil {
		return nil, err
	}
	if run, err := s.st.ActiveRollout(ctx); err != nil {
		return nil, err
	} else if run != nil {
		ro, err := s.st.GetRollout(ctx, run.ID)
		if err != nil {
			return nil, err
		}
		used = append(used, ro.Version)
	}
	newer := map[string]int{}
	for _, r := range all {
		n := newer[r.Platform]
		if !r.Withdrawn() {
			newer[r.Platform]++
		}
		if n < releasesKept || slices.Contains(used, r.Version) {
			continue
		}
		// The record first: without its file it would be offered in vain.
		if err := s.st.DeleteRelease(ctx, r.Version, r.Platform); err != nil {
			return dropped, err
		}
		dropped = append(dropped, r.Version+" "+r.Platform)
		_ = s.st.Audit(ctx, "system", "release.delete", "", fmt.Sprintf("version=%s platform=%s reason=%d newer ones are kept", r.Version, r.Platform, releasesKept), "")
		if err := releases.Remove(s.cfg.DataDir, r.SHA256); err != nil {
			return dropped, err
		}
	}
	return dropped, nil
}
