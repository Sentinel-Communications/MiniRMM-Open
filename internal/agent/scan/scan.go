// Package scan runs package scans and keeps the latest report.
//
// The latest report is saved in <state_dir>/scan.json (0600) before it is
// sent, with a flag for whether the server has confirmed it, so a report is
// never lost to a network error or restart. Milestone 4's patch limits read
// the same file: the agent only upgrades packages its own latest scan lists.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/patcher"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// DefaultInterval is used until the server sends one.
const DefaultInterval = 6 * time.Hour

// Saved is scan.json.
type Saved struct {
	Report   *api.ScanReport `json:"report"`
	Reported bool            `json:"reported"`
	// Stale: an installation went on after this scan.
	Stale bool `json:"stale,omitempty"`
}

// Scanner runs scans one at a time.
type Scanner struct {
	path    string
	detect  func(context.Context) (patcher.Patcher, error)
	mu      sync.Mutex // one scan at a time
	smu     sync.Mutex // guards saved
	saved   *Saved
	nextDue time.Time
	boot    func() time.Time // when the system booted; zero if unknown
}

// New loads scan.json from stateDir if present.
func New(stateDir string, detect func(context.Context) (patcher.Patcher, error)) *Scanner {
	s := &Scanner{path: filepath.Join(stateDir, "scan.json"), detect: detect}
	if b, err := os.ReadFile(s.path); err == nil {
		var sv Saved
		if json.Unmarshal(b, &sv) == nil && sv.Report != nil {
			s.saved = &sv
		}
	}
	return s
}

// Patcher detects this host's package manager.
func (s *Scanner) Patcher(ctx context.Context) (patcher.Patcher, error) { return s.detect(ctx) }

// Latest returns the saved scan, or nil.
func (s *Scanner) Latest() *Saved {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.saved == nil {
		return nil
	}
	c := *s.saved
	return &c
}

// SetBoot sets who knows when the system booted, so a report from before the
// boot counts as stale (see Due).
func (s *Scanner) SetBoot(when func() time.Time) {
	s.smu.Lock()
	s.boot = when
	s.smu.Unlock()
}

// StaleSinceBoot reports whether the saved report was taken before the
// current boot: its reboot flag, kernel and services may no longer be true.
func (s *Scanner) StaleSinceBoot() bool {
	s.smu.Lock()
	defer s.smu.Unlock()
	return s.staleSinceBoot()
}

func (s *Scanner) staleSinceBoot() bool {
	// Asked each time: by a clock that was set back since the agent started,
	// the system booted earlier than it seemed to then.
	return s.saved != nil && s.boot != nil && s.saved.Report.ScannedAt.Before(s.boot())
}

// MarkStale records that the saved report is out of date: an installation
// is still running.
func (s *Scanner) MarkStale() error {
	sv := s.Latest()
	if sv == nil {
		return nil
	}
	sv.Stale = true
	return s.save(sv)
}

// Stale reports whether MarkStale was called since the last scan.
func (s *Scanner) Stale() bool {
	sv := s.Latest()
	return sv != nil && sv.Stale
}

// Due reports whether a scheduled scan should run: never scanned, the last
// scan was taken before the system booted (so a reboot flag clears soon
// after the reboot), the last scan is older than interval (with a
// per-cycle jitter of ±10% picked by the caller through jitter), or it is
// from the future, because the clock was set back. After one scan the report
// postdates the boot, so the boot check fires once.
func (s *Scanner) Due(now time.Time, interval time.Duration, jitter func(time.Duration) time.Duration) bool {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.saved == nil || s.staleSinceBoot() || s.saved.Report.ScannedAt.After(now.Add(time.Minute)) {
		return true
	}
	if s.nextDue.IsZero() {
		s.nextDue = s.saved.Report.ScannedAt.Add(jitter(interval))
	}
	return !now.Before(s.nextDue)
}

// Run scans now and saves the report (not yet reported). jobID is set for
// scan jobs.
func (s *Scanner) Run(ctx context.Context, jobID string) (*api.ScanReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var r *api.ScanReport
	p, err := s.detect(ctx)
	if err != nil {
		r = &api.ScanReport{Manager: "none", ScannedAt: time.Now().UTC(), Error: err.Error(), Packages: []api.PackageUpdate{}}
	} else {
		if f, ok := p.(interface{ Fresh() }); ok && jobID != "" {
			f.Fresh()
		}
		r = patcher.Scan(ctx, p)
	}
	r.JobID = jobID
	if err := s.save(&Saved{Report: r}); err != nil {
		return r, err
	}
	return r, nil
}

// MarkReported records that the server confirmed the report scanned at t.
func (s *Scanner) MarkReported(t time.Time) error {
	s.smu.Lock()
	sv := s.saved
	s.smu.Unlock()
	if sv == nil || !sv.Report.ScannedAt.Equal(t) {
		return nil // a newer scan replaced it; that one still needs sending
	}
	c := *sv
	c.Reported = true
	return s.save(&c)
}

func (s *Scanner) save(sv *Saved) error {
	b, err := json.Marshal(sv)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.smu.Lock()
	s.saved = sv
	s.nextDue = time.Time{}
	s.smu.Unlock()
	return nil
}

// Summary is the one-line text for a scan job's output.
func Summary(r *api.ScanReport) string {
	if r.Error != "" {
		return fmt.Sprintf("scan failed (%s): %s", r.Manager, r.Error)
	}
	pend, sec := r.Counts()
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d pending", r.Manager, pend)
	if r.SecurityKnown {
		fmt.Fprintf(&b, ", %d security", sec)
	} else {
		b.WriteString(" (security status not available)")
	}
	if n := countAction(r, api.ActionRemove); n > 0 {
		fmt.Fprintf(&b, ", %d removals in the simulated upgrade", n)
	}
	if len(r.Held) > 0 {
		fmt.Fprintf(&b, ", %d held", len(r.Held))
	}
	if n := r.Programs(); n > 0 {
		fmt.Fprintf(&b, ", %d other programs with an update", n)
	}
	if r.RebootRequired {
		b.WriteString("; reboot required: " + strings.Join(r.RebootReasons, "; "))
	}
	if r.RefreshWarnings != "" {
		b.WriteString("\nrefresh warnings:\n" + r.RefreshWarnings)
	}
	return b.String()
}

func countAction(r *api.ScanReport, action string) int {
	n := 0
	for _, p := range r.Packages {
		if p.Action == action {
			n++
		}
	}
	return n
}

// ErrNoReport is returned by Pending when there is nothing to send.
var ErrNoReport = errors.New("no unreported scan")

// Pending returns the saved report if the server has not confirmed it.
func (s *Scanner) Pending() (*api.ScanReport, error) {
	sv := s.Latest()
	if sv == nil || sv.Reported {
		return nil, ErrNoReport
	}
	return sv.Report, nil
}
