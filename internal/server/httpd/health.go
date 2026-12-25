package httpd

// Milestone 16: host health. Limits on disks, memory and load, failed
// services and disk health, with alerts and an all-clear, and history.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

const healthSettingKey = "health"

// healthConfig is Settings → Host health.
type healthConfig struct {
	Enabled    bool    `json:"enabled"`
	DiskPct    int     `json:"disk_pct"`     // 0: off
	MemPct     int     `json:"mem_pct"`      // 0: off
	LoadPerCPU float64 `json:"load_per_cpu"` // 0: off
	SustainMin int     `json:"sustain_min"`  // memory and load must stay over for this long
	Services   bool    `json:"services"`
	SMART      bool    `json:"smart"`
}

func defaultHealthConfig() healthConfig {
	return healthConfig{Enabled: true, DiskPct: 90, MemPct: 95, LoadPerCPU: 2, SustainMin: 15, Services: true, SMART: true}
}

func (s *Server) healthSettings(ctx context.Context) (healthConfig, error) {
	c := defaultHealthConfig()
	raw, err := s.st.GetSetting(ctx, healthSettingKey)
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal([]byte(raw), &c)
}

// serviceAfter: a service must stay failed this long (restarts at boot).
var serviceAfter = 5 * time.Minute

// hostProblem is a problem found on a host; key is section:name.
type hostProblem struct {
	Key   string        `json:"key"`
	Text  string        `json:"text"`
	Wait  time.Duration `json:"-"` // how long it must last before an alert
	Since time.Time     `json:"since"`
	// Raised: an alert went out; Alert is its ID.
	Raised bool  `json:"raised,omitempty"`
	Alert  int64 `json:"alert,omitempty"`
}

// findHostProblems compares a host's latest facts with the limits. h is
// nil for agents before 0.16: their main disk and memory still count.
func findHostProblems(a *store.Agent, h *store.Health, c healthConfig) []hostProblem {
	var out []hostProblem
	add := func(key string, wait time.Duration, format string, v ...any) {
		out = append(out, hostProblem{Key: key, Wait: wait, Text: fmt.Sprintf(format, v...)})
	}
	sustain := time.Duration(c.SustainMin) * time.Minute
	disks := []api.DiskUse{{Mount: "/", TotalKB: a.DiskTotalKB, AvailKB: a.DiskAvailKB}}
	if a.OSID == "windows" {
		disks[0].Mount = "C:"
	}
	if h != nil && len(h.Disks) > 0 {
		disks = h.Disks
	}
	if c.DiskPct > 0 {
		for _, d := range disks {
			if p := usedPct(d.TotalKB, d.AvailKB); d.TotalKB > 0 && p >= c.DiskPct {
				add("disk:"+d.Mount, 0, "disk %s is %d%% full (limit %d%%), %s free", d.Mount, p, c.DiskPct, kib(d.AvailKB))
			}
		}
	}
	if p := usedPct(a.MemTotalKB, a.MemAvailKB); c.MemPct > 0 && a.MemTotalKB > 0 && p >= c.MemPct {
		add("mem:", sustain, "memory is %d%% used (limit %d%%)", p, c.MemPct)
	}
	// Containers see the host's load average, and Windows has none.
	if h != nil && h.CPUs > 0 && c.LoadPerCPU > 0 && !a.Container && a.OSID != "windows" {
		if lim := c.LoadPerCPU * float64(h.CPUs); a.Load5 >= lim {
			add("load:", sustain, "load is %.1f over 5 minutes on %d CPUs (limit %.1f)", a.Load5, h.CPUs, lim)
		}
	}
	if h != nil && c.Services && h.ServicesKnown {
		for _, f := range h.Failed {
			if !slices.Contains(a.HealthIgnore, f) {
				add("svc:"+f, serviceAfter, "service %s failed", f)
			}
		}
	}
	if h != nil && c.SMART && h.SMART != nil {
		for _, d := range h.SMART.Disks {
			name := d.Device
			if d.Model != "" {
				name += " (" + d.Model + ")"
			}
			id := d.Serial
			if id == "" {
				id = d.Device
			}
			switch {
			case !d.Passed:
				add("smart:"+id, 0, "disk %s fails its SMART self-assessment", name)
			case d.Pending > 0:
				add("smart:"+id, 0, "disk %s has %d sectors waiting to be reallocated", name, d.Pending)
			case d.MediaErrors > 0:
				add("smart:"+id, 0, "disk %s reports %d media errors", name, d.MediaErrors)
			case d.WearPct >= 90:
				add("smart:"+id, 0, "disk %s is %d%% worn", name, d.WearPct)
			}
		}
	}
	return out
}

func usedPct(total, avail int64) int {
	if total <= 0 {
		return 0
	}
	return int((total - avail) * 100 / total)
}

// kib formats KiB as a size.
func kib(k int64) string {
	b := float64(k) * 1024
	for _, u := range []string{"B", "KiB", "MiB", "GiB", "TiB"} {
		if b < 1024 || u == "TiB" {
			if u == "B" {
				return fmt.Sprintf("%.0f %s", b, u)
			}
			return fmt.Sprintf("%.1f %s", b, u)
		}
		b /= 1024
	}
	return ""
}

func healthStateKey(agentID string) string { return "health:" + agentID }

// hostProblems returns a host's remembered problems.
func hostProblems(states map[string]store.AlertState, agentID string) []hostProblem {
	var p []hostProblem
	if st, ok := states[healthStateKey(agentID)]; ok {
		_ = json.Unmarshal([]byte(st.Value), &p)
	}
	return p
}

// checkHealth raises and ends host health alerts. Hosts that are offline
// are left as they are: nothing new is known about them.
func (s *Server) checkHealth(ctx context.Context, now time.Time, agents []*store.Agent, states map[string]store.AlertState) error {
	c, err := s.healthSettings(ctx)
	if err != nil {
		return err
	}
	all, err := s.st.ListHealth(ctx)
	if err != nil {
		return err
	}
	for _, a := range agents {
		key := healthStateKey(a.ID)
		old := hostProblems(states, a.ID)
		_, had := states[key]
		if a.Revoked() || !c.Enabled {
			for _, p := range old {
				if p.Alert != 0 && p.Raised {
					if _, err := s.st.ClearAlert(ctx, p.Alert, "no longer checked"); err != nil {
						return err
					}
				}
			}
			if had {
				if err := s.st.DeleteAlertState(ctx, key); err != nil {
					return err
				}
			}
			continue
		}
		if a.LastSeen.IsZero() || now.Sub(a.LastSeen) > s.cfg.OfflineAfter() || a.FactsUpdatedAt.IsZero() {
			continue
		}
		found := findHostProblems(a, all[a.ID], c)
		next, err := s.updateHostProblems(ctx, now, a, old, found)
		if err != nil {
			return err
		}
		switch {
		case len(next) == 0 && had:
			err = s.st.DeleteAlertState(ctx, key)
		case len(next) > 0:
			b, _ := json.Marshal(next)
			if st, ok := states[key]; !ok || st.Value != string(b) {
				err = s.st.SetAlertState(ctx, key, string(b), next[0].Since)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) updateHostProblems(ctx context.Context, now time.Time, a *store.Agent, old, found []hostProblem) ([]hostProblem, error) {
	name, path := hostLabel(a), "/hosts/"+a.ID
	prev := map[string]hostProblem{}
	for _, p := range old {
		prev[p.Key] = p
	}
	var keep []hostProblem
	for _, p := range found {
		if o, ok := prev[p.Key]; ok {
			p.Since, p.Raised, p.Alert = o.Since, o.Raised, o.Alert
			delete(prev, p.Key)
		} else {
			p.Since = now
		}
		if !p.Raised && now.Sub(p.Since) >= p.Wait {
			// Many at once say no more than a few and one that points here.
			if n := s.hostAlerts.Count(a.ID); n > alertsPerHost {
				if n == alertsPerHost+1 {
					if err := s.raiseAt(ctx, alertIn{Type: alertHostHealth, Key: a.ID + ":more", AgentID: a.ID, Path: path,
						Title: name + ": more problems than can be sent one by one",
						Body:  fmt.Sprintf("%s has %d problems now. After %d alerts in an hour, the others are only on its page.", name, len(found), alertsPerHost)}, now); err != nil {
						return nil, err
					}
				}
				keep = append(keep, p)
				continue
			}
			id, err := s.raiseID(ctx, now, alertIn{Type: alertHostHealth, Key: a.ID + ":" + p.Key, AgentID: a.ID, Path: path,
				Title: name + ": " + p.Text, Body: fmt.Sprintf("%s: %s.", name, p.Text)})
			if err != nil {
				return nil, err
			}
			p.Raised, p.Alert = true, id
		}
		keep = append(keep, p)
	}
	for _, p := range old {
		if _, gone := prev[p.Key]; !gone || !p.Raised {
			continue
		}
		if err := s.endAlert(ctx, now, p.Alert, alertIn{Type: alertHostHealthOK, Key: a.ID + ":" + p.Key, AgentID: a.ID, Path: path,
			Title: name + ": resolved: " + p.Text,
			Body:  fmt.Sprintf("%s: no longer the case after %s: %s.", name, now.Sub(p.Since).Round(time.Minute), p.Text)}); err != nil {
			return nil, err
		}
	}
	return keep, nil
}

// text says the limits in a line, for pages.
func (c healthConfig) text() string {
	if !c.Enabled {
		return "Host health alerts are off."
	}
	var parts []string
	if c.DiskPct > 0 {
		parts = append(parts, fmt.Sprintf("disks %d%%", c.DiskPct))
	}
	if c.MemPct > 0 {
		parts = append(parts, fmt.Sprintf("memory %d%%", c.MemPct))
	}
	if c.LoadPerCPU > 0 {
		parts = append(parts, fmt.Sprintf("load %.1f per CPU", c.LoadPerCPU))
	}
	return "Limits: " + strings.Join(parts, ", ") + "."
}
