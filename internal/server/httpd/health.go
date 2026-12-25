package httpd

// Milestone 16: host health. Limits on disks, memory and load, failed
// services and disk health, with alerts and an all-clear, and history.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
	// Windows (0.22).
	Antivirus  bool `json:"antivirus"`
	Suspended  bool `json:"suspended"`  // BitLocker
	Encryption bool `json:"encryption"` // the Windows drive has to have it
}

func defaultHealthConfig() healthConfig {
	return healthConfig{Enabled: true, DiskPct: 90, MemPct: 95, LoadPerCPU: 2, SustainMin: 15, Services: true, SMART: true,
		Antivirus: true, Suspended: true}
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
// nil for agents before 0.16: their main disk and memory still count. old
// are the problems it had: what can't be looked at now isn't solved.
func findHostProblems(a *store.Agent, h *store.Health, c healthConfig, old []hostProblem, now time.Time) []hostProblem {
	var out []hostProblem
	add := func(key string, wait time.Duration, format string, v ...any) {
		out = append(out, hostProblem{Key: key, Wait: wait, Text: fmt.Sprintf(format, v...)})
	}
	keep := func(section string) {
		for _, p := range old {
			if strings.HasPrefix(p.Key, section) && !slices.ContainsFunc(out, func(q hostProblem) bool { return q.Key == p.Key }) {
				p.Wait = math.MaxInt64 // no new alert
				out = append(out, p)
			}
		}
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
	if h != nil && h.Protection != nil {
		if c.Antivirus && !ignores(a, ignoreAntivirus) {
			findAntivirusProblems(h.Protection, now, add, keep)
		}
		if (c.Suspended || c.Encryption) && !ignores(a, ignoreBitLocker) {
			findDriveProblems(h.Protection, c, add, keep)
		}
	}
	return out
}

// What a host can ignore besides failed services, by these names.
const (
	ignoreAntivirus = "antivirus"
	ignoreBitLocker = "bitlocker"
)

func ignores(a *store.Agent, what string) bool {
	return slices.ContainsFunc(a.HealthIgnore, func(n string) bool { return strings.EqualFold(n, what) })
}

const (
	// The agent looks again after 10 minutes when something is wrong: at a
	// restart, or while Defender works on something, it soon isn't.
	protectionAfter = 15 * time.Minute
	oldDefinitions  = 7 * 24 * time.Hour
	// A machine that was off for some time gets its definitions first.
	definitionsAfter = 4 * time.Hour
	// A check that doesn't work is a problem of its own, if it lasts.
	unreadAfter = 24 * time.Hour
)

type addProblem func(key string, wait time.Duration, format string, v ...any)

func findAntivirusProblems(p *api.Protection, now time.Time, add addProblem, keep func(section string)) {
	if why := cmp.Or(p.Error, p.DefenderError); p.Error != "" || why != "" && p.Other() == nil {
		add("av:unread", unreadAfter, "its antivirus can't be checked (%s)", strings.TrimRight(why, " ."))
		keep("av:")
		return
	}
	d := p.Defender
	ok, known := p.Guarded()
	switch {
	case ok || !known:
	case d == nil || d.Passive:
		text := "no antivirus program is on"
		if len(p.Others) > 0 {
			text += " (" + p.Others[0].Name + " is off)"
		}
		add("av:off", protectionAfter, "%s", text)
	case d.On:
		add("av:off", protectionAfter, "Microsoft Defender doesn't check files as they are used: its real-time protection is off")
	case !p.OthersKnown:
		add("av:off", protectionAfter, "Microsoft Defender is off, and Windows doesn't know whether another antivirus program is on")
	default:
		add("av:off", protectionAfter, "Microsoft Defender is off, and there is no other antivirus program")
	}
	if ok && d != nil && d.On && !d.Passive && !d.DefinitionsAt.IsZero() && now.Sub(d.DefinitionsAt) > oldDefinitions {
		add("av:old", definitionsAfter, "Microsoft Defender's definitions are old, from %s", d.DefinitionsAt.Local().Format(time.DateOnly))
	}
	for _, o := range p.Others {
		if o.On && !o.Current {
			add("av:old:"+o.Name, 24*time.Hour, "the definitions of %s are out of date", o.Name)
		}
	}
	if d != nil && d.ThreatsError != "" {
		keep("av:threat")
	} else if d != nil && len(d.Threats) > 0 {
		names := strings.Join(d.Threats[:min(3, len(d.Threats))], ", ")
		if n := len(d.Threats) - 3; n > 0 {
			names += fmt.Sprintf(" and %d more", n)
		}
		add("av:threat", protectionAfter, "Microsoft Defender found something it hasn't removed: %s", names)
	}
}

func findDriveProblems(p *api.Protection, c healthConfig, add addProblem, keep func(section string)) {
	if why := cmp.Or(p.Error, p.DrivesError); why != "" {
		if c.Encryption {
			add("crypt:unread", unreadAfter, "whether the Windows drive is encrypted can't be checked (%s)", strings.TrimRight(why, " ."))
		}
		keep("crypt:")
		return
	}
	if c.Encryption && !p.DrivesKnown {
		add("crypt:none", protectionAfter, "the Windows drive isn't encrypted: BitLocker isn't installed")
	}
	for _, d := range p.Drives {
		switch {
		case d.State == api.DriveSuspended:
			if c.Suspended || c.Encryption && d.System {
				add("crypt:"+d.Drive, 24*time.Hour, "BitLocker is suspended on drive %s (encrypted, but its key is open to anyone)", d.Drive)
			}
		case !c.Encryption || !d.System:
		case d.State == api.DriveWaiting:
			add("crypt:"+d.Drive, protectionAfter, "BitLocker was never activated on drive %s (encrypted, but its key is open to anyone)", d.Drive)
		case d.State == api.DriveOff || d.State == api.DriveDecrypting:
			add("crypt:"+d.Drive, protectionAfter, "the Windows drive %s isn't encrypted", d.Drive)
		}
	}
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
func (s *Server) checkHealth(ctx context.Context, now time.Time, agents []*store.Agent, states map[string]store.AlertState, look func() (*view, error)) error {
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
		found := findHostProblems(a, all[a.ID], c, old, now)
		next, err := s.updateHostProblems(ctx, now, a, old, found, look)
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

func (s *Server) updateHostProblems(ctx context.Context, now time.Time, a *store.Agent, old, found []hostProblem, look func() (*view, error)) ([]hostProblem, error) {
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
			if v, err := look(); err != nil {
				return nil, err
			} else if v.maintenance(thing{ID: a.ID}) != nil {
				keep = append(keep, p) // told afterwards, if it still is one
				continue
			}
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
