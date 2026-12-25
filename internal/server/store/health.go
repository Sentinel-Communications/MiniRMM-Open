package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Health is a host's latest health facts (milestone 16).
type Health struct {
	AgentID       string
	CPUs          int
	Disks         []api.DiskUse
	ServicesKnown bool
	Failed        []string
	SMART         *api.SMARTReport
	Protection    *api.Protection // Windows
	UpdatedAt     time.Time
}

// pct is how full: used of total, in percent; 0 when unknown.
func pct(total, avail int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(total-avail) * 100 / float64(total)
}

const maxFailed = 50

// maxName is the longest name (a mount, disk model, service) kept from an
// agent's report.
const maxName = 200

func nonNilDisks(d []api.DiskUse) []api.DiskUse {
	if d == nil {
		return []api.DiskUse{}
	}
	return d
}

const healthSelect = `SELECT agent_id, cpus, disks, services_known, failed, smart, protection, updated_at FROM agent_health`

// scanHealth reads a row, or takes what waits in memory if that is newer.
func scanHealth(sc interface{ Scan(...any) error }, newer func(id string) waiting) (*Health, error) {
	var h Health
	var disks, failed, smart, protection string
	var known int
	var at int64
	if err := sc.Scan(&h.AgentID, &h.CPUs, &disks, &known, &failed, &smart, &protection, &at); err != nil {
		return nil, err
	}
	if n := newer(h.AgentID).health(h.AgentID, at); n != nil {
		return n, nil
	}
	h.ServicesKnown, h.UpdatedAt = known != 0, time.Unix(at, 0)
	_ = json.Unmarshal([]byte(disks), &h.Disks)
	_ = json.Unmarshal([]byte(failed), &h.Failed)
	if smart != "" {
		h.SMART = &api.SMARTReport{}
		if json.Unmarshal([]byte(smart), h.SMART) != nil {
			h.SMART = nil
		}
	}
	if protection != "" {
		h.Protection = &api.Protection{}
		if json.Unmarshal([]byte(protection), h.Protection) != nil {
			h.Protection = nil
		}
	}
	return &h, nil
}

// GetHealth returns a host's health facts; ErrNotFound when its agent
// doesn't report them.
func (s *Store) GetHealth(ctx context.Context, agentID string) (*Health, error) {
	newer := s.live.one(agentID)
	h, err := scanHealth(s.db.QueryRowContext(ctx, healthSelect+` WHERE agent_id = ?`, agentID), func(string) waiting { return newer })
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return h, err
}

// ListHealth returns every host's health facts by agent ID.
func (s *Store) ListHealth(ctx context.Context) (map[string]*Health, error) {
	newer := s.live.all()
	rows, err := s.db.QueryContext(ctx, healthSelect)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Health{}
	for rows.Next() {
		h, err := scanHealth(rows, func(id string) waiting { return newer[id] })
		if err != nil {
			return nil, err
		}
		out[h.AgentID] = h
	}
	return out, rows.Err()
}

// AgentMetrics returns a host's history like DeviceMetrics.
func (s *Store) AgentMetrics(ctx context.Context, id string, since time.Time, step time.Duration) (map[string][]MetricPoint, error) {
	return hostHistory.points(ctx, s, id, since, step)
}

// SetHealthIgnore sets the failed services not to alert on for a host.
func (s *Store) SetHealthIgnore(ctx context.Context, agentID string, names []string) error {
	var clean []string
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n != "" && len(n) <= 200 && !seen[n] && len(clean) < maxFailed {
			seen[n] = true
			clean = append(clean, n)
		}
	}
	b, _ := json.Marshal(nonNil(clean))
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET health_ignore = ? WHERE id = ?`, string(b), agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
