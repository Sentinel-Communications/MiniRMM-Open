package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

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

// clipTo cuts s to at most n bytes, on a character boundary.
func clipTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// saveHealthTx keeps the health facts of agents that report them (0.16 and
// later) and adds load, memory and disks to the history.
func saveHealthTx(ctx context.Context, tx *sql.Tx, agentID string, f api.Facts, now time.Time) error {
	if f.CPUs == 0 && f.Disks == nil {
		return nil // an older agent
	}
	// Every name here becomes stored text, and each mount a graph of its
	// own: keep them short, so a misbehaving agent can't fill the database.
	var disks []api.DiskUse
	for _, d := range f.Disks {
		if len(disks) == 32 {
			break
		}
		if d.Mount == "" || len(d.Mount) > maxName {
			continue
		}
		d.FS = clipTo(d.FS, 32)
		disks = append(disks, d)
	}
	failed := f.FailedServices
	if len(failed) > maxFailed {
		failed = failed[:maxFailed]
	}
	failed = slices.Clone(failed)
	for i := range failed {
		failed[i] = clipTo(failed[i], maxName)
	}
	db, _ := json.Marshal(nonNilDisks(disks))
	fb, _ := json.Marshal(nonNil(failed))
	smart := ""
	if f.SMART != nil {
		sm := *f.SMART
		sm.Disks = slices.Clone(sm.Disks[:min(len(sm.Disks), 32)])
		sm.Error = clipTo(sm.Error, 500)
		for i := range sm.Disks {
			d := &sm.Disks[i]
			d.Device, d.Model, d.Serial, d.Note = clipTo(d.Device, maxName), clipTo(d.Model, maxName), clipTo(d.Serial, maxName), clipTo(d.Note, 500)
		}
		b, _ := json.Marshal(sm)
		smart = string(b)
	}
	known := 0
	if f.ServicesKnown {
		known = 1
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_health (agent_id, cpus, disks, services_known, failed, smart, updated_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET cpus = excluded.cpus, disks = excluded.disks, services_known = excluded.services_known,
		failed = excluded.failed, smart = excluded.smart, updated_at = excluded.updated_at`,
		agentID, f.CPUs, string(db), known, string(fb), smart, now.Unix()); err != nil {
		return err
	}
	m := map[string]float64{}
	if f.MemTotalKB > 0 {
		m["mem"] = pct(f.MemTotalKB, f.MemAvailKB)
	}
	if f.OSID != "windows" {
		m["load"] = f.Load1
	}
	for _, d := range disks {
		if d.TotalKB > 0 {
			m["disk:"+d.Mount] = pct(d.TotalKB, d.AvailKB)
		}
	}
	bucket := now.Truncate(metricBucket).Unix()
	for k, v := range m {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_metrics (agent_id, metric, at, n, total, peak) VALUES (?,?,?,1,?,?)
			ON CONFLICT(agent_id, metric, at) DO UPDATE SET n = n + 1, total = total + excluded.total, peak = max(peak, excluded.peak)`,
			agentID, k, bucket, v, v); err != nil {
			return err
		}
	}
	return nil
}

func nonNilDisks(d []api.DiskUse) []api.DiskUse {
	if d == nil {
		return []api.DiskUse{}
	}
	return d
}

const healthSelect = `SELECT agent_id, cpus, disks, services_known, failed, smart, updated_at FROM agent_health`

func scanHealth(sc interface{ Scan(...any) error }) (*Health, error) {
	var h Health
	var disks, failed, smart string
	var known int
	var at int64
	if err := sc.Scan(&h.AgentID, &h.CPUs, &disks, &known, &failed, &smart, &at); err != nil {
		return nil, err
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
	return &h, nil
}

// GetHealth returns a host's health facts; ErrNotFound when its agent
// doesn't report them.
func (s *Store) GetHealth(ctx context.Context, agentID string) (*Health, error) {
	h, err := scanHealth(s.db.QueryRowContext(ctx, healthSelect+` WHERE agent_id = ?`, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return h, err
}

// ListHealth returns every host's health facts by agent ID.
func (s *Store) ListHealth(ctx context.Context) (map[string]*Health, error) {
	rows, err := s.db.QueryContext(ctx, healthSelect)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Health{}
	for rows.Next() {
		h, err := scanHealth(rows)
		if err != nil {
			return nil, err
		}
		out[h.AgentID] = h
	}
	return out, rows.Err()
}

// AgentMetrics returns a host's history like DeviceMetrics.
func (s *Store) AgentMetrics(ctx context.Context, id string, since time.Time, step time.Duration) (map[string][]MetricPoint, error) {
	sec := int64(max(step, metricBucket) / time.Second)
	rows, err := s.db.QueryContext(ctx, `SELECT metric, (at / ?) * ? AS t, sum(total) / sum(n), max(peak) FROM agent_metrics
		WHERE agent_id = ? AND at >= ? GROUP BY metric, t ORDER BY metric, t`, sec, sec, id, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]MetricPoint{}
	for rows.Next() {
		var m string
		var t int64
		var p MetricPoint
		if err := rows.Scan(&m, &t, &p.Avg, &p.Peak); err != nil {
			return nil, err
		}
		p.At = time.Unix(t, 0)
		out[m] = append(out[m], p)
	}
	return out, rows.Err()
}

// AgentAverages returns each host's average of one metric since a time.
func (s *Store) AgentAverages(ctx context.Context, metric string, since time.Time) (map[string]float64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT agent_id, sum(total) / sum(n) FROM agent_metrics WHERE metric = ? AND at >= ? GROUP BY agent_id`,
		metric, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]float64{}
	for rows.Next() {
		var id string
		var v float64
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

// PruneAgentMetrics deletes host history before t.
func (s *Store) PruneAgentMetrics(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM agent_metrics WHERE at < ?`, before.Unix())
	return err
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
