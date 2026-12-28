package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Device is something monitored by ping and SNMP, without an agent.
type Device struct {
	ID        string
	Name      string
	Address   string // IP address or DNS name
	Kind      string // monitor.Kind*
	Enabled   bool
	Config    DeviceConfig
	State     string // JSON, see package httpd
	CreatedAt time.Time
	Tenant    int64
}

// DeviceConfig says what is checked and what raises an alert.
type DeviceConfig struct {
	IntervalSec int  `json:"interval_sec"`
	DownAfter   int  `json:"down_after"` // failed checks in a row
	Ping        bool `json:"ping"`
	SNMP        bool `json:"snmp"`

	Port    int    `json:"port,omitempty"`
	Version string `json:"version,omitempty"` // 2c, 3
	// Sealed with secret.key.
	Community string `json:"community_sealed,omitempty"`
	User      string `json:"user,omitempty"`
	AuthProto string `json:"auth_proto,omitempty"` // '' = none
	AuthPass  string `json:"auth_sealed,omitempty"`
	PrivProto string `json:"priv_proto,omitempty"` // '' = none
	PrivPass  string `json:"priv_sealed,omitempty"`

	// Limits; 0 = no alert.
	MaxRTT     int `json:"max_rtt_ms,omitempty"`
	MaxCPU     int `json:"max_cpu,omitempty"`
	MaxMem     int `json:"max_mem,omitempty"`
	MaxDisk    int `json:"max_disk,omitempty"`
	MinBattery int `json:"min_battery,omitempty"`
	MinSupply  int `json:"min_supply,omitempty"`

	Ports []string    `json:"ports,omitempty"` // watched ports, by name
	OIDs  []CustomOID `json:"oids,omitempty"`

	// A website or certificate (monitor.KindWeb).
	URL      string `json:"url,omitempty"`
	Status   int    `json:"status,omitempty"` // expected; 0 = 200 to 399
	Text     string `json:"text,omitempty"`
	CertDays int    `json:"cert_days,omitempty"` // alert when it expires within; 0 = never
	AnyCert  bool   `json:"any_cert,omitempty"`  // no alert for one browsers refuse

	// Behind is what can only be reached through this device; nil: nothing.
	Behind *Scope `json:"behind,omitempty"`
}

// CustomOID is a value the admin chose to read.
type CustomOID struct {
	Name  string  `json:"name"`
	OID   string  `json:"oid"`
	Unit  string  `json:"unit,omitempty"`
	Scale float64 `json:"scale,omitempty"` // the value is multiplied by it; 0 = 1
	Op    string  `json:"op,omitempty"`    // alert when value Op Limit: > < = !=; '' = never
	Limit float64 `json:"limit,omitempty"`
}

const deviceColumns = `id, name, address, kind, enabled, config, state, created_at, tenant_id`

func scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var cfg string
	var created int64
	if err := row.Scan(&d.ID, &d.Name, &d.Address, &d.Kind, &d.Enabled, &cfg, &d.State, &created, &d.Tenant); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	d.CreatedAt = time.Unix(created, 0)
	return &d, json.Unmarshal([]byte(cfg), &d.Config)
}

// ListDevices lists devices by name.
func (s *Store) ListDevices(ctx context.Context) ([]*Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deviceColumns+` FROM devices ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DueDevices lists the devices whose check is due (up to slack early), the
// longest overdue first: those that answered the last time, or those that
// didn't.
func (s *Store) DueDevices(ctx context.Context, failing bool, now time.Time, slack time.Duration) ([]string, error) {
	// A clock set back must not stop the checks.
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM (
			SELECT id, checked_at, checked_at + json_extract(config, '$.interval_sec') AS due FROM devices WHERE enabled = 1 AND failing = ?)
		WHERE due <= ? OR checked_at > ? ORDER BY due, id`, failing, now.Add(slack).Unix(), now.Add(time.Minute).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// GetDevice returns one device.
func (s *Store) GetDevice(ctx context.Context, id string) (*Device, error) {
	return scanDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceColumns+` FROM devices WHERE id = ?`, id))
}

// SaveDevice adds a device, or changes everything but its state.
func (s *Store) SaveDevice(ctx context.Context, d *Device) error {
	cfg, err := json.Marshal(d.Config)
	if err != nil {
		return err
	}
	var tenant int64
	if err := s.db.QueryRowContext(ctx, `SELECT tenant_id FROM devices WHERE id = ?`, d.ID).Scan(&tenant); errors.Is(err, sql.ErrNoRows) {
		tenant, err = s.newFor(ctx)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO devices (tenant_id, id, name, address, kind, enabled, config, created_at) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, address = excluded.address, kind = excluded.kind,
		enabled = excluded.enabled, config = excluded.config`,
		tenant, d.ID, d.Name, d.Address, d.Kind, d.Enabled, string(cfg), time.Now().Unix())
	return err
}

// DeleteDevice deletes a device with its history.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	if err := s.mine(ctx, "devices", id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id); err != nil {
		return err
	}
	s.live.forget(id)
	return tx.Commit()
}

// SaveDeviceCheck stores a check's state and adds its values to the
// history. failing: the device didn't answer. A device deleted meanwhile
// gives ErrNotFound.
func (s *Store) SaveDeviceCheck(ctx context.Context, id, state string, failing bool, at time.Time, metrics map[string]float64) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE devices SET state = ?, failing = ?, checked_at = ? WHERE id = ?`, state, failing, at.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.live.mu.Lock()
	defer s.live.mu.Unlock()
	s.live.addSums(deviceHistory, id, at, metrics)
	return nil
}

// DeviceMetrics returns a device's history since a time by metric, oldest
// first, with points joined to cover step each (at least 15 minutes).
func (s *Store) DeviceMetrics(ctx context.Context, id string, since time.Time, step time.Duration) (map[string][]MetricPoint, error) {
	return deviceHistory.points(ctx, s, id, since, step)
}

// DeviceAverages returns one metric's average over a time by device: of all
// of them, or of one (id).
func (s *Store) DeviceAverages(ctx context.Context, id, metric string, now time.Time, over time.Duration) (map[string]float64, error) {
	var visible map[string]bool // nil: all
	if a, err := s.db.access(ctx); err != nil {
		return nil, err
	} else if !a.all {
		visible = map[string]bool{}
		l, err := s.ListDevices(ctx)
		if err != nil {
			return nil, err
		}
		for _, d := range l {
			visible[d.ID] = true
		}
	}
	step := coarseStep
	if over <= 24*time.Hour {
		step = fineStep
	}
	since := now.Add(-over).Unix()
	sums := map[string]*sum{}
	add := func(id string, n int64, total float64) {
		if sums[id] == nil {
			sums[id] = &sum{}
		}
		sums[id].add(n, total, 0)
	}
	s.live.mu.Lock()
	for owner, list := range s.live.sums[deviceHistory] {
		if visible != nil && !visible[owner] {
			continue
		}
		for _, x := range list {
			if v := x.by[metric]; v != nil && x.at >= since && (id == "" || id == owner) {
				add(owner, v.n, v.total)
			}
		}
	}
	s.live.mu.Unlock()
	// CROSS JOIN: device by device, each a look at one stretch of the table.
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, sum(m.n), sum(m.total) FROM devices d CROSS JOIN device_metrics m
		ON m.device_id = d.id AND m.step = ?1 AND m.at >= ?2 AND m.metric = ?3 WHERE ?4 IN ('', d.id) GROUP BY d.id`, int64(step/time.Second), since, metric, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int64
		var total float64
		if err := rows.Scan(&id, &n, &total); err != nil {
			return nil, err
		}
		add(id, n, total)
	}
	out := map[string]float64{}
	for id, v := range sums {
		out[id] = v.total / float64(v.n)
	}
	return out, rows.Err()
}
