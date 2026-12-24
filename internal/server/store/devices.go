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

const deviceColumns = `id, name, address, kind, enabled, config, state, created_at`

func scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var cfg string
	var created int64
	if err := row.Scan(&d.ID, &d.Name, &d.Address, &d.Kind, &d.Enabled, &cfg, &d.State, &created); err != nil {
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
	_, err = s.db.ExecContext(ctx, `INSERT INTO devices (id, name, address, kind, enabled, config, created_at) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, address = excluded.address, kind = excluded.kind,
		enabled = excluded.enabled, config = excluded.config`,
		d.ID, d.Name, d.Address, d.Kind, d.Enabled, string(cfg), time.Now().Unix())
	return err
}

// DeleteDevice deletes a device with its history.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id)
	return err
}

// metricBucket is how much time one history point covers.
const metricBucket = 15 * time.Minute

// SaveDeviceCheck stores a check's state and adds its values to the
// history. A device deleted meanwhile gives ErrNotFound.
func (s *Store) SaveDeviceCheck(ctx context.Context, id, state string, at time.Time, metrics map[string]float64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE devices SET state = ? WHERE id = ?`, state, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	bucket := at.Truncate(metricBucket).Unix()
	for m, v := range metrics {
		if _, err := tx.ExecContext(ctx, `INSERT INTO device_metrics (device_id, metric, at, n, total, peak) VALUES (?,?,?,1,?,?)
			ON CONFLICT(device_id, metric, at) DO UPDATE SET n = n + 1, total = total + excluded.total, peak = max(peak, excluded.peak)`,
			id, m, bucket, v, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MetricPoint is one point of a graph.
type MetricPoint struct {
	At        time.Time
	Avg, Peak float64
}

// DeviceMetrics returns a device's history since a time by metric, oldest
// first, with points joined to cover step each (at least 15 minutes).
func (s *Store) DeviceMetrics(ctx context.Context, id string, since time.Time, step time.Duration) (map[string][]MetricPoint, error) {
	sec := int64(max(step, metricBucket) / time.Second)
	rows, err := s.db.QueryContext(ctx, `SELECT metric, (at / ?) * ? AS t, sum(total) / sum(n), max(peak) FROM device_metrics
		WHERE device_id = ? AND at >= ? GROUP BY metric, t ORDER BY metric, t`, sec, sec, id, since.Unix())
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

// DeviceAverages returns one metric's average since a time by device.
func (s *Store) DeviceAverages(ctx context.Context, metric string, since time.Time) (map[string]float64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, sum(total) / sum(n) FROM device_metrics WHERE metric = ? AND at >= ? GROUP BY device_id`,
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

// PruneDeviceMetrics deletes history before t.
func (s *Store) PruneDeviceMetrics(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_metrics WHERE at < ?`, before.Unix())
	return err
}
