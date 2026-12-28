package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Scope names hosts and devices: everything, or some groups, hosts and
// devices.
type Scope struct {
	All     bool     `json:"all,omitempty"`
	Groups  []int64  `json:"groups,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Devices []string `json:"devices,omitempty"`
}

// Empty reports whether it names nothing.
func (c Scope) Empty() bool {
	return !c.All && len(c.Groups) == 0 && len(c.Hosts) == 0 && len(c.Devices) == 0
}

// Maintenance is a time in which alerts about the state of some hosts and
// devices wait: once, or every week.
type Maintenance struct {
	ID         int64
	Name       string
	Scope      Scope
	Start, End time.Time // once
	Days       int       // every week: bit 0 = Sunday; 0 = once
	StartTime  string    // HH:MM
	Minutes    int
	TimeZone   string    // '' = the server's
	SkipUntil  time.Time // every week: ended early, not on before this
	CreatedBy  string
	CreatedAt  time.Time
	Tenant     int64
}

// Weekly reports whether it repeats.
func (m *Maintenance) Weekly() bool { return m.Days != 0 }

const maintenanceColumns = `id, name, scope, start_at, end_at, days, start_time, minutes, time_zone, skip_until, created_by, created_at, tenant_id`

func scanMaintenance(row interface{ Scan(...any) error }) (*Maintenance, error) {
	var m Maintenance
	var scope string
	var start, end, skip, created int64
	if err := row.Scan(&m.ID, &m.Name, &scope, &start, &end, &m.Days, &m.StartTime, &m.Minutes, &m.TimeZone, &skip, &m.CreatedBy, &created, &m.Tenant); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	at := func(sec int64) time.Time {
		if sec == 0 {
			return time.Time{}
		}
		return time.Unix(sec, 0)
	}
	m.Start, m.End, m.SkipUntil, m.CreatedAt = at(start), at(end), at(skip), at(created)
	return &m, json.Unmarshal([]byte(scope), &m.Scope)
}

// ListMaintenance lists every maintenance time, the oldest first.
func (s *Store) ListMaintenance(ctx context.Context) ([]*Maintenance, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Maintenance
	for rows.Next() {
		m, err := scanMaintenance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetMaintenance returns one maintenance time.
func (s *Store) GetMaintenance(ctx context.Context, id int64) (*Maintenance, error) {
	return scanMaintenance(s.db.QueryRowContext(ctx, `SELECT `+maintenanceColumns+` FROM maintenance WHERE id = ?`, id))
}

// SaveMaintenance adds a maintenance time (ID 0) and sets its ID, or
// changes everything but who made it and when.
func (s *Store) SaveMaintenance(ctx context.Context, m *Maintenance) error {
	scope, err := json.Marshal(m.Scope)
	if err != nil {
		return err
	}
	unix := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	if m.ID != 0 {
		res, err := s.db.ExecContext(ctx, `UPDATE maintenance SET name = ?, scope = ?, start_at = ?, end_at = ?, days = ?, start_time = ?, minutes = ?,
			time_zone = ?, skip_until = ? WHERE id = ?`, m.Name, string(scope), unix(m.Start), unix(m.End), m.Days, m.StartTime, m.Minutes, m.TimeZone, unix(m.SkipUntil), m.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now()
	}
	tenant, err := s.newFor(ctx)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO maintenance (tenant_id, name, scope, start_at, end_at, days, start_time, minutes, time_zone, skip_until, created_by, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, tenant, m.Name, string(scope), unix(m.Start), unix(m.End), m.Days, m.StartTime, m.Minutes, m.TimeZone, unix(m.SkipUntil),
		m.CreatedBy, m.CreatedAt.Unix())
	if err != nil {
		return err
	}
	m.Tenant = tenant
	m.ID, err = res.LastInsertId()
	return err
}

// DeleteMaintenance deletes a maintenance time.
func (s *Store) DeleteMaintenance(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM maintenance WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PruneMaintenance deletes the ones that were once and ended before t.
func (s *Store) PruneMaintenance(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM maintenance WHERE days = 0 AND end_at < ?`, before.Unix())
	return err
}
