package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Alert states.
const (
	AlertPending = "pending" // waiting to be sent (grouping delay, quiet hours, retry)
	AlertSent    = "sent"    // every channel it was routed to accepted it
	AlertFailed  = "failed"  // at least one channel gave up
	AlertLogged  = "logged"  // no rule routed it to a channel: history only
	AlertCleared = "cleared" // dropped before sending (the condition ended)
)

// Per-channel delivery states.
const (
	DeliveryPending = "pending"
	DeliverySent    = "sent"
	DeliveryFailed  = "failed"
)

// Alert is one message, or one group of repeats.
type Alert struct {
	ID       int64
	Tenant   int64 // 0: about the server itself; of a new one, also if its host, group or device says it
	Type     string
	Key      string
	AgentID  string
	Title    string
	Body     string
	HTML     string
	Priority string
	URL      string
	State    string
	Count    int
	GroupID  int64 // 0: none
	// Deliveries is the state per channel ID (DeliveryPending, ...).
	Deliveries map[string]string
	Attempts   int
	LastError  string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DueAt      time.Time
	SentAt     time.Time
}

const alertColumns = `id, type, key, coalesce(agent_id, ''), title, body, html, priority, url, state, count,
	coalesce(group_id, 0), deliveries, attempts, last_error, created_at, updated_at, due_at, sent_at, coalesce(tenant_id, 0)`

func scanAlert(row interface{ Scan(...any) error }) (*Alert, error) {
	var a Alert
	var created, updated, due int64
	var sent sql.NullInt64
	var deliveries string
	if err := row.Scan(&a.ID, &a.Type, &a.Key, &a.AgentID, &a.Title, &a.Body, &a.HTML, &a.Priority, &a.URL, &a.State, &a.Count,
		&a.GroupID, &deliveries, &a.Attempts, &a.LastError, &created, &updated, &due, &sent, &a.Tenant); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	a.Deliveries = map[string]string{}
	_ = json.Unmarshal([]byte(deliveries), &a.Deliveries)
	a.CreatedAt, a.UpdatedAt, a.DueAt = time.Unix(created, 0), time.Unix(updated, 0), time.Unix(due, 0)
	a.SentAt = fromUnix(sent)
	return &a, nil
}

// InsertAlert stores a new alert and sets its ID. It belongs to the tenant
// of its host, group or device, which starts its key.
func (s *Store) InsertAlert(ctx context.Context, a *Alert) error {
	var agent any
	if a.AgentID != "" {
		agent = a.AgentID
	}
	if a.Count == 0 {
		a.Count = 1
	}
	var group any
	if a.GroupID > 0 {
		group = a.GroupID
	}
	dl, err := deliveriesJSON(a.Deliveries)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts (tenant_id, type, key, agent_id, title, body, html, priority, url, state, count, group_id, deliveries,
		attempts, last_error, created_at, updated_at, due_at) VALUES (coalesce(nullif(?1, 0), (SELECT tenant_id FROM agents WHERE id = ?4), (SELECT tenant_id FROM groups WHERE id = ?12),
			(SELECT tenant_id FROM devices WHERE id = CASE instr(?3, ':') WHEN 0 THEN ?3 ELSE substr(?3, 1, instr(?3, ':') - 1) END)),
		?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,0,'',?14,?15,?16)`,
		a.Tenant, a.Type, a.Key, agent, a.Title, a.Body, a.HTML, a.Priority, a.URL, a.State, a.Count, group, dl,
		a.CreatedAt.Unix(), a.CreatedAt.Unix(), a.DueAt.Unix())
	if err != nil {
		return err
	}
	a.ID, err = res.LastInsertId()
	return err
}

// LatestAlert returns the newest alert of a type for a key.
func (s *Store) LatestAlert(ctx context.Context, typ, key string) (*Alert, error) {
	return scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertColumns+` FROM alerts WHERE type = ? AND key = ? ORDER BY id DESC LIMIT 1`, typ, key))
}

// GetAlert returns one alert.
func (s *Store) GetAlert(ctx context.Context, id int64) (*Alert, error) {
	return scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = ?`, id))
}

// GroupAlert folds a repeat into a pending alert: the count goes up and the
// text becomes the newest one's.
func (s *Store) GroupAlert(ctx context.Context, id int64, title, body string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET count = count + 1, title = ?, body = ?, updated_at = ? WHERE id = ? AND state = ?`,
		title, body, now.Unix(), id, AlertPending)
	return err
}

// DueAlerts returns pending alerts whose time has come, oldest first.
func (s *Store) DueAlerts(ctx context.Context, now time.Time, limit int) ([]*Alert, error) {
	return s.queryAlerts(ctx, `SELECT `+alertColumns+` FROM alerts WHERE state = ? AND due_at <= ? ORDER BY id LIMIT ?`, AlertPending, now.Unix(), limit)
}

// SaveDelivery records the outcome of a send attempt.
func (s *Store) SaveDelivery(ctx context.Context, a *Alert) error {
	dl, err := deliveriesJSON(a.Deliveries)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE alerts SET state = ?, deliveries = ?, attempts = ?, last_error = ?, due_at = ?, sent_at = ?, updated_at = ?
		WHERE id = ?`, a.State, dl, a.Attempts, a.LastError, a.DueAt.Unix(), nullUnix(a.SentAt), time.Now().Unix(), a.ID)
	return err
}

func deliveriesJSON(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	return string(b), err
}

// ClearAlert drops a pending alert (its condition ended before it was sent).
// It reports whether it was still pending.
func (s *Store) ClearAlert(ctx context.Context, id int64, why string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET state = ?, last_error = ?, updated_at = ? WHERE id = ? AND state = ?`,
		AlertCleared, why, time.Now().Unix(), id, AlertPending)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// AlertFilter selects alerts for ListAlerts.
type AlertFilter struct {
	AgentID string
	Type    string
	Before  int64 // ID; 0 = newest
}

// ListAlerts lists alerts newest first.
func (s *Store) ListAlerts(ctx context.Context, f AlertFilter, limit int) ([]*Alert, error) {
	q := `SELECT ` + alertColumns + ` FROM alerts WHERE 1=1`
	var args []any
	if f.AgentID != "" {
		q += ` AND agent_id = ?`
		args = append(args, f.AgentID)
	}
	if f.Type != "" {
		q += ` AND type = ?`
		args = append(args, f.Type)
	}
	if f.Before > 0 {
		q += ` AND id < ?`
		args = append(args, f.Before)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	return s.queryAlerts(ctx, q, args...)
}

func (s *Store) queryAlerts(ctx context.Context, q string, args ...any) ([]*Alert, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAlerts counts the alerts created after t, but for some types.
func (s *Store) CountAlerts(ctx context.Context, after time.Time, except ...string) (n int, err error) {
	q := `SELECT count(*) FROM alerts WHERE created_at > ?`
	args := []any{after.Unix()}
	for _, t := range except {
		q += ` AND type != ?`
		args = append(args, t)
	}
	err = s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// PruneAlerts deletes alerts created before t that are no longer pending.
func (s *Store) PruneAlerts(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alerts WHERE created_at < ? AND state != ?`, before.Unix(), AlertPending)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AlertState is a condition the alert worker remembers between passes.
type AlertState struct {
	Key   string
	Value string
	Since time.Time
}

// AlertStates returns every remembered condition by key.
func (s *Store) AlertStates(ctx context.Context) (map[string]AlertState, error) {
	return s.alertStates(ctx, `SELECT key, value, since FROM alert_state`)
}

// GetAlertState returns one of them; its Key is "" if there is none.
func (s *Store) GetAlertState(ctx context.Context, key string) (AlertState, error) {
	m, err := s.alertStates(ctx, `SELECT key, value, since FROM alert_state WHERE key = ?`, key)
	return m[key], err
}

func (s *Store) alertStates(ctx context.Context, q string, args ...any) (map[string]AlertState, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AlertState{}
	for rows.Next() {
		var st AlertState
		var since int64
		if err := rows.Scan(&st.Key, &st.Value, &since); err != nil {
			return nil, err
		}
		st.Since = time.Unix(since, 0)
		out[st.Key] = st
	}
	return out, rows.Err()
}

// SetAlertState remembers a condition. key: "kind:ID" of a host or a run,
// whose tenant it gets, or something of the server's own.
func (s *Store) SetAlertState(ctx context.Context, key, value string, since time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO alert_state (key, value, since, tenant_id) VALUES (?1, ?2, ?3,
			coalesce((SELECT tenant_id FROM agents WHERE id = substr(?1, 1 + instr(?1, ':'))), (SELECT tenant_id FROM runs WHERE id = substr(?1, 1 + instr(?1, ':')))))
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, since = excluded.since`, key, value, since.Unix())
	return err
}

// DeleteAlertState forgets a condition.
func (s *Store) DeleteAlertState(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM alert_state WHERE key = ?`, key)
	return err
}

func nullUnix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}
