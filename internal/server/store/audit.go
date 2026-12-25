package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// maxAuditDetail has room for a script run on the most hosts allowed.
const maxAuditDetail = 64 << 10

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	ID     int64
	At     time.Time
	Actor  string
	Action string
	Target string
	Detail string
	IP     string
}

// Audit appends to the audit log. Failures are returned, but callers usually
// log them rather than fail the action that was already taken.
func (s *Store) Audit(ctx context.Context, actor, action, target, detail, ip string) error {
	// Some of this comes from failed logins and agents: keep it bounded.
	actor, action, target, ip = api.Clip(actor, maxName), api.Clip(action, maxName), api.Clip(target, maxName), api.Clip(ip, maxName)
	detail = api.Clip(detail, maxAuditDetail)
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit (at, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().Unix(), actor, action, target, detail, ip)
	return err
}

// ListAudit returns the newest entries first, optionally only for one target.
func (s *Store) ListAudit(ctx context.Context, target string, limit int) ([]AuditEntry, error) {
	return s.QueryAudit(ctx, AuditFilter{Target: target, Limit: limit})
}

// AuditFilter narrows an audit query. Empty fields match everything.
// Action matches as a prefix ("agent." matches "agent.revoke").
type AuditFilter struct {
	Actor  string
	Action string
	Target string
	Since  time.Time
	Until  time.Time
	Limit  int
}

// QueryAudit returns matching entries, newest first.
func (s *Store) QueryAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	q := `SELECT id, at, actor, action, target, detail, ip FROM audit WHERE 1=1`
	args := []any{}
	if f.Actor != "" {
		q += ` AND actor = ?`
		args = append(args, f.Actor)
	}
	if f.Action != "" {
		q += ` AND substr(action, 1, length(?)) = ?`
		args = append(args, f.Action, f.Action)
	}
	if f.Target != "" {
		q += ` AND target = ?`
		args = append(args, f.Target)
	}
	if !f.Since.IsZero() {
		q += ` AND at >= ?`
		args = append(args, f.Since.Unix())
	}
	if !f.Until.IsZero() {
		q += ` AND at < ?`
		args = append(args, f.Until.Unix())
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Backups is what the audit log says about MiniRMM's own backups.
type Backups struct {
	Last   time.Time // the latest try; zero: none on record
	Failed bool      // it failed
	Error  string    // why
	Good   time.Time // the latest that worked; zero: none on record
}

// LastBackups looks up MiniRMM's own latest backups.
func (s *Store) LastBackups(ctx context.Context) (Backups, error) {
	var b Backups
	// The same words as in the index audit_backup, so that it is used.
	const backups = `SELECT at, action, detail FROM audit WHERE action IN ('backup', 'backup.failed')`
	get := func(more string) (at time.Time, failed bool, detail string, err error) {
		var sec int64
		var action string
		err = s.db.QueryRowContext(ctx, backups+more+` ORDER BY id DESC LIMIT 1`).Scan(&sec, &action, &detail)
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, false, "", nil
		}
		return time.Unix(sec, 0), action == "backup.failed", detail, err
	}
	var err error
	if b.Last, b.Failed, b.Error, err = get(""); err != nil || !b.Failed {
		b.Good, b.Error = b.Last, ""
		return b, err
	}
	b.Good, _, _, err = get(` AND action = 'backup'`)
	return b, err
}

// GetSetting returns a setting value, or ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetSetting stores a setting value.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}
