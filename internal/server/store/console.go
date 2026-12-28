package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Console session states.
const (
	ConsoleRequested = "requested"
	ConsoleOpen      = "open"
	ConsoleClosed    = "closed"
	ConsoleRefused   = "refused" // ended before a shell ran
)

// ConsoleSession is the record of one remote console.
type ConsoleSession struct {
	ID          string
	AgentID     string
	Hostname    string
	Account     string
	Admin       string
	IP          string
	State       string
	RequestedAt time.Time
	OpenedAt    time.Time
	ClosedAt    time.Time
	Reason      string
	BytesIn     int64
	BytesOut    int64
	Recording   int64 // bytes; 0: none
	Cut         bool  // the recording reached its size limit
	Tenant      int64
}

// Duration is how long the shell was open.
func (c *ConsoleSession) Duration() time.Duration {
	if c.OpenedAt.IsZero() || c.ClosedAt.IsZero() {
		return 0
	}
	return c.ClosedAt.Sub(c.OpenedAt)
}

// Live reports whether the session has not ended.
func (c *ConsoleSession) Live() bool {
	return c.State == ConsoleRequested || c.State == ConsoleOpen
}

// InsertConsole records a requested session.
func (s *Store) InsertConsole(ctx context.Context, c *ConsoleSession) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO console_sessions (id, agent_id, hostname, account, admin, ip, state, requested_at, tenant_id)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, (SELECT tenant_id FROM agents WHERE id = ?2))`, c.ID, c.AgentID, c.Hostname, c.Account, c.Admin, c.IP, ConsoleRequested, c.RequestedAt.Unix())
	return err
}

// OpenConsole records that the shell runs.
func (s *Store) OpenConsole(ctx context.Context, id, account string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET state = ?, account = ?, opened_at = ? WHERE id = ?`, ConsoleOpen, account, at.Unix(), id)
	return err
}

// CloseConsole records the end of a session.
func (s *Store) CloseConsole(ctx context.Context, c *ConsoleSession) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET state = CASE WHEN opened_at IS NULL THEN ? ELSE ? END,
		closed_at = ?, reason = ?, bytes_in = ?, bytes_out = ?, recording = ?, cut = ? WHERE id = ?`,
		ConsoleRefused, ConsoleClosed, c.ClosedAt.Unix(), c.Reason, c.BytesIn, c.BytesOut, c.Recording, c.Cut, c.ID)
	return err
}

// CloseStaleConsoles ends sessions the last server process left open.
func (s *Store) CloseStaleConsoles(ctx context.Context, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET state = CASE WHEN opened_at IS NULL THEN ? ELSE ? END, closed_at = ?, reason = ?
		WHERE state IN (?, ?)`, ConsoleRefused, ConsoleClosed, time.Now().Unix(), reason, ConsoleRequested, ConsoleOpen)
	return err
}

const consoleSelect = `SELECT id, agent_id, hostname, account, admin, ip, state, requested_at, opened_at, closed_at, reason,
	bytes_in, bytes_out, recording, cut, tenant_id FROM console_sessions`

func scanConsole(sc interface{ Scan(...any) error }) (*ConsoleSession, error) {
	var c ConsoleSession
	var requested, opened, closed sql.NullInt64
	if err := sc.Scan(&c.ID, &c.AgentID, &c.Hostname, &c.Account, &c.Admin, &c.IP, &c.State, &requested, &opened, &closed, &c.Reason,
		&c.BytesIn, &c.BytesOut, &c.Recording, &c.Cut, &c.Tenant); err != nil {
		return nil, err
	}
	c.RequestedAt, c.OpenedAt, c.ClosedAt = fromUnix(requested), fromUnix(opened), fromUnix(closed)
	return &c, nil
}

// GetConsole returns one session.
func (s *Store) GetConsole(ctx context.Context, id string) (*ConsoleSession, error) {
	c, err := scanConsole(s.db.QueryRowContext(ctx, consoleSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

// ListConsoles returns the newest sessions, of one host or all ("").
func (s *Store) ListConsoles(ctx context.Context, agentID string, limit int) ([]*ConsoleSession, error) {
	return s.consoles(ctx, ` WHERE ?1 = '' OR agent_id = ?1 ORDER BY requested_at DESC, rowid DESC LIMIT ?2`, agentID, limit)
}

// OldRecordings returns ended sessions from before t that have a recording.
func (s *Store) OldRecordings(ctx context.Context, t time.Time) ([]*ConsoleSession, error) {
	return s.consoles(ctx, ` WHERE recording > 0 AND closed_at < ?`, t.Unix())
}

func (s *Store) consoles(ctx context.Context, where string, args ...any) ([]*ConsoleSession, error) {
	rows, err := s.db.QueryContext(ctx, consoleSelect+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ConsoleSession
	for rows.Next() {
		c, err := scanConsole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ForgetRecording notes that a session's recording was deleted.
func (s *Store) ForgetRecording(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE console_sessions SET recording = 0 WHERE id = ?`, id)
	return err
}

// PruneConsoles deletes session records from before t without a recording.
func (s *Store) PruneConsoles(ctx context.Context, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM console_sessions WHERE closed_at < ? AND recording = 0`, t.Unix())
	return err
}
