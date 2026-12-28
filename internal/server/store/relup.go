package store

// Milestone 12: release upgrades started from the dashboard.

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Release upgrade states.
const (
	RelupSnapshotting = "snapshotting" // the snapshot before it is running
	RelupUpgrading    = "upgrading"    // the release-upgrade job is queued or running
	RelupDone         = "done"
	RelupWarnings     = "done with warnings"
	RelupFailed       = "failed"
	RelupRecheck      = "needs recheck" // stopped before changing anything
)

// Relup is one release upgrade.
type Relup struct {
	ID          int64
	AgentID     string
	From, To    string // "Debian 12 (bookworm)"
	Target      string // VERSION_ID
	PrecheckJob string
	SnapID      int64
	JobID       string
	State       string
	Detail      string
	CreatedBy   string
	CreatedAt   time.Time
	FinishedAt  time.Time
	RecoveredAt time.Time
}

// Open reports whether the upgrade is still under way.
func (r *Relup) Open() bool { return r.State == RelupSnapshotting || r.State == RelupUpgrading }

// openRelup is the condition for that in SQL.
const openRelup = `state IN ('snapshotting', 'upgrading')`

const relupColumns = `id, agent_id, from_release, to_release, target, precheck_job, coalesce(snap_id, 0), coalesce(job_id, ''),
	state, detail, created_by, created_at, finished_at, recovered_at`

func scanRelup(row interface{ Scan(...any) error }) (*Relup, error) {
	var r Relup
	var created int64
	var fin, rec sql.NullInt64
	if err := row.Scan(&r.ID, &r.AgentID, &r.From, &r.To, &r.Target, &r.PrecheckJob, &r.SnapID, &r.JobID,
		&r.State, &r.Detail, &r.CreatedBy, &created, &fin, &rec); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.CreatedAt, r.FinishedAt, r.RecoveredAt = time.Unix(created, 0), fromUnix(fin), fromUnix(rec)
	return &r, nil
}

// AddRelup records a started upgrade and sets its ID.
func (s *Store) AddRelup(ctx context.Context, r *Relup) error {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO release_upgrades (agent_id, from_release, to_release, target, precheck_job, snap_id, job_id, state, detail, created_by, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, r.AgentID, r.From, r.To, r.Target, r.PrecheckJob, nullInt(r.SnapID), nullStr(r.JobID),
		r.State, clip(r.Detail), r.CreatedBy, r.CreatedAt.Unix())
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	return err
}

// UpdateRelup saves the snapshot, job, state, detail and times.
func (s *Store) UpdateRelup(ctx context.Context, r *Relup) error {
	_, err := s.db.ExecContext(ctx, `UPDATE release_upgrades SET snap_id = ?, job_id = ?, state = ?, detail = ?, finished_at = ?, recovered_at = ? WHERE id = ?`,
		nullInt(r.SnapID), nullStr(r.JobID), r.State, clip(r.Detail), nullUnix(r.FinishedAt), nullUnix(r.RecoveredAt), r.ID)
	return err
}

// GetRelup returns one upgrade.
func (s *Store) GetRelup(ctx context.Context, id int64) (*Relup, error) {
	return scanRelup(s.db.QueryRowContext(ctx, `SELECT `+relupColumns+` FROM release_upgrades WHERE id = ?`, id))
}

func (s *Store) listRelups(ctx context.Context, where string, args ...any) ([]*Relup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+relupColumns+` FROM release_upgrades `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Relup
	for rows.Next() {
		r, err := scanRelup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRelups returns a host's upgrades, newest first.
func (s *Store) ListRelups(ctx context.Context, agentID string, limit int) ([]*Relup, error) {
	return s.listRelups(ctx, `WHERE agent_id = ? ORDER BY id DESC LIMIT ?`, agentID, limit)
}

// OpenRelups returns upgrades under way, fleet-wide.
func (s *Store) OpenRelups(ctx context.Context) ([]*Relup, error) {
	return s.listRelups(ctx, `WHERE state IN (?, ?) ORDER BY id`, RelupSnapshotting, RelupUpgrading)
}

// FinishedRelups returns finished upgrades whose snapshot may still exist.
func (s *Store) FinishedRelups(ctx context.Context) ([]*Relup, error) {
	return s.listRelups(ctx, `WHERE state NOT IN (?, ?) AND snap_id IS NOT NULL
		AND snap_id IN (SELECT id FROM snapshots WHERE state = ?) ORDER BY id`, RelupSnapshotting, RelupUpgrading, SnapOK)
}

func nullInt(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
