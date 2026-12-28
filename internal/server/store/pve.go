package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// --- Proxmox guests (milestone 7) ---

// PVEGuest is a guest as of the last sync.
type PVEGuest struct {
	Cluster  int64
	VMID     int
	Node     string
	Type     string
	Name     string
	Status   string
	UUID     string
	MACs     []string
	Lock     string
	SyncedAt time.Time // when the cluster said so
}

// ReplaceGuests stores a cluster's guests as of a time.
func (s *Store) ReplaceGuests(ctx context.Context, cluster int64, gs []PVEGuest, at time.Time) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM pve_guests WHERE cluster_id = ?`, cluster); err != nil {
		return err
	}
	for _, g := range gs {
		macs, _ := json.Marshal(g.MACs)
		if _, err := tx.ExecContext(ctx, `INSERT INTO pve_guests (cluster_id, vmid, node, type, name, status, uuid, macs, lock, synced_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			cluster, g.VMID, g.Node, g.Type, clip(g.Name), g.Status, g.UUID, string(macs), g.Lock, at.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListGuests returns the guests of all clusters by VMID.
func (s *Store) ListGuests(ctx context.Context) ([]PVEGuest, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster_id, vmid, node, type, name, status, uuid, macs, lock, synced_at FROM pve_guests ORDER BY vmid, cluster_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PVEGuest
	for rows.Next() {
		var g PVEGuest
		var macs string
		var at int64
		if err := rows.Scan(&g.Cluster, &g.VMID, &g.Node, &g.Type, &g.Name, &g.Status, &g.UUID, &macs, &g.Lock, &at); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(macs), &g.MACs)
		g.SyncedAt = time.Unix(at, 0)
		out = append(out, g)
	}
	return out, rows.Err()
}

// SetAgentGuest records which guest an agent is; g nil: none.
func (s *Store) SetAgentGuest(ctx context.Context, agentID string, g *PVEGuest, mode, note string) error {
	var cluster, vmid, node any
	typ := ""
	if g != nil {
		vmid, node, typ = g.VMID, g.Node, g.Type
		if g.Cluster != 0 {
			cluster = g.Cluster
		}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET pve_cluster = ?, pve_vmid = ?, pve_node = ?, pve_type = ?, pve_map = ?, pve_note = ? WHERE id = ?`,
		cluster, vmid, node, typ, mode, note, agentID)
	return err
}

// --- snapshots ---

// Snapshot states.
const (
	SnapRunning = "running"
	SnapOK      = "ok"
	SnapFailed  = "failed"
	SnapDeleted = "deleted"
)

// Snapshot is a snapshot or vzdump backup MiniRMM started.
type Snapshot struct {
	ID         int64
	AgentID    string
	RunID      string
	Kind       string // snapshot, vzdump
	Cluster    int64  // 0: not known
	VMID       int
	Node       string
	Type       string
	Name       string
	UPID       string
	State      string
	Error      string
	CreatedAt  time.Time
	FinishedAt time.Time
	DeletedAt  time.Time
}

const snapColumns = `id, agent_id, coalesce(run_id, ''), kind, coalesce(cluster_id, 0), vmid, node, type, name, upid, state, error, created_at, finished_at, deleted_at`

func scanSnapshot(row interface{ Scan(...any) error }) (*Snapshot, error) {
	var sn Snapshot
	var created int64
	var fin, del sql.NullInt64
	if err := row.Scan(&sn.ID, &sn.AgentID, &sn.RunID, &sn.Kind, &sn.Cluster, &sn.VMID, &sn.Node, &sn.Type, &sn.Name, &sn.UPID, &sn.State, &sn.Error, &created, &fin, &del); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sn.CreatedAt, sn.FinishedAt, sn.DeletedAt = time.Unix(created, 0), fromUnix(fin), fromUnix(del)
	return &sn, nil
}

// AddSnapshot records a started snapshot or backup and sets its ID.
func (s *Store) AddSnapshot(ctx context.Context, sn *Snapshot) error {
	var run, cluster any
	if sn.RunID != "" {
		run = sn.RunID
	}
	if sn.Cluster != 0 {
		cluster = sn.Cluster
	}
	if sn.CreatedAt.IsZero() {
		sn.CreatedAt = time.Now()
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO snapshots (agent_id, run_id, kind, cluster_id, vmid, node, type, name, upid, state, error, created_at, finished_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, sn.AgentID, run, sn.Kind, cluster, sn.VMID, sn.Node, sn.Type, sn.Name, sn.UPID, sn.State, clip(sn.Error),
		sn.CreatedAt.Unix(), nullUnix(sn.FinishedAt))
	if err != nil {
		return err
	}
	sn.ID, err = res.LastInsertId()
	return err
}

// FinishSnapshot records the end of a snapshot or backup task.
func (s *Store) FinishSnapshot(ctx context.Context, id int64, state, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE snapshots SET state = ?, error = ?, finished_at = ? WHERE id = ?`, state, clip(errMsg), time.Now().Unix(), id)
	return err
}

// MarkSnapshotDeleted records that a snapshot is gone, by its guest and name.
func (s *Store) MarkSnapshotDeleted(ctx context.Context, cluster int64, vmid int, name string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE snapshots SET state = ?, deleted_at = ? WHERE cluster_id = ? AND vmid = ? AND name = ? AND kind <> 'vzdump' AND state = ?`,
		SnapDeleted, time.Now().Unix(), cluster, vmid, name, SnapOK)
	return err
}

// GetSnapshot returns one record.
func (s *Store) GetSnapshot(ctx context.Context, id int64) (*Snapshot, error) {
	return scanSnapshot(s.db.QueryRowContext(ctx, `SELECT `+snapColumns+` FROM snapshots WHERE id = ?`, id))
}

// SnapshotsBefore lists the snapshots taken on a cluster before t that
// nobody deleted yet, oldest first, but not those of revoked hosts.
func (s *Store) SnapshotsBefore(ctx context.Context, cluster int64, t time.Time) ([]*Snapshot, error) {
	return s.snapshots(ctx, `cluster_id = ? AND kind = 'snapshot' AND state = ? AND created_at < ? AND agent_id IN (SELECT id FROM agents WHERE revoked_at IS NULL)
		ORDER BY id`, cluster, SnapOK, t.Unix())
}

// ListSnapshots lists an agent's snapshots and backups, newest first.
func (s *Store) ListSnapshots(ctx context.Context, agentID string, limit int) ([]*Snapshot, error) {
	return s.snapshots(ctx, `agent_id = ? ORDER BY id DESC LIMIT ?`, agentID, limit)
}

func (s *Store) snapshots(ctx context.Context, where string, args ...any) ([]*Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+snapColumns+` FROM snapshots WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Snapshot
	for rows.Next() {
		sn, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}
