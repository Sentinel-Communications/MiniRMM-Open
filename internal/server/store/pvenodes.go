package store

// Milestone 8: Proxmox node facts and rolling node runs.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// RunKindRolling is a rolling node update.
const RunKindRolling = "rolling"

// NodeFacts are the latest facts from one node agent.
type NodeFacts struct {
	AgentID   string
	Node      string
	Cluster   string
	Facts     *api.PVEFacts
	UpdatedAt time.Time
	MachineID string
	Seq       int // counts the node agents in the order they were confirmed
}

// nodeReport is what a node agent said, as it is stored.
type nodeReport struct {
	node, cluster, facts string
	at                   time.Time
}

// SaveNodeFacts stores a node agent's facts: at once if the node or its
// cluster has another name, otherwise with the next Flush.
func (s *Store) SaveNodeFacts(ctx context.Context, agentID string, f *api.PVEFacts) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	r := &nodeReport{f.Node, f.Cluster, string(b), time.Now()}
	l, name := s.live, [2]string{f.Node, f.Cluster}
	l.mu.Lock()
	known := l.named[agentID] == name
	if known {
		l.nodes[agentID] = r
	}
	l.mu.Unlock()
	if known {
		return nil
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := r.saveTx(ctx, tx, agentID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.named[agentID] = name
	delete(l.nodes, agentID)
	return nil
}

func (r *nodeReport) saveTx(ctx context.Context, tx *dbTx, agentID string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO pve_nodes (agent_id, node, cluster, facts, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET node = excluded.node, cluster = excluded.cluster, facts = excluded.facts, updated_at = excluded.updated_at`,
		agentID, r.node, r.cluster, r.facts, r.at.Unix())
	return err
}

// ListNodeFacts returns the latest facts of every confirmed node agent, by
// node name. Facts from agents an admin has not confirmed as Proxmox nodes
// are kept but never used: the role is the agent's own claim.
func (s *Store) ListNodeFacts(ctx context.Context) ([]*NodeFacts, error) {
	s.live.mu.Lock()
	newer := maps.Clone(s.live.nodes)
	s.live.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `SELECT p.agent_id, p.node, p.cluster, p.facts, p.updated_at, a.machine_id FROM pve_nodes p
		JOIN agents a ON a.id = p.agent_id
		WHERE a.revoked_at IS NULL AND a.role = 'pve-node' AND a.pve_confirmed_at IS NOT NULL ORDER BY a.pve_confirmed_at, a.rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*NodeFacts
	for rows.Next() {
		var n NodeFacts
		var js string
		var at int64
		if err := rows.Scan(&n.AgentID, &n.Node, &n.Cluster, &js, &at, &n.MachineID); err != nil {
			return nil, err
		}
		if r := newer[n.AgentID]; r != nil && r.at.Unix() >= at {
			js, at = r.facts, r.at.Unix()
		}
		n.UpdatedAt, n.Seq = time.Unix(at, 0), len(out)
		n.Facts = &api.PVEFacts{}
		if err := json.Unmarshal([]byte(js), n.Facts); err != nil {
			return nil, err
		}
		out = append(out, &n)
	}
	slices.SortStableFunc(out, func(a, b *NodeFacts) int { return strings.Compare(a.Node, b.Node) })
	return out, rows.Err()
}

// ConfirmNodeAgent records that an admin confirmed an agent as a Proxmox
// node. Only agents that report the node role and are not revoked qualify.
// Confirming one again changes nothing.
func (s *Store) ConfirmNodeAgent(ctx context.Context, agentID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET pve_confirmed_at = coalesce(pve_confirmed_at, ?) WHERE id = ? AND role = 'pve-node' AND revoked_at IS NULL`,
		time.Now().Unix(), agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReportedNode is the node name an agent last reported, confirmed or not.
func (s *Store) ReportedNode(ctx context.Context, agentID string) (string, error) {
	var n string
	err := s.db.QueryRowContext(ctx, `SELECT node FROM pve_nodes WHERE agent_id = ?`, agentID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return n, err
}

// Rolling is a rolling run's progress.
type Rolling struct {
	RunID     string
	Nodes     []string // agent IDs in update order
	Idx       int
	Step      string
	JobID     string
	StepAt    time.Time
	NextAt    time.Time
	Waiting   bool
	Baseline  string
	Placement map[int]string
	Plan      string
	Maint     []string // nodes this run put in maintenance
}

// CreateRolling stores a new rolling run's state.
func (s *Store) CreateRolling(ctx context.Context, r *Rolling) error {
	nodes, _ := json.Marshal(r.Nodes)
	_, err := s.db.ExecContext(ctx, `INSERT INTO rolling (run_id, nodes, step, step_at) VALUES (?, ?, ?, ?)`,
		r.RunID, string(nodes), r.Step, time.Now().Unix())
	return err
}

// GetRolling returns a rolling run's state.
func (s *Store) GetRolling(ctx context.Context, runID string) (*Rolling, error) {
	var r Rolling
	var nodes, place, maint string
	var stepAt, nextAt int64
	var waiting int
	err := s.db.QueryRowContext(ctx, `SELECT run_id, nodes, idx, step, job_id, step_at, next_at, waiting, baseline, placement, plan, maint
		FROM rolling WHERE run_id = ?`, runID).Scan(&r.RunID, &nodes, &r.Idx, &r.Step, &r.JobID, &stepAt, &nextAt, &waiting, &r.Baseline, &place, &r.Plan, &maint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.StepAt, r.NextAt, r.Waiting = time.Unix(stepAt, 0), time.Unix(nextAt, 0), waiting == 1
	_ = json.Unmarshal([]byte(nodes), &r.Nodes)
	_ = json.Unmarshal([]byte(place), &r.Placement)
	_ = json.Unmarshal([]byte(maint), &r.Maint)
	if r.Placement == nil {
		r.Placement = map[int]string{}
	}
	return &r, nil
}

// SaveRolling stores a rolling run's state.
func (s *Store) SaveRolling(ctx context.Context, r *Rolling) error {
	place, _ := json.Marshal(r.Placement)
	maint, _ := json.Marshal(r.Maint)
	if r.Maint == nil {
		maint = []byte("[]")
	}
	_, err := s.db.ExecContext(ctx, `UPDATE rolling SET idx = ?, step = ?, job_id = ?, step_at = ?, next_at = ?, waiting = ?, baseline = ?,
		placement = ?, plan = ?, maint = ? WHERE run_id = ?`,
		r.Idx, r.Step, r.JobID, r.StepAt.Unix(), r.NextAt.Unix(), b2i(r.Waiting), r.Baseline, string(place), r.Plan, string(maint), r.RunID)
	return err
}

// RunEvent is one line of a rolling run's log.
type RunEvent struct {
	At   time.Time
	Node string
	Text string
}

// AddRunEvent appends to a run's log.
func (s *Store) AddRunEvent(ctx context.Context, runID, node, text string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO run_events (run_id, at, node, text) VALUES (?, ?, ?, ?)`, runID, time.Now().Unix(), node, text)
	return err
}

// RunEvents returns a run's log, oldest first.
func (s *Store) RunEvents(ctx context.Context, runID string) ([]RunEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, node, text FROM run_events WHERE run_id = ? ORDER BY id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunEvent
	for rows.Next() {
		var e RunEvent
		var at int64
		if err := rows.Scan(&at, &e.Node, &e.Text); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ActiveRolling returns the running rolling run, or nil.
func (s *Store) ActiveRolling(ctx context.Context) (*Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM runs WHERE kind = ? AND state = ? LIMIT 1`, RunKindRolling, RunRunning))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// GuestRunBusy reports whether a guest patch run has a host that is being
// snapshotted, patched or rebooted, and which run.
func (s *Store) GuestRunBusy(ctx context.Context) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT r.id FROM run_hosts h JOIN runs r ON r.id = h.run_id
		WHERE r.state = ? AND r.kind NOT IN (?, ?) AND h.state IN (?, ?, ?) LIMIT 1`, RunRunning, RunKindRolling, RunKindRollout, HostSnapshotting, HostPatching, HostRebooting).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SetRunState changes a run's state (resume a stopped run).
func (s *Store) SetRunState(ctx context.Context, id, state string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET state = ?, ended_at = NULL, stopped_by = '' WHERE id = ?`, state, id)
	return err
}

// RunKindRollout is an agent update rollout.
const RunKindRollout = "rollout"

// Rollout is an agent update rollout's progress.
type Rollout struct {
	RunID     string
	Version   string
	Phase     string
	Canary    []string
	Nodes     []string
	SoakUntil time.Time
	Waiting   bool
	Batch     int
	Threshold int
	ClosesAt  time.Time
}

// CreateRollout stores a rollout's state.
func (s *Store) CreateRollout(ctx context.Context, r *Rollout) error {
	c, _ := json.Marshal(nonNil(r.Canary))
	n, _ := json.Marshal(nonNil(r.Nodes))
	_, err := s.db.ExecContext(ctx, `INSERT INTO rollouts (run_id, version, phase, canary, nodes, soak_until, waiting, batch, threshold, closes_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.RunID, r.Version, r.Phase, string(c), string(n), unixOr0(r.SoakUntil), b2i(r.Waiting), r.Batch, r.Threshold, r.ClosesAt.Unix())
	return err
}

// GetRollout returns a rollout's state.
func (s *Store) GetRollout(ctx context.Context, runID string) (*Rollout, error) {
	var r Rollout
	var c, n string
	var soak, closes int64
	var waiting int
	err := s.db.QueryRowContext(ctx, `SELECT run_id, version, phase, canary, nodes, soak_until, waiting, batch, threshold, closes_at FROM rollouts WHERE run_id = ?`, runID).
		Scan(&r.RunID, &r.Version, &r.Phase, &c, &n, &soak, &waiting, &r.Batch, &r.Threshold, &closes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(c), &r.Canary)
	_ = json.Unmarshal([]byte(n), &r.Nodes)
	if soak > 0 {
		r.SoakUntil = time.Unix(soak, 0)
	}
	r.Waiting, r.ClosesAt = waiting == 1, time.Unix(closes, 0)
	return &r, nil
}

// SaveRollout stores a rollout's phase and canary list.
func (s *Store) SaveRollout(ctx context.Context, r *Rollout) error {
	c, _ := json.Marshal(nonNil(r.Canary))
	_, err := s.db.ExecContext(ctx, `UPDATE rollouts SET phase = ?, canary = ?, soak_until = ?, waiting = ? WHERE run_id = ?`,
		r.Phase, string(c), unixOr0(r.SoakUntil), b2i(r.Waiting), r.RunID)
	return err
}

// ActiveRollout returns the open rollout, or nil.
func (s *Store) ActiveRollout(ctx context.Context) (*Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM runs WHERE kind = ? AND state = ? LIMIT 1`, RunKindRollout, RunRunning))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func unixOr0(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
