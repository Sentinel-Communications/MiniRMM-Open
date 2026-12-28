package store

// Proxmox clusters (milestone 22). Guest numbers repeat from one cluster to
// the next, so guests, hosts, node agents, snapshots and node updates all
// belong to one. A standalone machine is a cluster of one.

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Cluster is a Proxmox cluster or a standalone Proxmox machine.
type Cluster struct {
	ID      int64
	Tenant  int64
	Ident   string   // SHA-256 of its root certificate, in hex; "" = not known
	Name    string   // Proxmox's own; of a standalone machine its node's
	Alone   bool     // a standalone machine
	Members []string // the names of its nodes
	Label   string   // what the admin calls it
	Updates bool     // the runs of the node policy include it
	// Method is how MiniRMM reads its guests and takes snapshots:
	// MethodToken, or "" for its node agents. URL is kept for links.
	Method        string
	URL           string
	TokenID       string
	Secret        string // sealed
	Fingerprint   string
	KeepDays      int // snapshots before patching
	KeepRelupDays int // snapshots before release upgrades, after a successful one
	SyncAt        time.Time
	SyncError     string
	CreatedAt     time.Time

	title string // with the ID, if another one is called the same
}

// MethodToken: the Proxmox API with a token.
const MethodToken = "token"

// Token reports whether MiniRMM uses an API token there.
func (c *Cluster) Token() bool { return c.Method == MethodToken }

// Title is what the pages call it.
func (c *Cluster) Title() string { return cmp.Or(c.title, c.called()) }

func (c *Cluster) called() string {
	if t := cmp.Or(c.Label, c.Name); t != "" {
		return t
	}
	if u, err := url.Parse(c.URL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return fmt.Sprintf("#%d", c.ID)
}

// Kind is "cluster" or "standalone machine".
func (c *Cluster) Kind() string {
	if c.Alone {
		return "standalone machine"
	}
	return "cluster"
}

const clusterColumns = `id, tenant_id, ident, name, alone, members, label, updates, method, url, token_id, secret, fingerprint, keep_days, keep_relup_days,
	sync_at, sync_error, created_at`

// ListClusters returns all clusters by title.
func (s *Store) ListClusters(ctx context.Context) ([]*Cluster, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+clusterColumns+` FROM clusters`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Cluster
	named := map[string]int{}
	for rows.Next() {
		var c Cluster
		var members string
		var at, created int64
		if err := rows.Scan(&c.ID, &c.Tenant, &c.Ident, &c.Name, &c.Alone, &members, &c.Label, &c.Updates, &c.Method, &c.URL, &c.TokenID, &c.Secret, &c.Fingerprint,
			&c.KeepDays, &c.KeepRelupDays, &at, &c.SyncError, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(members), &c.Members)
		if at > 0 {
			c.SyncAt = time.Unix(at, 0)
		}
		c.CreatedAt = time.Unix(created, 0)
		named[strings.ToLower(c.called())]++
		out = append(out, &c)
	}
	for _, c := range out {
		c.title = c.called()
		if named[strings.ToLower(c.title)] > 1 {
			c.title += fmt.Sprintf(" (#%d)", c.ID)
		}
	}
	slices.SortFunc(out, func(a, b *Cluster) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.title), strings.ToLower(b.title)), cmp.Compare(a.ID, b.ID))
	})
	return out, rows.Err()
}

// GetCluster returns one cluster, or ErrNotFound.
func (s *Store) GetCluster(ctx context.Context, id int64) (*Cluster, error) {
	all, err := s.ListClusters(ctx) // its title depends on the others
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

// AddCluster stores a new cluster and sets its ID.
func (s *Store) AddCluster(ctx context.Context, c *Cluster) (err error) {
	if c.Tenant == 0 {
		if c.Tenant, err = s.newFor(ctx); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := addClusterTx(ctx, tx, c); err != nil {
		return err
	}
	return tx.Commit()
}

func addClusterTx(ctx context.Context, tx *dbTx, c *Cluster) error {
	c.KeepDays, c.KeepRelupDays = cmp.Or(c.KeepDays, 7), cmp.Or(c.KeepRelupDays, 7)
	res, err := tx.ExecContext(ctx, `INSERT INTO clusters (tenant_id, ident, name, alone, members, label, updates, method, url, token_id, secret, fingerprint,
		keep_days, keep_relup_days, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Tenant, c.Ident, clip(c.Name), c.Alone, jsonList(c.Members), clip(c.Label), c.Updates, c.Method, c.URL, c.TokenID, c.Secret, c.Fingerprint,
		c.KeepDays, c.KeepRelupDays, time.Now().Unix())
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	return err
}

func jsonList(l []string) string {
	b, _ := json.Marshal(nonNil(l))
	return string(b)
}

const saveCluster = `UPDATE clusters SET label = ?, updates = ?, method = ?, url = ?, token_id = ?, secret = ?, fingerprint = ?,
	keep_days = ?, keep_relup_days = ? WHERE id = ?`

func (c *Cluster) saved() []any {
	return []any{clip(c.Label), c.Updates, c.Method, c.URL, c.TokenID, c.Secret, c.Fingerprint, c.KeepDays, c.KeepRelupDays, c.ID}
}

// SaveCluster stores what an admin sets: the label, the updates and the
// connection.
func (s *Store) SaveCluster(ctx context.Context, c *Cluster) error {
	return s.oneCluster(ctx, saveCluster, c.saved()...)
}

// SaveClusterIdent stores what Proxmox says about itself.
func (s *Store) SaveClusterIdent(ctx context.Context, c *Cluster) error {
	return s.oneCluster(ctx, `UPDATE clusters SET ident = ?, name = ?, alone = ?, members = ? WHERE id = ?`,
		c.Ident, clip(c.Name), c.Alone, jsonList(c.Members), c.ID)
}

// SetClusterSync records how reading its guests went; "" = well.
func (s *Store) SetClusterSync(ctx context.Context, id int64, at time.Time, problem string) error {
	return s.oneCluster(ctx, `UPDATE clusters SET sync_at = ?, sync_error = ? WHERE id = ?`, at.Unix(), clip(problem), id)
}

func (s *Store) oneCluster(ctx context.Context, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ErrClusterInUse: node agents report for the cluster, or a node update is
// going there.
var ErrClusterInUse = errors.New("store: the cluster is in use")

// RemoveCluster forgets a cluster and which hosts are guests there.
func (s *Store) RemoveCluster(ctx context.Context, id int64) error {
	if err := s.mine(ctx, "clusters", id); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pve_nodes WHERE cluster_id = ?1)
		OR EXISTS (SELECT 1 FROM rolling o JOIN runs r ON r.id = o.run_id WHERE o.cluster_id = ?1 AND r.state = ?2)`, id, RunRunning).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrClusterInUse
	}
	if err := removeClusterTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func removeClusterTx(ctx context.Context, tx *dbTx, id int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET pve_cluster = NULL, pve_vmid = NULL, pve_node = NULL, pve_type = '', pve_map = '',
		pve_note = 'its Proxmox cluster was removed from MiniRMM' WHERE pve_cluster = ?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM clusters WHERE id = ?`, id)
	return err
}

// Sorted is a cluster as its node agents report it, with these agents.
type Sorted struct {
	ID      int64 // 0: a new one
	Ident   string
	Name    string
	Alone   bool
	Members []string
	Agents  []string // at least one
}

// SortNodes stores which cluster every node agent is in; the ones not named
// are in none. A cluster that nobody reports for any more goes, unless it
// holds something: a setting, a host mapped by hand, a snapshot, a run.
func (s *Store) SortNodes(ctx context.Context, sorted []Sorted) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	all := []string{}
	for _, c := range sorted {
		if c.ID == 0 {
			n := Cluster{Ident: c.Ident, Name: c.Name, Alone: c.Alone, Members: c.Members, Updates: true}
			// It is the tenant's whose node reports for it.
			if err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM agents WHERE id = ?`, c.Agents[0]).Scan(&n.Tenant); err != nil {
				return err
			}
			if err := addClusterTx(ctx, tx, &n); err != nil {
				return err
			}
			c.ID = n.ID
		} else if _, err := tx.ExecContext(ctx, `UPDATE clusters SET ident = CASE WHEN ?1 = '' THEN ident ELSE ?1 END, name = ?2, alone = ?3, members = ?4 WHERE id = ?5`,
			c.Ident, clip(c.Name), c.Alone, jsonList(c.Members), c.ID); err != nil {
			return err
		}
		for _, id := range c.Agents {
			if _, err := tx.ExecContext(ctx, `UPDATE pve_nodes SET cluster_id = ?1 WHERE agent_id = ?2 AND cluster_id IS NOT ?1`, c.ID, id); err != nil {
				return err
			}
		}
		all = append(all, c.Agents...)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE pve_nodes SET cluster_id = NULL WHERE cluster_id IS NOT NULL AND agent_id NOT IN (SELECT value FROM json_each(?))`,
		jsonList(all)); err != nil {
		return err
	}
	rows, err := tx.Tx.QueryContext(ctx, `SELECT id FROM clusters c WHERE method = '' AND url = '' AND label = '' AND updates = 1 AND keep_days = 7 AND keep_relup_days = 7
		AND NOT EXISTS (SELECT 1 FROM pve_nodes WHERE cluster_id = c.id)
		AND NOT EXISTS (SELECT 1 FROM agents WHERE pve_cluster = c.id AND pve_map = ? AND revoked_at IS NULL)
		AND NOT EXISTS (SELECT 1 FROM snapshots WHERE cluster_id = c.id AND kind != 'vzdump' AND state IN (?, ?))
		AND NOT EXISTS (SELECT 1 FROM rolling o JOIN runs r ON r.id = o.run_id WHERE o.cluster_id = c.id AND r.state = ?)`,
		MapManual, SnapRunning, SnapOK, RunRunning)
	if err != nil {
		return err
	}
	gone, err := scanIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range gone {
		if err := removeClusterTx(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ConvertingClusters reports whether the server has yet to do its part of
// migration 23 (EndClusterConversion).
func (s *Store) ConvertingClusters(ctx context.Context) (bool, error) {
	_, err := s.GetSetting(ctx, "clusters.convert")
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// EndClusterConversion ends migration 23, once the node agents are sorted:
// it saves what the clusters take over from the old settings, finds out
// where old snapshots and node updates belong, and drops the old settings.
func (s *Store) EndClusterConversion(ctx context.Context, cs []*Cluster) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, c := range cs {
		if _, err := tx.ExecContext(ctx, saveCluster, c.saved()...); err != nil {
			return err
		}
	}
	for _, q := range []string{
		// By the node agent that took the snapshot, else by the node's name.
		`UPDATE snapshots SET cluster_id = (SELECT p.cluster_id FROM jobs j JOIN pve_nodes p ON p.agent_id = j.agent_id WHERE j.id = substr(upid, 5))
			WHERE cluster_id IS NULL AND upid LIKE 'job:%'`,
		`UPDATE snapshots SET cluster_id = (SELECT max(p.cluster_id) FROM pve_nodes p WHERE p.node = snapshots.node HAVING count(DISTINCT p.cluster_id) = 1)
			WHERE cluster_id IS NULL`,
		// A node update from before may have been over several machines.
		`UPDATE rolling SET cluster_id = (SELECT max(p.cluster_id) FROM json_each(rolling.nodes) n JOIN pve_nodes p ON p.agent_id = n.value
			HAVING count(DISTINCT p.cluster_id) = 1) WHERE cluster_id IS NULL`,
		`DELETE FROM settings WHERE key IN ('proxmox', 'proxmox.sync', 'clusters.convert')`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanIDs(rows *sql.Rows) ([]int64, error) {
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// NodeCluster is the cluster that a node agent is in; 0: none.
func (s *Store) NodeCluster(ctx context.Context, agentID string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(cluster_id, 0) FROM pve_nodes WHERE agent_id = ?`, agentID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return id, err
}
