package store

// The tenants themselves: adding, renaming and deleting them, their own
// settings, moving a host from one to another, and the clusters that are
// open to others.

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

// Tenant is a customer or a company whose machines the others don't see.
type Tenant struct {
	ID        int64
	Name      string
	CreatedAt time.Time
}

// TenantSize says what a tenant has.
type TenantSize struct {
	Hosts, Revoked, Devices, Groups, Users int // Users: with a role there
}

// ListTenants returns the tenants that ctx may see, by name.
func (s *Store) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, created_at FROM tenants ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var t Tenant
		var at int64
		if err := rows.Scan(&t.ID, &t.Name, &at); err != nil {
			return nil, err
		}
		t.CreatedAt = time.Unix(at, 0)
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetTenant returns one tenant.
func (s *Store) GetTenant(ctx context.Context, id int64) (*Tenant, error) {
	l, err := s.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(l, func(t Tenant) bool { return t.ID == id }); i >= 0 {
		return &l[i], nil
	}
	return nil, ErrNotFound
}

// TenantSizes says what each tenant has.
func (s *Store) TenantSizes(ctx context.Context) (map[int64]TenantSize, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,
		(SELECT count(*) FROM agents WHERE tenant_id = t.id AND revoked_at IS NULL), (SELECT count(*) FROM agents WHERE tenant_id = t.id AND revoked_at IS NOT NULL),
		(SELECT count(*) FROM devices WHERE tenant_id = t.id), (SELECT count(*) FROM groups WHERE tenant_id = t.id),
		(SELECT count(*) FROM roles WHERE tenant_id = t.id) FROM tenants t`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TenantSize{}
	for rows.Next() {
		var id int64
		var n TenantSize
		if err := rows.Scan(&id, &n.Hosts, &n.Revoked, &n.Devices, &n.Groups, &n.Users); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// RenameTenant gives a tenant another name.
func (s *Store) RenameTenant(ctx context.Context, id int64, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tenants SET name = ? WHERE id = ?`, clip(name), id)
	if isUnique(err) {
		return ErrExists
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

var (
	// ErrHasHosts: hosts are enrolled at the tenant.
	ErrHasHosts = errors.New("store: the tenant has enrolled hosts")
	// ErrLastTenant: there has to be one.
	ErrLastTenant = errors.New("store: the last tenant")
)

// DeleteTenant deletes a tenant and everything of it, once no host is
// enrolled there any more. Its audit entries stay, for server admins. It
// returns the consoles whose recordings are to be deleted.
func (s *Store) DeleteTenant(ctx context.Context, id int64) (consoles []string, err error) {
	if err := s.serverOnly(ctx); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var there, others, hosts, runs int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tenants WHERE id = ?1), (SELECT count(*) FROM tenants WHERE id != ?1),
		(SELECT count(*) FROM agents WHERE tenant_id = ?1 AND revoked_at IS NULL), (SELECT count(*) FROM runs WHERE tenant_id = ?1 AND state = ?2)`,
		id, RunRunning).Scan(&there, &others, &hosts, &runs); err != nil {
		return nil, err
	}
	switch {
	case there == 0:
		return nil, ErrNotFound
	case others == 0:
		return nil, ErrLastTenant
	case hosts > 0:
		return nil, ErrHasHosts
	case runs > 0:
		return nil, ErrInRun
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM console_sessions WHERE tenant_id = ? AND recording > 0`, id)
	if err != nil {
		return nil, err
	}
	if consoles, err = scanTexts(rows); err != nil {
		return nil, err
	}
	if rows, err = tx.QueryContext(ctx, `SELECT id FROM clusters WHERE tenant_id = ?`, id); err != nil {
		return nil, err
	}
	clusters, err := scanIDs(rows)
	if err != nil {
		return nil, err
	}
	for _, c := range clusters { // hosts of others may be guests there
		if err := removeClusterTx(ctx, tx, c); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE audit SET tenant_id = NULL WHERE tenant_id = ?`, id); err != nil {
		return nil, err
	}
	// What follows a row of these goes with it (ON DELETE CASCADE).
	for _, table := range []string{"agents", "enroll_tokens", "alerts", "alert_state", "console_sessions", "devices", "maintenance", "runs", "script_runs", "scripts", "groups"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE tenant_id = ?`, id); err != nil {
			return nil, fmt.Errorf("%s: %w", table, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, id); err != nil {
		return nil, err
	}
	return consoles, tx.Commit()
}

func scanTexts(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// serverOnly refuses a call for some tenants: what is done here crosses
// their borders.
func (s *Store) serverOnly(ctx context.Context) error {
	if a, err := s.db.access(ctx); err != nil || a.all {
		return err
	}
	return ErrNotFound
}

// TenantOf says whose something is: a row's id in a table of things. 0: the
// server's own.
func (s *Store) TenantOf(ctx context.Context, table string, id any) (int64, error) {
	var q string
	switch b := tables[table]; b.kind {
	case owned:
		q = `SELECT coalesce(tenant_id, 0) FROM ` + table + ` WHERE id = ?`
	case follows:
		q = `SELECT o.tenant_id FROM ` + table + ` t JOIN ` + b.owner + ` o ON o.id = t.` + b.column + ` WHERE t.id = ?`
	default:
		return 0, fmt.Errorf("store: %q belongs to no tenant", table)
	}
	var t int64
	err := s.db.QueryRowContext(ctx, q, id).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return t, err
}

// --- settings of a tenant ---

// TenantSettings returns one setting of every tenant that has its own.
func (s *Store) TenantSettings(ctx context.Context, key string) (map[int64]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id, value FROM tenant_settings WHERE key = ?`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var v string
		if err := rows.Scan(&id, &v); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

// GetTenantSetting returns a tenant's own setting; ErrNotFound: it uses the
// server's.
func (s *Store) GetTenantSetting(ctx context.Context, tenant int64, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM tenant_settings WHERE tenant_id = ? AND key = ?`, tenant, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetTenantSetting stores a tenant's own setting.
func (s *Store) SetTenantSetting(ctx context.Context, tenant int64, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO tenant_settings (tenant_id, key, value) VALUES (?, ?, ?)
		ON CONFLICT (tenant_id, key) DO UPDATE SET value = excluded.value`, tenant, key, value)
	return err
}

// DeleteTenantSetting makes a tenant use the server's again.
func (s *Store) DeleteTenantSetting(ctx context.Context, tenant int64, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tenant_settings WHERE tenant_id = ? AND key = ?`, tenant, key)
	return err
}

// --- moving a host ---

var (
	// ErrBusy: the host has an open job, console or release upgrade.
	ErrBusy = errors.New("store: the host is busy")
	// ErrIsNode: a Proxmox node's agent belongs to its cluster's tenant.
	ErrIsNode = errors.New("store: the host is a Proxmox node")
)

// MoveAgent moves a host to another tenant, into its default group. What is
// known of the host goes along; approvals start anew. It stays the guest it
// is if the cluster belongs to the new tenant or is open to it.
func (s *Store) MoveAgent(ctx context.Context, agentID string, tenant int64) error {
	if err := s.serverOnly(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var from, group, cluster, whose int64
	var role string
	var inRun, busy, open bool
	err = tx.QueryRowContext(ctx, `SELECT a.tenant_id, a.role, coalesce(a.pve_cluster, 0), coalesce((SELECT tenant_id FROM clusters WHERE id = a.pve_cluster), 0),
		EXISTS (SELECT 1 FROM cluster_tenants WHERE cluster_id = a.pve_cluster AND tenant_id = ?2),
		EXISTS (SELECT 1 FROM run_hosts h JOIN runs r ON r.id = h.run_id WHERE h.agent_id = a.id AND r.state = ?3),
		EXISTS (SELECT 1 FROM jobs WHERE agent_id = a.id AND `+openJob+`) OR EXISTS (SELECT 1 FROM console_sessions WHERE agent_id = a.id AND state IN (?4, ?5))
			OR EXISTS (SELECT 1 FROM release_upgrades WHERE agent_id = a.id AND `+openRelup+`)
		FROM agents a WHERE a.id = ?1`, agentID, tenant, RunRunning, ConsoleRequested, ConsoleOpen).Scan(&from, &role, &cluster, &whose, &open, &inRun, &busy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case from == tenant:
		return nil
	case role == "pve-node":
		return ErrIsNode
	case inRun:
		return ErrInRun
	case busy:
		return ErrBusy
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE tenant_id = ? AND builtin = 'default'`, tenant).Scan(&group); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if err := moveVulnsTx(ctx, tx, agentID, from, tenant); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET tenant_id = ?, group_id = ?, patch_order = ? WHERE id = ?`, tenant, group, PatchNormal, agentID); err != nil {
		return err
	}
	switch {
	case cluster == 0 || whose == tenant:
	case open: // a server admin moved it, so its guest is confirmed
		_, err = tx.ExecContext(ctx, `UPDATE agents SET pve_map = ? WHERE id = ? AND pve_map = ?`, MapManual, agentID, MapAuto)
	default:
		_, err = tx.ExecContext(ctx, `UPDATE agents SET pve_cluster = NULL, pve_vmid = NULL, pve_node = NULL, pve_type = '', pve_map = '',
			pve_note = 'its Proxmox cluster belongs to another tenant' WHERE id = ?`, agentID)
	}
	if err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM approvals WHERE agent_id = ?2`,
		`UPDATE alerts SET tenant_id = ?1, group_id = NULL WHERE agent_id = ?2`,
		`UPDATE alert_state SET tenant_id = ?1 WHERE substr(key, 1 + instr(key, ':')) = ?2`,
		`UPDATE console_sessions SET tenant_id = ?1 WHERE agent_id = ?2`,
		`UPDATE audit SET tenant_id = ?1 WHERE target = ?2 AND tenant_id IS NOT NULL`,
	} {
		if _, err := tx.ExecContext(ctx, q, tenant, agentID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// moveVulnsTx takes a host off the numbers kept with one tenant's CVEs and
// adds it to another's.
func moveVulnsTx(ctx context.Context, tx *dbTx, agentID string, from, to int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT cve, source, state FROM host_vulns WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	states, sources := map[string]vulns.States{}, map[string][]string{}
	for rows.Next() {
		var m vulns.Match
		if err := rows.Scan(&m.CVE, &m.Source, &m.State); err != nil {
			rows.Close()
			return err
		}
		states[m.CVE] |= vulns.StateOf(m.State)
		if !slices.Contains(sources[m.CVE], m.Source) {
			sources[m.CVE] = append(sources[m.CVE], m.Source)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for cve, st := range states {
		var n vulns.Spread
		n.Count(st, 1)
		if _, err := tx.ExecContext(ctx, `UPDATE vuln_counts SET hosts = max(0, hosts - ?), todo = max(0, todo - ?), fix = max(0, fix - ?), restart = max(0, restart - ?),
			pro = max(0, pro - ?), none = max(0, none - ?) WHERE tenant_id = ? AND cve = ?`, n.Hosts, n.Todo, n.Fix, n.Restart, n.Pro, n.None, from, cve); err != nil {
			return err
		}
		slices.Sort(sources[cve])
		if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_counts (tenant_id, cve, sources, hosts, todo, fix, restart, pro, none) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (tenant_id, cve) DO UPDATE SET hosts = hosts + excluded.hosts, todo = todo + excluded.todo, fix = fix + excluded.fix,
				restart = restart + excluded.restart, pro = pro + excluded.pro, none = none + excluded.none`,
			to, cve, strings.Join(sources[cve], ","), n.Hosts, n.Todo, n.Fix, n.Restart, n.Pro, n.None); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM vuln_counts WHERE tenant_id = ? AND hosts = 0`, from)
	return err
}

// --- clusters open to other tenants ---

// Opening lets a tenant's hosts be guests of another tenant's cluster.
type Opening struct {
	Cluster, Tenant int64
	Snapshots       bool // before patching and release upgrades, on its storage
}

// Openings lists all of them.
func (s *Store) Openings(ctx context.Context) ([]Opening, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cluster_id, tenant_id, snapshots FROM cluster_tenants ORDER BY 1, 2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Opening
	for rows.Next() {
		var o Opening
		if err := rows.Scan(&o.Cluster, &o.Tenant, &o.Snapshots); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// OpenCluster sets to which tenants a cluster is open. Hosts of the ones it
// is closed to are no guests there any more.
func (s *Store) OpenCluster(ctx context.Context, cluster int64, to []Opening) error {
	if err := s.serverOnly(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM cluster_tenants WHERE cluster_id = ?`, cluster); err != nil {
		return err
	}
	ids := []int64{}
	for _, o := range to {
		res, err := tx.ExecContext(ctx, `INSERT INTO cluster_tenants (cluster_id, tenant_id, snapshots)
			SELECT c.id, t.id, ?3 FROM clusters c JOIN tenants t ON t.id = ?2 AND t.id != c.tenant_id WHERE c.id = ?1`, cluster, o.Tenant, o.Snapshots)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		ids = append(ids, o.Tenant)
	}
	open, _ := json.Marshal(ids)
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET pve_cluster = NULL, pve_vmid = NULL, pve_node = NULL, pve_type = '', pve_map = '',
		pve_note = 'its Proxmox cluster isn''t open to this tenant any more' WHERE pve_cluster = ?1
		AND tenant_id != (SELECT tenant_id FROM clusters WHERE id = ?1) AND tenant_id NOT IN (SELECT value FROM json_each(?2))`, cluster, string(open)); err != nil {
		return err
	}
	return tx.Commit()
}

// MaySnapshot reports whether a tenant's hosts may be snapshotted on a
// cluster, and whether it is the tenant's own.
func (s *Store) MaySnapshot(ctx context.Context, cluster, tenant int64) (may, own bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT c.tenant_id = ?2, c.tenant_id = ?2 OR EXISTS (SELECT 1 FROM cluster_tenants WHERE cluster_id = c.id AND tenant_id = ?2 AND snapshots = 1)
		FROM clusters c WHERE c.id = ?1`, cluster, tenant).Scan(&own, &may)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	return may, own, err
}

// AlertTenant is whose an alert is: the tenant of its host or group, or of
// the host or device that starts its key; 0: the server's own.
func (s *Store) AlertTenant(ctx context.Context, agentID string, groupID int64, key string) (int64, error) {
	var id sql.NullInt64
	start, _, _ := strings.Cut(key, ":")
	err := s.db.QueryRowContext(ctx, `SELECT coalesce((SELECT tenant_id FROM agents WHERE id = ?1), (SELECT tenant_id FROM groups WHERE id = ?2),
		(SELECT tenant_id FROM devices WHERE id = ?3))`, cmp.Or(agentID, "-"), groupID, start).Scan(&id)
	return id.Int64, err
}
