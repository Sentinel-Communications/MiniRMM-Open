package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Inventory is a host's latest inventory (milestone 20), without the
// software list.
type Inventory struct {
	AgentID     string
	Hardware    api.Hardware
	Manager     string
	Error       string
	SoftwareN   int
	Sources     bool // the packages' sources are known (agents from 0.19)
	Docker      bool // it has Docker or Podman (agents from 0.20)
	DockerError string
	Hash        string
	CollectedAt time.Time
	ChangedAt   time.Time // when its content last changed
}

// SaveInventory replaces a host's inventory. hash identifies the content:
// the same hash only moves the collection time (now: agents send it as soon
// as they have it).
func (s *Store) SaveInventory(ctx context.Context, agentID, hash string, inv *api.Inventory, now time.Time) (changed bool, err error) {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var old string
	err = tx.QueryRowContext(ctx, `SELECT hash FROM inventory WHERE agent_id = ?`, agentID).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	clipHardware(&inv.Hardware)
	if old == hash {
		_, err = tx.ExecContext(ctx, `UPDATE inventory SET collected_at = ? WHERE agent_id = ?`, now.Unix(), agentID)
		if err != nil {
			return false, err
		}
		return false, tx.Commit()
	}
	hw, _ := json.Marshal(inv.Hardware)
	software := sha256.New()
	for _, sw := range inv.Software {
		fmt.Fprintf(software, "%q %q\n", sw.Name, sw.Version)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO inventory (agent_id, hardware, manager, error, software_n, hash, collected_at, changed_at, sources, docker, containers_error, software_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET hardware = excluded.hardware, manager = excluded.manager, error = excluded.error,
		software_n = excluded.software_n, hash = excluded.hash, collected_at = excluded.collected_at, changed_at = excluded.changed_at, sources = excluded.sources,
		docker = excluded.docker, containers_error = excluded.containers_error, software_hash = excluded.software_hash`,
		agentID, string(hw), inv.Manager, inv.Error, len(inv.Software), hash, now.Unix(), now.Unix(), boolInt(inv.Sources), boolInt(inv.Docker), inv.ContainersError, hex.EncodeToString(software.Sum(nil)[:16])); err != nil {
		return false, err
	}
	if err := saveSoftwareTx(ctx, tx, agentID, inv.Software); err != nil {
		return false, err
	}
	if inv.ContainersError == "" { // else keep what is known
		if _, err := tx.ExecContext(ctx, `DELETE FROM containers WHERE agent_id = ?`, agentID); err != nil {
			return false, err
		}
		for _, c := range inv.Containers {
			ds, _ := json.Marshal(nonNil(c.Digests))
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO containers (agent_id, name, image, digests, state, project, can_update, why_not) VALUES (?,?,?,?,?,?,?,?)`,
				agentID, c.Name, c.Image, string(ds), c.State, c.Project, boolInt(c.CanUpdate), c.WhyNot); err != nil {
				return false, err
			}
		}
	}
	return true, tx.Commit()
}

// saveSoftwareTx replaces a host's software list, writing only what changed:
// a few updated packages, not the thousand that stayed.
func saveSoftwareTx(ctx context.Context, tx *dbTx, agentID string, list []api.Software) error {
	type key struct{ name, version string }
	type val struct{ publisher, source, sourceVersion string }
	rows, err := tx.QueryContext(ctx, `SELECT name, version, publisher, source, source_version FROM software WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	old := map[key]val{}
	for rows.Next() {
		var k key
		var v val
		if err := rows.Scan(&k.name, &k.version, &v.publisher, &v.source, &v.sourceVersion); err != nil {
			rows.Close()
			return err
		}
		old[k] = v
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	seen := map[key]bool{}
	for _, sw := range list {
		k, v := key{sw.Name, sw.Version}, val{sw.Publisher, sw.Source, sw.SourceVersion}
		if seen[k] {
			continue
		}
		seen[k] = true
		if o, ok := old[k]; ok && o == v {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO software (agent_id, name, version, publisher, source, source_version) VALUES (?,?,?,?,?,?)`,
			agentID, k.name, k.version, v.publisher, v.source, v.sourceVersion); err != nil {
			return err
		}
	}
	for k := range old {
		if seen[k] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM software WHERE agent_id = ? AND name = ? AND version = ?`, agentID, k.name, k.version); err != nil {
			return err
		}
	}
	return nil
}

const invSelect = `SELECT agent_id, hardware, manager, error, software_n, hash, collected_at, changed_at, sources, docker, containers_error FROM inventory`

func scanInventory(sc interface{ Scan(...any) error }) (*Inventory, error) {
	var i Inventory
	var hw string
	var at, ch int64
	if err := sc.Scan(&i.AgentID, &hw, &i.Manager, &i.Error, &i.SoftwareN, &i.Hash, &at, &ch, &i.Sources, &i.Docker, &i.DockerError); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(hw), &i.Hardware)
	i.CollectedAt, i.ChangedAt = time.Unix(at, 0), time.Unix(ch, 0)
	return &i, nil
}

// GetInventory returns a host's inventory, ErrNotFound when none came.
func (s *Store) GetInventory(ctx context.Context, agentID string) (*Inventory, error) {
	i, err := scanInventory(s.db.QueryRowContext(ctx, invSelect+` WHERE agent_id = ?`, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return i, err
}

// ListInventory returns every host's inventory by agent ID.
func (s *Store) ListInventory(ctx context.Context) (map[string]*Inventory, error) {
	rows, err := s.db.QueryContext(ctx, invSelect)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Inventory{}
	for rows.Next() {
		i, err := scanInventory(rows)
		if err != nil {
			return nil, err
		}
		out[i.AgentID] = i
	}
	return out, rows.Err()
}

// SoftwareRow is one program on one host.
type SoftwareRow struct {
	AgentID string
	api.Software
}

// likeEscape makes s match literally in LIKE ... ESCAPE '\'.
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Software lists a host's programs ("" agentID: every host's) whose name,
// version or publisher contains q (case ignored), at most limit rows.
func (s *Store) Software(ctx context.Context, agentID, q string, limit int) ([]SoftwareRow, error) {
	where, args := []string{"1"}, []any{}
	if agentID != "" {
		where, args = append(where, "agent_id = ?"), append(args, agentID)
	}
	for _, w := range strings.Fields(q) {
		p := "%" + likeEscape(w) + "%"
		where = append(where, `(name LIKE ? ESCAPE '\' OR version LIKE ? ESCAPE '\' OR publisher LIKE ? ESCAPE '\')`)
		args = append(args, p, p, p)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT agent_id, name, version, publisher FROM software WHERE `+strings.Join(where, " AND ")+
		` ORDER BY name COLLATE NOCASE, version, agent_id LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SoftwareRow
	for rows.Next() {
		var r SoftwareRow
		if err := rows.Scan(&r.AgentID, &r.Name, &r.Version, &r.Publisher); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// clipHardware keeps what the agent says about its hardware short.
func clipHardware(h *api.Hardware) {
	h.Vendor, h.Model, h.Serial = api.Clip(h.Vendor, maxName), api.Clip(h.Model, maxName), api.Clip(h.Serial, maxName)
	h.BIOS, h.CPU = api.Clip(h.BIOS, maxName), api.Clip(h.CPU, maxName)
	h.Disks = slices.Clone(h.Disks[:min(len(h.Disks), 64)])
	for i := range h.Disks {
		d := &h.Disks[i]
		d.Name, d.Model, d.Serial = api.Clip(d.Name, maxName), api.Clip(d.Model, maxName), api.Clip(d.Serial, maxName)
	}
}
