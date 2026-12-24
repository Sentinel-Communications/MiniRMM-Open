package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

// VulnHosts returns what the vulnerability check needs of every host whose
// packages' sources are known.
func (s *Store) VulnHosts(ctx context.Context) ([]vulns.Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.os_id, a.os_version, a.kernel, a.container FROM agents a JOIN inventory i ON i.agent_id = a.id
		WHERE a.revoked_at IS NULL AND i.sources = 1`)
	if err != nil {
		return nil, err
	}
	var out []vulns.Host
	at := map[string]int{}
	for rows.Next() {
		var h vulns.Host
		var id, ver string
		if err := rows.Scan(&h.ID, &id, &ver, &h.Kernel, &h.Container); err != nil {
			rows.Close()
			return nil, err
		}
		if h.Release = vulns.Codename(id, ver); h.Release != "" {
			at[h.ID] = len(out)
			out = append(out, h)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	rows, err = s.db.QueryContext(ctx, `SELECT agent_id, name, version, source, source_version FROM software`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var p vulns.Package
		if err := rows.Scan(&id, &p.Name, &p.Version, &p.Source, &p.SourceVersion); err != nil {
			return nil, err
		}
		if i, ok := at[id]; ok {
			out[i].Packages = append(out[i].Packages, p)
		}
	}
	return out, rows.Err()
}

// SaveVulns replaces what was found on every host.
func (s *Store) SaveVulns(ctx context.Context, info map[string]vulns.Info, found []vulns.Match, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DROP TABLE IF EXISTS temp.old_vulns`,
		`CREATE TEMP TABLE old_vulns AS SELECT agent_id, cve, source, first_seen FROM host_vulns`,
		`CREATE INDEX temp.old_vulns_k ON old_vulns(agent_id, cve, source)`,
		`DELETE FROM host_vulns`, `DELETE FROM vulns`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	iv, err := tx.PrepareContext(ctx, `INSERT INTO vulns (cve, severity, cvss, summary, exploited, exploit_name, exploit_from) VALUES (?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer iv.Close()
	// A host deleted meanwhile is left out.
	ih, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO host_vulns (agent_id, cve, source, version, fixed, state, first_seen)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6, coalesce((SELECT first_seen FROM old_vulns WHERE agent_id = ?1 AND cve = ?2 AND source = ?3), ?7)
		WHERE EXISTS (SELECT 1 FROM agents WHERE id = ?1)`)
	if err != nil {
		return err
	}
	defer ih.Close()
	done := map[string]bool{}
	for _, m := range found {
		if !done[m.CVE] {
			done[m.CVE] = true
			i := info[m.CVE]
			if _, err := iv.ExecContext(ctx, m.CVE, i.Severity, i.CVSS, i.Summary, boolInt(i.Exploited), i.ExploitName, i.ExploitedFrom); err != nil {
				return err
			}
		}
		if _, err := ih.ExecContext(ctx, m.Host, m.CVE, m.Source, m.Version, m.Fixed, m.State, now.Unix()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE temp.old_vulns`); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearVulns forgets everything found.
func (s *Store) ClearVulns(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM host_vulns; DELETE FROM vulns`)
	return err
}

// Vuln is a CVE with the hosts it was found on.
type Vuln struct {
	CVE string
	vulns.Info
	Sources string // comma-separated
	Hosts   int
	Fix     int // hosts an update fixes
	Restart int
	Pro     int
	None    int
}

// VulnFilter narrows ListVulns. Show: "fix" (something can be done),
// "exploited", "none" (no fix yet) or "" for all.
type VulnFilter struct {
	Show, Q string
	Limit   int
}

const severityOrder = `CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 4 ELSE 3 END`

func vulnWhere(show string) string {
	switch show {
	case "fix":
		return ` AND h.state != 'none'`
	case "none":
		return ` AND h.state = 'none'`
	case "exploited":
		return ` AND v.exploited = 1`
	}
	return ""
}

// ListVulns returns the CVEs found, the most pressing first.
func (s *Store) ListVulns(ctx context.Context, f VulnFilter) ([]*Vuln, error) {
	q := `SELECT v.cve, v.severity, v.cvss, v.summary, v.exploited, v.exploit_name, v.exploit_from,
		group_concat(DISTINCT h.source), count(DISTINCT h.agent_id),
		count(DISTINCT CASE WHEN h.state = 'fix' THEN h.agent_id END), count(DISTINCT CASE WHEN h.state = 'restart' THEN h.agent_id END),
		count(DISTINCT CASE WHEN h.state = 'pro' THEN h.agent_id END), count(DISTINCT CASE WHEN h.state = 'none' THEN h.agent_id END)
		FROM vulns v JOIN host_vulns h ON h.cve = v.cve WHERE 1 = 1` + vulnWhere(f.Show)
	var args []any
	for _, w := range strings.Fields(f.Q) {
		p := "%" + likeEscape(w) + "%"
		q += ` AND (v.cve LIKE ? ESCAPE '\' OR h.source LIKE ? ESCAPE '\')`
		args = append(args, p, p)
	}
	q += ` GROUP BY v.cve ORDER BY v.exploited DESC, ` + severityOrder + `, count(DISTINCT h.agent_id) DESC, v.cve DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Vuln
	for rows.Next() {
		v := &Vuln{}
		if err := rows.Scan(&v.CVE, &v.Severity, &v.CVSS, &v.Summary, &v.Exploited, &v.ExploitName, &v.ExploitedFrom,
			&v.Sources, &v.Hosts, &v.Fix, &v.Restart, &v.Pro, &v.None); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetVulnInfo describes a CVE found on some host.
func (s *Store) GetVulnInfo(ctx context.Context, cve string) (vulns.Info, error) {
	var i vulns.Info
	err := s.db.QueryRowContext(ctx, `SELECT severity, cvss, summary, exploited, exploit_name, exploit_from FROM vulns WHERE cve = ?`, cve).
		Scan(&i.Severity, &i.CVSS, &i.Summary, &i.Exploited, &i.ExploitName, &i.ExploitedFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// HostVuln is one CVE in one package of one host.
type HostVuln struct {
	vulns.Match
	vulns.Info
	Hostname  string
	FirstSeen time.Time
}

func (s *Store) hostVulns(ctx context.Context, where string, args ...any) ([]HostVuln, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.agent_id, a.hostname, h.cve, h.source, h.version, h.fixed, h.state, h.first_seen,
		v.severity, v.cvss, v.summary, v.exploited, v.exploit_name, v.exploit_from
		FROM host_vulns h JOIN vulns v ON v.cve = h.cve JOIN agents a ON a.id = h.agent_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostVuln
	for rows.Next() {
		var h HostVuln
		var seen int64
		if err := rows.Scan(&h.Host, &h.Hostname, &h.CVE, &h.Source, &h.Version, &h.Fixed, &h.State, &seen,
			&h.Severity, &h.CVSS, &h.Summary, &h.Exploited, &h.ExploitName, &h.ExploitedFrom); err != nil {
			return nil, err
		}
		h.FirstSeen = time.Unix(seen, 0)
		out = append(out, h)
	}
	return out, rows.Err()
}

// VulnOnHosts lists where a CVE was found.
func (s *Store) VulnOnHosts(ctx context.Context, cve string) ([]HostVuln, error) {
	return s.hostVulns(ctx, `h.cve = ? ORDER BY a.hostname COLLATE NOCASE, h.agent_id, h.source`, cve)
}

// HostVulns lists a host's CVEs, the most pressing first.
func (s *Store) HostVulns(ctx context.Context, agentID, show string, limit int) ([]HostVuln, error) {
	return s.hostVulns(ctx, `h.agent_id = ?`+vulnWhere(show)+` ORDER BY v.exploited DESC, `+severityOrder+`, h.cve DESC, h.source LIMIT ?`, agentID, limit)
}

// VulnCounts counts CVEs by state on one host, or on all of them ("").
type VulnCounts struct{ Fix, Restart, Pro, None, Exploited int }

// Todo counts those something can be done about.
func (c VulnCounts) Todo() int { return c.Fix + c.Restart + c.Pro }

// CountVulns counts each CVE once per state.
func (s *Store) CountVulns(ctx context.Context, agentID string) (c VulnCounts, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT count(DISTINCT CASE WHEN h.state = 'fix' THEN h.cve END), count(DISTINCT CASE WHEN h.state = 'restart' THEN h.cve END),
		count(DISTINCT CASE WHEN h.state = 'pro' THEN h.cve END), count(DISTINCT CASE WHEN h.state = 'none' THEN h.cve END),
		count(DISTINCT CASE WHEN v.exploited = 1 THEN h.cve END)
		FROM host_vulns h JOIN vulns v ON v.cve = h.cve WHERE ?1 = '' OR h.agent_id = ?1`, agentID).Scan(&c.Fix, &c.Restart, &c.Pro, &c.None, &c.Exploited)
	return c, err
}

// DropHostVulns removes entries of a host that no longer apply.
func (s *Store) DropHostVulns(ctx context.Context, agentID string, l []vulns.Match) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, m := range l {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_vulns WHERE agent_id = ? AND cve = ? AND source = ?`, agentID, m.CVE, m.Source); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NewExploited returns the exploited CVEs found that no alert has told of
// yet, and remembers them. One that is gone from every host may alert again.
func (s *Store) NewExploited(ctx context.Context, now time.Time) ([]HostVuln, error) {
	l, err := s.hostVulns(ctx, `v.exploited = 1 AND h.cve NOT IN (SELECT cve FROM vulns_told) ORDER BY h.cve DESC, a.hostname`)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vulns_told WHERE cve NOT IN (SELECT cve FROM host_vulns)`); err != nil {
		return nil, err
	}
	for _, v := range l {
		if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO vulns_told (cve, at) VALUES (?, ?)`, v.CVE, now.Unix()); err != nil {
			return nil, err
		}
	}
	return l, nil
}
