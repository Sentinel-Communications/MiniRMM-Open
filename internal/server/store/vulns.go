package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/vulns"
)

// VulnHosts lists the hosts the vulnerability check covers (their packages'
// sources are known), without the packages, and a value that changes with
// their packages and kernels.
func (s *Store) VulnHosts(ctx context.Context) (hosts []vulns.Host, sum string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.os_id, a.os_version, a.kernel, a.container, i.software_hash FROM agents a JOIN inventory i ON i.agent_id = a.id
		WHERE a.revoked_at IS NULL AND i.sources = 1 ORDER BY a.id`)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	all := sha256.New()
	for rows.Next() {
		var h vulns.Host
		var id, ver, software string
		if err := rows.Scan(&h.ID, &id, &ver, &h.Kernel, &h.Container, &software); err != nil {
			return nil, "", err
		}
		if h.Release = vulns.Codename(id, ver); h.Release != "" {
			hosts = append(hosts, h)
			fmt.Fprintf(all, "%q %q %q %q\n", h.ID, h.Release, h.Kernel, software)
		}
	}
	return hosts, hex.EncodeToString(all.Sum(nil)[:16]), rows.Err()
}

// VulnPackages lists a host's packages for the vulnerability check.
func (s *Store) VulnPackages(ctx context.Context, agentID string) ([]vulns.Package, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, version, source, source_version FROM software WHERE agent_id = ?`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []vulns.Package
	for rows.Next() {
		var p vulns.Package
		if err := rows.Scan(&p.Name, &p.Version, &p.Source, &p.SourceVersion); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// inPortions runs f for 0 to n-1 in transactions of a few hundred, so that
// other work gets its turn in between.
func (s *Store) inPortions(ctx context.Context, n int, f func(tx *dbTx, i int) error) error {
	const portion = 500
	for from := 0; from < n; from += portion {
		tx, err := s.db.BeginTx(ctx)
		if err != nil {
			return err
		}
		for i := from; i < min(n, from+portion); i++ {
			if err := f(tx, i); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// SaveVulns replaces the list of CVEs. Most of it is the same every day:
// only changes are written, a portion at a time.
func (s *Store) SaveVulns(ctx context.Context, list []*Vuln) error {
	old := map[string]Vuln{}
	rows, err := s.db.QueryContext(ctx, `SELECT `+vulnColumns+` FROM vulns v`)
	if err != nil {
		return err
	}
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
			rows.Close()
			return err
		}
		old[v.CVE] = *v
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var changed []*Vuln
	for _, v := range list {
		if o, ok := old[v.CVE]; !ok || o != *v {
			changed = append(changed, v)
		}
		delete(old, v.CVE)
	}
	if err := s.inPortions(ctx, len(changed), func(tx *dbTx, i int) error {
		v := changed[i]
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO vulns (cve, severity, cvss, summary, exploited, exploit_name, exploit_from, sources, hosts, todo, fix, restart, pro, none)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.CVE, v.Severity, v.CVSS, v.Summary, boolInt(v.Exploited), v.ExploitName, v.ExploitedFrom,
			v.Sources, v.Hosts, v.Todo, v.Fix, v.Restart, v.Pro, v.None)
		return err
	}); err != nil {
		return err
	}
	gone := slices.Collect(maps.Keys(old))
	return s.inPortions(ctx, len(gone), func(tx *dbTx, i int) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE cve = ?`, gone[i])
		return err
	})
}

// SaveHostVulns replaces what was found on a host, writing only what
// changed. counts are found's.
func (s *Store) SaveHostVulns(ctx context.Context, agentID string, found []vulns.Match, counts VulnCounts, now time.Time) error {
	type key struct{ cve, source string }
	type val struct{ version, fixed, state string }
	old := map[key]val{}
	rows, err := s.db.QueryContext(ctx, `SELECT cve, source, version, fixed, state FROM host_vulns WHERE agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k key
		var v val
		if err := rows.Scan(&k.cve, &k.source, &v.version, &v.fixed, &v.state); err != nil {
			rows.Close()
			return err
		}
		old[k] = v
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var there int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE id = ?`, agentID).Scan(&there); err != nil || there == 0 {
		return err // deleted meanwhile
	}
	for _, m := range found {
		k, v := key{m.CVE, m.Source}, val{m.Version, m.Fixed, m.State}
		o, ok := old[k]
		delete(old, k)
		if ok && o == v {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_vulns (agent_id, cve, source, version, fixed, state, first_seen) VALUES (?,?,?,?,?,?,?)
			ON CONFLICT(agent_id, cve, source) DO UPDATE SET version = excluded.version, fixed = excluded.fixed, state = excluded.state`,
			agentID, m.CVE, m.Source, m.Version, m.Fixed, m.State, now.Unix()); err != nil {
			return err
		}
	}
	for k := range old {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_vulns WHERE agent_id = ? AND cve = ? AND source = ?`, agentID, k.cve, k.source); err != nil {
			return err
		}
	}
	if err := saveVulnCountsTx(ctx, tx, agentID, counts); err != nil {
		return err
	}
	return tx.Commit()
}

func saveVulnCountsTx(ctx context.Context, tx *dbTx, agentID string, c VulnCounts) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO vuln_hosts (agent_id, fix, restart, pro, none, exploited) VALUES (?1,?2,?3,?4,?5,?6)
		ON CONFLICT(agent_id) DO UPDATE SET fix = ?2, restart = ?3, pro = ?4, none = ?5, exploited = ?6
		WHERE fix != ?2 OR restart != ?3 OR pro != ?4 OR none != ?5 OR exploited != ?6`, agentID, c.Fix, c.Restart, c.Pro, c.None, c.Exploited)
	return err
}

// DropOtherVulns forgets the hosts that aren't covered any more.
func (s *Store) DropOtherVulns(ctx context.Context, covered []vulns.Host) error {
	is := map[string]bool{}
	for _, h := range covered {
		is[h.ID] = true
	}
	rows, err := s.db.QueryContext(ctx, `SELECT agent_id FROM vuln_hosts`)
	if err != nil {
		return err
	}
	var gone []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !is[id] {
			gone = append(gone, id)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, id := range gone {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM host_vulns WHERE agent_id = ?1; DELETE FROM vuln_hosts WHERE agent_id = ?1`, id); err != nil {
			return err
		}
	}
	return nil
}

// ClearVulns forgets everything found.
func (s *Store) ClearVulns(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM host_vulns; DELETE FROM vuln_hosts; DELETE FROM vulns`)
	return err
}

// Vuln is a CVE with the hosts it was found on. The numbers are kept with
// it (SaveVulns, DropHostVulns): counting them takes seconds on a big
// fleet.
type Vuln struct {
	CVE string
	vulns.Info
	Sources string // comma-separated
	Hosts   int
	Todo    int // hosts on which something can be done
	Fix     int // hosts an update fixes
	Restart int
	Pro     int
	None    int
}

const vulnColumns = `v.cve, v.severity, v.cvss, v.summary, v.exploited, v.exploit_name, v.exploit_from, v.sources, v.hosts, v.todo, v.fix, v.restart, v.pro, v.none`

func scanVuln(rows *sql.Rows) (*Vuln, error) {
	v := &Vuln{}
	return v, rows.Scan(&v.CVE, &v.Severity, &v.CVSS, &v.Summary, &v.Exploited, &v.ExploitName, &v.ExploitedFrom,
		&v.Sources, &v.Hosts, &v.Todo, &v.Fix, &v.Restart, &v.Pro, &v.None)
}

// VulnFilter narrows ListVulns. Show: "fix" (something can be done),
// "exploited", "none" (no fix yet) or "" for all.
type VulnFilter struct {
	Show, Q string
	Limit   int
}

const severityOrder = `CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 4 ELSE 3 END`

// ListVulns returns the CVEs found, the most pressing first.
func (s *Store) ListVulns(ctx context.Context, f VulnFilter) ([]*Vuln, error) {
	q := `SELECT ` + vulnColumns + ` FROM vulns v WHERE v.hosts > 0`
	switch f.Show {
	case "fix":
		q += ` AND v.todo > 0`
	case "none":
		q += ` AND v.none > 0`
	case "exploited":
		q += ` AND v.exploited = 1`
	}
	var args []any
	for _, w := range strings.Fields(f.Q) {
		p := "%" + likeEscape(w) + "%"
		q += ` AND (v.cve LIKE ? ESCAPE '\' OR v.sources LIKE ? ESCAPE '\')`
		args = append(args, p, p)
	}
	q += ` ORDER BY v.exploited DESC, ` + severityOrder + `, v.hosts DESC, v.cve DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, f.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Vuln
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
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

// hostVulns goes host by host, or straight to one: host_vulns is sorted by
// host, then CVE.
func (s *Store) hostVulns(ctx context.Context, where string, args ...any) ([]HostVuln, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.agent_id, a.hostname, h.cve, h.source, h.version, h.fixed, h.state, h.first_seen,
		v.severity, v.cvss, v.summary, v.exploited, v.exploit_name, v.exploit_from
		FROM agents a CROSS JOIN host_vulns h ON h.agent_id = a.id CROSS JOIN vulns v ON v.cve = h.cve WHERE `+where, args...)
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
	return s.hostVulns(ctx, `h.cve = ? ORDER BY a.hostname COLLATE NOCASE, a.id, h.source`, cve)
}

// HostVulns lists a host's CVEs, the most pressing first.
func (s *Store) HostVulns(ctx context.Context, agentID, show string, limit int) ([]HostVuln, error) {
	where := ""
	switch show {
	case "fix":
		where = ` AND h.state != 'none'`
	case "none":
		where = ` AND h.state = 'none'`
	case "exploited":
		where = ` AND v.exploited = 1`
	}
	return s.hostVulns(ctx, `a.id = ?`+where+` ORDER BY v.exploited DESC, `+severityOrder+`, h.cve DESC, h.source LIMIT ?`, agentID, limit)
}

// VulnCounts counts CVEs by state on one host, or on all of them.
type VulnCounts struct{ Fix, Restart, Pro, None, Exploited int }

// Todo counts those something can be done about.
func (c VulnCounts) Todo() int { return c.Fix + c.Restart + c.Pro }

// CountOf counts a host's CVEs, each once per state.
func CountOf(found []vulns.Match, exploited func(cve string) bool) (c VulnCounts) {
	has := map[string]vulns.States{}
	for _, m := range found {
		has[m.CVE] |= vulns.StateOf(m.State)
	}
	var sp vulns.Spread
	for cve, st := range has {
		sp.Count(st, 1)
		if exploited(cve) {
			c.Exploited++
		}
	}
	c.Fix, c.Restart, c.Pro, c.None = sp.Fix, sp.Restart, sp.Pro, sp.None
	return c
}

// CountVulns counts the CVEs found anywhere.
func (s *Store) CountVulns(ctx context.Context) (c VulnCounts, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(sum(fix > 0), 0), coalesce(sum(restart > 0), 0), coalesce(sum(pro > 0), 0), coalesce(sum(none > 0), 0),
		coalesce(sum(exploited = 1 AND hosts > 0), 0) FROM vulns`).Scan(&c.Fix, &c.Restart, &c.Pro, &c.None, &c.Exploited)
	return c, err
}

// HostVulnCounts returns the counts of one host, or by host of all ("").
func (s *Store) HostVulnCounts(ctx context.Context, agentID string) (map[string]VulnCounts, error) {
	q, args := `SELECT agent_id, fix, restart, pro, none, exploited FROM vuln_hosts`, []any(nil)
	if agentID != "" {
		q, args = q+` WHERE agent_id = ?`, []any{agentID}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]VulnCounts{}
	for rows.Next() {
		var id string
		var c VulnCounts
		if err := rows.Scan(&id, &c.Fix, &c.Restart, &c.Pro, &c.None, &c.Exploited); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

// DropHostVulns removes entries of a host that no longer apply.
func (s *Store) DropHostVulns(ctx context.Context, agentID string, l []vulns.Match) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	gone := map[[2]string]bool{}
	for _, m := range l {
		gone[[2]string{m.CVE, m.Source}] = true
	}
	if err := dropHostVulnsTx(ctx, tx, agentID, func(cve, source string) bool { return gone[[2]string{cve, source}] }); err != nil {
		return err
	}
	return tx.Commit()
}

// dropHostVulnsTx removes a host's entries for which gone says so, and
// takes them off the numbers kept with the CVEs.
func dropHostVulnsTx(ctx context.Context, tx *dbTx, agentID string, gone func(cve, source string) bool) error {
	rows, err := tx.QueryContext(ctx, `SELECT h.cve, h.source, h.state, v.exploited FROM host_vulns h JOIN vulns v ON v.cve = h.cve WHERE h.agent_id = ?`, agentID)
	if err != nil {
		return err
	}
	before := map[string]vulns.States{}
	exploited := map[string]bool{}
	var left, drop []vulns.Match
	for rows.Next() {
		var m vulns.Match
		var x bool
		if err := rows.Scan(&m.CVE, &m.Source, &m.State, &x); err != nil {
			rows.Close()
			return err
		}
		before[m.CVE] |= vulns.StateOf(m.State)
		if x {
			exploited[m.CVE] = true
		}
		if gone(m.CVE, m.Source) {
			drop = append(drop, m)
		} else {
			left = append(left, m)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(drop) == 0 {
		return err
	}
	after := map[string]vulns.States{}
	for _, m := range left {
		after[m.CVE] |= vulns.StateOf(m.State)
	}
	for _, m := range drop {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_vulns WHERE agent_id = ? AND cve = ? AND source = ?`, agentID, m.CVE, m.Source); err != nil {
			return err
		}
		if before[m.CVE] == after[m.CVE] {
			continue
		}
		var d vulns.Spread
		d.Count(after[m.CVE], 1)
		d.Count(before[m.CVE], -1)
		before[m.CVE] = after[m.CVE] // once per CVE
		if _, err := tx.ExecContext(ctx, `UPDATE vulns SET hosts = max(0, hosts + ?), todo = max(0, todo + ?), fix = max(0, fix + ?), restart = max(0, restart + ?),
			pro = max(0, pro + ?), none = max(0, none + ?) WHERE cve = ?`, d.Hosts, d.Todo, d.Fix, d.Restart, d.Pro, d.None, m.CVE); err != nil {
			return err
		}
	}
	return saveVulnCountsTx(ctx, tx, agentID, CountOf(left, func(cve string) bool { return exploited[cve] }))
}

// NewExploited returns the exploited CVEs found that no alert has told of
// yet, and remembers them. One that is gone from every host may alert again.
func (s *Store) NewExploited(ctx context.Context, now time.Time) ([]HostVuln, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vulns_told WHERE cve NOT IN (SELECT cve FROM vulns WHERE hosts > 0)`); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT cve FROM vulns WHERE exploited = 1 AND hosts > 0 AND cve NOT IN (SELECT cve FROM vulns_told) ORDER BY cve DESC`)
	if err != nil {
		return nil, err
	}
	var cves []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return nil, err
		}
		cves = append(cves, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []HostVuln
	for _, c := range cves {
		l, err := s.VulnOnHosts(ctx, c)
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	for _, c := range cves {
		if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO vulns_told (cve, at) VALUES (?, ?)`, c, now.Unix()); err != nil {
			return nil, err
		}
	}
	return out, nil
}
