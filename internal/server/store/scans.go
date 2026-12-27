package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Scan is an agent's latest scan summary. Its times are by the server's clock
// (up to 0.22.0 ScannedAt and AttemptedAt were by the host's).
type Scan struct {
	Manager         string
	ScannedAt       time.Time // last successful scan
	AttemptedAt     time.Time // last scan, ok or not
	ReceivedAt      time.Time
	Error           string // set when the last attempt failed
	Pending         int
	Security        int
	SecurityKnown   bool
	Removals        int
	RebootRequired  bool
	RebootReasons   []string
	ServicesRestart []string
	Held            []string
	RefreshWarnings string
	RebootSince     time.Time // server clock; zero when no reboot is needed
	Notes           []string  // Windows: WSUS, Group Policy, MDM
	Optional        int       // Windows: optional updates, not in Pending
	ProgramNotes    []string  // Windows: about updates of other programs
}

// Package is one row of an agent's package list.
type Package struct {
	Name, Arch, Action, Current, Available, Repo string
	Security                                     bool
	Title, Channel, Kind                         string // Windows
	Size                                         int64  // Windows, bytes
}

// Limits on what an agent may store, so a broken or hostile agent cannot
// fill the database.
const (
	MaxScanPackages = 20000
	maxField        = 512
)

// ErrStaleScan is returned for a report that is stored already, or older than
// the stored one (see staleReport); the caller treats it as accepted.
var ErrStaleScan = errors.New("store: older than the stored scan")

func clip(s string) string { return api.Clip(s, maxField) }

func clipList(in []string, n int) []string {
	if len(in) > n {
		in = in[:n]
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = clip(s)
	}
	return out
}

// SaveScan stores a scan report. A successful scan replaces the package list;
// a failed one only records the error (and reboot state, which is checked
// separately). Older reports than the stored one are ignored.
func (s *Store) SaveScan(ctx context.Context, agentID string, r *api.ScanReport, now time.Time) error {
	if len(r.Packages) > MaxScanPackages {
		return errors.New("store: too many packages in scan")
	}
	offset, err := s.clockOffset(ctx, agentID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var prevMS, prevReceived int64
	at, ms := serverTime(r.ScannedAt, offset, now).Unix(), r.ScannedAt.UnixMilli()
	err = tx.QueryRowContext(ctx, `SELECT report_ms, received_at FROM scans WHERE agent_id = ?`, agentID).Scan(&prevMS, &prevReceived)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && staleReport(ms, prevMS, time.Unix(prevReceived, 0), now) {
		return ErrStaleScan
	}
	reasons, _ := json.Marshal(clipList(r.RebootReasons, 50))
	svcs, _ := json.Marshal(clipList(r.ServicesRestart, 500))
	received := now.Unix()
	reboot := boolInt(r.RebootRequired)

	if r.Error != "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO scans (agent_id, manager, attempted_at, received_at, report_ms, error, reboot_required, reboot_reasons, services_restart, reboot_since)
			VALUES (?1, ?2, ?3, ?4, ?9, ?5, ?6, ?7, ?8, CASE WHEN ?6 = 1 THEN ?4 END)
			ON CONFLICT(agent_id) DO UPDATE SET manager = ?2, attempted_at = ?3, received_at = ?4, report_ms = ?9, error = ?5`,
			agentID, clip(r.Manager), at, received, clip(r.Error), reboot, string(reasons), string(svcs), ms)
		if err != nil {
			return err
		}
		return tx.Commit()
	}

	pending, security := r.Counts()
	removals := 0
	for _, p := range r.Packages {
		if p.Action == api.ActionRemove {
			removals++
		}
	}
	held, _ := json.Marshal(clipList(r.Held, 1000))
	notes, _ := json.Marshal(clipList(r.Notes, 20))
	programNotes, _ := json.Marshal(clipList(r.ProgramNotes, 20))
	refresh := r.RefreshWarnings
	if len(refresh) > 4096 {
		refresh = refresh[:4096]
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO scans (agent_id, manager, scanned_at, attempted_at, received_at, report_ms, error, pending, security, security_known, removals,
			reboot_required, reboot_reasons, services_restart, held, refresh_warnings, reboot_since, notes, optional, program_notes)
		VALUES (?1, ?2, ?3, ?3, ?4, ?14, '', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, CASE WHEN ?9 = 1 THEN ?4 END, ?15, ?16, ?17)
		ON CONFLICT(agent_id) DO UPDATE SET manager = ?2, scanned_at = ?3, attempted_at = ?3, received_at = ?4, report_ms = ?14, error = '',
			pending = ?5, security = ?6, security_known = ?7, removals = ?8, reboot_required = ?9, reboot_reasons = ?10,
			services_restart = ?11, held = ?12, refresh_warnings = ?13, notes = ?15, optional = ?16, program_notes = ?17,
			reboot_since = CASE WHEN ?9 = 1 THEN coalesce(scans.reboot_since, ?4) END`,
		agentID, clip(r.Manager), at, received, pending, security, boolInt(r.SecurityKnown), removals,
		reboot, string(reasons), string(svcs), string(held), refresh, ms, string(notes), r.Optional(), string(programNotes))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE agent_id = ?`, agentID); err != nil {
		return err
	}
	st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO packages (agent_id, name, arch, action, current, available, repo, security, title, channel, size, kind)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, p := range r.Packages {
		switch p.Action {
		case api.ActionUpgrade, api.ActionInstall, api.ActionRemove:
		default:
			continue
		}
		if p.Name == "" {
			continue
		}
		if _, err := st.ExecContext(ctx, agentID, clip(p.Name), clip(p.Arch), p.Action, clip(p.Current), clip(p.Available), clip(p.Repo), boolInt(p.Security),
			clip(p.Title), clip(p.Channel), p.Size, clip(p.Kind)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const scanCols = `manager, scanned_at, attempted_at, received_at, error, pending, security, security_known, removals,
	reboot_required, reboot_reasons, services_restart, held, refresh_warnings, reboot_since, notes, optional, program_notes`

func scanScan(sc interface{ Scan(...any) error }, extra ...any) (*Scan, error) {
	var r Scan
	var scanned, rebootSince sql.NullInt64
	var attempted, received int64
	var secKnown, reboot int
	var reasons, svcs, held, notes, programNotes string
	dest := append(extra, &r.Manager, &scanned, &attempted, &received, &r.Error, &r.Pending, &r.Security, &secKnown, &r.Removals,
		&reboot, &reasons, &svcs, &held, &r.RefreshWarnings, &rebootSince, &notes, &r.Optional, &programNotes)
	if err := sc.Scan(dest...); err != nil {
		return nil, err
	}
	r.ScannedAt, r.AttemptedAt, r.ReceivedAt = fromUnix(scanned), time.Unix(attempted, 0), time.Unix(received, 0)
	r.SecurityKnown, r.RebootRequired = secKnown == 1, reboot == 1
	r.RebootSince = fromUnix(rebootSince)
	_ = json.Unmarshal([]byte(reasons), &r.RebootReasons)
	_ = json.Unmarshal([]byte(svcs), &r.ServicesRestart)
	_ = json.Unmarshal([]byte(held), &r.Held)
	_ = json.Unmarshal([]byte(notes), &r.Notes)
	_ = json.Unmarshal([]byte(programNotes), &r.ProgramNotes)
	return &r, nil
}

// GetScan returns an agent's scan summary, or ErrNotFound if it never
// reported one.
func (s *Store) GetScan(ctx context.Context, agentID string) (*Scan, error) {
	r, err := scanScan(s.db.QueryRowContext(ctx, `SELECT `+scanCols+` FROM scans WHERE agent_id = ?`, agentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ListScans returns every agent's scan summary by agent ID.
func (s *Store) ListScans(ctx context.Context) (map[string]*Scan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT agent_id, `+scanCols+` FROM scans`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Scan{}
	for rows.Next() {
		var id string
		r, err := scanScan(rows, &id)
		if err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

// ListPackages returns an agent's package list: security first, then name;
// what isn't a normal update after that.
func (s *Store) ListPackages(ctx context.Context, agentID string) ([]Package, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, arch, action, current, available, repo, security, title, channel, size, kind FROM packages
		WHERE agent_id = ? ORDER BY action = 'remove', security DESC, channel IN ('optional', 'definitions', 'programs'), channel = 'programs', name, arch`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		var p Package
		var sec int
		if err := rows.Scan(&p.Name, &p.Arch, &p.Action, &p.Current, &p.Available, &p.Repo, &sec, &p.Title, &p.Channel, &p.Size, &p.Kind); err != nil {
			return nil, err
		}
		p.Security = sec == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListJobs returns an agent's most recent jobs, newest first.
func (s *Store) ListJobs(ctx context.Context, agentID string, limit int) ([]*JobRow, error) {
	return s.ListAllJobs(ctx, JobFilter{AgentID: agentID}, limit)
}

// HasOpenJob reports whether the agent has a queued or sent job of a type
// (so "Scan now" twice does not queue two scans).
func (s *Store) HasOpenJob(ctx context.Context, agentID, typ string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM jobs WHERE agent_id = ? AND type = ? AND `+openJob, agentID, typ).Scan(&n)
	return n > 0, err
}

// SecurityPackages returns the agent's pending security updates as
// "name arch available" keys, to tell which ones a new scan adds.
func (s *Store) SecurityPackages(ctx context.Context, agentID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, arch, available FROM packages WHERE agent_id = ? AND security = 1 AND action != 'remove'`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n, a, v string
		if err := rows.Scan(&n, &a, &v); err != nil {
			return nil, err
		}
		out[n+" "+a+" "+v] = true
	}
	return out, rows.Err()
}
