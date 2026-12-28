package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Script is a saved script (milestone 21).
type Script struct {
	ID          int64
	Name        string
	Description string
	Lang        string
	Body        string
	TimeoutSec  int
	CreatedBy   string
	CreatedAt   time.Time
	UpdatedBy   string
	UpdatedAt   time.Time
	Tenant      int64
}

// ErrDuplicate: another script has that name.
var ErrDuplicate = errors.New("another script has that name")

const scriptSelect = `SELECT id, name, description, lang, body, timeout_sec, created_by, created_at, updated_by, updated_at, tenant_id FROM scripts`

func scanScript(sc interface{ Scan(...any) error }) (*Script, error) {
	var x Script
	var c, u int64
	if err := sc.Scan(&x.ID, &x.Name, &x.Description, &x.Lang, &x.Body, &x.TimeoutSec, &x.CreatedBy, &c, &x.UpdatedBy, &u, &x.Tenant); err != nil {
		return nil, err
	}
	x.CreatedAt, x.UpdatedAt = time.Unix(c, 0), time.Unix(u, 0)
	return &x, nil
}

// ListScripts returns every saved script by name, without their text.
func (s *Store) ListScripts(ctx context.Context) ([]*Script, error) {
	rows, err := s.db.QueryContext(ctx, strings.Replace(scriptSelect, " body,", " '',", 1)+` ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Script
	for rows.Next() {
		x, err := scanScript(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// GetScript returns one script.
func (s *Store) GetScript(ctx context.Context, id int64) (*Script, error) {
	x, err := scanScript(s.db.QueryRowContext(ctx, scriptSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return x, err
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// SaveScript creates (ID 0) or updates a script.
func (s *Store) SaveScript(ctx context.Context, x *Script, by string, now time.Time) error {
	if x.ID == 0 {
		tenant, err := s.newFor(ctx)
		if err != nil {
			return err
		}
		res, err := s.db.ExecContext(ctx, `INSERT INTO scripts (tenant_id, name, description, lang, body, timeout_sec, created_by, created_at, updated_by, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?)`, tenant, x.Name, x.Description, x.Lang, x.Body, x.TimeoutSec, by, now.Unix(), by, now.Unix())
		if isUnique(err) {
			return ErrDuplicate
		}
		if err != nil {
			return err
		}
		x.ID, _ = res.LastInsertId()
		return nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE scripts SET name = ?, description = ?, lang = ?, body = ?, timeout_sec = ?, updated_by = ?, updated_at = ? WHERE id = ?`,
		x.Name, x.Description, x.Lang, x.Body, x.TimeoutSec, by, now.Unix(), x.ID)
	if isUnique(err) {
		return ErrDuplicate
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteScript deletes a script; its runs keep their copy.
func (s *Store) DeleteScript(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scripts WHERE id = ?`, id)
	return err
}

// ScriptRun is one run of a script on some hosts.
type ScriptRun struct {
	ID        string
	ScriptID  int64 // 0: the script was deleted since
	Name      string
	Lang      string
	Body      string
	CreatedBy string
	CreatedAt time.Time
	Hosts     int
	Tenant    int64
}

// AddScriptRun records a run.
func (s *Store) AddScriptRun(ctx context.Context, r *ScriptRun) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO script_runs (id, script_id, name, lang, body, created_by, created_at, hosts, tenant_id)
		VALUES (?1,?2,?3,?4,?5,?6,?7,?8, (SELECT tenant_id FROM scripts WHERE id = ?2))`,
		r.ID, r.ScriptID, r.Name, r.Lang, r.Body, r.CreatedBy, r.CreatedAt.Unix(), r.Hosts)
	return err
}

const runSelect = `SELECT id, coalesce(script_id, 0), name, lang, body, created_by, created_at, hosts, tenant_id FROM script_runs`

func scanScriptRun(sc interface{ Scan(...any) error }) (*ScriptRun, error) {
	var r ScriptRun
	var at int64
	if err := sc.Scan(&r.ID, &r.ScriptID, &r.Name, &r.Lang, &r.Body, &r.CreatedBy, &at, &r.Hosts, &r.Tenant); err != nil {
		return nil, err
	}
	r.CreatedAt = time.Unix(at, 0)
	return &r, nil
}

// GetScriptRun returns a run.
func (s *Store) GetScriptRun(ctx context.Context, id string) (*ScriptRun, error) {
	r, err := scanScriptRun(s.db.QueryRowContext(ctx, runSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ListScriptRuns returns the newest runs, of one script when scriptID > 0,
// without the script's text.
func (s *Store) ListScriptRuns(ctx context.Context, scriptID int64, limit int) ([]*ScriptRun, error) {
	q, args := strings.Replace(runSelect, " body,", " '',", 1), []any{}
	if scriptID > 0 {
		q, args = q+` WHERE script_id = ?`, append(args, scriptID)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC, id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ScriptRun
	for rows.Next() {
		r, err := scanScriptRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ScriptRunJobs returns a run's jobs by host name, without their output.
func (s *Store) ScriptRunJobs(ctx context.Context, runID string) ([]*JobRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+listColumns+` FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id
		WHERE j.type = 'script' AND json_extract(j.params, '$.script_run') = ? ORDER BY coalesce(a.hostname, '') COLLATE NOCASE`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*JobRow
	for rows.Next() {
		j, err := scanJobRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
