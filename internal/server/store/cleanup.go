package store

import (
	"context"
	"fmt"
)

// keptJobs is how many finished jobs of a host stay, however old they are:
// a host that is seldom used keeps a history to look at.
const keptJobs = 10

// CleanUp deletes history from before the given times: finished jobs, runs,
// script runs, decisions on updates, release upgrades, and records of
// snapshots that no longer exist; and audit entries (audit 0: none). It
// works host by host and in portions, so nobody waits long for the
// database. It returns how many jobs, runs and audit entries it deleted.
func (s *Store) CleanUp(ctx context.Context, history, audit int64) (jobs, runs, entries int64, err error) {
	// Runs, but for the last one of each kind in a group: the pages show it.
	old, err := s.ids(ctx, `SELECT id FROM runs r WHERE state != 'running' AND coalesce(ended_at, started_at) < ?
		AND EXISTS (SELECT 1 FROM runs n WHERE n.group_id IS r.group_id AND n.kind = r.kind AND n.started_at > r.started_at)`, history)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, id := range old {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM runs WHERE id = ?`, id); err != nil {
			return 0, runs, 0, err
		}
		runs++
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM script_runs WHERE created_at < ?`, history); err != nil {
		return 0, runs, 0, err
	}
	hosts, err := s.ids(ctx, `SELECT id FROM agents`)
	if err != nil {
		return 0, runs, 0, err
	}
	for _, id := range hosts {
		n, err := s.cleanUpHost(ctx, id, history)
		if err != nil {
			return jobs, runs, 0, err
		}
		jobs += n
	}
	for audit > 0 {
		res, err := s.db.ExecContext(ctx, `DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE at < ? ORDER BY at LIMIT 1000)`, audit)
		if err != nil {
			return jobs, runs, entries, err
		}
		n, _ := res.RowsAffected()
		entries += n
		if n < 1000 {
			break
		}
	}
	return jobs, runs, entries, nil
}

func (s *Store) ids(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) cleanUpHost(ctx context.Context, id string, before int64) (jobs int64, err error) {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	for i, q := range []string{
		// A failed upgrade keeps its snapshot, and its record, until an
		// admin clears it. The last upgrade stays.
		`DELETE FROM release_upgrades WHERE agent_id = ?1 AND finished_at < ?2 AND id < (SELECT max(id) FROM release_upgrades WHERE agent_id = ?1)
			AND NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.id = snap_id AND s.state IN ('ok', 'running'))`,
		// Snapshots that still exist stay on record: the retention deletes them.
		`DELETE FROM snapshots WHERE agent_id = ?1 AND created_at < ?2 AND (state IN ('failed', 'deleted') OR kind = 'vzdump' AND state = 'ok')
			AND id NOT IN (SELECT snap_id FROM release_upgrades WHERE agent_id = ?1 AND snap_id IS NOT NULL)`,
		// The last decision holds until there is another.
		`DELETE FROM approvals WHERE agent_id = ?1 AND updated_at < ?2 AND state != 'active'
			AND id < (SELECT max(id) FROM approvals WHERE agent_id = ?1 AND state != 'superseded')`,
		`DELETE FROM jobs WHERE agent_id = ?1 AND created_at < ?2 AND NOT ` + openJob + `
			AND rowid <= (SELECT rowid FROM jobs WHERE agent_id = ?1 ORDER BY rowid DESC LIMIT 1 OFFSET ` + fmt.Sprint(keptJobs) + `)
			AND id NOT IN (SELECT precheck_job FROM release_upgrades WHERE agent_id = ?1 UNION SELECT coalesce(job_id, '') FROM release_upgrades WHERE agent_id = ?1)`,
	} {
		res, err := tx.ExecContext(ctx, q, id, before)
		if err != nil {
			return 0, fmt.Errorf("clean-up %d: %w", i, err)
		}
		jobs, _ = res.RowsAffected()
	}
	// No links to a run that is gone.
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET run_id = NULL WHERE agent_id = ?1 AND created_at < ?2 AND run_id IS NOT NULL AND run_id NOT IN (SELECT id FROM runs)`, id, before); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET run_id = NULL WHERE agent_id = ?1 AND created_at < ?2 AND run_id IS NOT NULL AND run_id NOT IN (SELECT id FROM runs)`, id, before); err != nil {
		return 0, err
	}
	return jobs, tx.Commit()
}
