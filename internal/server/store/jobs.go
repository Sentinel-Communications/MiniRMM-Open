package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Job statuses stored on the server.
const (
	JobQueued    = "queued"
	JobSent      = "sent"
	JobRunning   = "running" // the agent has reported progress
	JobCancelled = "cancelled"
)

// openJob is the condition for that in SQL. Written like this in a query,
// it uses the small index of open jobs (jobs_open).
const openJob = `status IN ('queued', 'sent', 'running')`

// Open reports whether a job is still waiting for its result.
func (j *JobRow) Open() bool {
	return j.Status == JobQueued || j.Status == JobSent || j.Status == JobRunning
}

// JobRow is a job as stored.
type JobRow struct {
	ID         string
	AgentID    string
	Type       string
	Params     map[string]string
	Status     string
	Attempt    int
	Output     string
	Tenant     int64 // its host's
	CreatedBy  string
	CreatedAt  time.Time
	SentAt     time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	ProgressAt time.Time
	// ClosedByServer: timed out or cancelled on the server; a late result
	// from the agent replaces it.
	ClosedByServer bool
	Hostname       string // from agents, for lists
	OSID           string // from agents, for per-OS timeouts
	Seq            int64  // insertion order (rowid), for paging
}

// QueueJob adds a job for an agent. The job type is validated by the caller
// against the fixed list; the agent validates it again.
func (s *Store) QueueJob(ctx context.Context, agentID, typ string, params map[string]string, createdBy string) (string, error) {
	return s.queueJob(ctx, agentID, typ, params, createdBy, "", false)
}

// QueueOnly is QueueJob, unless the agent has an open job of that type:
// then ErrExists. Two clicks at the same moment queue one job.
func (s *Store) QueueOnly(ctx context.Context, agentID, typ string, params map[string]string, createdBy string) (string, error) {
	return s.queueJob(ctx, agentID, typ, params, createdBy, "", true)
}

// QueueRunJob queues a job that belongs to a run.
func (s *Store) QueueRunJob(ctx context.Context, runID, agentID, typ string, params map[string]string, createdBy string) (string, error) {
	return s.queueJob(ctx, agentID, typ, params, createdBy, runID, false)
}

func (s *Store) queueJob(ctx context.Context, agentID, typ string, params map[string]string, createdBy, runID string, only bool) (string, error) {
	if params == nil {
		params = map[string]string{}
	}
	p, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	id, q := NewID(), `INSERT INTO jobs (id, agent_id, type, params, status, created_by, created_at, run_id) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, nullif(?8, '')`
	if only {
		q += ` WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE agent_id = ?2 AND type = ?3 AND ` + openJob + `)`
	}
	res, err := s.db.ExecContext(ctx, q, id, agentID, typ, string(p), JobQueued, createdBy, time.Now().Unix(), runID)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrExists
	}
	return id, nil
}

// DeliverJobs returns the agent's queued jobs, plus jobs already sent that the
// agent has not reported on (the check-in reply may have been lost), and marks
// them sent. The agent's journal makes redelivery safe: it never runs a job
// ID twice.
// With only, just jobs of those types are delivered; the rest stay queued.
func (s *Store) DeliverJobs(ctx context.Context, agentID string, only ...string) ([]api.Job, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, type, attempt, params, status = 'queued' FROM jobs WHERE agent_id = ? AND `+openJob+` AND status != 'running' ORDER BY created_at, rowid`, agentID)
	if err != nil {
		return nil, err
	}
	var jobs []api.Job
	queued := map[string]bool{}
	for rows.Next() {
		var j api.Job
		var params string
		var first bool
		if err := rows.Scan(&j.ID, &j.Type, &j.Attempt, &params, &first); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(params), &j.Params)
		if len(only) > 0 && !slices.Contains(only, j.Type) {
			continue
		}
		jobs = append(jobs, j)
		if first {
			queued[j.ID] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(queued) == 0 {
		return jobs, err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	kept := jobs[:0]
	for _, j := range jobs {
		if queued[j.ID] {
			res, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'sent', sent_at = ? WHERE id = ? AND status = 'queued'`, now, j.ID)
			if err != nil {
				return nil, err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue // an admin cancelled it this very moment
			}
		}
		kept = append(kept, j)
	}
	return kept, tx.Commit()
}

// ErrStaleResult is returned for a result whose job is unknown, belongs to
// another agent, or was for an older attempt.
var ErrStaleResult = errors.New("store: result does not match a current job")

// RecordJobResult stores an agent's result. It is idempotent: a repeated
// post of the same result for a job that is already finished succeeds
// without changing anything.
func (s *Store) RecordJobResult(ctx context.Context, agentID string, r api.JobResult, now time.Time) error {
	var status string
	var attempt, closed int
	var created int64
	err := s.db.QueryRowContext(ctx, `SELECT status, attempt, closed_by_server, created_at FROM jobs WHERE id = ? AND agent_id = ?`, r.JobID, agentID).
		Scan(&status, &attempt, &closed, &created)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && attempt != r.Attempt) {
		return ErrStaleResult
	}
	if err != nil {
		return err
	}
	if status != JobQueued && status != JobSent && status != JobRunning && closed == 0 {
		return nil // already finished: accept the duplicate quietly
	}
	switch r.Status {
	case api.JobDone, api.JobFailed, api.JobUnsupported, api.JobNeedsReapproval:
	default:
		r.Status = api.JobFailed
	}
	const maxOutput = 256 << 10
	r.Output = api.ClipStart(r.Output, maxOutput)
	if closed == 1 && status == JobCancelled {
		r.Output = "[cancelled on the server after the agent had received it; it ran anyway]\n" + r.Output
	}
	offset, err := s.clockOffset(ctx, agentID)
	if err != nil {
		return err
	}
	started, finished := jobTimes(r, offset, time.Unix(created, 0), now)
	_, err = s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, output = ?, started_at = ?, finished_at = ?, closed_by_server = 0 WHERE id = ?`,
		r.Status, r.Output, unix(started), unix(finished), r.JobID)
	return err
}

// jobTimes are a result's times by the server's clock. The host's may have
// been set while the job ran, so they are kept in order: created, started,
// finished, now.
func jobTimes(r api.JobResult, offset time.Duration, created, now time.Time) (started, finished time.Time) {
	started, finished = serverTime(r.StartedAt, offset, now), serverTime(r.FinishedAt, offset, now)
	if !started.IsZero() && started.Before(created) {
		started = created
	}
	if !finished.IsZero() && finished.Before(started) {
		finished = started
	}
	return started, finished
}

// MaxProgressOutput is how much live output is kept for a running job.
const MaxProgressOutput = 64 << 10

// RecordProgress stores a running job's output so far and marks it
// running. Progress for a job that is not open is ErrStaleResult.
func (s *Store) RecordProgress(ctx context.Context, agentID string, p api.JobProgress) error {
	out := api.ClipStart(p.Output, MaxProgressOutput)
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, output = ?, progress_at = ?, started_at = coalesce(started_at, ?)
		WHERE id = ? AND agent_id = ? AND attempt = ? AND status IN (?, ?)`,
		JobRunning, out, now, now, p.JobID, agentID, p.Attempt, JobSent, JobRunning)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrStaleResult
	}
	return nil
}

// ErrNotCancellable: the job has finished or is running.
var ErrNotCancellable = errors.New("store: only queued or sent jobs can be cancelled")

// CancelJob cancels a job that has not started. If the agent already
// received it, the agent may still run it; its result then replaces the
// cancellation.
func (s *Store) CancelJob(ctx context.Context, id, by string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, closed_by_server = 1, finished_at = ?, output = ?
		WHERE id = ? AND status IN (?, ?)`, JobCancelled, time.Now().Unix(), "cancelled by "+by, id, JobQueued, JobSent)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.GetJob(ctx, id); err != nil {
			return err
		}
		return ErrNotCancellable
	}
	return nil
}

// TimeOutJobs fails running jobs that have had no result for their type's
// limit since they started, or no sign of life for their type's silence (0
// = not checked; a running job reports every few seconds), plus grace. It
// returns the jobs it closed, without their output.
func (s *Store) TimeOutJobs(ctx context.Context, now time.Time, limits func(*JobRow) (limit, silence time.Duration), grace time.Duration) ([]*JobRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT j.id, j.agent_id, j.type, coalesce(j.started_at, 0), coalesce(j.progress_at, j.started_at, 0), coalesce(a.os_id, '')
		FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id WHERE j.`+openJob+` AND j.status = 'running' AND j.started_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	var running []*JobRow
	for rows.Next() {
		var j JobRow
		var started, heard int64
		if err := rows.Scan(&j.ID, &j.AgentID, &j.Type, &started, &heard, &j.OSID); err != nil {
			rows.Close()
			return nil, err
		}
		j.StartedAt, j.ProgressAt = time.Unix(started, 0), time.Unix(heard, 0)
		running = append(running, &j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var closed []*JobRow
	for _, j := range running {
		limit, silence := limits(j)
		why := ""
		switch {
		case now.Sub(j.StartedAt) >= limit+grace && j.Type == "reboot":
			why = fmt.Sprintf("the host has not come back within %s of the reboot", limit+grace)
		case now.Sub(j.StartedAt) >= limit+grace:
			why = fmt.Sprintf("no result from the agent within %s of the job starting", limit+grace)
		case silence > 0 && now.Sub(j.ProgressAt) >= silence+grace:
			why = fmt.Sprintf("no sign of life from the agent for %s", silence+grace)
		default:
			continue
		}
		res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, output = output || ?, finished_at = ?, closed_by_server = 1 WHERE id = ? AND status = ?`,
			api.JobFailed, "\n["+why+"; marked failed by the server. If the agent reports later, its result replaces this.]", now.Unix(), j.ID, JobRunning)
		if err != nil {
			return closed, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			closed = append(closed, j)
		}
	}
	return closed, nil
}

// JobFilter selects jobs for ListAllJobs. Empty fields match everything.
type JobFilter struct {
	AgentID string
	Type    string
	Status  string // a status, or "open"
	Before  int64  // only jobs queued before the job with this Seq (paging); 0 = no limit
}

const jobColumns = `j.id, j.agent_id, j.type, j.params, j.status, j.attempt, j.output, j.created_by, j.created_at,
	j.sent_at, j.started_at, j.finished_at, j.progress_at, j.closed_by_server, coalesce(a.hostname, ''), coalesce(a.os_id, ''), j.rowid, coalesce(a.tenant_id, 0)`

// listColumns are the same without what no list shows: a job's output and
// a script's text can be 200 KB each.
var listColumns = strings.NewReplacer("j.output", "''", "j.params", `CASE WHEN j.type = 'script' THEN json_remove(j.params, '$.body') ELSE j.params END`).Replace(jobColumns)

func scanJobRow(sc interface{ Scan(...any) error }) (*JobRow, error) {
	var j JobRow
	var params string
	var created int64
	var closed int
	var sent, started, finished, progress sql.NullInt64
	if err := sc.Scan(&j.ID, &j.AgentID, &j.Type, &params, &j.Status, &j.Attempt, &j.Output, &j.CreatedBy, &created,
		&sent, &started, &finished, &progress, &closed, &j.Hostname, &j.OSID, &j.Seq, &j.Tenant); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(params), &j.Params)
	j.CreatedAt = time.Unix(created, 0)
	j.SentAt, j.StartedAt, j.FinishedAt, j.ProgressAt = fromUnix(sent), fromUnix(started), fromUnix(finished), fromUnix(progress)
	j.ClosedByServer = closed == 1
	return &j, nil
}

// ListAllJobs lists jobs newest first, with the host name but without their
// output.
func (s *Store) ListAllJobs(ctx context.Context, f JobFilter, limit int) ([]*JobRow, error) {
	q := `SELECT ` + listColumns + ` FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id WHERE 1 = 1`
	var args []any
	if f.AgentID != "" {
		q += ` AND j.agent_id = ?`
		args = append(args, f.AgentID)
	}
	if f.Type != "" {
		q += ` AND j.type = ?`
		args = append(args, f.Type)
	}
	switch f.Status {
	case "":
	case "open":
		q += ` AND j.` + openJob
	default:
		q += ` AND j.status = ?`
		args = append(args, f.Status)
	}
	if f.Before > 0 {
		q += ` AND j.rowid < ?`
		args = append(args, f.Before)
	}
	q += ` ORDER BY j.rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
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

// GetJob returns one job.
func (s *Store) GetJob(ctx context.Context, id string) (*JobRow, error) {
	j, err := scanJobRow(s.db.QueryRowContext(ctx, `SELECT `+jobColumns+` FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id WHERE j.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return j, err
}
