package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	if params == nil {
		params = map[string]string{}
	}
	p, err := json.Marshal(params)
	if err != nil {
		return "", err
	}
	id := NewID()
	_, err = s.db.ExecContext(ctx, `INSERT INTO jobs (id, agent_id, type, params, status, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, agentID, typ, string(p), JobQueued, createdBy, time.Now().Unix())
	return id, err
}

// DeliverJobs returns the agent's queued jobs, plus jobs already sent that the
// agent has not reported on (the check-in reply may have been lost), and marks
// them sent. The agent's journal makes redelivery safe: it never runs a job
// ID twice.
// With only, just jobs of those types are delivered; the rest stay queued.
func (s *Store) DeliverJobs(ctx context.Context, agentID string, only ...string) ([]api.Job, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, type, attempt, params FROM jobs WHERE agent_id = ? AND status IN (?, ?) ORDER BY created_at, rowid`,
		agentID, JobQueued, JobSent)
	if err != nil {
		return nil, err
	}
	var jobs []api.Job
	for rows.Next() {
		var j api.Job
		var params string
		if err := rows.Scan(&j.ID, &j.Type, &j.Attempt, &params); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(params), &j.Params)
		if len(only) > 0 && !slices.Contains(only, j.Type) {
			continue
		}
		jobs = append(jobs, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	for _, j := range jobs {
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = ?, sent_at = coalesce(sent_at, ?) WHERE id = ? AND status = ?`,
			JobSent, now, j.ID, JobQueued); err != nil {
			return nil, err
		}
	}
	return jobs, tx.Commit()
}

// ErrStaleResult is returned for a result whose job is unknown, belongs to
// another agent, or was for an older attempt.
var ErrStaleResult = errors.New("store: result does not match a current job")

// RecordJobResult stores an agent's result. It is idempotent: a repeated
// post of the same result for a job that is already finished succeeds
// without changing anything.
func (s *Store) RecordJobResult(ctx context.Context, agentID string, r api.JobResult) error {
	var status string
	var attempt int
	err := s.db.QueryRowContext(ctx, `SELECT status, attempt FROM jobs WHERE id = ? AND agent_id = ?`, r.JobID, agentID).Scan(&status, &attempt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && attempt != r.Attempt) {
		return ErrStaleResult
	}
	if err != nil {
		return err
	}
	var closed int
	if err := s.db.QueryRowContext(ctx, `SELECT closed_by_server FROM jobs WHERE id = ?`, r.JobID).Scan(&closed); err != nil {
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
	if len(r.Output) > maxOutput {
		r.Output = r.Output[len(r.Output)-maxOutput:]
	}
	if closed == 1 && status == JobCancelled {
		r.Output = "[cancelled on the server after the agent had received it; it ran anyway]\n" + r.Output
	}
	_, err = s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, output = ?, started_at = ?, finished_at = ?, closed_by_server = 0 WHERE id = ?`,
		r.Status, r.Output, unix(r.StartedAt), unix(r.FinishedAt), r.JobID)
	return err
}

// MaxProgressOutput is how much live output is kept for a running job.
const MaxProgressOutput = 64 << 10

// RecordProgress stores a running job's output so far and marks it
// running. Progress for a job that is not open is ErrStaleResult.
func (s *Store) RecordProgress(ctx context.Context, agentID string, p api.JobProgress) error {
	out := p.Output
	if len(out) > MaxProgressOutput {
		out = out[len(out)-MaxProgressOutput:]
	}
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

// TouchAgent records that an agent was heard from at t without a check-in:
// an agent running a long job (a patch can take an hour) does not check in
// until it ends, but posts its output every few seconds, so it is not
// offline. last_seen only moves forward.
func (s *Store) TouchAgent(ctx context.Context, agentID string, t time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen = max(coalesce(last_seen, 0), ?) WHERE id = ? AND revoked_at IS NULL`,
		t.Unix(), agentID)
	return err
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
// timeout plus grace since they started. It returns the jobs it closed.
func (s *Store) TimeOutJobs(ctx context.Context, now time.Time, limitFor func(*JobRow) time.Duration, grace time.Duration) ([]*JobRow, error) {
	jobs, err := s.ListAllJobs(ctx, JobFilter{Status: JobRunning}, 10000)
	if err != nil {
		return nil, err
	}
	var closed []*JobRow
	for _, j := range jobs {
		limit := limitFor(j)
		if j.StartedAt.IsZero() || now.Sub(j.StartedAt) < limit+grace {
			continue
		}
		msg := fmt.Sprintf("\n[no result from the agent within %s of the job starting; marked failed by the server. If the agent reports later, its result replaces this.]", limit+grace)
		if j.Type == "reboot" {
			msg = fmt.Sprintf("\n[the host has not come back within %s of the reboot; marked failed by the server. If the agent reports later, its result replaces this.]", limit+grace)
		}
		res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status = ?, output = output || ?, finished_at = ?, closed_by_server = 1 WHERE id = ? AND status = ?`,
			api.JobFailed, msg, now.Unix(), j.ID, JobRunning)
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
	j.sent_at, j.started_at, j.finished_at, j.progress_at, j.closed_by_server, coalesce(a.hostname, ''), coalesce(a.os_id, ''), j.rowid`

func scanJobRow(sc interface{ Scan(...any) error }) (*JobRow, error) {
	var j JobRow
	var params string
	var created int64
	var closed int
	var sent, started, finished, progress sql.NullInt64
	if err := sc.Scan(&j.ID, &j.AgentID, &j.Type, &params, &j.Status, &j.Attempt, &j.Output, &j.CreatedBy, &created,
		&sent, &started, &finished, &progress, &closed, &j.Hostname, &j.OSID, &j.Seq); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(params), &j.Params)
	j.CreatedAt = time.Unix(created, 0)
	j.SentAt, j.StartedAt, j.FinishedAt, j.ProgressAt = fromUnix(sent), fromUnix(started), fromUnix(finished), fromUnix(progress)
	j.ClosedByServer = closed == 1
	return &j, nil
}

// ListAllJobs lists jobs newest first, with the host name.
func (s *Store) ListAllJobs(ctx context.Context, f JobFilter, limit int) ([]*JobRow, error) {
	q := `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id WHERE 1 = 1`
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
		q += ` AND j.status IN (?, ?, ?)`
		args = append(args, JobQueued, JobSent, JobRunning)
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
