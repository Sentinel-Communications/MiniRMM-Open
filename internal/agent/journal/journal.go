// Package journal is the agent's local record of every job it has seen.
//
// Rules it enforces:
//   - A job ID is recorded before the job starts. A job already in the
//     journal is never started again, whatever the server sends.
//   - A result is recorded before it is sent and stays "unacked" until the
//     server confirms it, so results survive network loss, server restarts
//     and agent restarts.
//   - A job that was running when the agent stopped is finished as failed
//     ("interrupted") on the next start, never re-run. A reboot job recorded
//     as "rebooting" is finished as done after the agent comes back.
//
// Each job is one small JSON file, written atomically, so a crash leaves
// either the old state or the new one.
package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// States of a journal entry.
const (
	StateStarted   = "started"   // job is running (or the agent died while it was)
	StateRebooting = "rebooting" // a reboot was triggered; done once the agent restarts
	StateUpdating  = "updating"  // the binary was swapped; the selfupdate state decides the result
	StateDetached  = "detached"  // runs in its own systemd unit (release upgrade); the agent follows it
	StateFinished  = "finished"  // result recorded, not yet confirmed by the server
	StateAcked     = "acked"     // server confirmed the result
)

// Entry is one job's record.
type Entry struct {
	Job     api.Job        `json:"job"`
	State   string         `json:"state"`
	Result  *api.JobResult `json:"result,omitempty"`
	Updated time.Time      `json:"updated"`
	// BootID is the kernel boot ID when a reboot was triggered. A reboot
	// job counts as done only if the boot ID changed.
	BootID string `json:"boot_id,omitempty"`
}

// BootID returns an ID that changes on every boot ("" if unknown): the
// kernel boot ID on Linux (see bootid_*.go). Tests replace it.
var BootID = systemBootID

// Journal is a directory of entries.
type Journal struct {
	dir string
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ErrBadID is returned for job IDs that are not safe file names.
var ErrBadID = errors.New("journal: invalid job ID")

// Open opens (creating) the journal directory and resolves entries left
// over from a previous run: started → failed (interrupted), rebooting → done.
func Open(dir string) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	j := &Journal{dir: dir}
	entries, err := j.all()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, e := range entries {
		switch e.State {
		case StateStarted:
			if err := j.Finish(e.Job.ID, api.JobFailed, "interrupted: the agent stopped while this job was running; it was not restarted"); err != nil {
				return nil, err
			}
		case StateRebooting:
			started := e.Updated
			if e.Result != nil {
				started = e.Result.StartedAt
			}
			e.State = StateFinished
			e.Result = &api.JobResult{JobID: e.Job.ID, Attempt: e.Job.Attempt, Status: api.JobDone,
				Output: "rebooted; agent started again", StartedAt: started, FinishedAt: now}
			if cur := BootID(); e.BootID != "" && cur != "" && cur == e.BootID {
				// Only the agent restarted (stopped by hand or crashed
				// before the reboot happened).
				e.Result.Status = api.JobFailed
				e.Result.Output = "the agent restarted but the machine did not reboot"
			}
			if err := j.write(e); err != nil {
				return nil, err
			}
		}
	}
	return j, nil
}

// Peek opens the journal for reading without resolving leftover entries.
// Use it from a second process (minirmm-agent status) while the agent runs,
// so a running job is not mistaken for an interrupted one.
func Peek(dir string) (*Journal, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return &Journal{dir: dir}, nil
}

func (j *Journal) path(id string) string { return filepath.Join(j.dir, id+".json") }

// Get returns an entry, or nil if the job has never been seen.
func (j *Journal) Get(id string) (*Entry, error) {
	if !idRE.MatchString(id) {
		return nil, ErrBadID
	}
	b, err := os.ReadFile(j.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("journal: %s: %w", id, err)
	}
	return &e, nil
}

// Begin records that a job is starting. It fails if the job is already in
// the journal: the caller must not run it.
func (j *Journal) Begin(job api.Job) error {
	if !idRE.MatchString(job.ID) {
		return ErrBadID
	}
	f, err := os.OpenFile(j.path(job.ID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("journal: job %s already seen", job.ID)
	}
	if err != nil {
		return err
	}
	e := Entry{Job: job, State: StateStarted, Updated: time.Now().UTC(),
		Result: &api.JobResult{JobID: job.ID, Attempt: job.Attempt, StartedAt: time.Now().UTC()}}
	b, _ := json.Marshal(e)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// MarkUpdating records, just before the agent binary is swapped, that the
// job's result comes from the update state after the restart. Output so
// far is kept.
func (j *Journal) MarkUpdating(id, output string) error {
	e, err := j.Get(id)
	if err != nil {
		return err
	}
	if e == nil {
		return fmt.Errorf("journal: job %s not begun", id)
	}
	e.State = StateUpdating
	if e.Result != nil {
		e.Result.Output = output
	}
	return j.write(e)
}

// MarkDetached records that the job goes on outside the agent process (a
// release upgrade in its own systemd unit): it is not "interrupted" when
// the agent restarts, and the agent finishes it when the unit reports.
func (j *Journal) MarkDetached(id, output string) error {
	e, err := j.Get(id)
	if err != nil {
		return err
	}
	if e == nil {
		return fmt.Errorf("journal: job %s not begun", id)
	}
	e.State = StateDetached
	e.BootID = BootID()
	if e.Result != nil {
		e.Result.Output = output
	}
	return j.write(e)
}

// Detached returns jobs running outside the agent process.
func (j *Journal) Detached() ([]*Entry, error) {
	all, err := j.all()
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, e := range all {
		if e.State == StateDetached {
			out = append(out, e)
		}
	}
	return out, nil
}

// Updating returns jobs waiting on an agent update.
func (j *Journal) Updating() ([]*Entry, error) {
	all, err := j.all()
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, e := range all {
		if e.State == StateUpdating {
			out = append(out, e)
		}
	}
	return out, nil
}

// MarkRebooting records, just before rebooting, that the reboot job counts
// as done once the agent starts again.
func (j *Journal) MarkRebooting(id string) error {
	e, err := j.Get(id)
	if err != nil {
		return err
	}
	if e == nil {
		return fmt.Errorf("journal: job %s not begun", id)
	}
	e.State = StateRebooting
	e.BootID = BootID()
	return j.write(e)
}

// Finish records a job's result. It is idempotent for an already-finished
// job: the first result wins.
func (j *Journal) Finish(id, status, output string) error {
	e, err := j.Get(id)
	if err != nil {
		return err
	}
	if e == nil {
		return fmt.Errorf("journal: job %s not begun", id)
	}
	if e.State == StateFinished || e.State == StateAcked {
		return nil
	}
	r := e.Result
	if r == nil {
		r = &api.JobResult{JobID: id, Attempt: e.Job.Attempt, StartedAt: e.Updated}
	}
	r.Status, r.Output, r.FinishedAt = status, output, time.Now().UTC()
	e.Result, e.State = r, StateFinished
	return j.write(e)
}

// Ack records that the server confirmed the result.
func (j *Journal) Ack(id string) error {
	e, err := j.Get(id)
	if err != nil || e == nil {
		return err
	}
	e.State = StateAcked
	return j.write(e)
}

// Unacked returns finished results the server has not confirmed, oldest first.
func (j *Journal) Unacked() ([]*Entry, error) {
	all, err := j.all()
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, e := range all {
		if e.State == StateFinished {
			out = append(out, e)
		}
	}
	return out, nil
}

// Prune deletes acknowledged entries older than age. Unacked entries are
// kept no matter how old.
func (j *Journal) Prune(age time.Duration) error {
	all, err := j.all()
	if err != nil {
		return err
	}
	cut := time.Now().Add(-age)
	for _, e := range all {
		if e.State == StateAcked && e.Updated.Before(cut) {
			if err := os.Remove(j.path(e.Job.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (j *Journal) all() ([]*Entry, error) {
	names, err := filepath.Glob(filepath.Join(j.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, n := range names {
		id := strings.TrimSuffix(filepath.Base(n), ".json")
		e, err := j.Get(id)
		if err != nil || e == nil {
			continue // unreadable entry: leave it for a human, don't crash
		}
		out = append(out, e)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Updated.Before(out[b].Updated) })
	return out, nil
}

func (j *Journal) write(e *Entry) error {
	e.Updated = time.Now().UTC()
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(j.dir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), j.path(e.Job.ID))
}
