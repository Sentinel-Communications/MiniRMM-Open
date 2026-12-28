package store

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// TestCleanUp (C1): old history goes, and what is still needed stays.
func TestCleanUp(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	now := time.Unix(1_800_000_000, 0)
	day := func(ago int) int64 { return now.AddDate(0, 0, -ago).Unix() }
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.DB().Exec(q, args...); err != nil {
			t.Fatalf("%.90s: %v", q, err)
		}
	}
	job := func(host, id, typ, status, run string, ago int) {
		t.Helper()
		exec(`INSERT INTO jobs (id, agent_id, type, status, created_by, created_at, finished_at, run_id) VALUES (?, ?, ?, ?, 'x', ?, ?, nullif(?, ''))`, id, host, typ, status, day(ago), day(ago), run)
	}
	addHost(t, st, "busy")
	addHost(t, st, "idle")
	// busy: a job a day for 200 days, two of them forgotten in 'queued'.
	for ago := 200; ago > 0; ago-- {
		job("busy", fmt.Sprintf("b%d", ago), "scan", api.JobDone, "", ago)
	}
	job("busy", "open", "update-agent", JobQueued, "", 150)
	// idle: 15 jobs, all old.
	for i := range 15 {
		job("idle", fmt.Sprintf("i%d", i), "patch", api.JobDone, "r-old", 300-i)
	}
	// Runs: two old ones of a group (the later is its last), one of
	// another kind, one still going, one recent.
	gid := 1
	run := func(id, kind, state string, started, ended int) {
		exec(`INSERT INTO runs (tenant_id, id, kind, group_id, group_name, policy, state, trigger, created_by, started_at, window_end, ended_at) VALUES (1, ?, ?, ?, 'g', '{}', ?, 'x', 'x', ?, 0, ?)`,
			id, kind, gid, state, day(started), day(ended))
		exec(`INSERT INTO run_hosts (run_id, agent_id, state, updated_at) VALUES (?, 'idle', 'done', 0)`, id)
		exec(`INSERT INTO run_events (run_id, at, text) VALUES (?, 0, 'x')`, id)
	}
	run("r-old", "patch", RunDone, 300, 299)
	run("r-last", "patch", RunDone, 200, 199)
	run("r-rollout", "rollout", RunStopped, 250, 249)
	run("r-going", "rolling", RunRunning, 120, 120)
	exec(`INSERT INTO script_runs (id, script_id, name, lang, body, created_by, created_at, hosts, tenant_id) VALUES ('s-old', 1, 'n', 'sh', 'b', 'x', ?, 1, 1), ('s-new', 1, 'n', 'sh', 'b', 'x', ?, 1, 1)`, day(100), day(10))
	// Release upgrades: old and done; old, failed and not cleared (its
	// snapshot exists); the last one.
	snap := func(id int, host, kind, state string, ago int) {
		exec(`INSERT INTO snapshots (id, agent_id, run_id, kind, vmid, node, type, state, created_at) VALUES (?, ?, 'r-old', ?, 1, 'n', 'qemu', ?, ?)`, id, host, kind, state, day(ago))
	}
	snap(1, "busy", "snapshot", SnapDeleted, 180)
	snap(2, "busy", "snapshot", SnapOK, 170)
	snap(3, "busy", "snapshot", SnapDeleted, 160)
	snap(4, "busy", "vzdump", SnapOK, 150)
	snap(5, "busy", "snapshot", SnapFailed, 140)
	snap(6, "busy", "snapshot", SnapDeleted, 5)
	for i, x := range []struct {
		state string
		ago   int
	}{{"done", 180}, {"failed", 170}, {"done", 160}} {
		exec(`INSERT INTO release_upgrades (id, agent_id, from_release, to_release, target, precheck_job, snap_id, job_id, state, created_by, created_at, finished_at)
			VALUES (?, 'busy', 'a', 'b', 'c', ?, ?, ?, ?, 'x', ?, ?)`, i+1, fmt.Sprintf("b%d", x.ago+1), i+1, fmt.Sprintf("b%d", x.ago), x.state, day(x.ago), day(x.ago))
	}
	for i, x := range []struct {
		state string
		ago   int
	}{{ApprovalUsed, 180}, {ApprovalActive, 170}, {ApprovalUsed, 160}, {"superseded", 150}, {ApprovalUsed, 120}, {"superseded", 110}} {
		exec(`INSERT INTO approvals (id, agent_id, kind, state, packages, scan_hash, scanned_at, created_by, created_at, updated_at) VALUES (?, 'busy', 'all', ?, '[]', '', 0, 'x', ?, ?)`, i+1, x.state, day(x.ago), day(x.ago))
	}
	for ago := range 800 {
		for range 3 {
			exec(`INSERT INTO audit (tenant_id, at, actor, action) VALUES (1, ?, 'a', 'x')`, day(ago)-1)
		}
	}
	before, err := st.LatestDecision(ctx, "busy")
	if err != nil {
		t.Fatal(err)
	}

	jobs, runs, entries, err := st.CleanUp(ctx, day(90), day(365))
	if err != nil {
		t.Fatal(err)
	}
	list := func(q string) string {
		t.Helper()
		l, err := st.ids(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(l)
	}
	is := func(what, q, want string) {
		t.Helper()
		if got := list(q); got != want {
			t.Errorf("%s: %s, not %s", what, got, want)
		}
	}
	is("runs", `SELECT id FROM runs ORDER BY id`, "[r-going r-last r-rollout]")
	is("run hosts", `SELECT run_id FROM run_hosts ORDER BY run_id`, "[r-going r-last r-rollout]")
	is("run events", `SELECT run_id FROM run_events ORDER BY run_id`, "[r-going r-last r-rollout]")
	is("script runs", `SELECT id FROM script_runs`, "[s-new]")
	is("release upgrades", `SELECT id FROM release_upgrades ORDER BY id`, "[2 3]")
	is("snapshots", `SELECT id FROM snapshots ORDER BY id`, "[2 3 6]")
	is("approvals", `SELECT id FROM approvals ORDER BY id`, "[2 5 6]")
	is("jobs of the idle host", `SELECT id FROM jobs WHERE agent_id = 'idle' ORDER BY rowid`, "[i5 i6 i7 i8 i9 i10 i11 i12 i13 i14]")
	is("links to deleted runs", `SELECT id FROM jobs WHERE run_id IS NOT NULL`, "[]")
	// 90 days, the open one, and the jobs of the upgrades that stay.
	is("jobs of the busy host", `SELECT count(*) FROM jobs WHERE agent_id = 'busy'`, "[95]")
	is("old jobs of the busy host", fmt.Sprintf(`SELECT id FROM jobs WHERE agent_id = 'busy' AND created_at < %d ORDER BY id`, day(90)), "[b160 b161 b170 b171 open]")
	is("audit", `SELECT count(*) FROM audit`, "[1095]")
	if jobs != 200+1+15-95-10 || runs != 1 || entries != 2400-1095 {
		t.Errorf("reported %d jobs, %d runs, %d entries", jobs, runs, entries)
	}
	if after, err := st.LatestDecision(ctx, "busy"); err != nil || after.ID != before.ID || after.ID != 5 {
		t.Errorf("the decision that holds: %+v, before %+v, %v", after, before, err)
	}
	// For good: no audit entry goes.
	if _, _, n, err := st.CleanUp(ctx, day(90), 0); err != nil || n != 0 {
		t.Errorf("again: %d entries, %v", n, err)
	}
}

// TestJobQueue: only one open job of a type when asked for, and the queue
// is handed out once.
func TestJobQueue(t *testing.T) {
	st := openTest(t)
	ctx := serverCtx
	addHost(t, st, "a")
	addHost(t, st, "b")
	id, err := st.QueueOnly(ctx, "a", "reboot", nil, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.QueueOnly(ctx, "a", "reboot", nil, "x"); err != ErrExists {
		t.Errorf("twice: %v", err)
	}
	for _, x := range [][2]string{{"a", "scan"}, {"b", "reboot"}} {
		if _, err := st.QueueOnly(ctx, x[0], x[1], nil, "x"); err != nil {
			t.Errorf("%v: %v", x, err)
		}
	}
	if err := st.CancelJob(ctx, id, "x"); err != nil {
		t.Fatal(err)
	}
	again, err := st.QueueOnly(ctx, "a", "reboot", map[string]string{"mode": "now"}, "x")
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	for _, only := range [][]string{{"reboot"}, nil, nil} {
		js, err := st.DeliverJobs(ctx, "a", only...)
		if err != nil || len(js) != 2-len(only) {
			t.Fatalf("only %v: %+v, %v", only, js, err)
		}
	}
	if err := st.RecordProgress(ctx, "a", api.JobProgress{JobID: again, Attempt: 1}); err != nil {
		t.Fatal(err)
	}
	if js, err := st.DeliverJobs(ctx, "a"); err != nil || len(js) != 1 || js[0].Type != "scan" {
		t.Errorf("a running job is handed out again: %+v, %v", js, err)
	}
	if open, err := st.HasOpenJob(ctx, "a", "reboot"); err != nil || !open {
		t.Errorf("a running job isn't open: %v", err)
	}
	// The queries use the small index, not the whole table.
	for _, q := range []string{
		`SELECT count(*) FROM jobs WHERE agent_id = 'a' AND type = 'x' AND ` + openJob,
		`SELECT id FROM jobs j WHERE j.` + openJob + ` AND j.status = 'running' AND j.started_at IS NOT NULL`,
	} {
		var a, b, c int
		var plan string
		if err := st.DB().QueryRow(`EXPLAIN QUERY PLAN `+q).Scan(&a, &b, &c, &plan); err != nil || !strings.Contains(plan, "jobs_open") {
			t.Errorf("%s: %s, %v", q, plan, err)
		}
	}
}
