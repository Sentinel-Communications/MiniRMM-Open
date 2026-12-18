package journal

import (
	"strings"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func TestBeginOnce(t *testing.T) {
	j, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	job := api.Job{ID: "job1", Type: "scan", Attempt: 1}
	if err := j.Begin(job); err != nil {
		t.Fatal(err)
	}
	if err := j.Begin(job); err == nil {
		t.Fatal("second Begin of the same job succeeded")
	}
}

func TestFinishAckUnacked(t *testing.T) {
	j, _ := Open(t.TempDir())
	_ = j.Begin(api.Job{ID: "a", Attempt: 1})
	_ = j.Begin(api.Job{ID: "b", Attempt: 2})
	if err := j.Finish("a", api.JobDone, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := j.Finish("a", api.JobFailed, "second result ignored"); err != nil {
		t.Fatal(err)
	}
	e, _ := j.Get("a")
	if e.Result.Status != api.JobDone || e.Result.Attempt != 1 {
		t.Fatalf("first result should win: %+v", e.Result)
	}
	un, _ := j.Unacked()
	if len(un) != 1 || un[0].Job.ID != "a" {
		t.Fatalf("unacked = %v", un)
	}
	_ = j.Ack("a")
	if un, _ := j.Unacked(); len(un) != 0 {
		t.Fatalf("unacked after ack = %v", un)
	}
}

func TestRecoveryOnOpen(t *testing.T) {
	boot := "boot-1"
	orig := BootID
	BootID = func() string { return boot }
	t.Cleanup(func() { BootID = orig })

	dir := t.TempDir()
	j, _ := Open(dir)
	_ = j.Begin(api.Job{ID: "running", Type: "patch", Attempt: 1})
	_ = j.Begin(api.Job{ID: "boot", Type: "reboot", Attempt: 1})
	_ = j.MarkRebooting("boot")
	_ = j.Begin(api.Job{ID: "noboot", Type: "reboot", Attempt: 1})
	_ = j.MarkRebooting("noboot")

	// Simulate a reboot (new boot ID) and agent restart for "boot"; for
	// "noboot", only the agent restarted (same boot ID).
	boot = "boot-2"
	nb, _ := j.Get("noboot")
	nb.BootID = "boot-2"
	_ = j.write(nb)
	j2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := j2.Get("running")
	if r.State != StateFinished || r.Result.Status != api.JobFailed {
		t.Fatalf("interrupted job: %+v %+v", r, r.Result)
	}
	b, _ := j2.Get("boot")
	if b.State != StateFinished || b.Result.Status != api.JobDone {
		t.Fatalf("reboot job: %+v %+v", b, b.Result)
	}
	n, _ := j2.Get("noboot")
	if n.State != StateFinished || n.Result.Status != api.JobFailed || !strings.Contains(n.Result.Output, "did not reboot") {
		t.Fatalf("agent restart without reboot: %+v %+v", n, n.Result)
	}
	// Neither may be started again.
	if err := j2.Begin(api.Job{ID: "running"}); err == nil {
		t.Fatal("interrupted job could be begun again")
	}
	if err := j2.Begin(api.Job{ID: "boot"}); err == nil {
		t.Fatal("reboot job could be begun again (reboot loop)")
	}
}

func TestPeekDoesNotRecover(t *testing.T) {
	dir := t.TempDir()
	j, _ := Open(dir)
	_ = j.Begin(api.Job{ID: "running", Attempt: 1})
	p, err := Peek(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := p.Get("running")
	if e.State != StateStarted {
		t.Fatalf("Peek changed state to %s", e.State)
	}
}

func TestPrune(t *testing.T) {
	j, _ := Open(t.TempDir())
	_ = j.Begin(api.Job{ID: "old", Attempt: 1})
	_ = j.Finish("old", api.JobDone, "")
	_ = j.Ack("old")
	_ = j.Begin(api.Job{ID: "unsent", Attempt: 1})
	_ = j.Finish("unsent", api.JobDone, "")
	if err := j.Prune(-time.Hour); err != nil { // everything counts as old
		t.Fatal(err)
	}
	if e, _ := j.Get("old"); e != nil {
		t.Fatal("acked entry not pruned")
	}
	if e, _ := j.Get("unsent"); e == nil {
		t.Fatal("unacked entry was pruned")
	}
}

func TestBadID(t *testing.T) {
	j, _ := Open(t.TempDir())
	if err := j.Begin(api.Job{ID: "../../etc/passwd"}); err != ErrBadID {
		t.Fatalf("got %v", err)
	}
}
