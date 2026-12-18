package jobs

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/journal"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func newRunner(t *testing.T, pve bool) (*Runner, *journal.Journal) {
	j, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return NewRunner(j, slog.New(slog.NewTextHandler(io.Discard, nil)), false, func() bool { return pve }, "test"), j
}

func TestOutputKeepsHeadAndTail(t *testing.T) {
	var o Output
	o.Printf("first line")
	big := strings.Repeat("x", MaxOutput)
	o.Write([]byte(big))
	o.Printf("last line")
	s := o.String()
	if !strings.HasPrefix(s, "first line\n") || !strings.HasSuffix(s, "last line\n") || !strings.Contains(s, "bytes of output omitted") {
		t.Fatalf("head/tail lost: %q…%q", s[:20], s[len(s)-20:])
	}
	if len(s) > MaxOutput+100 {
		t.Fatalf("output %d bytes", len(s))
	}
	if tail := o.Tail(10); !strings.HasSuffix(tail, "last line\n") || len(tail) > 15 {
		t.Fatalf("tail %q", tail)
	}
}

func TestPatchAndRebootRefusedOnPVENode(t *testing.T) {
	r, _ := newRunner(t, true)
	ran := false
	h := func(context.Context, api.Job, *Output) (string, string) { ran = true; return api.JobDone, "" }
	r.Register(TypePatch, time.Minute, h)
	r.Register(TypeReboot, time.Minute, h)
	for _, typ := range []string{TypePatch, TypeReboot} {
		res := r.Run(context.Background(), api.Job{ID: "j-" + typ, Type: typ, Attempt: 1})
		if res == nil || res.Status != api.JobFailed || !strings.Contains(res.Output, "Proxmox VE node") || ran {
			t.Fatalf("%s: %+v ran=%v", typ, res, ran)
		}
	}
}

func TestProgressAndSummary(t *testing.T) {
	old := ProgressEvery
	ProgressEvery = 5 * time.Millisecond
	defer func() { ProgressEvery = old }()
	r, _ := newRunner(t, false)
	var mu sync.Mutex
	var seen []string
	r.OnProgress(func(job api.Job, tail string) {
		mu.Lock()
		seen = append(seen, tail)
		mu.Unlock()
	})
	r.Register(TypeScan, time.Minute, func(_ context.Context, _ api.Job, out *Output) (string, string) {
		out.Printf("step 1")
		time.Sleep(30 * time.Millisecond)
		return api.JobDone, "all good"
	})
	res := r.Run(context.Background(), api.Job{ID: "p1", Type: TypeScan, Attempt: 1})
	if res == nil || res.Output != "step 1\n\nall good" {
		t.Fatalf("%+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || seen[0] != "step 1\n" {
		t.Fatalf("progress %q", seen)
	}
}

func TestRebootingIsNotFinished(t *testing.T) {
	r, j := newRunner(t, false)
	r.Register(TypeReboot, time.Minute, func(_ context.Context, job api.Job, _ *Output) (string, string) {
		_ = j.MarkRebooting(job.ID)
		return StatusRebooting, ""
	})
	if res := r.Run(context.Background(), api.Job{ID: "rb", Type: TypeReboot, Attempt: 1}); res != nil {
		t.Fatalf("result before reboot: %+v", res)
	}
	if e, _ := j.Get("rb"); e.State != journal.StateRebooting {
		t.Fatalf("state %s", e.State)
	}
	// Redelivered: not run again, nothing to send.
	if res := r.Run(context.Background(), api.Job{ID: "rb", Type: TypeReboot, Attempt: 1}); res != nil {
		t.Fatalf("redelivery: %+v", res)
	}
}
