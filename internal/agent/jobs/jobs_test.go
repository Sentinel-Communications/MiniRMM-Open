package jobs

import (
	"context"
	"fmt"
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

// TestOutputPieces (P9): whatever the size of the pieces, the start and the
// end are kept exactly, and a long output isn't copied for every line.
func TestOutputPieces(t *testing.T) {
	for _, size := range []int{1, 7, 41, 4096, maxTail - 1, maxTail, maxTail + 1, 3 * maxTail} {
		for _, total := range []int{maxHead, maxHead + 1, MaxOutput, MaxOutput + 1, MaxOutput + maxTail, MaxOutput + maxTail + 1, 3 * MaxOutput} {
			full := make([]byte, total)
			for i := range full {
				full[i] = "abcdefghijklmnopqrstuvwxyz0123456789\n"[(i+i/997)%37]
			}
			var o Output
			for p := full; len(p) > 0; {
				n := min(size, len(p))
				_, _ = o.Write(p[:n])
				p = p[n:]
			}
			want := string(full)
			if total > MaxOutput {
				want = string(full[:maxHead]) + fmt.Sprintf("\n[… %d bytes of output omitted …]\n", total-MaxOutput) + string(full[total-maxTail:])
			}
			if got := o.String(); got != want {
				t.Errorf("%d bytes in pieces of %d: %d bytes kept, not %d as expected", total, size, len(got), len(want))
			}
			if o.Written() != int64(total) {
				t.Errorf("%d bytes counted as %d", total, o.Written())
			}
		}
	}
	var o Output
	line := []byte("a line of script output, forty characters\n")
	start := time.Now()
	for range 100_000 {
		_, _ = o.Write(line)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("100,000 lines took %s", d)
	}
	o = Output{}
	o.Printf("%s", strings.Repeat("é", 100))
	if s := o.Tail(10); s != "…"+"éééé\n" {
		t.Errorf("cut inside a character: %q", s)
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

// TestQuietProgress: a job without new output only says now and then that
// it still runs.
func TestQuietProgress(t *testing.T) {
	oldEvery, oldQuiet := ProgressEvery, ProgressQuiet
	ProgressEvery, ProgressQuiet = 5*time.Millisecond, 100*time.Millisecond
	defer func() { ProgressEvery, ProgressQuiet = oldEvery, oldQuiet }()
	r, _ := newRunner(t, false)
	n := 0
	r.OnProgress(func(api.Job, string) { n++ })
	r.Register(TypeScan, time.Minute, func(_ context.Context, _ api.Job, out *Output) (string, string) {
		out.Printf("step 1")
		time.Sleep(350 * time.Millisecond)
		return api.JobDone, ""
	})
	r.Run(context.Background(), api.Job{ID: "p1", Type: TypeScan, Attempt: 1})
	if n < 2 || n > 5 {
		t.Errorf("%d reports in 350 ms without new output", n)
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
