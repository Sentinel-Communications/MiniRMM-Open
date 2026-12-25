package agent

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/agent/config"
)

// TestProtectionReadings: how often Windows is asked what protects the
// machine, and what a new start begins with.
func TestProtectionReadings(t *testing.T) {
	const (
		good = `{"defender":{"mode":"Normal","service":true,"antivirus":true,"realtime":true}}`
		bad  = `{"defender":{"mode":"Normal","service":true,"antivirus":true,"realtime":false}}`
	)
	ctx, dir := context.Background(), t.TempDir()
	var started atomic.Int32
	answers, asked := make(chan string), int32(0) // Windows is slow: it answers when it is told to
	start := func() *Agent {
		a := &Agent{cfg: &config.Config{StateDir: dir}, log: slog.New(slog.DiscardHandler)}
		if a.protection(ctx) != nil {
			t.Error("a reading without a way to read")
		}
		WithProtection(func(context.Context, []byte) ([]byte, error) {
			started.Add(1)
			return []byte(<-answers), nil
		})(a)
		return a
	}
	// read makes some check-ins when the last reading is that old, and with
	// an answer another one, which has the new reading.
	read := func(a *Agent, ago time.Duration, answer, what string) {
		t.Helper()
		if a.protectionLast != nil {
			a.protectionLast.At = time.Now().Add(-ago)
		}
		before := a.protectionLast
		for range 3 {
			if p := a.protection(ctx); p != before {
				t.Fatalf("%s: a new reading before there was an answer: %+v", what, p)
			}
		}
		if a.protectionBusy != (answer != "") {
			t.Fatalf("%s: asked: %v", what, a.protectionBusy)
		}
		if answer == "" {
			return
		}
		answers <- answer
		asked++
		for len(a.protectionNew) == 0 {
			time.Sleep(time.Millisecond)
		}
		if p := a.protection(ctx); p == nil || p == before || p.Defender.Realtime != (answer == good) || a.protectionBusy {
			t.Fatalf("%s: no new reading: %+v", what, p)
		}
	}
	a := start()
	read(a, 0, good, "the first check-ins")
	read(a, 59*time.Minute, "", "within the hour")
	read(a, 61*time.Minute, bad, "an hour later")
	read(a, 9*time.Minute, "", "something is wrong")
	read(a, 11*time.Minute, bad, "something is wrong, 10 minutes later")
	read(a, -time.Hour, bad, "the clock was set back")

	// A restart: the last reading is sent at once, so that nothing looks
	// solved for a moment.
	b := start()
	if p := b.protection(ctx); p == nil || p.Defender.Realtime || time.Since(p.At) > time.Minute {
		t.Fatalf("after a restart: %+v", p)
	}
	read(b, 0, good, "and a new one at once")
	read(b, 11*time.Minute, "", "all is well")
	if n := started.Load(); n != asked {
		t.Errorf("asked %d times instead of %d", n, asked)
	}
}
