package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// clockHost is a host whose clock may be wrong.
type clockHost struct {
	*testing.T
	st    *Store
	id    string
	ahead time.Duration // its clock
}

func newClockHost(t *testing.T) *clockHost {
	st, err := Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &clockHost{T: t, st: st, id: enrollTest(t, st, "one")}
}

func (h *clockHost) checkin(now time.Time) {
	h.Helper()
	f := liveFacts("one", 1, 50)
	f.AgentTime = now.Add(h.ahead)
	f.SMART.At = f.AgentTime.Add(-time.Minute)
	f.Protection = &api.Protection{At: f.AgentTime.Add(-2 * time.Minute)}
	if err := h.st.recordCheckin(context.Background(), h.id, newReport(f, "192.0.2.1", "lan", now)); err != nil {
		h.Fatal(err)
	}
}

// scan reports a scan made at a time, by a right clock, with n updates.
func (h *clockHost) scan(made, now time.Time, n int) error {
	h.Helper()
	r := &api.ScanReport{Manager: "wua", ScannedAt: made.Add(h.ahead)}
	for i := range n {
		r.Packages = append(r.Packages, api.PackageUpdate{Name: string(rune('a' + i)), Action: api.ActionUpgrade})
	}
	return h.st.SaveScan(context.Background(), h.id, r, now)
}

func (h *clockHost) stored(pending int, at time.Time) {
	h.Helper()
	sc, err := h.st.GetScan(context.Background(), h.id)
	if err != nil || sc.Pending != pending || !sc.ScannedAt.Equal(at) || !sc.AttemptedAt.Equal(at) {
		h.Fatalf("stored: %+v (%v), want %d pending at %v", sc, err, pending, at)
	}
}

// TestScanTimes: scans are kept with the server's time, and when a host's
// clock is set back, its next scans count at once.
func TestScanTimes(t *testing.T) {
	for _, ahead := range []time.Duration{3 * time.Hour, -3 * time.Hour, 16 * 365 * 24 * time.Hour} {
		h := newClockHost(t)
		h.ahead = ahead
		now := time.Now().Truncate(time.Second)
		at := func(d time.Duration) time.Time { return now.Add(d) }
		h.checkin(at(0))
		if err := h.scan(at(10*time.Second), at(12*time.Second), 3); err != nil {
			t.Fatal(err)
		}
		h.stored(3, at(10*time.Second))
		// The same again, however late, and an older one that was held up.
		for _, late := range []time.Duration{20 * time.Second, 5 * time.Hour} {
			if err := h.scan(at(10*time.Second), at(late), 1); !errors.Is(err, ErrStaleScan) {
				t.Errorf("the same report again after %v: %v", late, err)
			}
		}
		if err := h.scan(at(5*time.Second), at(30*time.Second), 1); !errors.Is(err, ErrStaleScan) {
			t.Errorf("an older report: %v", err)
		}
		h.stored(3, at(10*time.Second))

		// Somebody corrects the clock.
		h.ahead = 0
		h.checkin(at(10 * time.Minute))
		if err := h.scan(at(11*time.Minute), at(11*time.Minute), 2); err != nil {
			t.Fatalf("%v ahead, then set right: %v", ahead, err)
		}
		h.stored(2, at(11*time.Minute))
		if err := h.scan(at(17*time.Minute), at(18*time.Minute), 0); err != nil {
			t.Fatal(err)
		}
		h.stored(0, at(17*time.Minute))
	}

	// While a scan runs: the server doesn't know the new time yet. The scan
	// counts, and is not from the future.
	h := newClockHost(t)
	now := time.Now().Truncate(time.Second)
	h.ahead = -3 * time.Hour
	h.checkin(now)
	if err := h.scan(now, now, 1); err != nil {
		t.Fatal(err)
	}
	h.ahead = 0
	if err := h.scan(now.Add(9*time.Minute), now.Add(10*time.Minute), 2); err != nil {
		t.Fatal(err)
	}
	h.stored(2, now.Add(10*time.Minute))
}

// TestReadingTimes: so are the times of the readings that come with a
// check-in.
func TestReadingTimes(t *testing.T) {
	h := newClockHost(t)
	h.ahead = 3 * time.Hour
	now := time.Now().Truncate(time.Second)
	h.checkin(now)
	got, err := h.st.GetHealth(context.Background(), h.id)
	if err != nil || !got.SMART.At.Equal(now.Add(-time.Minute)) || !got.Protection.At.Equal(now.Add(-2*time.Minute)) {
		t.Errorf("%v, %v (%v), now %v", got.SMART.At, got.Protection.At, err, now)
	}
}

func TestJobTimes(t *testing.T) {
	created := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return created.Add(d) }
	now := at(10 * time.Minute)
	for _, c := range []struct {
		name              string
		started, finished time.Time
		offset            time.Duration
		start, finish     time.Time
	}{
		{"right", at(time.Minute), at(9 * time.Minute), 0, at(time.Minute), at(9 * time.Minute)},
		{"ahead", at(3*time.Hour + time.Minute), at(3*time.Hour + 9*time.Minute), -3 * time.Hour, at(time.Minute), at(9 * time.Minute)},
		{"behind", at(-59 * time.Minute), at(-51 * time.Minute), time.Hour, at(time.Minute), at(9 * time.Minute)},
		{"set back meanwhile", at(3*time.Hour + time.Minute), at(9 * time.Minute), 0, now, now},
		{"set forward meanwhile", at(-3*time.Hour + time.Minute), at(9 * time.Minute), 0, created, at(9 * time.Minute)},
		{"never started", time.Time{}, time.Time{}, time.Hour, time.Time{}, time.Time{}},
	} {
		s, f := jobTimes(api.JobResult{StartedAt: c.started, FinishedAt: c.finished}, c.offset, created, now)
		if !s.Equal(c.start) || !f.Equal(c.finish) {
			t.Errorf("%s: %v to %v, want %v to %v", c.name, s, f, c.start, c.finish)
		}
	}
}
