package policy

import (
	"testing"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/server/store"
)

func pol(days int, at, tz string) store.Policy {
	p := store.DefaultPolicy(1)
	p.Days, p.StartTime, p.TimeZone = days, at, tz
	return p
}

func TestValidate(t *testing.T) {
	ok := store.DefaultPolicy(1)
	if err := Validate(&ok); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*store.Policy){
		"time":      func(p *store.Policy) { p.StartTime = "25:00" },
		"tz":        func(p *store.Policy) { p.TimeZone = "Mars/Olympus" },
		"mode":      func(p *store.Policy) { p.ApprovalMode = "yolo" },
		"scope":     func(p *store.Policy) { p.Scope = "some" },
		"reboot":    func(p *store.Policy) { p.Reboot = "sometimes" },
		"batch":     func(p *store.Policy) { p.BatchSize = 0 },
		"threshold": func(p *store.Policy) { p.FailureThreshold = 0 },
		"window":    func(p *store.Policy) { p.WindowMinutes = 5 },
		"days":      func(p *store.Policy) { p.Days = 128 },
	} {
		p := store.DefaultPolicy(1)
		f(&p)
		if Validate(&p) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSlotsInTimeZone(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	// Sundays 03:00 Berlin. Now: Monday 2026-12-14 10:00 Berlin.
	p := pol(1, "03:00", "Europe/Berlin")
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, berlin)
	last, ok := LastSlot(p, now)
	if !ok || !last.Equal(time.Date(2026, 12, 13, 3, 0, 0, 0, berlin)) {
		t.Fatalf("last %v", last)
	}
	next, _ := NextSlot(p, now)
	if !next.Equal(time.Date(2026, 12, 20, 3, 0, 0, 0, berlin)) {
		t.Fatalf("next %v", next)
	}
	// Exactly at the start: due now.
	if s, ok := LastSlot(p, time.Date(2026, 12, 20, 3, 0, 0, 0, berlin)); !ok || !s.Equal(next) {
		t.Fatalf("at start %v", s)
	}
	// Same instant from a UTC clock gives the same slot.
	if s, _ := LastSlot(p, now.UTC()); !s.Equal(last) {
		t.Fatal("zone of now matters")
	}
}

func TestSlotAcrossDST(t *testing.T) {
	ny, _ := time.LoadLocation("America/New_York")
	// Daily 03:00 New York stays 03:00 local on both sides of the
	// 2026-11-01 fall-back change (UTC offset -4 then -5).
	p := pol(127, "03:00", "America/New_York")
	before, _ := LastSlot(p, time.Date(2026, 10, 31, 12, 0, 0, 0, ny))
	after, _ := LastSlot(p, time.Date(2026, 11, 1, 12, 0, 0, 0, ny))
	if before.UTC().Hour() != 7 || after.UTC().Hour() != 8 {
		t.Fatalf("UTC hours %d %d", before.UTC().Hour(), after.UTC().Hour())
	}
	if after.In(ny).Hour() != 3 {
		t.Fatal("not 03:00 local")
	}
	// 02:30 on the spring-forward day (2026-03-08) does not exist: it
	// moves to 03:30, and is still a slot that day.
	p = pol(127, "02:30", "America/New_York")
	s, _ := LastSlot(p, time.Date(2026, 3, 8, 12, 0, 0, 0, ny))
	if s.In(ny).Day() != 8 || s.In(ny).Hour() != 3 || s.In(ny).Minute() != 30 {
		t.Fatalf("spring gap: %v", s.In(ny))
	}
}

func TestDue(t *testing.T) {
	utc := time.UTC
	p := pol(1, "03:00", "UTC") // Sundays
	p.WindowMinutes = 120
	sun := time.Date(2026, 12, 13, 3, 30, 0, 0, utc)
	s, ok := Due(p, sun)
	if !ok || !s.Equal(time.Date(2026, 12, 13, 3, 0, 0, 0, utc)) {
		t.Fatalf("due %v %v", s, ok)
	}
	p.LastSlot = s.Unix()
	if _, ok := Due(p, sun); ok {
		t.Fatal("due twice for one window")
	}
	p.LastSlot = 0
	if _, ok := Due(p, sun.Add(2*time.Hour)); ok {
		t.Fatal("due after the window ended")
	}
	p.Enabled = false
	if _, ok := Due(p, sun); ok {
		t.Fatal("paused policy due")
	}
	p.Enabled, p.Days = true, 0
	if _, ok := Due(p, sun); ok {
		t.Fatal("manual-only policy due")
	}
	if Describe(p) != "manual only" || Describe(pol(127, "03:00", "UTC")) != "daily 03:00 UTC" || Describe(pol(1|8, "04:15", "UTC")) != "Sun, Wed 04:15 UTC" {
		t.Fatal("describe")
	}
}
