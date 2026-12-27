package httpd

import (
	"fmt"
	"time"
)

// clockSkew is how far a host's clock may be off before MiniRMM says so.
const clockSkew = 30 * time.Second

// clockText says how far a host's clock is off, by the offset of its last
// check-in (the server's time minus the host's): "3 hours ahead".
func clockText(offset time.Duration) string {
	off, way := offset.Abs(), "behind"
	if offset < 0 {
		way = "ahead"
	}
	count := func(n time.Duration, unit string) string {
		return fmt.Sprintf("%d %s%s", n, unit, plural(int(n)))
	}
	if off < 2*time.Minute {
		return count(off.Round(time.Second)/time.Second, "second") + " " + way
	}
	if off >= 48*time.Hour {
		return count(off/(24*time.Hour), "day") + " " + way
	}
	off = off.Round(time.Minute)
	h, m := off/time.Hour, off%time.Hour/time.Minute
	switch {
	case h == 0:
		return count(m, "minute") + " " + way
	case m == 0:
		return count(h, "hour") + " " + way
	}
	return count(h, "hour") + " " + count(m, "minute") + " " + way
}

// zoneHint says what is probably wrong with a clock that is off by whole or
// half hours, or "".
func zoneHint(offset time.Duration) string {
	off := offset.Abs()
	if off < 28*time.Minute || off > 26*time.Hour+2*time.Minute || (off-off.Round(30*time.Minute)).Abs() > 2*time.Minute {
		return ""
	}
	return "If it shows the right time anyway, its time zone is set wrong."
}

// ClockSkew: the host's clock is off by more than a check-in's delay.
func (v hostView) ClockSkew() bool { return v.A.ClockOffset.Abs() > clockSkew }

// Clock compares the host's clock with the server's.
func (v hostView) Clock() string {
	if v.A.ClockOffset.Abs() < time.Second {
		return "the same as the server's, to the second"
	}
	return clockText(v.A.ClockOffset) + " (compared with the server's)"
}

// ClockHint is zoneHint for the host's page.
func (v hostView) ClockHint() string { return zoneHint(v.A.ClockOffset) }
