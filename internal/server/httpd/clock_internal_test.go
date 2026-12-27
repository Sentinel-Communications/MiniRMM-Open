package httpd

import (
	"testing"
	"time"
)

func TestClockText(t *testing.T) {
	const s, m, h = time.Second, time.Minute, time.Hour
	for _, c := range []struct {
		ahead time.Duration
		want  string
		zone  bool
	}{
		{3*h - 2392*time.Millisecond, "3 hours ahead", true},
		{-31 * s, "31 seconds behind", false},
		{100 * s, "100 seconds ahead", false},
		{-(5*m + 40*s), "6 minutes behind", false},
		{h + 20*s, "1 hour ahead", true},
		{-(9*h + 30*m), "9 hours 30 minutes behind", true},
		{5*h + 31*m, "5 hours 31 minutes ahead", true},
		{h + 10*m, "1 hour 10 minutes ahead", false},
		{30 * m, "30 minutes ahead", true},
		{-47*h - 1*m, "47 hours 1 minute behind", false},
		{72 * h, "3 days ahead", false},
	} {
		if got := clockText(-c.ahead); got != c.want {
			t.Errorf("%v: %q, want %q", c.ahead, got, c.want)
		}
		if got := zoneHint(-c.ahead) != ""; got != c.zone {
			t.Errorf("%v: time zone %v", c.ahead, got)
		}
	}
}
